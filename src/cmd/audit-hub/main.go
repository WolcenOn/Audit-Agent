package main

import (
	"context"
	"database/sql"
	"embed"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"audit-agent/internal/hubstorage"
	"github.com/eclipse/paho.golang/autopaho"
	"github.com/eclipse/paho.golang/paho"
)

//go:embed web/*
var webAssets embed.FS

var version = "dev"
var mqttReady atomic.Bool

const sessionCookie = "audit_hub_session"

type contextKey string

const userContextKey contextKey = "hub-user"

func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

func envBool(k string, d bool) bool {
	v := os.Getenv(k)
	if v == "" {
		return d
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return d
	}
	return b
}

func openStore() (*hubstorage.Store, error) {
	return hubstorage.Open(env("AUDIT_HUB_DB", "./hub.db"))
}

func runCLI() bool {
	if len(os.Args) < 2 {
		return false
	}
	switch os.Args[1] {
	case "user":
		if len(os.Args) < 3 || os.Args[2] != "add" {
			fmt.Fprintln(os.Stderr, "usage: audit-hub user add --username NAME --role admin|viewer --password-stdin")
			os.Exit(2)
		}
		f := flag.NewFlagSet("user add", flag.ExitOnError)
		username := f.String("username", "", "username")
		role := f.String("role", "viewer", "admin or viewer")
		passwordStdin := f.Bool("password-stdin", false, "read password from stdin")
		_ = f.Parse(os.Args[3:])
		if !*passwordStdin {
			fmt.Fprintln(os.Stderr, "--password-stdin is required")
			os.Exit(2)
		}
		b, err := io.ReadAll(io.LimitReader(os.Stdin, 4096))
		if err != nil {
			log.Fatal(err)
		}
		password := strings.TrimRight(string(b), "\r\n")
		store, err := openStore()
		if err != nil {
			log.Fatal(err)
		}
		defer store.Close()
		if err := store.SetHubUser(context.Background(), strings.TrimSpace(*username), password, strings.TrimSpace(*role)); err != nil {
			log.Fatal(err)
		}
		fmt.Printf("user %s configured with role %s\n", *username, *role)
		return true
	case "enrollment-token":
		if len(os.Args) < 3 || os.Args[2] != "create" {
			fmt.Fprintln(os.Stderr, "usage: audit-hub enrollment-token create --display-name NAME [--ttl-minutes 15]")
			os.Exit(2)
		}
		f := flag.NewFlagSet("enrollment-token create", flag.ExitOnError)
		display := f.String("display-name", "", "agent display name")
		ttlMinutes := f.Int("ttl-minutes", 15, "token lifetime")
		_ = f.Parse(os.Args[3:])
		store, err := openStore()
		if err != nil {
			log.Fatal(err)
		}
		defer store.Close()
		token, expires, err := store.CreateEnrollmentToken(context.Background(), strings.TrimSpace(*display), time.Duration(*ttlMinutes)*time.Minute)
		if err != nil {
			log.Fatal(err)
		}
		_ = json.NewEncoder(os.Stdout).Encode(map[string]any{"display_name": *display, "enrollment_token": token, "expires_at": expires})
		return true
	case "version":
		fmt.Printf("audit-hub %s\n", version)
		return true
	}
	return false
}

func main() {
	if runCLI() {
		return
	}
	db := env("AUDIT_HUB_DB", "./hub.db")
	mqttURL := env("AUDIT_HUB_MQTT_URL", "mqtt://127.0.0.1:1883")
	mqttUsername := os.Getenv("AUDIT_HUB_MQTT_USERNAME")
	mqttPassword := os.Getenv("AUDIT_HUB_MQTT_PASSWORD")
	prefix := strings.Trim(env("AUDIT_HUB_TOPIC_PREFIX", "security"), "/")
	listen := env("AUDIT_HUB_LISTEN", "127.0.0.1:8080")
	cookieSecure := envBool("AUDIT_HUB_COOKIE_SECURE", false)
	sessionHours, _ := strconv.Atoi(env("AUDIT_HUB_SESSION_TTL_HOURS", "12"))
	if sessionHours < 1 || sessionHours > 168 {
		sessionHours = 12
	}
	sessionTTL := time.Duration(sessionHours) * time.Hour

	store, err := hubstorage.Open(db)
	if err != nil {
		log.Fatal(err)
	}
	defer store.Close()
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	go func() {
		if err := runMQTT(ctx, store, mqttURL, mqttUsername, mqttPassword, prefix); err != nil {
			log.Printf("mqtt stopped: %v", err)
			cancel()
		}
	}()

	write := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}

	currentUser := func(r *http.Request) (hubstorage.HubUser, bool) {
		c, err := r.Cookie(sessionCookie)
		if err != nil {
			return hubstorage.HubUser{}, false
		}
		u, err := store.HubSession(r.Context(), c.Value)
		return u, err == nil
	}

	requireAuth := func(role string, next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			u, ok := currentUser(r)
			if !ok {
				if strings.HasPrefix(r.URL.Path, "/api/") {
					http.Error(w, "authentication required", http.StatusUnauthorized)
				} else {
					http.Redirect(w, r, "/login", http.StatusSeeOther)
				}
				return
			}
			if role == "admin" && u.Role != "admin" {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			next(w, r.WithContext(context.WithValue(r.Context(), userContextKey, u)))
		}
	}

	mux := http.NewServeMux()
	webFS, err := fs.Sub(webAssets, "web")
	if err != nil {
		log.Fatal(err)
	}
	static := http.FileServer(http.FS(webFS))
	mux.Handle("/assets/", http.StripPrefix("/assets/", static))
	mux.HandleFunc("/manifest.webmanifest", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/manifest+json")
		http.ServeFileFS(w, r, webFS, "manifest.webmanifest")
	})
	mux.HandleFunc("/sw.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		w.Header().Set("Service-Worker-Allowed", "/")
		http.ServeFileFS(w, r, webFS, "sw.js")
	})
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := currentUser(r); ok {
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		securityHeaders(w)
		http.ServeFileFS(w, r, webFS, "login.html")
	})
	mux.HandleFunc("/", requireAuth("viewer", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		securityHeaders(w)
		http.ServeFileFS(w, r, webFS, "index.html")
	}))

	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		c, err := store.Counts(r.Context())
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		write(w, map[string]any{"status": "ok", "version": version, "mqtt_ready": mqttReady.Load(), "counts": c})
	})
	mux.HandleFunc("/api/v1/auth/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var in struct {
			Username string `json:"username"`
			Password string `json:"password"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&in); err != nil {
			http.Error(w, "invalid json", 400)
			return
		}
		u, err := store.AuthenticateHubUser(r.Context(), strings.TrimSpace(in.Username), in.Password)
		if err != nil {
			time.Sleep(250 * time.Millisecond)
			http.Error(w, "invalid username or password", http.StatusUnauthorized)
			return
		}
		token, expires, err := store.CreateHubSession(r.Context(), u.Username, sessionTTL)
		if err != nil {
			http.Error(w, "failed to create session", 500)
			return
		}
		exp, _ := time.Parse(time.RFC3339Nano, expires)
		http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: token, Path: "/", HttpOnly: true, Secure: cookieSecure, SameSite: http.SameSiteStrictMode, Expires: exp, MaxAge: int(sessionTTL.Seconds())})
		write(w, u)
	})
	mux.HandleFunc("/api/v1/auth/logout", requireAuth("viewer", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if c, err := r.Cookie(sessionCookie); err == nil {
			_ = store.DeleteHubSession(r.Context(), c.Value)
		}
		http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", HttpOnly: true, Secure: cookieSecure, SameSite: http.SameSiteStrictMode, MaxAge: -1})
		write(w, map[string]bool{"ok": true})
	}))
	mux.HandleFunc("/api/v1/auth/me", requireAuth("viewer", func(w http.ResponseWriter, r *http.Request) {
		u, _ := r.Context().Value(userContextKey).(hubstorage.HubUser)
		write(w, u)
	}))
	mux.HandleFunc("/api/v1/enrollment-tokens", requireAuth("admin", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var in struct {
			DisplayName string `json:"display_name"`
			TTLMinutes  int    `json:"ttl_minutes"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			http.Error(w, "invalid json", 400)
			return
		}
		ttl := 15 * time.Minute
		if in.TTLMinutes > 0 {
			ttl = time.Duration(in.TTLMinutes) * time.Minute
		}
		token, expires, err := store.CreateEnrollmentToken(r.Context(), strings.TrimSpace(in.DisplayName), ttl)
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		write(w, map[string]any{"enrollment_token": token, "expires_at": expires, "display_name": in.DisplayName})
	}))
	mux.HandleFunc("/api/v1/enroll", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var in struct {
			Token           string `json:"token"`
			Hostname        string `json:"hostname"`
			PrivateIP       string `json:"private_ip"`
			PublicIP        string `json:"public_ip"`
			CloudProvider   string `json:"cloud_provider"`
			CloudInstanceID string `json:"cloud_instance_id"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 32<<10)).Decode(&in); err != nil {
			http.Error(w, "invalid json", 400)
			return
		}
		x, err := store.Enroll(r.Context(), strings.TrimSpace(in.Token), strings.TrimSpace(in.Hostname), strings.TrimSpace(in.PrivateIP), strings.TrimSpace(in.PublicIP), strings.TrimSpace(in.CloudProvider), strings.TrimSpace(in.CloudInstanceID))
		if err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		write(w, x)
	})
	mux.HandleFunc("/api/v1/agents", requireAuth("viewer", func(w http.ResponseWriter, r *http.Request) {
		x, err := store.Agents(r.Context())
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		write(w, x)
	}))
	mux.HandleFunc("/api/v1/events", requireAuth("viewer", func(w http.ResponseWriter, r *http.Request) {
		n, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		x, err := store.Events(r.Context(), n, r.URL.Query().Get("agent_id"), r.URL.Query().Get("type"))
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		write(w, x)
	}))
	mux.HandleFunc("/api/v1/incidents", requireAuth("viewer", func(w http.ResponseWriter, r *http.Request) {
		n, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		x, err := store.Incidents(r.Context(), n)
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		write(w, x)
	}))
	mux.HandleFunc("/api/v1/dashboard", requireAuth("viewer", func(w http.ResponseWriter, r *http.Request) {
		x, err := store.Dashboard(r.Context())
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		write(w, x)
	}))
	mux.HandleFunc("/api/v1/agents/", requireAuth("viewer", func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimPrefix(r.URL.Path, "/api/v1/agents/")
		if id == "" || strings.Contains(id, "/") {
			http.NotFound(w, r)
			return
		}
		x, err := store.AgentDetail(r.Context(), id)
		if err == sql.ErrNoRows {
			http.NotFound(w, r)
			return
		}
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		write(w, x)
	}))

	srv := &http.Server{Addr: listen, Handler: mux, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second}
	go func() {
		<-ctx.Done()
		c, cc := context.WithTimeout(context.Background(), 5*time.Second)
		defer cc()
		_ = srv.Shutdown(c)
	}()
	log.Printf("audit-hub %s listening on http://%s", version, listen)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
}

func securityHeaders(w http.ResponseWriter) {
	w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'; img-src 'self' data:; manifest-src 'self'; worker-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Cache-Control", "no-store")
}

func runMQTT(ctx context.Context, s *hubstorage.Store, raw, username, password, prefix string) error {
	mqttReady.Store(false)
	defer mqttReady.Store(false)
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	cfg := autopaho.ClientConfig{ServerUrls: []*url.URL{u}, KeepAlive: 30, ConnectTimeout: 10 * time.Second, CleanStartOnInitialConnection: true, ConnectUsername: username, ConnectPassword: []byte(password), ClientConfig: paho.ClientConfig{ClientID: "audit-hub-v1", OnPublishReceived: []func(paho.PublishReceived) (bool, error){func(pr paho.PublishReceived) (bool, error) {
		topic := pr.Packet.Topic
		p := pr.Packet.Payload
		var e error
		switch {
		case strings.HasSuffix(topic, "/status"):
			e = s.UpsertStatus(context.Background(), p)
		case strings.HasSuffix(topic, "/events"):
			e = s.InsertEvent(context.Background(), p)
		}
		if e != nil {
			log.Printf("ingest %s: %v", topic, e)
		}
		return true, nil
	}}}, OnConnectionUp: func(cm *autopaho.ConnectionManager, _ *paho.Connack) {
		mqttReady.Store(false)
		c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, err := cm.Subscribe(c, &paho.Subscribe{Subscriptions: []paho.SubscribeOptions{{Topic: prefix + "/+/status", QoS: 1}, {Topic: prefix + "/+/events", QoS: 1}}})
		if err != nil {
			log.Printf("subscribe: %v", err)
		} else {
			mqttReady.Store(true)
			log.Printf("subscribed to %s/+/status and events", prefix)
		}
	}}
	cm, err := autopaho.NewConnection(ctx, cfg)
	if err != nil {
		return err
	}
	if err := cm.AwaitConnection(ctx); err != nil {
		return err
	}
	<-ctx.Done()
	dctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return cm.Disconnect(dctx)
}
