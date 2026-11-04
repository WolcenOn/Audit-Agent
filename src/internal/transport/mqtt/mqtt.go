package mqtttransport

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/eclipse/paho.golang/autopaho"
	"github.com/eclipse/paho.golang/paho"

	sqliteStore "audit-agent/internal/storage/sqlite"
)

type Config struct {
	Enabled     bool
	URL         string
	Username    string
	Password    string
	TopicPrefix string
	AgentID     string
	CAFile      string
	CertFile    string
	KeyFile     string
	BatchSize   int
}

func ConfigFromEnv() Config {
	enabled, _ := strconv.ParseBool(os.Getenv("AUDIT_AGENT_MQTT_ENABLED"))
	batch := 50
	if v, err := strconv.Atoi(os.Getenv("AUDIT_AGENT_MQTT_BATCH")); err == nil && v > 0 && v <= 500 {
		batch = v
	}
	prefix := strings.Trim(os.Getenv("AUDIT_AGENT_MQTT_TOPIC_PREFIX"), "/")
	if prefix == "" {
		prefix = "security"
	}
	id := os.Getenv("AUDIT_AGENT_ID")
	if id == "" {
		id = "local"
	}
	username := os.Getenv("AUDIT_AGENT_MQTT_USERNAME")
	password := os.Getenv("AUDIT_AGENT_MQTT_PASSWORD")
	// Enrolled identity is the secure default. Explicit MQTT credentials may
	// override it for external brokers, but the normal per-agent mapping is
	// username=agent_id and password=agent_secret.
	if username == "" {
		username = id
	}
	if password == "" {
		password = os.Getenv("AUDIT_AGENT_TOKEN")
	}
	return Config{Enabled: enabled, URL: os.Getenv("AUDIT_AGENT_MQTT_URL"), Username: username, Password: password, TopicPrefix: prefix, AgentID: id, CAFile: os.Getenv("AUDIT_AGENT_MQTT_CA"), CertFile: os.Getenv("AUDIT_AGENT_MQTT_CERT"), KeyFile: os.Getenv("AUDIT_AGENT_MQTT_KEY"), BatchSize: batch}
}

func (c Config) EventTopic() string  { return fmt.Sprintf("%s/%s/events", c.TopicPrefix, c.AgentID) }
func (c Config) StatusTopic() string { return fmt.Sprintf("%s/%s/status", c.TopicPrefix, c.AgentID) }

func tlsConfig(c Config, u *url.URL) (*tls.Config, error) {
	if u.Scheme != "tls" && u.Scheme != "mqtts" {
		return nil, nil
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: u.Hostname()}
	if c.CAFile != "" {
		b, err := os.ReadFile(c.CAFile)
		if err != nil {
			return nil, fmt.Errorf("read MQTT CA: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(b) {
			return nil, errors.New("MQTT CA contains no valid PEM certificate")
		}
		cfg.RootCAs = pool
	}
	if c.CertFile != "" || c.KeyFile != "" {
		if c.CertFile == "" || c.KeyFile == "" {
			return nil, errors.New("both MQTT client certificate and key are required")
		}
		cert, err := tls.LoadX509KeyPair(c.CertFile, c.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("load MQTT client certificate: %w", err)
		}
		cfg.Certificates = []tls.Certificate{cert}
	}
	return cfg, nil
}

func statusPayload(c Config, state, version string) []byte {
	b, _ := json.Marshal(map[string]any{"schema": "1.0", "agent_id": c.AgentID, "status": state, "version": version, "timestamp": time.Now().UTC().Format(time.RFC3339Nano)})
	return b
}

func Run(ctx context.Context, store *sqliteStore.Store, version string) error {
	cfg := ConfigFromEnv()
	if !cfg.Enabled {
		return errors.New("MQTT is disabled (AUDIT_AGENT_MQTT_ENABLED=false)")
	}
	if cfg.URL == "" {
		return errors.New("AUDIT_AGENT_MQTT_URL is required")
	}
	u, err := url.Parse(cfg.URL)
	if err != nil {
		return fmt.Errorf("invalid MQTT URL: %w", err)
	}
	if u.Scheme != "mqtt" && u.Scheme != "tls" && u.Scheme != "mqtts" {
		return fmt.Errorf("unsupported MQTT URL scheme %q (use mqtt:// or tls://)", u.Scheme)
	}
	tc, err := tlsConfig(cfg, u)
	if err != nil {
		return err
	}

	clientCfg := autopaho.ClientConfig{
		ServerUrls:                    []*url.URL{u},
		TlsCfg:                        tc,
		KeepAlive:                     30,
		ConnectTimeout:                10 * time.Second,
		CleanStartOnInitialConnection: true,
		SessionExpiryInterval:         0,
		ConnectUsername:               cfg.Username,
		ConnectPassword:               []byte(cfg.Password),
		WillMessage:                   &paho.WillMessage{Retain: true, QoS: 1, Topic: cfg.StatusTopic(), Payload: statusPayload(cfg, "offline", version)},
		OnConnectionUp: func(cm *autopaho.ConnectionManager, _ *paho.Connack) {
			_ = store.SetMetadata(context.Background(), "mqtt_state", "online")
			_ = store.SetMetadata(context.Background(), "mqtt_last_connect", time.Now().UTC().Format(time.RFC3339Nano))
			pctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			_, _ = cm.Publish(pctx, &paho.Publish{QoS: 1, Retain: true, Topic: cfg.StatusTopic(), Payload: statusPayload(cfg, "online", version)})
		},
		OnConnectError: func(err error) {
			_ = store.SetMetadata(context.Background(), "mqtt_state", "reconnecting")
			_ = store.SetMetadata(context.Background(), "mqtt_last_error", err.Error())
		},
		ClientConfig: paho.ClientConfig{ClientID: "audit-agent-" + cfg.AgentID},
	}

	cm, err := autopaho.NewConnection(ctx, clientCfg)
	if err != nil {
		return err
	}
	connectCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	err = cm.AwaitConnection(connectCtx)
	cancel()
	if err != nil {
		return fmt.Errorf("MQTT initial connection: %w", err)
	}

	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			pctx, pcancel := context.WithTimeout(context.Background(), 5*time.Second)
			_, _ = cm.Publish(pctx, &paho.Publish{QoS: 1, Retain: true, Topic: cfg.StatusTopic(), Payload: statusPayload(cfg, "offline", version)})
			pcancel()
			dctx, dcancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = cm.Disconnect(dctx)
			dcancel()
			_ = store.SetMetadata(context.Background(), "mqtt_state", "offline")
			return nil
		case <-ticker.C:
			flush(ctx, store, cm, cfg)
		}
	}
}

func flush(ctx context.Context, store *sqliteStore.Store, cm *autopaho.ConnectionManager, cfg Config) {
	items, err := store.ReadyQueue(ctx, cfg.BatchSize)
	if err != nil {
		_ = store.SetMetadata(context.Background(), "mqtt_last_error", err.Error())
		return
	}
	for _, item := range items {
		e, err := store.EventByID(ctx, item.EventID)
		if err != nil {
			_ = store.MarkQueueFailure(context.Background(), item.EventID, err.Error())
			continue
		}
		payload, err := json.Marshal(e)
		if err != nil {
			_ = store.MarkQueueFailure(context.Background(), item.EventID, err.Error())
			continue
		}
		pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		_, err = cm.Publish(pctx, &paho.Publish{QoS: 1, Retain: false, Topic: cfg.EventTopic(), Payload: payload})
		cancel()
		if err != nil {
			_ = store.MarkQueueFailure(context.Background(), item.EventID, err.Error())
			_ = store.SetMetadata(context.Background(), "mqtt_state", "reconnecting")
			_ = store.SetMetadata(context.Background(), "mqtt_last_error", err.Error())
			return
		}
		if err := store.AckQueue(context.Background(), item.EventID); err != nil {
			return
		}
		now := time.Now().UTC().Format(time.RFC3339Nano)
		_ = store.SetMetadata(context.Background(), "mqtt_last_publish", now)
		_ = store.SetMetadata(context.Background(), "mqtt_last_error", "")
	}
}
