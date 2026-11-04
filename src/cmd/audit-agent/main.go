package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	filecollector "audit-agent/internal/collectors/files"
	"audit-agent/internal/collectors/firewall"
	"audit-agent/internal/collectors/groups"
	"audit-agent/internal/collectors/packages"
	"audit-agent/internal/collectors/ports"
	"audit-agent/internal/collectors/services"
	sshcollector "audit-agent/internal/collectors/ssh"
	sshauth "audit-agent/internal/collectors/sshauth"
	"audit-agent/internal/collectors/users"
	"audit-agent/internal/correlation"
	"audit-agent/internal/events"
	"audit-agent/internal/policy"
	"audit-agent/internal/scanlock"
	"audit-agent/internal/state"
	sqliteStore "audit-agent/internal/storage/sqlite"
	mqtttransport "audit-agent/internal/transport/mqtt"
)

const defaultDB = "./state.db"

var version = "dev"

type snapshot struct {
	users     []users.User
	groups    []groups.Group
	ports     []ports.Port
	files     []filecollector.FileState
	sshConfig sshcollector.ConfigState
	sshKeys   []sshcollector.KeyState
	services  []services.Service
	packages  []packages.Package
	firewall  firewall.State
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	ctx := context.Background()
	dbPath := os.Getenv("AUDIT_AGENT_DB")
	if dbPath == "" {
		dbPath = defaultDB
	}
	store, err := sqliteStore.Open(dbPath)
	if err != nil {
		fatal(err)
	}
	defer store.Close()
	if err := store.Migrate(ctx); err != nil {
		fatal(err)
	}
	switch os.Args[1] {
	case "baseline":
		if len(os.Args) < 3 || os.Args[2] != "create" {
			fmt.Fprintln(os.Stderr, "usage: audit-agent baseline create")
			os.Exit(2)
		}
		runBaseline(ctx, store)
	case "scan":
		runScan(ctx, store, dbPath)
	case "changes", "events":
		runEvents(ctx, store)
	case "incidents":
		runIncidents(ctx, store)
	case "status":
		runStatus(ctx, store, dbPath)
	case "queue":
		runQueue(ctx, store)
	case "mqtt":
		runMQTT(store)
	case "auth":
		if len(os.Args) < 3 || os.Args[2] != "debug" {
			fmt.Fprintln(os.Stderr, "usage: audit-agent auth debug")
			os.Exit(2)
		}
		r, err := sshauth.DebugSince(time.Now().UTC().Add(-10 * time.Minute))
		if err != nil {
			fatal(err)
		}
		b, _ := json.MarshalIndent(r, "", "  ")
		fmt.Println(string(b))
	case "version":
		fmt.Printf("audit-agent %s\n", version)
	default:
		usage()
		os.Exit(2)
	}
}

func collectAll() (snapshot, error) {
	var s snapshot
	var err error
	if s.users, err = users.Collect(); err != nil {
		return s, err
	}
	if s.groups, err = groups.Collect(); err != nil {
		return s, err
	}
	if s.ports, err = ports.Collect(); err != nil {
		return s, err
	}
	if s.files, err = filecollector.Collect(filecollector.WatchPaths()); err != nil {
		return s, err
	}
	s.sshConfig = sshcollector.CollectConfig()
	s.sshKeys = sshcollector.CollectKeys(s.users)
	if s.services, err = services.Collect(); err != nil {
		return s, err
	}
	if s.packages, err = packages.Collect(); err != nil {
		return s, err
	}
	s.firewall = firewall.Collect()
	return s, nil
}

func runBaseline(ctx context.Context, store *sqliteStore.Store) {
	s, err := collectAll()
	if err != nil {
		fatal(err)
	}
	if err := store.ReplaceBaseline(ctx, s.users, s.groups, s.ports, s.files, s.sshConfig, s.sshKeys, s.services, s.packages, s.firewall); err != nil {
		fatal(err)
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_ = store.SetMetadata(ctx, "baseline_created_at", now)
	_ = store.SetMetadata(ctx, "ssh_auth_last_ts", now)
	for _, k := range []string{"ports_initialized", "files_initialized", "ssh_config_initialized", "ssh_keys_initialized", "services_initialized", "packages_initialized", "firewall_initialized"} {
		_ = store.SetMetadata(ctx, k, "true")
	}
	fmt.Printf("Baseline created: %d users, %d groups, %d listening ports, %d watched files, %d ssh keys\n", len(s.users), len(s.groups), len(s.ports), len(s.files), len(s.sshKeys))
}

func runScan(ctx context.Context, store *sqliteStore.Store, dbPath string) {
	lock, acquired, err := scanlock.Acquire(dbPath + ".scan.lock")
	if err != nil {
		fatal(fmt.Errorf("scan lock: %w", err))
	}
	if !acquired {
		fmt.Println("Scan skipped: another scan is already running")
		return
	}
	defer lock.Close()
	pu, err := store.LoadUsers(ctx)
	if err != nil {
		fatal(err)
	}
	pg, err := store.LoadGroups(ctx)
	if err != nil {
		fatal(err)
	}
	pp, err := store.LoadPorts(ctx)
	if err != nil {
		fatal(err)
	}
	pf, err := store.LoadFiles(ctx)
	if err != nil {
		fatal(err)
	}
	psc, err := store.LoadSSHConfig(ctx)
	if err != nil {
		fatal(err)
	}
	psk, err := store.LoadSSHKeys(ctx)
	if err != nil {
		fatal(err)
	}
	psv, err := store.LoadServices(ctx)
	if err != nil {
		fatal(err)
	}
	ppkg, err := store.LoadPackages(ctx)
	if err != nil {
		fatal(err)
	}
	pfw, err := store.LoadFirewall(ctx)
	if err != nil {
		fatal(err)
	}
	pv, err := store.LoadPolicyViolations(ctx)
	if err != nil {
		fatal(err)
	}
	s, err := collectAll()
	if err != nil {
		fatal(err)
	}
	var generated []events.Event
	// Authentication telemetry is read incrementally from journald. We persist only
	// structured security events, never the raw journal stream.
	authCursorRaw, _ := store.GetMetadata(ctx, "ssh_auth_last_ts")
	authSince := time.Now().UTC().Add(-5 * time.Minute)
	if authCursorRaw != "" {
		if t, parseErr := time.Parse(time.RFC3339Nano, authCursorRaw); parseErr == nil {
			authSince = t
		}
	}
	authAttempts, authMaxTS, authErr := sshauth.CollectSince(authSince)
	if authErr == nil {
		for _, a := range authAttempts {
			generated = append(generated, events.FromSSHAuthAttempt(a))
			if (a.Type == "SSH_LOGIN_SUCCESS" || a.Type == "SSH_ROOT_LOGIN") && a.SourceIP != "" {
				seen, _ := store.GetMetadata(ctx, "ssh_seen_source:"+a.SourceIP)
				if seen == "" {
					generated = append(generated, events.NewSSHNewSource(a))
				}
			}
		}
		// Correlate against persisted failures from the whole detection window, not
		// only the attempts collected in this scan. This lets several small scans
		// still form one deterministic brute-force alert.
		recent, _ := store.RecentEventsSince(ctx, time.Now().UTC().Add(-2*time.Minute))
		windowAttempts := append([]sshauth.Attempt{}, authAttempts...)
		existingBrute := map[string]bool{}
		for _, e := range recent {
			if e.Type == "SSH_BRUTE_FORCE_SUSPECTED" && e.Subject.ID != "" {
				existingBrute[e.Subject.ID] = true
				continue
			}
			if e.Type != "SSH_LOGIN_FAILED" || e.Subject.ID == "" {
				continue
			}
			user := ""
			if m, ok := e.Current.(map[string]any); ok {
				if v, ok := m["user"].(string); ok {
					user = v
				}
			}
			windowAttempts = append(windowAttempts, sshauth.Attempt{Timestamp: e.Timestamp, Type: "SSH_LOGIN_FAILED", User: user, SourceIP: e.Subject.ID})
		}
		for _, summary := range sshauth.BruteForceSummaries(windowAttempts, 5, 2*time.Minute) {
			if existingBrute[summary.SourceIP] {
				continue
			}
			generated = append(generated, events.NewSSHBruteForce(summary, authMaxTS))
		}
	}
	for _, c := range state.DiffUsers(pu, s.users) {
		generated = append(generated, events.FromUserChange(c))
	}
	for _, c := range state.DiffSudo(pg, s.groups) {
		generated = append(generated, events.FromSudoChange(c))
	}
	flags := map[string]string{}
	for _, k := range []string{"ports_initialized", "files_initialized", "ssh_config_initialized", "ssh_keys_initialized", "services_initialized", "packages_initialized", "firewall_initialized"} {
		flags[k], _ = store.GetMetadata(ctx, k)
	}
	if flags["ports_initialized"] == "true" {
		for _, c := range state.DiffPorts(pp, s.ports) {
			generated = append(generated, events.FromPortChange(c))
		}
	}
	if flags["files_initialized"] == "true" {
		for _, c := range state.DiffFiles(pf, s.files) {
			generated = append(generated, events.FromFileChange(c))
		}
	}
	if flags["ssh_config_initialized"] == "true" {
		for _, c := range state.DiffSSHConfig(psc, s.sshConfig) {
			generated = append(generated, events.FromSSHConfigChange(c))
		}
	}
	if flags["ssh_keys_initialized"] == "true" {
		for _, c := range state.DiffSSHKeys(psk, s.sshKeys) {
			generated = append(generated, events.FromSSHKeyChange(c))
		}
	}

	if flags["services_initialized"] == "true" {
		for _, c := range state.DiffServices(services.Filter(psv), s.services) {
			generated = append(generated, events.FromServiceChange(c))
		}
	}
	if flags["packages_initialized"] == "true" {
		for _, c := range state.DiffPackages(ppkg, s.packages) {
			generated = append(generated, events.FromPackageChange(c))
		}
	}
	if flags["firewall_initialized"] == "true" {
		for _, c := range state.DiffFirewall(pfw, s.firewall) {
			generated = append(generated, events.FromFirewallChange(c))
		}
	}
	currentViolations := []policy.Violation{}
	policyPath := os.Getenv("AUDIT_AGENT_POLICY")
	if policyPath != "" {
		if cfg, err := policy.Load(policyPath); err == nil {
			currentViolations = policy.Evaluate(cfg, s.ports, s.groups, s.sshConfig)
			for _, c := range policy.Diff(pv, currentViolations) {
				generated = append(generated, events.FromPolicyChange(c))
			}
		} else if !os.IsNotExist(err) {
			fatal(fmt.Errorf("policy: %w", err))
		}
	}
	if err := store.CommitScan(ctx, s.users, s.groups, s.ports, s.files, s.sshConfig, s.sshKeys, s.services, s.packages, s.firewall, currentViolations, generated); err != nil {
		fatal(err)
	}
	if authErr == nil {
		if authMaxTS.After(authSince) {
			_ = store.SetMetadata(ctx, "ssh_auth_last_ts", authMaxTS.Format(time.RFC3339Nano))
		}
		for _, a := range authAttempts {
			if (a.Type == "SSH_LOGIN_SUCCESS" || a.Type == "SSH_ROOT_LOGIN") && a.SourceIP != "" {
				_ = store.SetMetadata(ctx, "ssh_seen_source:"+a.SourceIP, a.Timestamp.Format(time.RFC3339Nano))
			}
		}
	}
	// Correlation is deterministic and runs after the scan commit so it can use
	// both newly-created and recent persisted events. Incident creation is
	// separately atomic with its outbound INCIDENT_CREATED event.
	now := time.Now().UTC()
	recent, err := store.RecentEventsSince(ctx, now.Add(-correlation.DefaultWindow))
	if err != nil {
		fatal(err)
	}
	createdIncidents, err := store.CommitIncidents(ctx, correlation.EvaluateTriggered(recent, generated, now))
	if err != nil {
		fatal(err)
	}
	for k, v := range flags {
		if v != "true" {
			_ = store.SetMetadata(ctx, k, "true")
		}
	}
	fmt.Printf("Scan complete: %d changes", len(generated))
	if createdIncidents > 0 {
		fmt.Printf(", %d incident(s) created", createdIncidents)
	}
	fmt.Println()
	for _, e := range generated {
		fmt.Println(events.Summary(e))
	}
}

func runEvents(ctx context.Context, store *sqliteStore.Store) {
	es, err := store.ListEvents(ctx, 100)
	if err != nil {
		fatal(err)
	}
	if len(es) == 0 {
		fmt.Println("No events")
		return
	}
	for _, e := range es {
		fmt.Printf("%s %s\n", e.Timestamp.Format(time.RFC3339), events.Summary(e))
	}
}

func runStatus(ctx context.Context, store *sqliteStore.Store, dbPath string) {
	baseline, _ := store.GetMetadata(ctx, "baseline_created_at")
	lastScan, _ := store.GetMetadata(ctx, "last_scan_at")
	count, _ := store.EventCount(ctx)
	portsCount, _ := store.PortCount(ctx)
	fileCount, _ := store.FileCount(ctx)
	sshKeyCount, _ := store.SSHKeyCount(ctx)
	sshCfg, _ := store.LoadSSHConfig(ctx)
	policyCount, _ := store.PolicyViolationCount(ctx)
	incidentCount, _ := store.IncidentCount(ctx)
	openIncidentCount, _ := store.OpenIncidentCount(ctx)
	queueStats, _ := store.QueueStats(ctx)
	serviceCount, _ := store.ServiceCount(ctx)
	packageCount, _ := store.PackageCount(ctx)
	fw, _ := store.LoadFirewall(ctx)
	policyPath := os.Getenv("AUDIT_AGENT_POLICY")
	mqttState, _ := store.GetMetadata(ctx, "mqtt_state")
	mqttLastConnect, _ := store.GetMetadata(ctx, "mqtt_last_connect")
	mqttLastPublish, _ := store.GetMetadata(ctx, "mqtt_last_publish")
	mqttLastError, _ := store.GetMetadata(ctx, "mqtt_last_error")
	mqttCfg := mqtttransport.ConfigFromEnv()
	agentID := os.Getenv("AUDIT_AGENT_ID")
	if agentID == "" {
		agentID = "local"
	}
	out := map[string]any{"version": version, "agent_id": agentID, "database": dbPath, "baseline_created_at": baseline, "last_scan_at": lastScan, "events": count, "queue": queueStats, "mqtt": map[string]any{"enabled": mqttCfg.Enabled, "url": mqttCfg.URL, "event_topic": mqttCfg.EventTopic(), "status_topic": mqttCfg.StatusTopic(), "state": mqttState, "last_connect": mqttLastConnect, "last_publish": mqttLastPublish, "last_error": mqttLastError}, "listening_ports": portsCount, "watched_files": fileCount, "ssh_keys": sshKeyCount, "ssh": map[string]any{"permit_root_login": sshCfg.PermitRootLogin, "password_authentication": sshCfg.PasswordAuthentication, "source": sshCfg.Source}, "policy": map[string]any{"path": policyPath, "active_violations": policyCount}, "incidents": map[string]any{"total": incidentCount, "open": openIncidentCount}, "services": serviceCount, "packages": packageCount, "firewall": fw}
	b, _ := json.MarshalIndent(out, "", "  ")
	fmt.Println(string(b))
}

func runIncidents(ctx context.Context, store *sqliteStore.Store) {
	items, err := store.ListIncidents(ctx, 50)
	if err != nil {
		fatal(err)
	}
	if len(items) == 0 {
		fmt.Println("No incidents")
		return
	}
	for _, x := range items {
		fmt.Printf("%s %-7s %-34s subject=%s events=%d status=%s\n", x.LastSeen.Format(time.RFC3339), x.Severity, x.Rule, x.Subject, len(x.EventIDs), x.Status)
	}
}

func runQueue(ctx context.Context, store *sqliteStore.Store) {
	if len(os.Args) < 3 || os.Args[2] == "status" {
		st, err := store.QueueStats(ctx)
		if err != nil {
			fatal(err)
		}
		b, _ := json.MarshalIndent(st, "", "  ")
		fmt.Println(string(b))
		return
	}
	switch os.Args[2] {
	case "list":
		items, err := store.ListQueue(ctx, 50)
		if err != nil {
			fatal(err)
		}
		if len(items) == 0 {
			fmt.Println("Queue empty")
			return
		}
		for _, x := range items {
			fmt.Printf("%3d %-8s %-24s %-36s attempts=%d next=%s\n", x.Priority, x.Severity, x.Type, x.Subject, x.Attempts, x.NextAttemptAt.Format(time.RFC3339))
		}
	default:
		fmt.Fprintln(os.Stderr, "usage: audit-agent queue [status|list]")
		os.Exit(2)
	}
}

func runMQTT(store *sqliteStore.Store) {
	if len(os.Args) < 3 || os.Args[2] != "run" {
		fmt.Fprintln(os.Stderr, "usage: audit-agent mqtt run")
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := mqtttransport.Run(ctx, store, version); err != nil {
		fatal(err)
	}
}

func usage() {
	fmt.Println(`audit-agent

Commands:
  baseline create
  scan
  changes
  events
  status
  incidents
  queue status
  queue list
  mqtt run
  auth debug
  version`)
}
func fatal(err error) { fmt.Fprintln(os.Stderr, "error:", err); os.Exit(1) }
