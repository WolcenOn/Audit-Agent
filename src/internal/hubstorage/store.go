package hubstorage

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"golang.org/x/crypto/bcrypt"
	_ "modernc.org/sqlite"
	"strconv"
	"strings"
	"time"
)

type Store struct{ db *sql.DB }

type Agent struct {
	AgentID         string `json:"agent_id"`
	DisplayName     string `json:"display_name,omitempty"`
	Status          string `json:"status"`
	Version         string `json:"version"`
	LastSeen        string `json:"last_seen"`
	Hostname        string `json:"hostname,omitempty"`
	PrivateIP       string `json:"private_ip,omitempty"`
	PublicIP        string `json:"public_ip,omitempty"`
	CloudProvider   string `json:"cloud_provider,omitempty"`
	CloudInstanceID string `json:"cloud_instance_id,omitempty"`
	EnrolledAt      string `json:"enrolled_at,omitempty"`
}
type Event struct {
	Schema    string         `json:"schema"`
	EventID   string         `json:"event_id"`
	AgentID   string         `json:"agent_id"`
	Timestamp string         `json:"timestamp"`
	Category  string         `json:"category"`
	Type      string         `json:"type"`
	Severity  string         `json:"severity"`
	Subject   map[string]any `json:"subject"`
	Previous  any            `json:"previous,omitempty"`
	Current   any            `json:"current,omitempty"`
}
type Incident struct {
	EventID   string         `json:"event_id"`
	AgentID   string         `json:"agent_id"`
	Timestamp string         `json:"timestamp"`
	Severity  string         `json:"severity"`
	Subject   map[string]any `json:"subject"`
	Current   any            `json:"current"`
}

func Open(path string) (*Store, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	s := &Store{db: db}
	return s, s.Migrate(context.Background())
}
func (s *Store) Close() error { return s.db.Close() }
func (s *Store) Migrate(ctx context.Context) error {
	stmts := []string{
		`PRAGMA journal_mode=WAL;`, `PRAGMA foreign_keys=ON;`,
		`CREATE TABLE IF NOT EXISTS agents(agent_id TEXT PRIMARY KEY,status TEXT NOT NULL,version TEXT NOT NULL,last_seen TEXT NOT NULL,payload_json TEXT NOT NULL);`,
		`CREATE TABLE IF NOT EXISTS enrollment_tokens(token_hash TEXT PRIMARY KEY,display_name TEXT NOT NULL,created_at TEXT NOT NULL,expires_at TEXT NOT NULL,used_at TEXT);`,
		`CREATE TABLE IF NOT EXISTS agent_identities(agent_id TEXT PRIMARY KEY,display_name TEXT NOT NULL,secret_hash TEXT NOT NULL,hostname TEXT,private_ip TEXT,public_ip TEXT,cloud_provider TEXT,cloud_instance_id TEXT,enrolled_at TEXT NOT NULL,revoked_at TEXT);`,
		`CREATE TABLE IF NOT EXISTS events(event_id TEXT PRIMARY KEY,agent_id TEXT NOT NULL,ts TEXT NOT NULL,category TEXT NOT NULL,type TEXT NOT NULL,severity TEXT NOT NULL,payload_json TEXT NOT NULL,received_at TEXT NOT NULL);`,
		`CREATE INDEX IF NOT EXISTS idx_hub_events_ts ON events(ts DESC);`,
		`CREATE INDEX IF NOT EXISTS idx_hub_events_agent_ts ON events(agent_id,ts DESC);`,
		`CREATE INDEX IF NOT EXISTS idx_hub_events_type_ts ON events(type,ts DESC);`,
		`CREATE TABLE IF NOT EXISTS hub_users(username TEXT PRIMARY KEY,password_hash TEXT NOT NULL,role TEXT NOT NULL,created_at TEXT NOT NULL,disabled_at TEXT);`,
		`CREATE TABLE IF NOT EXISTS hub_sessions(token_hash TEXT PRIMARY KEY,username TEXT NOT NULL,created_at TEXT NOT NULL,expires_at TEXT NOT NULL,last_seen TEXT NOT NULL);`,
		`CREATE INDEX IF NOT EXISTS idx_hub_sessions_expires ON hub_sessions(expires_at);`,
	}
	for _, q := range stmts {
		if _, err := s.db.ExecContext(ctx, q); err != nil {
			return err
		}
	}
	return nil
}
func (s *Store) UpsertStatus(ctx context.Context, payload []byte) error {
	var x struct {
		AgentID   string `json:"agent_id"`
		Status    string `json:"status"`
		Version   string `json:"version"`
		Timestamp string `json:"timestamp"`
	}
	if err := json.Unmarshal(payload, &x); err != nil {
		return err
	}
	if x.Timestamp == "" {
		x.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO agents(agent_id,status,version,last_seen,payload_json) VALUES(?,?,?,?,?) ON CONFLICT(agent_id) DO UPDATE SET status=excluded.status,version=excluded.version,last_seen=excluded.last_seen,payload_json=excluded.payload_json`, x.AgentID, x.Status, x.Version, x.Timestamp, string(payload))
	return err
}
func (s *Store) InsertEvent(ctx context.Context, payload []byte) error {
	var e Event
	if err := json.Unmarshal(payload, &e); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO events(event_id,agent_id,ts,category,type,severity,payload_json,received_at) VALUES(?,?,?,?,?,?,?,?)`, e.EventID, e.AgentID, e.Timestamp, e.Category, e.Type, e.Severity, string(payload), time.Now().UTC().Format(time.RFC3339Nano))
	return err
}
func (s *Store) Agents(ctx context.Context) ([]Agent, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT a.agent_id,COALESCE(i.display_name,''),a.status,a.version,a.last_seen,COALESCE(i.hostname,''),COALESCE(i.private_ip,''),COALESCE(i.public_ip,''),COALESCE(i.cloud_provider,''),COALESCE(i.cloud_instance_id,''),COALESCE(i.enrolled_at,'') FROM agents a LEFT JOIN agent_identities i ON i.agent_id=a.agent_id ORDER BY COALESCE(i.display_name,a.agent_id),a.agent_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Agent
	for rows.Next() {
		var x Agent
		if err := rows.Scan(&x.AgentID, &x.DisplayName, &x.Status, &x.Version, &x.LastSeen, &x.Hostname, &x.PrivateIP, &x.PublicIP, &x.CloudProvider, &x.CloudInstanceID, &x.EnrolledAt); err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}
func (s *Store) Events(ctx context.Context, limit int, agent, typ string) ([]Event, error) {
	if limit < 1 || limit > 500 {
		limit = 100
	}
	q := `SELECT payload_json FROM events WHERE (?='' OR agent_id=?) AND (?='' OR type=?) ORDER BY ts DESC LIMIT ?`
	rows, err := s.db.QueryContext(ctx, q, agent, agent, typ, typ, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Event
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			return nil, err
		}
		var e Event
		if json.Unmarshal([]byte(p), &e) == nil {
			out = append(out, e)
		}
	}
	return out, rows.Err()
}
func (s *Store) Incidents(ctx context.Context, limit int) ([]Incident, error) {
	if limit < 1 || limit > 500 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx, `SELECT payload_json FROM events WHERE type='INCIDENT_CREATED' ORDER BY ts DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Incident
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			return nil, err
		}
		var e Event
		if json.Unmarshal([]byte(p), &e) == nil {
			out = append(out, Incident{EventID: e.EventID, AgentID: e.AgentID, Timestamp: e.Timestamp, Severity: e.Severity, Subject: e.Subject, Current: e.Current})
		}
	}
	return out, rows.Err()
}
func (s *Store) Counts(ctx context.Context) (map[string]int, error) {
	out := map[string]int{}
	for k, q := range map[string]string{"agents": `SELECT COUNT(*) FROM agents`, "events": `SELECT COUNT(*) FROM events`, "incidents": `SELECT COUNT(*) FROM events WHERE type='INCIDENT_CREATED'`} {
		var n int
		if err := s.db.QueryRowContext(ctx, q).Scan(&n); err != nil {
			return nil, err
		}
		out[k] = n
	}
	return out, nil
}

type DashboardPoint struct {
	Bucket string `json:"bucket"`
	Count  int    `json:"count"`
}
type NamedCount struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}
type AgentMetric struct {
	AgentID     string `json:"agent_id"`
	DisplayName string `json:"display_name"`
	Status      string `json:"status"`
	Events24h   int    `json:"events_24h"`
	High24h     int    `json:"high_24h"`
	Critical24h int    `json:"critical_24h"`
	RiskScore   int    `json:"risk_score"`
}
type DashboardStats struct {
	GeneratedAt     string           `json:"generated_at"`
	Events24h       int              `json:"events_24h"`
	Events7d        int              `json:"events_7d"`
	Incidents24h    int              `json:"incidents_24h"`
	High24h         int              `json:"high_24h"`
	Critical24h     int              `json:"critical_24h"`
	SSHFailed24h    int              `json:"ssh_failed_24h"`
	SSHSuccess24h   int              `json:"ssh_success_24h"`
	SSHRoot24h      int              `json:"ssh_root_24h"`
	SSHNewSource24h int              `json:"ssh_new_source_24h"`
	BruteForce24h   int              `json:"brute_force_24h"`
	OnlineAgents    int              `json:"online_agents"`
	OfflineAgents   int              `json:"offline_agents"`
	FleetRiskScore  int              `json:"fleet_risk_score"`
	Timeline24h     []DashboardPoint `json:"timeline_24h"`
	Severity24h     []NamedCount     `json:"severity_24h"`
	TopTypes7d      []NamedCount     `json:"top_types_7d"`
	AgentMetrics    []AgentMetric    `json:"agent_metrics"`
}

func clampScore(v int) int {
	if v < 0 {
		return 0
	}
	if v > 100 {
		return 100
	}
	return v
}

func (s *Store) Dashboard(ctx context.Context) (DashboardStats, error) {
	now := time.Now().UTC()
	cut24 := now.Add(-24 * time.Hour).Format(time.RFC3339Nano)
	cut7 := now.Add(-7 * 24 * time.Hour).Format(time.RFC3339Nano)
	out := DashboardStats{GeneratedAt: now.Format(time.RFC3339Nano)}
	queries := []struct {
		dst  *int
		q    string
		args []any
	}{
		{&out.Events24h, `SELECT COUNT(*) FROM events WHERE ts>=?`, []any{cut24}},
		{&out.Events7d, `SELECT COUNT(*) FROM events WHERE ts>=?`, []any{cut7}},
		{&out.Incidents24h, `SELECT COUNT(*) FROM events WHERE ts>=? AND type='INCIDENT_CREATED'`, []any{cut24}},
		{&out.High24h, `SELECT COUNT(*) FROM events WHERE ts>=? AND severity='HIGH'`, []any{cut24}},
		{&out.Critical24h, `SELECT COUNT(*) FROM events WHERE ts>=? AND severity='CRITICAL'`, []any{cut24}},
		{&out.SSHFailed24h, `SELECT COUNT(*) FROM events WHERE ts>=? AND type='SSH_LOGIN_FAILED'`, []any{cut24}},
		{&out.SSHSuccess24h, `SELECT COUNT(*) FROM events WHERE ts>=? AND type IN ('SSH_LOGIN_SUCCESS','SSH_ROOT_LOGIN')`, []any{cut24}},
		{&out.SSHRoot24h, `SELECT COUNT(*) FROM events WHERE ts>=? AND type='SSH_ROOT_LOGIN'`, []any{cut24}},
		{&out.SSHNewSource24h, `SELECT COUNT(*) FROM events WHERE ts>=? AND type='SSH_LOGIN_NEW_SOURCE'`, []any{cut24}},
		{&out.BruteForce24h, `SELECT COUNT(*) FROM events WHERE ts>=? AND type='SSH_BRUTE_FORCE_SUSPECTED'`, []any{cut24}},
		{&out.OnlineAgents, `SELECT COUNT(*) FROM agents WHERE status='online'`, nil},
		{&out.OfflineAgents, `SELECT COUNT(*) FROM agents WHERE status<>'online'`, nil},
	}
	for _, x := range queries {
		if err := s.db.QueryRowContext(ctx, x.q, x.args...).Scan(x.dst); err != nil {
			return out, err
		}
	}
	rows, err := s.db.QueryContext(ctx, `SELECT severity,COUNT(*) FROM events WHERE ts>=? GROUP BY severity ORDER BY COUNT(*) DESC`, cut24)
	if err != nil {
		return out, err
	}
	for rows.Next() {
		var x NamedCount
		if err := rows.Scan(&x.Name, &x.Count); err != nil {
			rows.Close()
			return out, err
		}
		out.Severity24h = append(out.Severity24h, x)
	}
	rows.Close()
	rows, err = s.db.QueryContext(ctx, `SELECT type,COUNT(*) FROM events WHERE ts>=? GROUP BY type ORDER BY COUNT(*) DESC,type LIMIT 8`, cut7)
	if err != nil {
		return out, err
	}
	for rows.Next() {
		var x NamedCount
		if err := rows.Scan(&x.Name, &x.Count); err != nil {
			rows.Close()
			return out, err
		}
		out.TopTypes7d = append(out.TopTypes7d, x)
	}
	rows.Close()
	// Always return 24 hourly buckets, including zeroes.
	counts := map[string]int{}
	rows, err = s.db.QueryContext(ctx, `SELECT substr(ts,1,13),COUNT(*) FROM events WHERE ts>=? GROUP BY substr(ts,1,13)`, cut24)
	if err != nil {
		return out, err
	}
	for rows.Next() {
		var k string
		var n int
		if err := rows.Scan(&k, &n); err != nil {
			rows.Close()
			return out, err
		}
		counts[k] = n
	}
	rows.Close()
	start := now.Truncate(time.Hour).Add(-23 * time.Hour)
	for i := 0; i < 24; i++ {
		t := start.Add(time.Duration(i) * time.Hour)
		k := t.Format("2006-01-02T15")
		out.Timeline24h = append(out.Timeline24h, DashboardPoint{Bucket: t.Format("15:00"), Count: counts[k]})
	}
	rows, err = s.db.QueryContext(ctx, `SELECT a.agent_id,COALESCE(i.display_name,a.agent_id),a.status,
		SUM(CASE WHEN e.ts>=? THEN 1 ELSE 0 END),
		SUM(CASE WHEN e.ts>=? AND e.severity='HIGH' THEN 1 ELSE 0 END),
		SUM(CASE WHEN e.ts>=? AND e.severity='CRITICAL' THEN 1 ELSE 0 END)
		FROM agents a LEFT JOIN agent_identities i ON i.agent_id=a.agent_id LEFT JOIN events e ON e.agent_id=a.agent_id
		GROUP BY a.agent_id,COALESCE(i.display_name,a.agent_id),a.status ORDER BY COALESCE(i.display_name,a.agent_id)`, cut24, cut24, cut24)
	if err != nil {
		return out, err
	}
	sum := 0
	for rows.Next() {
		var x AgentMetric
		if err := rows.Scan(&x.AgentID, &x.DisplayName, &x.Status, &x.Events24h, &x.High24h, &x.Critical24h); err != nil {
			rows.Close()
			return out, err
		}
		pen := x.High24h*7 + x.Critical24h*15
		if x.Status != "online" {
			pen += 20
		}
		x.RiskScore = clampScore(100 - pen)
		sum += x.RiskScore
		out.AgentMetrics = append(out.AgentMetrics, x)
	}
	rows.Close()
	if len(out.AgentMetrics) > 0 {
		out.FleetRiskScore = sum / len(out.AgentMetrics)
	} else {
		out.FleetRiskScore = 100
	}
	return out, nil
}

func (s *Store) AgentDetail(ctx context.Context, agentID string) (map[string]any, error) {
	var a Agent
	err := s.db.QueryRowContext(ctx, `SELECT a.agent_id,COALESCE(i.display_name,''),a.status,a.version,a.last_seen,COALESCE(i.hostname,''),COALESCE(i.private_ip,''),COALESCE(i.public_ip,''),COALESCE(i.cloud_provider,''),COALESCE(i.cloud_instance_id,''),COALESCE(i.enrolled_at,'') FROM agents a LEFT JOIN agent_identities i ON i.agent_id=a.agent_id WHERE a.agent_id=?`, agentID).Scan(&a.AgentID, &a.DisplayName, &a.Status, &a.Version, &a.LastSeen, &a.Hostname, &a.PrivateIP, &a.PublicIP, &a.CloudProvider, &a.CloudInstanceID, &a.EnrolledAt)
	if err != nil {
		return nil, err
	}
	events, err := s.Events(ctx, 50, agentID, "")
	if err != nil {
		return nil, err
	}
	cut := time.Now().UTC().Add(-24 * time.Hour).Format(time.RFC3339Nano)
	var hi, cr int
	_ = s.db.QueryRowContext(ctx, `SELECT SUM(CASE WHEN severity='HIGH' THEN 1 ELSE 0 END),SUM(CASE WHEN severity='CRITICAL' THEN 1 ELSE 0 END) FROM events WHERE agent_id=? AND ts>=?`, agentID, cut).Scan(&hi, &cr)
	pen := hi*7 + cr*15
	if a.Status != "online" {
		pen += 20
	}
	return map[string]any{"agent": a, "recent_events": events, "risk_score": clampScore(100 - pen), "risk_factors": map[string]int{"high_events_24h": hi, "critical_events_24h": cr}}, nil
}

type Enrollment struct {
	AgentID     string `json:"agent_id"`
	AgentSecret string `json:"agent_secret"`
	DisplayName string `json:"display_name"`
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
func hashToken(v string) string { h := sha256.Sum256([]byte(v)); return hex.EncodeToString(h[:]) }
func newAgentID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return hex.EncodeToString(b[0:4]) + "-" + hex.EncodeToString(b[4:6]) + "-" + hex.EncodeToString(b[6:8]) + "-" + hex.EncodeToString(b[8:10]) + "-" + hex.EncodeToString(b[10:16]), nil
}
func (s *Store) CreateEnrollmentToken(ctx context.Context, displayName string, ttl time.Duration) (string, string, error) {
	if displayName == "" {
		return "", "", errors.New("display_name is required")
	}
	if ttl <= 0 || ttl > 24*time.Hour {
		ttl = 15 * time.Minute
	}
	raw, err := randomHex(32)
	if err != nil {
		return "", "", err
	}
	token := "enr_" + raw
	now := time.Now().UTC()
	exp := now.Add(ttl)
	_, err = s.db.ExecContext(ctx, `INSERT INTO enrollment_tokens(token_hash,display_name,created_at,expires_at) VALUES(?,?,?,?)`, hashToken(token), displayName, now.Format(time.RFC3339Nano), exp.Format(time.RFC3339Nano))
	return token, exp.Format(time.RFC3339Nano), err
}
func (s *Store) Enroll(ctx context.Context, token, hostname, privateIP, publicIP, cloudProvider, cloudInstanceID string) (Enrollment, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Enrollment{}, err
	}
	defer tx.Rollback()
	var display, expires string
	var used sql.NullString
	err = tx.QueryRowContext(ctx, `SELECT display_name,expires_at,used_at FROM enrollment_tokens WHERE token_hash=?`, hashToken(token)).Scan(&display, &expires, &used)
	if err == sql.ErrNoRows {
		return Enrollment{}, errors.New("invalid enrollment token")
	}
	if err != nil {
		return Enrollment{}, err
	}
	if used.Valid {
		return Enrollment{}, errors.New("enrollment token already used")
	}
	exp, err := time.Parse(time.RFC3339Nano, expires)
	if err != nil || time.Now().UTC().After(exp) {
		return Enrollment{}, errors.New("enrollment token expired")
	}
	agentID, err := newAgentID()
	if err != nil {
		return Enrollment{}, err
	}
	secretRaw, err := randomHex(32)
	if err != nil {
		return Enrollment{}, err
	}
	secret := "agt_" + secretRaw
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err = tx.ExecContext(ctx, `INSERT INTO agent_identities(agent_id,display_name,secret_hash,hostname,private_ip,public_ip,cloud_provider,cloud_instance_id,enrolled_at) VALUES(?,?,?,?,?,?,?,?,?)`, agentID, display, hashToken(secret), hostname, privateIP, publicIP, cloudProvider, cloudInstanceID, now); err != nil {
		return Enrollment{}, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT OR IGNORE INTO agents(agent_id,status,version,last_seen,payload_json) VALUES(?,?,?,?,?)`, agentID, "enrolled", "", now, "{}"); err != nil {
		return Enrollment{}, err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE enrollment_tokens SET used_at=? WHERE token_hash=?`, now, hashToken(token)); err != nil {
		return Enrollment{}, err
	}
	if err = tx.Commit(); err != nil {
		return Enrollment{}, err
	}
	return Enrollment{AgentID: agentID, AgentSecret: secret, DisplayName: display}, nil
}

const passwordIterations = 310000

func pbkdf2SHA256(password, salt []byte, iterations int) []byte {
	var block [4]byte
	binary.BigEndian.PutUint32(block[:], 1)
	mac := hmac.New(sha256.New, password)
	_, _ = mac.Write(salt)
	_, _ = mac.Write(block[:])
	u := mac.Sum(nil)
	out := append([]byte(nil), u...)
	for i := 1; i < iterations; i++ {
		mac = hmac.New(sha256.New, password)
		_, _ = mac.Write(u)
		u = mac.Sum(nil)
		for j := range out {
			out[j] ^= u[j]
		}
	}
	return out
}

func hashPassword(password string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	dk := pbkdf2SHA256([]byte(password), salt, passwordIterations)
	return "pbkdf2-sha256$" + strconv.Itoa(passwordIterations) + "$" + hex.EncodeToString(salt) + "$" + hex.EncodeToString(dk), nil
}

func verifyPassword(encoded, password string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 4 || parts[0] != "pbkdf2-sha256" {
		return false
	}
	it, err := strconv.Atoi(parts[1])
	if err != nil || it < 100000 || it > 2000000 {
		return false
	}
	salt, err := hex.DecodeString(parts[2])
	if err != nil {
		return false
	}
	want, err := hex.DecodeString(parts[3])
	if err != nil {
		return false
	}
	got := pbkdf2SHA256([]byte(password), salt, it)
	return hmac.Equal(want, got)
}

type HubUser struct {
	Username string `json:"username"`
	Role     string `json:"role"`
}

func validRole(role string) bool { return role == "admin" || role == "viewer" }

func (s *Store) SetHubUser(ctx context.Context, username, password, role string) error {
	if username == "" {
		return errors.New("username is required")
	}
	if len(password) < 12 {
		return errors.New("password must be at least 12 characters")
	}
	if !validRole(role) {
		return errors.New("role must be admin or viewer")
	}
	h, err := bcrypt.GenerateFromPassword([]byte(password), 12)
	if err != nil {
		return err
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err = s.db.ExecContext(ctx, `INSERT INTO hub_users(username,password_hash,role,created_at,disabled_at) VALUES(?,?,?,?,NULL)
		ON CONFLICT(username) DO UPDATE SET password_hash=excluded.password_hash,role=excluded.role,disabled_at=NULL`, username, string(h), role, now)
	return err
}

func (s *Store) AuthenticateHubUser(ctx context.Context, username, password string) (HubUser, error) {
	var hash, role string
	var disabled sql.NullString
	err := s.db.QueryRowContext(ctx, `SELECT password_hash,role,disabled_at FROM hub_users WHERE username=?`, username).Scan(&hash, &role, &disabled)
	if err != nil || disabled.Valid {
		return HubUser{}, errors.New("invalid username or password")
	}
	if bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) != nil {
		return HubUser{}, errors.New("invalid username or password")
	}
	return HubUser{Username: username, Role: role}, nil
}

func (s *Store) CreateHubSession(ctx context.Context, username string, ttl time.Duration) (string, string, error) {
	if ttl <= 0 || ttl > 7*24*time.Hour {
		ttl = 12 * time.Hour
	}
	raw, err := randomHex(32)
	if err != nil {
		return "", "", err
	}
	token := "ses_" + raw
	now := time.Now().UTC()
	exp := now.Add(ttl)
	_, err = s.db.ExecContext(ctx, `INSERT INTO hub_sessions(token_hash,username,created_at,expires_at,last_seen) VALUES(?,?,?,?,?)`, hashToken(token), username, now.Format(time.RFC3339Nano), exp.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano))
	return token, exp.Format(time.RFC3339Nano), err
}

func (s *Store) HubSession(ctx context.Context, token string) (HubUser, error) {
	if token == "" {
		return HubUser{}, errors.New("missing session")
	}
	var username, role, expires string
	var disabled sql.NullString
	err := s.db.QueryRowContext(ctx, `SELECT s.username,u.role,s.expires_at,u.disabled_at FROM hub_sessions s JOIN hub_users u ON u.username=s.username WHERE s.token_hash=?`, hashToken(token)).Scan(&username, &role, &expires, &disabled)
	if err != nil || disabled.Valid {
		return HubUser{}, errors.New("invalid session")
	}
	exp, err := time.Parse(time.RFC3339Nano, expires)
	if err != nil || time.Now().UTC().After(exp) {
		_, _ = s.db.ExecContext(ctx, `DELETE FROM hub_sessions WHERE token_hash=?`, hashToken(token))
		return HubUser{}, errors.New("session expired")
	}
	_, _ = s.db.ExecContext(ctx, `UPDATE hub_sessions SET last_seen=? WHERE token_hash=?`, time.Now().UTC().Format(time.RFC3339Nano), hashToken(token))
	return HubUser{Username: username, Role: role}, nil
}

func (s *Store) DeleteHubSession(ctx context.Context, token string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM hub_sessions WHERE token_hash=?`, hashToken(token))
	return err
}
