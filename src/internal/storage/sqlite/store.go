package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	filecollector "audit-agent/internal/collectors/files"
	"audit-agent/internal/collectors/firewall"
	"audit-agent/internal/collectors/groups"
	"audit-agent/internal/collectors/packages"
	"audit-agent/internal/collectors/ports"
	"audit-agent/internal/collectors/services"
	sshcollector "audit-agent/internal/collectors/ssh"
	"audit-agent/internal/collectors/users"
	"audit-agent/internal/correlation"
	"audit-agent/internal/events"
	"audit-agent/internal/policy"
	"audit-agent/internal/queue"
	_ "modernc.org/sqlite"
)

type Store struct{ db *sql.DB }

func Open(path string) (*Store, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	if _, err := db.Exec(`PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000;`); err != nil {
		db.Close()
		return nil, err
	}
	return &Store{db: db}, nil
}
func (s *Store) Close() error { return s.db.Close() }

func (s *Store) Migrate(ctx context.Context) error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL);`,
		`CREATE TABLE IF NOT EXISTS users_current (name TEXT PRIMARY KEY, uid INTEGER NOT NULL, gid INTEGER NOT NULL, home TEXT NOT NULL, shell TEXT NOT NULL);`,
		`CREATE TABLE IF NOT EXISTS groups_current (name TEXT PRIMARY KEY, gid INTEGER NOT NULL, members_json TEXT NOT NULL);`,
		`CREATE TABLE IF NOT EXISTS ports_current (protocol TEXT NOT NULL, address TEXT NOT NULL, port INTEGER NOT NULL, PRIMARY KEY(protocol,address,port));`,
		`CREATE TABLE IF NOT EXISTS files_current (path TEXT PRIMARY KEY, exists_flag INTEGER NOT NULL, mode INTEGER NOT NULL, uid INTEGER NOT NULL, gid INTEGER NOT NULL, size INTEGER NOT NULL, mtime_ns INTEGER NOT NULL, sha256 TEXT NOT NULL, hash_available INTEGER NOT NULL);`,
		`CREATE TABLE IF NOT EXISTS ssh_config_current (id INTEGER PRIMARY KEY CHECK(id=1), permit_root_login TEXT NOT NULL, password_authentication TEXT NOT NULL, source TEXT NOT NULL);`,
		`CREATE TABLE IF NOT EXISTS ssh_keys_current (user_name TEXT NOT NULL, path TEXT NOT NULL, key_type TEXT NOT NULL, fingerprint TEXT NOT NULL, PRIMARY KEY(user_name,path,fingerprint));`,
		`CREATE TABLE IF NOT EXISTS services_current (name TEXT PRIMARY KEY, load_state TEXT NOT NULL, active_state TEXT NOT NULL, sub_state TEXT NOT NULL, unit_file_state TEXT NOT NULL);`,
		`CREATE TABLE IF NOT EXISTS packages_current (name TEXT PRIMARY KEY, version TEXT NOT NULL, architecture TEXT NOT NULL);`,
		`CREATE TABLE IF NOT EXISTS firewall_current (id INTEGER PRIMARY KEY CHECK(id=1), backend TEXT NOT NULL, enabled INTEGER NOT NULL, accessible INTEGER NOT NULL, rules_json TEXT NOT NULL);`,
		`CREATE TABLE IF NOT EXISTS events (id TEXT PRIMARY KEY, schema_version TEXT NOT NULL, agent_id TEXT NOT NULL, ts TEXT NOT NULL, category TEXT NOT NULL, type TEXT NOT NULL, severity TEXT NOT NULL, subject_json TEXT NOT NULL, previous_json TEXT, current_json TEXT, created_at TEXT NOT NULL);`,
		`CREATE TABLE IF NOT EXISTS policy_violations_current (rule TEXT NOT NULL, subject TEXT NOT NULL, detail TEXT NOT NULL, severity TEXT NOT NULL, PRIMARY KEY(rule,subject));`,
		`CREATE TABLE IF NOT EXISTS incidents (id TEXT PRIMARY KEY, rule TEXT NOT NULL, fingerprint TEXT NOT NULL UNIQUE, title TEXT NOT NULL, severity TEXT NOT NULL, subject TEXT NOT NULL, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, event_ids_json TEXT NOT NULL, status TEXT NOT NULL, created_at TEXT NOT NULL);`,
		`CREATE INDEX IF NOT EXISTS idx_incidents_status_last_seen ON incidents(status,last_seen DESC);`,
		`CREATE TABLE IF NOT EXISTS queue (event_id TEXT PRIMARY KEY REFERENCES events(id) ON DELETE CASCADE, priority INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, next_attempt_at TEXT NOT NULL, expires_at TEXT NOT NULL, enqueued_at TEXT NOT NULL, last_error TEXT NOT NULL DEFAULT '');`,
		`CREATE INDEX IF NOT EXISTS idx_queue_ready ON queue(next_attempt_at, priority DESC, enqueued_at);`,
		`CREATE INDEX IF NOT EXISTS idx_queue_expiry ON queue(expires_at);`,
		`CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts DESC);`,
		`CREATE INDEX IF NOT EXISTS idx_events_type_ts ON events(type, ts DESC);`,
		`CREATE INDEX IF NOT EXISTS idx_events_severity_ts ON events(severity, ts DESC);`,
	}
	for _, stmt := range stmts {
		if _, err := s.db.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) ReplaceBaseline(ctx context.Context, us []users.User, gs []groups.Group, ps []ports.Port, fs []filecollector.FileState, sc sshcollector.ConfigState, sk []sshcollector.KeyState, sv []services.Service, pk []packages.Package, fw firewall.State) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := replaceAll(ctx, tx, us, gs, ps, fs, sc, sk, sv, pk, fw); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM policy_violations_current`); err != nil {
		return err
	}
	return tx.Commit()
}

func replaceAll(ctx context.Context, tx *sql.Tx, us []users.User, gs []groups.Group, ps []ports.Port, fs []filecollector.FileState, sc sshcollector.ConfigState, sk []sshcollector.KeyState, sv []services.Service, pk []packages.Package, fw firewall.State) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM users_current`); err != nil {
		return err
	}
	for _, u := range us {
		if _, err := tx.ExecContext(ctx, `INSERT INTO users_current(name,uid,gid,home,shell) VALUES(?,?,?,?,?)`, u.Name, u.UID, u.GID, u.Home, u.Shell); err != nil {
			return err
		}
	}

	if _, err := tx.ExecContext(ctx, `DELETE FROM groups_current`); err != nil {
		return err
	}
	for _, g := range gs {
		members, _ := json.Marshal(g.Members)
		if _, err := tx.ExecContext(ctx, `INSERT INTO groups_current(name,gid,members_json) VALUES(?,?,?)`, g.Name, g.GID, string(members)); err != nil {
			return err
		}
	}

	if _, err := tx.ExecContext(ctx, `DELETE FROM ports_current`); err != nil {
		return err
	}
	for _, p := range ps {
		if _, err := tx.ExecContext(ctx, `INSERT INTO ports_current(protocol,address,port) VALUES(?,?,?)`, p.Protocol, p.Address, p.Port); err != nil {
			return err
		}
	}

	if _, err := tx.ExecContext(ctx, `DELETE FROM files_current`); err != nil {
		return err
	}
	for _, f := range fs {
		if _, err := tx.ExecContext(ctx, `INSERT INTO files_current(path,exists_flag,mode,uid,gid,size,mtime_ns,sha256,hash_available) VALUES(?,?,?,?,?,?,?,?,?)`, f.Path, boolInt(f.Exists), f.Mode, f.UID, f.GID, f.Size, f.ModTimeUnixNS, f.SHA256, boolInt(f.HashAvailable)); err != nil {
			return err
		}
	}

	if _, err := tx.ExecContext(ctx, `DELETE FROM ssh_config_current`); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO ssh_config_current(id,permit_root_login,password_authentication,source) VALUES(1,?,?,?)`, sc.PermitRootLogin, sc.PasswordAuthentication, sc.Source); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM ssh_keys_current`); err != nil {
		return err
	}
	for _, k := range sk {
		if _, err := tx.ExecContext(ctx, `INSERT INTO ssh_keys_current(user_name,path,key_type,fingerprint) VALUES(?,?,?,?)`, k.User, k.Path, k.Type, k.Fingerprint); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM services_current`); err != nil {
		return err
	}
	for _, x := range sv {
		if _, err := tx.ExecContext(ctx, `INSERT INTO services_current(name,load_state,active_state,sub_state,unit_file_state) VALUES(?,?,?,?,?)`, x.Name, x.LoadState, x.ActiveState, x.SubState, x.UnitFileState); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM packages_current`); err != nil {
		return err
	}
	for _, x := range pk {
		if _, err := tx.ExecContext(ctx, `INSERT INTO packages_current(name,version,architecture) VALUES(?,?,?)`, x.Name, x.Version, x.Architecture); err != nil {
			return err
		}
	}
	rules, _ := json.Marshal(fw.Rules)
	if _, err := tx.ExecContext(ctx, `DELETE FROM firewall_current`); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO firewall_current(id,backend,enabled,accessible,rules_json) VALUES(1,?,?,?,?)`, fw.Backend, boolInt(fw.Enabled), boolInt(fw.Accessible), string(rules)); err != nil {
		return err
	}
	return nil
}

func (s *Store) LoadUsers(ctx context.Context) ([]users.User, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT name,uid,gid,home,shell FROM users_current ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []users.User
	for rows.Next() {
		var u users.User
		if err := rows.Scan(&u.Name, &u.UID, &u.GID, &u.Home, &u.Shell); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}
func (s *Store) LoadGroups(ctx context.Context) ([]groups.Group, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT name,gid,members_json FROM groups_current ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []groups.Group
	for rows.Next() {
		var g groups.Group
		var m string
		if err := rows.Scan(&g.Name, &g.GID, &m); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(m), &g.Members)
		out = append(out, g)
	}
	return out, rows.Err()
}
func (s *Store) LoadPorts(ctx context.Context) ([]ports.Port, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT protocol,address,port FROM ports_current ORDER BY protocol,address,port`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ports.Port
	for rows.Next() {
		var p ports.Port
		if err := rows.Scan(&p.Protocol, &p.Address, &p.Port); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}
func (s *Store) LoadFiles(ctx context.Context) ([]filecollector.FileState, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT path,exists_flag,mode,uid,gid,size,mtime_ns,sha256,hash_available FROM files_current ORDER BY path`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []filecollector.FileState
	for rows.Next() {
		var f filecollector.FileState
		var exists, hash int
		if err := rows.Scan(&f.Path, &exists, &f.Mode, &f.UID, &f.GID, &f.Size, &f.ModTimeUnixNS, &f.SHA256, &hash); err != nil {
			return nil, err
		}
		f.Exists = exists != 0
		f.HashAvailable = hash != 0
		out = append(out, f)
	}
	return out, rows.Err()
}

func (s *Store) LoadSSHConfig(ctx context.Context) (sshcollector.ConfigState, error) {
	var st sshcollector.ConfigState
	err := s.db.QueryRowContext(ctx, `SELECT permit_root_login,password_authentication,source FROM ssh_config_current WHERE id=1`).Scan(&st.PermitRootLogin, &st.PasswordAuthentication, &st.Source)
	if err == sql.ErrNoRows {
		return st, nil
	}
	return st, err
}
func (s *Store) LoadSSHKeys(ctx context.Context) ([]sshcollector.KeyState, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT user_name,path,key_type,fingerprint FROM ssh_keys_current ORDER BY user_name,path,fingerprint`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []sshcollector.KeyState
	for rows.Next() {
		var k sshcollector.KeyState
		if err := rows.Scan(&k.User, &k.Path, &k.Type, &k.Fingerprint); err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

func (s *Store) LoadServices(ctx context.Context) ([]services.Service, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT name,load_state,active_state,sub_state,unit_file_state FROM services_current ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []services.Service
	for rows.Next() {
		var x services.Service
		if err := rows.Scan(&x.Name, &x.LoadState, &x.ActiveState, &x.SubState, &x.UnitFileState); err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}
func (s *Store) LoadPackages(ctx context.Context) ([]packages.Package, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT name,version,architecture FROM packages_current ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []packages.Package
	for rows.Next() {
		var x packages.Package
		if err := rows.Scan(&x.Name, &x.Version, &x.Architecture); err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}
func (s *Store) LoadFirewall(ctx context.Context) (firewall.State, error) {
	var x firewall.State
	var en, ac int
	var r string
	err := s.db.QueryRowContext(ctx, `SELECT backend,enabled,accessible,rules_json FROM firewall_current WHERE id=1`).Scan(&x.Backend, &en, &ac, &r)
	if err == sql.ErrNoRows {
		return x, nil
	}
	if err != nil {
		return x, err
	}
	x.Enabled = en != 0
	x.Accessible = ac != 0
	_ = json.Unmarshal([]byte(r), &x.Rules)
	return x, nil
}

func (s *Store) CommitScan(ctx context.Context, us []users.User, gs []groups.Group, ps []ports.Port, fs []filecollector.FileState, sc sshcollector.ConfigState, sk []sshcollector.KeyState, sv []services.Service, pk []packages.Package, fw firewall.State, violations []policy.Violation, es []events.Event) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := replaceAll(ctx, tx, us, gs, ps, fs, sc, sk, sv, pk, fw); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM policy_violations_current`); err != nil {
		return err
	}
	for _, v := range violations {
		if _, err := tx.ExecContext(ctx, `INSERT INTO policy_violations_current(rule,subject,detail,severity) VALUES(?,?,?,?)`, v.Rule, v.Subject, v.Detail, v.Severity); err != nil {
			return err
		}
	}
	for _, e := range es {
		subj, _ := json.Marshal(e.Subject)
		prev, _ := json.Marshal(e.Previous)
		curr, _ := json.Marshal(e.Current)
		now := time.Now().UTC()
		if _, err := tx.ExecContext(ctx, `INSERT INTO events(id,schema_version,agent_id,ts,category,type,severity,subject_json,previous_json,current_json,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)`, e.EventID, e.Schema, e.AgentID, e.Timestamp.Format(time.RFC3339Nano), e.Category, e.Type, e.Severity, string(subj), nullableJSON(prev), nullableJSON(curr), now.Format(time.RFC3339Nano)); err != nil {
			return err
		}
		// Events and their outbound queue entry are committed atomically. If the
		// transaction fails, neither is visible. This guarantees that a detected
		// event cannot be persisted locally but silently omitted from transport.
		if _, err := tx.ExecContext(ctx, `INSERT INTO queue(event_id,priority,attempts,next_attempt_at,expires_at,enqueued_at,last_error) VALUES(?,?,0,?,?,?,'')`,
			e.EventID, queue.PriorityForSeverity(e.Severity), now.Format(time.RFC3339Nano), queue.ExpiryForSeverity(e.Severity, now).Format(time.RFC3339Nano), now.Format(time.RFC3339Nano)); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO metadata(key,value) VALUES('last_scan_at',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) SetMetadata(ctx context.Context, key, value string) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO metadata(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, key, value)
	return err
}
func (s *Store) GetMetadata(ctx context.Context, key string) (string, error) {
	var v string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM metadata WHERE key=?`, key).Scan(&v)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return v, err
}
func (s *Store) EventCount(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM events`).Scan(&n)
	return n, err
}
func (s *Store) PortCount(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM ports_current`).Scan(&n)
	return n, err
}
func (s *Store) SSHKeyCount(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM ssh_keys_current`).Scan(&n)
	return n, err
}
func (s *Store) FileCount(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM files_current`).Scan(&n)
	return n, err
}

func (s *Store) ServiceCount(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM services_current`).Scan(&n)
	return n, err
}
func (s *Store) PackageCount(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM packages_current`).Scan(&n)
	return n, err
}

func (s *Store) ListEvents(ctx context.Context, limit int) ([]events.Event, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id,schema_version,agent_id,ts,category,type,severity,subject_json,previous_json,current_json FROM events ORDER BY ts DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []events.Event
	for rows.Next() {
		var e events.Event
		var ts, subj string
		var prev, curr sql.NullString
		if err := rows.Scan(&e.EventID, &e.Schema, &e.AgentID, &ts, &e.Category, &e.Type, &e.Severity, &subj, &prev, &curr); err != nil {
			return nil, err
		}
		e.Timestamp, _ = time.Parse(time.RFC3339Nano, ts)
		_ = json.Unmarshal([]byte(subj), &e.Subject)
		if prev.Valid {
			var v any
			if json.Unmarshal([]byte(prev.String), &v) == nil {
				e.Previous = v
			}
		}
		if curr.Valid {
			var v any
			if json.Unmarshal([]byte(curr.String), &v) == nil {
				e.Current = v
			}
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
func nullableJSON(b []byte) any {
	if len(b) == 0 || string(b) == "null" {
		return nil
	}
	return string(b)
}
func boolInt(v bool) int {
	if v {
		return 1
	}
	return 0
}

func (s *Store) LoadPolicyViolations(ctx context.Context) ([]policy.Violation, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT rule,subject,detail,severity FROM policy_violations_current ORDER BY rule,subject`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []policy.Violation
	for rows.Next() {
		var v policy.Violation
		if err := rows.Scan(&v.Rule, &v.Subject, &v.Detail, &v.Severity); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}
func (s *Store) PolicyViolationCount(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM policy_violations_current`).Scan(&n)
	return n, err
}

type QueueStats struct {
	Pending  int `json:"pending"`
	Ready    int `json:"ready"`
	Info     int `json:"info"`
	Warning  int `json:"warning"`
	High     int `json:"high"`
	Critical int `json:"critical"`
}

type QueueItem struct {
	EventID       string    `json:"event_id"`
	Type          string    `json:"type"`
	Severity      string    `json:"severity"`
	Subject       string    `json:"subject"`
	Priority      int       `json:"priority"`
	Attempts      int       `json:"attempts"`
	NextAttemptAt time.Time `json:"next_attempt_at"`
	ExpiresAt     time.Time `json:"expires_at"`
	EnqueuedAt    time.Time `json:"enqueued_at"`
	LastError     string    `json:"last_error,omitempty"`
}

func (s *Store) QueueStats(ctx context.Context) (QueueStats, error) {
	var st QueueStats
	now := time.Now().UTC().Format(time.RFC3339Nano)
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(CASE WHEN next_attempt_at <= ? THEN 1 ELSE 0 END),0), COALESCE(SUM(CASE WHEN priority=10 THEN 1 ELSE 0 END),0), COALESCE(SUM(CASE WHEN priority=50 THEN 1 ELSE 0 END),0), COALESCE(SUM(CASE WHEN priority=80 THEN 1 ELSE 0 END),0), COALESCE(SUM(CASE WHEN priority=100 THEN 1 ELSE 0 END),0) FROM queue`, now).Scan(&st.Pending, &st.Ready, &st.Info, &st.Warning, &st.High, &st.Critical)
	return st, err
}

func (s *Store) ListQueue(ctx context.Context, limit int) ([]QueueItem, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx, `SELECT q.event_id,e.type,e.severity,e.subject_json,q.priority,q.attempts,q.next_attempt_at,q.expires_at,q.enqueued_at,q.last_error FROM queue q JOIN events e ON e.id=q.event_id ORDER BY q.priority DESC,q.enqueued_at ASC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []QueueItem
	for rows.Next() {
		var x QueueItem
		var subjectJSON, nextAt, expiresAt, enqueuedAt string
		if err := rows.Scan(&x.EventID, &x.Type, &x.Severity, &subjectJSON, &x.Priority, &x.Attempts, &nextAt, &expiresAt, &enqueuedAt, &x.LastError); err != nil {
			return nil, err
		}
		var subject events.Subject
		_ = json.Unmarshal([]byte(subjectJSON), &subject)
		x.Subject = subject.ID
		x.NextAttemptAt, _ = time.Parse(time.RFC3339Nano, nextAt)
		x.ExpiresAt, _ = time.Parse(time.RFC3339Nano, expiresAt)
		x.EnqueuedAt, _ = time.Parse(time.RFC3339Nano, enqueuedAt)
		out = append(out, x)
	}
	return out, rows.Err()
}

// ReadyQueue returns publishable queue entries in priority order. The MQTT
// publisher added in the next milestone will consume this method.
func (s *Store) ReadyQueue(ctx context.Context, limit int) ([]QueueItem, error) {
	if limit <= 0 {
		limit = 50
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	rows, err := s.db.QueryContext(ctx, `SELECT q.event_id,e.type,e.severity,e.subject_json,q.priority,q.attempts,q.next_attempt_at,q.expires_at,q.enqueued_at,q.last_error FROM queue q JOIN events e ON e.id=q.event_id WHERE q.next_attempt_at <= ? AND q.expires_at > ? ORDER BY q.priority DESC,q.enqueued_at ASC LIMIT ?`, now, now, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []QueueItem
	for rows.Next() {
		var x QueueItem
		var subjectJSON, nextAt, expiresAt, enqueuedAt string
		if err := rows.Scan(&x.EventID, &x.Type, &x.Severity, &subjectJSON, &x.Priority, &x.Attempts, &nextAt, &expiresAt, &enqueuedAt, &x.LastError); err != nil {
			return nil, err
		}
		var subject events.Subject
		_ = json.Unmarshal([]byte(subjectJSON), &subject)
		x.Subject = subject.ID
		x.NextAttemptAt, _ = time.Parse(time.RFC3339Nano, nextAt)
		x.ExpiresAt, _ = time.Parse(time.RFC3339Nano, expiresAt)
		x.EnqueuedAt, _ = time.Parse(time.RFC3339Nano, enqueuedAt)
		out = append(out, x)
	}
	return out, rows.Err()
}

func (s *Store) AckQueue(ctx context.Context, eventID string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM queue WHERE event_id=?`, eventID)
	return err
}

func (s *Store) MarkQueueFailure(ctx context.Context, eventID, message string) error {
	var attempts int
	if err := s.db.QueryRowContext(ctx, `SELECT attempts FROM queue WHERE event_id=?`, eventID).Scan(&attempts); err != nil {
		return err
	}
	next := time.Now().UTC().Add(queue.Backoff(attempts)).Format(time.RFC3339Nano)
	_, err := s.db.ExecContext(ctx, `UPDATE queue SET attempts=attempts+1,next_attempt_at=?,last_error=? WHERE event_id=?`, next, message, eventID)
	return err
}

func (s *Store) EventByID(ctx context.Context, eventID string) (events.Event, error) {
	var e events.Event
	var ts, subj string
	var prev, curr sql.NullString
	err := s.db.QueryRowContext(ctx, `SELECT id,schema_version,agent_id,ts,category,type,severity,subject_json,previous_json,current_json FROM events WHERE id=?`, eventID).Scan(&e.EventID, &e.Schema, &e.AgentID, &ts, &e.Category, &e.Type, &e.Severity, &subj, &prev, &curr)
	if err != nil {
		return e, err
	}
	e.Timestamp, _ = time.Parse(time.RFC3339Nano, ts)
	_ = json.Unmarshal([]byte(subj), &e.Subject)
	if prev.Valid {
		var v any
		if json.Unmarshal([]byte(prev.String), &v) == nil {
			e.Previous = v
		}
	}
	if curr.Valid {
		var v any
		if json.Unmarshal([]byte(curr.String), &v) == nil {
			e.Current = v
		}
	}
	return e, nil
}

func (s *Store) String() string { return fmt.Sprintf("Store(%p)", s.db) }

type IncidentRow struct {
	ID          string    `json:"id"`
	Rule        string    `json:"rule"`
	Fingerprint string    `json:"fingerprint"`
	Title       string    `json:"title"`
	Severity    string    `json:"severity"`
	Subject     string    `json:"subject"`
	FirstSeen   time.Time `json:"first_seen"`
	LastSeen    time.Time `json:"last_seen"`
	EventIDs    []string  `json:"event_ids"`
	Status      string    `json:"status"`
}

func (s *Store) RecentEventsSince(ctx context.Context, since time.Time) ([]events.Event, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id,schema_version,agent_id,ts,category,type,severity,subject_json,previous_json,current_json FROM events WHERE ts >= ? ORDER BY ts ASC`, since.UTC().Format(time.RFC3339Nano))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []events.Event
	for rows.Next() {
		var e events.Event
		var ts, subj string
		var prev, curr sql.NullString
		if err := rows.Scan(&e.EventID, &e.Schema, &e.AgentID, &ts, &e.Category, &e.Type, &e.Severity, &subj, &prev, &curr); err != nil {
			return nil, err
		}
		e.Timestamp, _ = time.Parse(time.RFC3339Nano, ts)
		_ = json.Unmarshal([]byte(subj), &e.Subject)
		if prev.Valid {
			var v any
			if json.Unmarshal([]byte(prev.String), &v) == nil {
				e.Previous = v
			}
		}
		if curr.Valid {
			var v any
			if json.Unmarshal([]byte(curr.String), &v) == nil {
				e.Current = v
			}
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *Store) CommitIncidents(ctx context.Context, candidates []correlation.Incident) (int, error) {
	if len(candidates) == 0 {
		return 0, nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	created := 0
	for _, in := range candidates {
		ids, _ := json.Marshal(in.EventIDs)
		now := time.Now().UTC()
		if in.ID == "" {
			in.ID = "inc-" + in.Fingerprint
		}
		res, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO incidents(id,rule,fingerprint,title,severity,subject,first_seen,last_seen,event_ids_json,status,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)`, in.ID, in.Rule, in.Fingerprint, in.Title, in.Severity, in.Subject, in.FirstSeen.Format(time.RFC3339Nano), in.LastSeen.Format(time.RFC3339Nano), string(ids), in.Status, now.Format(time.RFC3339Nano))
		if err != nil {
			return 0, err
		}
		n, _ := res.RowsAffected()
		if n == 0 {
			continue
		}
		e := events.NewIncident(in.Rule, in.Fingerprint, in.Title, in.Severity, in.Subject, in.EventIDs)
		subj, _ := json.Marshal(e.Subject)
		prev, _ := json.Marshal(e.Previous)
		curr, _ := json.Marshal(e.Current)
		if _, err := tx.ExecContext(ctx, `INSERT INTO events(id,schema_version,agent_id,ts,category,type,severity,subject_json,previous_json,current_json,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)`, e.EventID, e.Schema, e.AgentID, e.Timestamp.Format(time.RFC3339Nano), e.Category, e.Type, e.Severity, string(subj), nullableJSON(prev), nullableJSON(curr), now.Format(time.RFC3339Nano)); err != nil {
			return 0, err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO queue(event_id,priority,attempts,next_attempt_at,expires_at,enqueued_at,last_error) VALUES(?,?,0,?,?,?,'')`, e.EventID, queue.PriorityForSeverity(e.Severity), now.Format(time.RFC3339Nano), queue.ExpiryForSeverity(e.Severity, now).Format(time.RFC3339Nano), now.Format(time.RFC3339Nano)); err != nil {
			return 0, err
		}
		created++
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return created, nil
}

func (s *Store) IncidentCount(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM incidents`).Scan(&n)
	return n, err
}
func (s *Store) OpenIncidentCount(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM incidents WHERE status='open'`).Scan(&n)
	return n, err
}
func (s *Store) ListIncidents(ctx context.Context, limit int) ([]IncidentRow, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id,rule,fingerprint,title,severity,subject,first_seen,last_seen,event_ids_json,status FROM incidents ORDER BY last_seen DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []IncidentRow
	for rows.Next() {
		var x IncidentRow
		var first, last, ids string
		if err := rows.Scan(&x.ID, &x.Rule, &x.Fingerprint, &x.Title, &x.Severity, &x.Subject, &first, &last, &ids, &x.Status); err != nil {
			return nil, err
		}
		x.FirstSeen, _ = time.Parse(time.RFC3339Nano, first)
		x.LastSeen, _ = time.Parse(time.RFC3339Nano, last)
		_ = json.Unmarshal([]byte(ids), &x.EventIDs)
		out = append(out, x)
	}
	return out, rows.Err()
}
