package store

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/miragegate/miragegate/core-engine/internal/model"

	// Pure-Go SQLite driver (zero CGO). Driver name: "sqlite".
	_ "modernc.org/sqlite"
)

// SQLiteStore is the default cold-tier backend: pure-Go SQLite running in WAL
// mode with synchronous=NORMAL, backed by the hot sliding-window HotCache.
type SQLiteStore struct {
	db  *sql.DB
	hot *HotCache
}

const sqliteSchema = `
CREATE TABLE IF NOT EXISTS actors (
	key            TEXT PRIMARY KEY,
	first_seen     TEXT NOT NULL,
	last_seen      TEXT NOT NULL,
	score          INTEGER NOT NULL DEFAULT 0,
	status         TEXT NOT NULL DEFAULT 'observed',
	ips            TEXT NOT NULL DEFAULT '[]',
	event_count    INTEGER NOT NULL DEFAULT 0,
	confirmed      INTEGER NOT NULL DEFAULT 0,
	factors        TEXT NOT NULL DEFAULT '[]'
);
CREATE TABLE IF NOT EXISTS events (
	id         TEXT PRIMARY KEY,
	actor_key  TEXT NOT NULL,
	ts         TEXT NOT NULL,
	ip         TEXT NOT NULL,
	method     TEXT NOT NULL DEFAULT '',
	path       TEXT NOT NULL DEFAULT '',
	query      TEXT NOT NULL DEFAULT '',
	status_code INTEGER NOT NULL DEFAULT 0,
	user_agent TEXT NOT NULL DEFAULT '',
	source     TEXT NOT NULL DEFAULT '',
	raw        TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_events_actor_ts ON events(actor_key, ts);
CREATE TABLE IF NOT EXISTS evidence_bundles (
	id           TEXT PRIMARY KEY,
	actor_key    TEXT NOT NULL,
	generated_at TEXT NOT NULL,
	score        INTEGER NOT NULL,
	sha256       TEXT NOT NULL,
	payload      TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_bundles_actor ON evidence_bundles(actor_key);
CREATE TABLE IF NOT EXISTS settings (
	key   TEXT PRIMARY KEY,
	value TEXT NOT NULL
);
`

// NewSQLite opens (creating if necessary) the SQLite cold store at path.
// path ":memory:" is supported for tests. WAL + synchronous=NORMAL pragmas
// are applied to every connection via DSN parameters so even short-lived
// connections inherit them.
func NewSQLite(path string, window time.Duration) (*SQLiteStore, error) {
	dsn := path
	if path != ":memory:" {
		if dir := filepath.Dir(path); dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				return nil, fmt.Errorf("store: create db dir: %w", err)
			}
		}
		dsn = "file:" + path +
			"?_pragma=journal_mode(WAL)" +
			"&_pragma=synchronous(NORMAL)" +
			"&_pragma=busy_timeout(5000)"
	} else {
		dsn = ":memory:?_pragma=journal_mode(MEMORY)&_pragma=synchronous(OFF)"
	}

	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("store: open sqlite: %w", err)
	}
	// modernc sqlite is safe concurrently, but keep writes serialized on one
	// connection to avoid SQLITE_BUSY under burst ingestion.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	// Defensive re-assertion of the mandated pragmas (no-ops when already set
	// via DSN, authoritative when the DSN form is unsupported).
	for _, pragma := range []string{"PRAGMA journal_mode=WAL", "PRAGMA synchronous=NORMAL"} {
		if path == ":memory:" {
			continue
		}
		if _, err := db.Exec(pragma); err != nil {
			db.Close()
			return nil, fmt.Errorf("store: apply %q: %w", pragma, err)
		}
	}

	if _, err := db.Exec(sqliteSchema); err != nil {
		db.Close()
		return nil, fmt.Errorf("store: migrate: %w", err)
	}
	return &SQLiteStore{db: db, hot: NewHotCache(window)}, nil
}

// JournalMode reports the active journal mode (tests assert it is "wal").
func (s *SQLiteStore) JournalMode() string {
	var mode string
	_ = s.db.QueryRow("PRAGMA journal_mode").Scan(&mode)
	return mode
}

func (s *SQLiteStore) UpsertActor(a *model.Actor) error {
	ips, err := json.Marshal(a.IPs)
	if err != nil {
		return err
	}
	factors, err := json.Marshal(a.Factors)
	if err != nil {
		return err
	}
	conf := 0
	if a.Confirmed {
		conf = 1
	}
	_, err = s.db.Exec(`
		INSERT INTO actors (key, first_seen, last_seen, score, status, ips, event_count, confirmed, factors)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(key) DO UPDATE SET
			last_seen=excluded.last_seen,
			score=excluded.score,
			status=excluded.status,
			ips=excluded.ips,
			event_count=excluded.event_count,
			confirmed=excluded.confirmed,
			factors=excluded.factors`,
		a.Key, a.FirstSeen.UTC().Format(time.RFC3339Nano), a.LastSeen.UTC().Format(time.RFC3339Nano),
		a.Score, a.Status, string(ips), a.EventCount, conf, string(factors))
	return err
}

func (s *SQLiteStore) GetActor(key string) (*model.Actor, bool) {
	row := s.db.QueryRow(`SELECT key, first_seen, last_seen, score, status, ips, event_count, confirmed, factors
		FROM actors WHERE key = ?`, key)
	a, err := scanActor(row)
	if err != nil {
		return nil, false
	}
	return a, true
}

func (s *SQLiteStore) ListActors() ([]model.Actor, error) {
	rows, err := s.db.Query(`SELECT key, first_seen, last_seen, score, status, ips, event_count, confirmed, factors
		FROM actors ORDER BY score DESC, last_seen DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Actor
	for rows.Next() {
		a, err := scanActor(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *a)
	}
	return out, rows.Err()
}

type scanner interface {
	Scan(dest ...any) error
}

func scanActor(sc scanner) (*model.Actor, error) {
	var (
		a                    model.Actor
		firstSeen, lastSeen  string
		factorsJSON, ipsJSON string
		conf                 int
	)
	err := sc.Scan(&a.Key, &firstSeen, &lastSeen, &a.Score, &a.Status, &ipsJSON,
		&a.EventCount, &conf, &factorsJSON)
	if err != nil {
		return nil, err
	}
	a.FirstSeen, _ = time.Parse(time.RFC3339Nano, firstSeen)
	a.LastSeen, _ = time.Parse(time.RFC3339Nano, lastSeen)
	a.Confirmed = conf == 1
	_ = json.Unmarshal([]byte(ipsJSON), &a.IPs)
	_ = json.Unmarshal([]byte(factorsJSON), &a.Factors)
	return &a, nil
}

func (s *SQLiteStore) AddEvent(actorKey string, e model.RequestEvent) error {
	if e.ID == "" {
		e.ID = model.NewID()
	}
	_, err := s.db.Exec(`
		INSERT OR REPLACE INTO events (id, actor_key, ts, ip, method, path, query, status_code, user_agent, source, raw)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		e.ID, actorKey, e.Timestamp.UTC().Format(time.RFC3339Nano), e.SourceIP,
		e.Method, e.Path, e.Query, e.StatusCode, e.UserAgent, e.Source, e.Raw)
	return err
}

func (s *SQLiteStore) RecentEvents(actorKey string, limit int) ([]model.RequestEvent, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.db.Query(`SELECT id, ts, source, ip, method, path, query, status_code, user_agent, raw
		FROM events WHERE actor_key = ? ORDER BY ts DESC LIMIT ?`, actorKey, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.RequestEvent
	for rows.Next() {
		var (
			e       model.RequestEvent
			ts, raw string
		)
		if err := rows.Scan(&e.ID, &ts, &e.Source, &e.SourceIP, &e.Method, &e.Path,
			&e.Query, &e.StatusCode, &e.UserAgent, &raw); err != nil {
			return nil, err
		}
		e.Timestamp, _ = time.Parse(time.RFC3339Nano, ts)
		e.Raw = raw
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) SaveBundle(b *model.EvidenceBundle) error {
	payload, err := json.Marshal(b)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`
		INSERT OR REPLACE INTO evidence_bundles (id, actor_key, generated_at, score, sha256, payload)
		VALUES (?, ?, ?, ?, ?, ?)`,
		b.BundleID, b.ActorKey, b.GeneratedAt.UTC().Format(time.RFC3339Nano), b.Score, b.SHA256, string(payload))
	return err
}

func (s *SQLiteStore) GetBundle(id string) (*model.EvidenceBundle, bool) {
	var payload string
	err := s.db.QueryRow(`SELECT payload FROM evidence_bundles WHERE id = ?`, id).Scan(&payload)
	if err != nil {
		return nil, false
	}
	var b model.EvidenceBundle
	if err := json.Unmarshal([]byte(payload), &b); err != nil {
		return nil, false
	}
	return &b, true
}

func (s *SQLiteStore) ListBundles() ([]model.EvidenceBundle, error) {
	rows, err := s.db.Query(`SELECT payload FROM evidence_bundles ORDER BY generated_at DESC LIMIT 500`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.EvidenceBundle
	for rows.Next() {
		var payload string
		if err := rows.Scan(&payload); err != nil {
			return nil, err
		}
		var b model.EvidenceBundle
		if err := json.Unmarshal([]byte(payload), &b); err != nil {
			continue
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) GetSetting(key string) (string, bool) {
	var v string
	err := s.db.QueryRow(`SELECT value FROM settings WHERE key = ?`, key).Scan(&v)
	if err != nil {
		return "", false
	}
	return v, true
}

func (s *SQLiteStore) SetSetting(key, value string) error {
	_, err := s.db.Exec(`INSERT INTO settings (key, value) VALUES (?, ?)
		ON CONFLICT(key) DO UPDATE SET value=excluded.value`, key, value)
	return err
}

func (s *SQLiteStore) RecordIP(actorKey, ip string, at time.Time) {
	s.hot.Record(actorKey, ip, at)
}

func (s *SQLiteStore) RecentIPs(actorKey string, window time.Duration, now time.Time) []string {
	return s.hot.RecentIPs(actorKey, window, now)
}

func (s *SQLiteStore) Close() error {
	return s.db.Close()
}
