// Package auth implements MirageGate's built-in authentication:
//
//   - local users with bcrypt-hashed passwords (bootstrapped from
//     ADMIN_USER / ADMIN_PASSWORD, or a cryptographically random 16-char
//     password generated and logged once on first boot),
//   - HttpOnly / SameSite=Strict session cookies with a sliding TTL,
//   - programmatic API keys (Authorization: Bearer), stored hashed and
//     shown exactly once at creation,
//   - a brute-force rate limiter for the login endpoint (default: 5 failed
//     attempts per minute per IP).
package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/miragegate/miragegate/core-engine/internal/model"
	"github.com/miragegate/miragegate/core-engine/internal/store"
)

const (
	// SessionCookie is the name of the HttpOnly session cookie.
	SessionCookie = "mg_session"
	// SessionTTL is the sliding session lifetime (extended on each use).
	SessionTTL = 12 * time.Hour
	// MaxLoginFailures / LoginWindow bound brute force per IP.
	MaxLoginFailures = 5
	LoginWindow      = time.Minute
	// APIKeyPrefix marks programmatic keys for secret scanners and humans.
	APIKeyPrefix = "mgak_"
	// MinPasswordLength is the enforced minimum for password changes.
	MinPasswordLength = 8
)

var (
	ErrInvalidCredentials = errors.New("invalid credentials")
	ErrRateLimited        = errors.New("too many failed attempts")
	ErrUserNotFound       = errors.New("user not found")
	ErrWeakPassword       = errors.New("password too short")
)

// passwordAlphabet excludes ambiguous characters (0/O, 1/l/I).
const passwordAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789"

// dummyHash equalizes login timing for unknown users (no user enumeration
// via response time).
var dummyHash = func() string {
	h, err := bcrypt.GenerateFromPassword([]byte("miragegate-timing-equalizer"), bcrypt.DefaultCost)
	if err != nil {
		return ""
	}
	return string(h)
}()

type session struct {
	Username string
	Created  time.Time
	Expires  time.Time
}

// Manager owns users, sessions, API keys and the login rate limiter.
type Manager struct {
	store    store.StateStore
	mu       sync.Mutex
	sessions map[string]*session
	failures map[string][]time.Time // ip → failure timestamps
	logf     func(format string, args ...any)

	// now is a test seam; nil means time.Now.
	now func() time.Time
}

// NewManager builds an auth manager on top of the state store.
func NewManager(st store.StateStore, logf func(string, ...any)) *Manager {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	return &Manager{
		store:    st,
		sessions: make(map[string]*session),
		failures: make(map[string][]time.Time),
		logf:     logf,
	}
}

func (m *Manager) nowUTC() time.Time {
	if m.now != nil {
		return m.now()
	}
	return time.Now().UTC()
}

// GeneratePassword returns n cryptographically random characters drawn from
// an unambiguous alphabet.
func GeneratePassword(n int) (string, error) {
	out := make([]byte, n)
	max := big.NewInt(int64(len(passwordAlphabet)))
	for i := range out {
		idx, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", err
		}
		out[i] = passwordAlphabet[idx.Int64()]
	}
	return string(out), nil
}

// Bootstrap ensures a local user exists. When no user exists yet:
//
//   - adminPassword != ""  → the user is created with that password and ""
//     is returned;
//   - adminPassword == ""  → a cryptographically random 16-char password is
//     generated, stored (bcrypt), and RETURNED so the caller can log it
//     exactly once at startup.
//
// When users already exist Bootstrap is a no-op and returns "".
func (m *Manager) Bootstrap(adminUser, adminPassword string) (string, error) {
	if adminUser == "" {
		adminUser = "admin"
	}
	count, err := m.store.CountUsers()
	if err != nil {
		return "", fmt.Errorf("auth: count users: %w", err)
	}
	if count > 0 {
		return "", nil
	}

	password := adminPassword
	generated := ""
	if password == "" {
		generated, err = GeneratePassword(16)
		if err != nil {
			return "", fmt.Errorf("auth: generate bootstrap password: %w", err)
		}
		password = generated
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return "", fmt.Errorf("auth: hash bootstrap password: %w", err)
	}
	if err := m.store.CreateUser(adminUser, string(hash)); err != nil {
		return "", fmt.Errorf("auth: create bootstrap user: %w", err)
	}

	if generated != "" {
		m.logf("============================================================")
		m.logf("BOOTSTRAP ADMIN CREDENTIALS — user: %s", adminUser)
		m.logf("BOOTSTRAP ADMIN PASSWORD (shown ONCE — change it in /settings): %s", generated)
		m.logf("============================================================")
	} else {
		m.logf("BOOTSTRAP admin credentials — user: %s (password supplied via ADMIN_PASSWORD)", adminUser)
	}
	return generated, nil
}

// Login verifies credentials against the rate limiter and returns a session
// token on success.
func (m *Manager) Login(username, password, ip string) (string, error) {
	if !m.AllowAttempt(ip) {
		return "", ErrRateLimited
	}
	user, ok := m.store.GetUser(username)
	if !ok {
		// Equalize timing for unknown users.
		if dummyHash != "" {
			_ = bcrypt.CompareHashAndPassword([]byte(dummyHash), []byte(password))
		}
		m.NoteFailure(ip)
		return "", ErrInvalidCredentials
	}
	if err := bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(password)); err != nil {
		m.NoteFailure(ip)
		return "", ErrInvalidCredentials
	}

	m.NoteSuccess(ip)
	tokenBytes := make([]byte, 32)
	if _, err := rand.Read(tokenBytes); err != nil {
		return "", fmt.Errorf("auth: generate session token: %w", err)
	}
	token := hex.EncodeToString(tokenBytes)

	now := m.nowUTC()
	m.mu.Lock()
	m.sessions[token] = &session{Username: username, Created: now, Expires: now.Add(SessionTTL)}
	m.pruneSessionsLocked(now)
	m.mu.Unlock()
	return token, nil
}

// ValidateSession checks a session token, extending its sliding expiry.
func (m *Manager) ValidateSession(token string) (string, bool) {
	if token == "" {
		return "", false
	}
	now := m.nowUTC()
	m.mu.Lock()
	defer m.mu.Unlock()
	sess, ok := m.sessions[token]
	if !ok {
		return "", false
	}
	if now.After(sess.Expires) {
		delete(m.sessions, token)
		return "", false
	}
	sess.Expires = now.Add(SessionTTL) // sliding
	return sess.Username, true
}

// Logout destroys a session token.
func (m *Manager) Logout(token string) {
	m.mu.Lock()
	delete(m.sessions, token)
	m.mu.Unlock()
}

// SessionCount is used by tests.
func (m *Manager) SessionCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.sessions)
}

func (m *Manager) pruneSessionsLocked(now time.Time) {
	for token, sess := range m.sessions {
		if now.After(sess.Expires) {
			delete(m.sessions, token)
		}
	}
}

// ChangePassword verifies the current password and installs a new bcrypt hash.
func (m *Manager) ChangePassword(username, current, next string) error {
	if len(next) < MinPasswordLength {
		return ErrWeakPassword
	}
	user, ok := m.store.GetUser(username)
	if !ok {
		return ErrUserNotFound
	}
	if err := bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(current)); err != nil {
		return ErrInvalidCredentials
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(next), bcrypt.DefaultCost)
	if err != nil {
		return fmt.Errorf("auth: hash new password: %w", err)
	}
	return m.store.UpdateUserPassword(username, string(hash))
}

// ── API keys ─────────────────────────────────────────────────────────────

// CreateAPIKey mints a new programmatic key. The plaintext is returned once;
// only its SHA-256 hash and a display prefix are persisted.
func (m *Manager) CreateAPIKey(name string) (string, model.APIKeyRecord, error) {
	if name == "" {
		name = "unnamed"
	}
	secret := make([]byte, 24)
	if _, err := rand.Read(secret); err != nil {
		return "", model.APIKeyRecord{}, fmt.Errorf("auth: generate api key: %w", err)
	}
	plaintext := APIKeyPrefix + hex.EncodeToString(secret)

	rec := model.APIKeyRecord{
		ID:        model.NewID(),
		Name:      name,
		KeyHash:   HashAPIKey(plaintext),
		KeyPrefix: APIKeyPrefix + hex.EncodeToString(secret)[:8] + "…",
		CreatedAt: m.nowUTC(),
	}
	if err := m.store.CreateAPIKey(&rec); err != nil {
		return "", model.APIKeyRecord{}, fmt.Errorf("auth: persist api key: %w", err)
	}
	return plaintext, rec, nil
}

// HashAPIKey is the at-rest representation of an API key.
func HashAPIKey(plaintext string) string {
	sum := sha256.Sum256([]byte(plaintext))
	return hex.EncodeToString(sum[:])
}

// ListAPIKeys returns all keys (hashes stripped by json:"-").
func (m *Manager) ListAPIKeys() []model.APIKeyRecord {
	keys, err := m.store.ListAPIKeys()
	if err != nil {
		return nil
	}
	for i := range keys {
		keys[i].KeyHash = ""
	}
	return keys
}

// RevokeAPIKey disables a key by id.
func (m *Manager) RevokeAPIKey(id string) error {
	return m.store.RevokeAPIKey(id)
}

// ValidateAPIKey checks a bearer token and touches its last-used timestamp.
func (m *Manager) ValidateAPIKey(plaintext string) (name string, ok bool) {
	if !strings.HasPrefix(plaintext, APIKeyPrefix) {
		return "", false
	}
	rec, found := m.store.GetAPIKeyByHash(HashAPIKey(plaintext))
	if !found || rec.Revoked {
		return "", false
	}
	_ = m.store.SetAPIKeyLastUsed(rec.ID, m.nowUTC())
	return rec.Name, true
}

// ── brute-force rate limiting ────────────────────────────────────────────

// AllowAttempt reports whether ip may still try to log in.
func (m *Manager) AllowAttempt(ip string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.recentFailuresLocked(ip)) < MaxLoginFailures
}

// RetryAfter returns how long ip must wait before its next attempt.
func (m *Manager) RetryAfter(ip string) time.Duration {
	m.mu.Lock()
	defer m.mu.Unlock()
	failures := m.recentFailuresLocked(ip)
	if len(failures) == 0 {
		return 0
	}
	oldest := failures[0]
	if d := LoginWindow - m.nowUTC().Sub(oldest); d > 0 {
		return d
	}
	return 0
}

// NoteFailure records one failed login for ip.
func (m *Manager) NoteFailure(ip string) {
	if ip == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.failures[ip] = append(m.recentFailuresLocked(ip), m.nowUTC())
}

// NoteSuccess clears the failure counter for ip.
func (m *Manager) NoteSuccess(ip string) {
	m.mu.Lock()
	delete(m.failures, ip)
	m.mu.Unlock()
}

// recentFailuresLocked returns ip's failures inside the window, pruned.
// Caller holds mu.
func (m *Manager) recentFailuresLocked(ip string) []time.Time {
	cutoff := m.nowUTC().Add(-LoginWindow)
	failures := m.failures[ip]
	kept := failures[:0]
	for _, t := range failures {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	if len(kept) == 0 {
		delete(m.failures, ip)
	} else {
		m.failures[ip] = kept
	}
	return kept
}
