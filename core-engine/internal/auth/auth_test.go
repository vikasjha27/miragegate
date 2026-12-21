package auth

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/miragegate/miragegate/core-engine/internal/store"
)

func newTestManager(t *testing.T) *Manager {
	t.Helper()
	st, err := store.NewSQLite(filepath.Join(t.TempDir(), "auth.db"), 10*time.Minute)
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	return NewManager(st, nil)
}

func TestGeneratePassword(t *testing.T) {
	a, err := GeneratePassword(16)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := GeneratePassword(16)
	if len(a) != 16 || len(b) != 16 {
		t.Fatalf("lengths %d/%d, want 16", len(a), len(b))
	}
	if a == b {
		t.Error("generated passwords must be random")
	}
	for _, c := range a {
		if !strings.ContainsRune(passwordAlphabet, c) {
			t.Errorf("password contains ambiguous/foreign char %q", c)
		}
	}
}

func TestBootstrapGeneratesPasswordOnce(t *testing.T) {
	m := newTestManager(t)

	generated, err := m.Bootstrap("admin", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(generated) != 16 {
		t.Fatalf("generated password = %q, want 16 chars", generated)
	}

	// Login with the generated password works.
	if _, err := m.Login("admin", generated, "10.0.0.1"); err != nil {
		t.Fatalf("login with generated password: %v", err)
	}

	// Second bootstrap is a no-op (user exists).
	again, err := m.Bootstrap("admin", "")
	if err != nil {
		t.Fatal(err)
	}
	if again != "" {
		t.Error("re-bootstrap must not generate a new password")
	}
}

func TestBootstrapWithExplicitPassword(t *testing.T) {
	m := newTestManager(t)
	generated, err := m.Bootstrap("admin", "env-supplied-pass")
	if err != nil {
		t.Fatal(err)
	}
	if generated != "" {
		t.Error("explicit password must not produce a generated one")
	}
	if _, err := m.Login("admin", "env-supplied-pass", "10.0.0.1"); err != nil {
		t.Fatalf("login with env password: %v", err)
	}
	if _, err := m.Login("admin", "wrong", "10.0.0.1"); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("wrong password err = %v", err)
	}
}

func TestLoginRateLimiting(t *testing.T) {
	m := newTestManager(t)
	if _, err := m.Bootstrap("admin", "correct-pass"); err != nil {
		t.Fatal(err)
	}

	const ip = "203.0.113.66"
	// First 5 failures are attempted (all invalid credentials).
	for i := 0; i < MaxLoginFailures; i++ {
		if _, err := m.Login("admin", "wrong", ip); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("failure %d: err = %v, want ErrInvalidCredentials", i, err)
		}
	}
	// The 6th attempt within the window is rate limited.
	if _, err := m.Login("admin", "wrong", ip); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("6th failure err = %v, want ErrRateLimited", err)
	}
	if m.RetryAfter(ip) <= 0 {
		t.Error("RetryAfter must be positive while limited")
	}

	// A different IP is unaffected.
	if _, err := m.Login("admin", "wrong", "203.0.113.77"); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("other IP err = %v", err)
	}

	// Success resets the counter: after the window slides, attempts work again.
	m.now = func() time.Time { return time.Now().UTC().Add(2 * time.Minute) }
	m.NoteSuccess(ip)
	if !m.AllowAttempt(ip) {
		t.Error("success must reset the limiter")
	}
	if _, err := m.Login("admin", "correct-pass", ip); err != nil {
		t.Fatalf("login after reset: %v", err)
	}
}

func TestSessionLifecycle(t *testing.T) {
	m := newTestManager(t)
	if _, err := m.Bootstrap("admin", "pass12345"); err != nil {
		t.Fatal(err)
	}
	token, err := m.Login("admin", "pass12345", "10.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if user, ok := m.ValidateSession(token); !ok || user != "admin" {
		t.Errorf("ValidateSession = %q,%v", user, ok)
	}
	m.Logout(token)
	if _, ok := m.ValidateSession(token); ok {
		t.Error("session valid after logout")
	}
	if _, ok := m.ValidateSession("nonexistent"); ok {
		t.Error("nonexistent token validated")
	}
}

func TestChangePassword(t *testing.T) {
	m := newTestManager(t)
	if _, err := m.Bootstrap("admin", "oldpass123"); err != nil {
		t.Fatal(err)
	}
	if err := m.ChangePassword("admin", "wrong", "newpass456"); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("wrong current err = %v", err)
	}
	if err := m.ChangePassword("admin", "oldpass123", "short"); !errors.Is(err, ErrWeakPassword) {
		t.Errorf("short password err = %v", err)
	}
	if err := m.ChangePassword("admin", "oldpass123", "newpass456"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Login("admin", "oldpass123", "10.0.0.1"); !errors.Is(err, ErrInvalidCredentials) {
		t.Error("old password still valid after change")
	}
	if _, err := m.Login("admin", "newpass456", "10.0.0.1"); err != nil {
		t.Errorf("new password rejected: %v", err)
	}
}

func TestAPIKeys(t *testing.T) {
	m := newTestManager(t)
	if _, err := m.Bootstrap("admin", "pass12345"); err != nil {
		t.Fatal(err)
	}

	plaintext, rec, err := m.CreateAPIKey("soc-export")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(plaintext, APIKeyPrefix) || len(plaintext) < len(APIKeyPrefix)+48 {
		t.Errorf("plaintext key format wrong: %q", plaintext)
	}
	if rec.KeyHash == "" || strings.Contains(rec.KeyPrefix, plaintext) {
		t.Error("record must not leak the plaintext")
	}

	// Valid key authenticates.
	name, ok := m.ValidateAPIKey(plaintext)
	if !ok || name != "soc-export" {
		t.Errorf("ValidateAPIKey = %q,%v", name, ok)
	}
	// Last-used timestamp touched.
	keys := m.ListAPIKeys()
	if len(keys) != 1 || keys[0].LastUsedAt == nil {
		t.Errorf("last-used not touched: %+v", keys)
	}

	// Wrong / malformed / revoked keys fail.
	if _, ok := m.ValidateAPIKey(plaintext + "x"); ok {
		t.Error("tampered key validated")
	}
	if _, ok := m.ValidateAPIKey("garbage"); ok {
		t.Error("non-prefixed key validated")
	}
	if err := m.RevokeAPIKey(rec.ID); err != nil {
		t.Fatal(err)
	}
	if _, ok := m.ValidateAPIKey(plaintext); ok {
		t.Error("revoked key validated")
	}
}
