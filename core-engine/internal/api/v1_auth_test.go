package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"github.com/miragegate/miragegate/core-engine/internal/auth"
	"github.com/miragegate/miragegate/core-engine/internal/model"
)

// ── unauthenticated access ───────────────────────────────────────────────

func TestUnauthenticatedAccess(t *testing.T) {
	srv, _ := newTestServer(t)
	routes := srv.Routes()

	// Open endpoints stay reachable without a session.
	for _, path := range []string{"/healthz", "/login"} {
		w := do(httptest.NewRequest(http.MethodGet, path, nil), routes)
		if w.Code != http.StatusOK {
			t.Errorf("%s unauthenticated status = %d, want 200", path, w.Code)
		}
	}

	// Page routes redirect to /login.
	for _, path := range []string{"/", "/settings", "/exports/miragegate_actors.map"} {
		w := do(httptest.NewRequest(http.MethodGet, path, nil), routes)
		if w.Code != http.StatusFound {
			t.Errorf("%s status = %d, want 302", path, w.Code)
		}
		if loc := w.Header().Get("Location"); loc != "/login" {
			t.Errorf("%s redirect Location = %q, want /login", path, loc)
		}
	}

	// API routes return 401 JSON with an HX-Redirect hint for HTMX clients.
	for _, path := range []string{"/api/v1/actors", "/api/v1/stats", "/partials/actors", "/api/actors"} {
		w := do(httptest.NewRequest(http.MethodGet, path, nil), routes)
		if w.Code != http.StatusUnauthorized {
			t.Errorf("%s status = %d, want 401", path, w.Code)
		}
		if w.Header().Get("HX-Redirect") != "/login" {
			t.Errorf("%s missing HX-Redirect header", path)
		}
	}

	// Stale session cookie → cleaned up, still unauthenticated.
	req := httptest.NewRequest(http.MethodGet, "/api/v1/actors", nil)
	req.AddCookie(&http.Cookie{Name: auth.SessionCookie, Value: "stale-token"})
	w := do(req, routes)
	if w.Code != http.StatusUnauthorized {
		t.Errorf("stale cookie status = %d, want 401", w.Code)
	}
	var cleared bool
	for _, c := range w.Result().Cookies() {
		if c.Name == auth.SessionCookie && c.MaxAge < 0 {
			cleared = true
		}
	}
	if !cleared {
		t.Error("stale session cookie was not cleared")
	}
}

// ── login flow + cookie security flags ───────────────────────────────────

func TestLoginFlowAndCookieFlags(t *testing.T) {
	srv, _ := newTestServer(t)
	routes := srv.Routes()

	// Wrong password → 401, no cookie.
	w := do(httptest.NewRequest(http.MethodPost, "/api/v1/auth/login",
		strings.NewReader(`{"username":"admin","password":"wrong"}`)), routes)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("wrong password status = %d", w.Code)
	}
	if len(w.Result().Cookies()) != 0 {
		t.Error("failed login must not set a cookie")
	}

	// Unknown user → same 401 (no enumeration).
	w = do(httptest.NewRequest(http.MethodPost, "/api/v1/auth/login",
		strings.NewReader(`{"username":"nobody","password":"whatever"}`)), routes)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("unknown user status = %d", w.Code)
	}

	// Correct credentials → 200 + hardened session cookie.
	w = do(httptest.NewRequest(http.MethodPost, "/api/v1/auth/login",
		strings.NewReader(`{"username":"admin","password":"`+testAdminPassword+`"}`)), routes)
	if w.Code != http.StatusOK {
		t.Fatalf("login status = %d body=%s", w.Code, w.Body.String())
	}
	cookies := w.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("cookies = %d, want 1", len(cookies))
	}
	c := cookies[0]
	if c.Name != auth.SessionCookie {
		t.Errorf("cookie name = %q", c.Name)
	}
	if !c.HttpOnly {
		t.Error("session cookie must be HttpOnly")
	}
	if c.SameSite != http.SameSiteStrictMode {
		t.Errorf("SameSite = %v, want Strict", c.SameSite)
	}
	if c.Path != "/" || c.MaxAge <= 0 {
		t.Errorf("cookie path/maxAge = %q/%d", c.Path, c.MaxAge)
	}

	// The cookie unlocks a protected route.
	w = do(withCookie(httptest.NewRequest(http.MethodGet, "/", nil), c), routes)
	if w.Code != http.StatusOK {
		t.Errorf("authenticated dashboard status = %d", w.Code)
	}

	// Logout clears it; the session no longer validates.
	w = do(withCookie(httptest.NewRequest(http.MethodPost, "/logout", nil), c), routes)
	if w.Code != http.StatusFound {
		t.Fatalf("logout status = %d, want 302 (form flow)", w.Code)
	}
	w = do(withCookie(httptest.NewRequest(http.MethodGet, "/api/v1/actors", nil), c), routes)
	if w.Code != http.StatusUnauthorized {
		t.Errorf("post-logout API status = %d, want 401", w.Code)
	}
}

// ── brute-force rate limiting ────────────────────────────────────────────

func TestLoginRateLimiting(t *testing.T) {
	srv, _ := newTestServer(t)
	routes := srv.Routes()

	for i := 0; i < auth.MaxLoginFailures; i++ {
		w := do(httptest.NewRequest(http.MethodPost, "/api/v1/auth/login",
			strings.NewReader(`{"username":"admin","password":"definitely-wrong"}`)), routes)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("failure %d: status = %d, want 401", i, w.Code)
		}
	}

	// The next attempt within the window is rate limited with Retry-After.
	w := do(httptest.NewRequest(http.MethodPost, "/api/v1/auth/login",
		strings.NewReader(`{"username":"admin","password":"definitely-wrong"}`)), routes)
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("rate-limited status = %d, want 429", w.Code)
	}
	if w.Header().Get("Retry-After") == "" {
		t.Error("429 missing Retry-After header")
	}
	var resp map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	if _, ok := resp["retry_after_s"]; !ok {
		t.Error("429 body missing retry_after_s")
	}

	// Even the CORRECT password is refused while limited (brute force closed).
	w = do(httptest.NewRequest(http.MethodPost, "/api/v1/auth/login",
		strings.NewReader(`{"username":"admin","password":"`+testAdminPassword+`"}`)), routes)
	if w.Code != http.StatusTooManyRequests {
		t.Errorf("correct password while limited: status = %d, want 429", w.Code)
	}
}

// ── Bearer API keys ──────────────────────────────────────────────────────

func TestBearerAPIKeyAccess(t *testing.T) {
	srv, _ := newTestServer(t)
	cookie := loginCookie(t, srv)
	routes := srv.Routes()
	v1Fix(t, srv)

	// Generate a key (plaintext returned exactly once).
	w := do(withCookie(httptest.NewRequest(http.MethodPost, "/api/v1/auth/api-keys",
		strings.NewReader(`{"name":"soc-export"}`)), cookie), routes)
	if w.Code != http.StatusCreated {
		t.Fatalf("create key status = %d body=%s", w.Code, w.Body.String())
	}
	var created struct {
		Key    string `json:"key"`
		Record struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"record"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(created.Key, auth.APIKeyPrefix) {
		t.Fatalf("key format = %q", created.Key)
	}
	if created.Record.Name != "soc-export" {
		t.Errorf("record name = %q", created.Record.Name)
	}
	// The listing must NOT contain the plaintext.
	w = do(withCookie(httptest.NewRequest(http.MethodGet, "/api/v1/auth/api-keys", nil), cookie), routes)
	if strings.Contains(w.Body.String(), created.Key) {
		t.Error("API key listing leaked the plaintext key")
	}

	// Bearer auth works on protected API routes (dashboard JSON + STIX).
	req := httptest.NewRequest(http.MethodGet, "/api/v1/actors?format=json", nil)
	req.Header.Set("Authorization", "Bearer "+created.Key)
	w = do(req, routes)
	if w.Code != http.StatusOK {
		t.Fatalf("bearer actors status = %d", w.Code)
	}

	// Bearer cannot change the password (interactive sessions only).
	req = httptest.NewRequest(http.MethodPost, "/api/v1/auth/password",
		strings.NewReader(`{"current_password":"`+testAdminPassword+`","new_password":"another-pass1"}`))
	req.Header.Set("Authorization", "Bearer "+created.Key)
	w = do(req, routes)
	if w.Code != http.StatusForbidden {
		t.Errorf("bearer password change status = %d, want 403", w.Code)
	}

	// Revoking kills the key.
	var listing struct {
		Keys []model.APIKeyRecord `json:"keys"`
	}
	w = do(withCookie(httptest.NewRequest(http.MethodGet, "/api/v1/auth/api-keys", nil), cookie), routes)
	_ = json.Unmarshal(w.Body.Bytes(), &listing)
	if len(listing.Keys) != 1 {
		t.Fatalf("listing keys = %d, want 1", len(listing.Keys))
	}
	id := listing.Keys[0].ID
	if listing.Keys[0].KeyHash != "" {
		t.Error("listing must not include the key hash")
	}
	req = httptest.NewRequest(http.MethodDelete, "/api/v1/auth/api-keys/"+id, nil)
	do(withCookie(req, cookie), routes)

	req = httptest.NewRequest(http.MethodGet, "/api/v1/actors?format=json", nil)
	req.Header.Set("Authorization", "Bearer "+created.Key)
	w = do(req, routes)
	if w.Code != http.StatusUnauthorized {
		t.Errorf("revoked key status = %d, want 401", w.Code)
	}

	// Garbage bearer tokens are rejected.
	req = httptest.NewRequest(http.MethodGet, "/api/v1/actors", nil)
	req.Header.Set("Authorization", "Bearer mgak_notsoreallykey")
	w = do(req, routes)
	if w.Code != http.StatusUnauthorized {
		t.Errorf("garbage bearer status = %d, want 401", w.Code)
	}
}

// ── password change ──────────────────────────────────────────────────────

func TestPasswordChangeFlow(t *testing.T) {
	srv, _ := newTestServer(t)
	cookie := loginCookie(t, srv)
	routes := srv.Routes()

	// Wrong current password → 401.
	w := do(withCookie(httptest.NewRequest(http.MethodPost, "/api/v1/auth/password",
		strings.NewReader(`{"current_password":"nope","new_password":"brand-new-pass1"}`)), cookie), routes)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("wrong current status = %d", w.Code)
	}

	// Too-short new password → 400.
	w = do(withCookie(httptest.NewRequest(http.MethodPost, "/api/v1/auth/password",
		strings.NewReader(`{"current_password":"`+testAdminPassword+`","new_password":"short"}`)), cookie), routes)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("short password status = %d", w.Code)
	}

	// Valid change → 200; old password dead, new password alive.
	w = do(withCookie(httptest.NewRequest(http.MethodPost, "/api/v1/auth/password",
		strings.NewReader(`{"current_password":"`+testAdminPassword+`","new_password":"brand-new-pass1"}`)), cookie), routes)
	if w.Code != http.StatusOK {
		t.Fatalf("change status = %d body=%s", w.Code, w.Body.String())
	}
	w = do(httptest.NewRequest(http.MethodPost, "/api/v1/auth/login",
		strings.NewReader(`{"username":"admin","password":"`+testAdminPassword+`"}`)), routes)
	if w.Code != http.StatusUnauthorized {
		t.Error("old password still valid after change")
	}
	w = do(httptest.NewRequest(http.MethodPost, "/api/v1/auth/login",
		strings.NewReader(`{"username":"admin","password":"brand-new-pass1"}`)), routes)
	if w.Code != http.StatusOK {
		t.Errorf("new password rejected: %d", w.Code)
	}
}

// ── allowlist + Cloudflare settings ──────────────────────────────────────

func TestAllowlistSettingsRoundTrip(t *testing.T) {
	srv, st := newTestServer(t)
	cookie := loginCookie(t, srv)
	routes := srv.Routes()

	// Default allowlist is the loopback pair.
	w := do(withCookie(httptest.NewRequest(http.MethodGet, "/api/v1/settings", nil), cookie), routes)
	var snap map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &snap)
	if !strings.Contains(snap["allowlist_cidrs"].(string), "127.0.0.1/32") {
		t.Errorf("default allowlist = %v", snap["allowlist_cidrs"])
	}

	// Update with mixed separators.
	w = do(withCookie(httptest.NewRequest(http.MethodPost, "/api/v1/settings",
		strings.NewReader(`{"allowlist_cidrs":"10.0.0.0/8, 192.168.1.5\n::1/128"}`)), cookie), routes)
	if w.Code != http.StatusOK {
		t.Fatalf("allowlist POST status = %d body=%s", w.Code, w.Body.String())
	}
	if v, _ := st.GetSetting("allowlist_cidrs"); !strings.Contains(v, "10.0.0.0/8") || !strings.Contains(v, "192.168.1.5") {
		t.Errorf("persisted allowlist = %q", v)
	}
	// Bare IP expanded and applied live: 192.168.1.5 is now trusted.
	if !srv.Corr.IsAllowlisted("192.168.1.5") {
		t.Error("bare IP not expanded into the live allowlist")
	}
	if !srv.Corr.IsAllowlisted("10.1.2.3") {
		t.Error("CIDR not applied live")
	}
	if srv.Corr.IsAllowlisted("203.0.113.1") {
		t.Error("public IP must not be allowlisted")
	}

	// Invalid CIDR → 400, previous allowlist intact.
	w = do(withCookie(httptest.NewRequest(http.MethodPost, "/api/v1/settings",
		strings.NewReader(`{"allowlist_cidrs":"999.1.1.0/24"}`)), cookie), routes)
	if w.Code != http.StatusBadRequest {
		t.Errorf("invalid CIDR status = %d, want 400", w.Code)
	}
	if !srv.Corr.IsAllowlisted("10.1.2.3") {
		t.Error("invalid update clobbered the previous allowlist")
	}
}

func TestCloudflareSettingsRoundTrip(t *testing.T) {
	srv, st := newTestServer(t)
	cookie := loginCookie(t, srv)
	routes := srv.Routes()

	w := do(withCookie(httptest.NewRequest(http.MethodPost, "/api/v1/settings",
		strings.NewReader(`{"cf_api_token":"cf-token-1234","cf_account_id":"acct-abc","cf_list_id":"list-xyz"}`)), cookie), routes)
	if w.Code != http.StatusOK {
		t.Fatalf("cf POST status = %d", w.Code)
	}
	token, account, list := srv.Engine.CloudflareConfig()
	if token != "cf-token-1234" || account != "acct-abc" || list != "list-xyz" {
		t.Errorf("cloudflare config = %q/%q/%q", token, account, list)
	}
	if v, _ := st.GetSetting("cf_api_token"); v != "cf-token-1234" {
		t.Errorf("persisted cf token = %q", v)
	}

	// Snapshot masks the token but shows IDs.
	w = do(withCookie(httptest.NewRequest(http.MethodGet, "/api/v1/settings", nil), cookie), routes)
	var snap map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &snap)
	if strings.Contains(w.Body.String(), "cf-token-1234") {
		t.Error("CF token leaked in full")
	}
	if snap["cf_api_token_configured"] != true || snap["cf_account_id"] != "acct-abc" {
		t.Errorf("snapshot = %v", snap)
	}

	// Empty token keeps the existing one; IDs can be updated.
	w = do(withCookie(httptest.NewRequest(http.MethodPost, "/api/v1/settings",
		strings.NewReader(`{"cf_api_token":"","cf_list_id":"list-new"}`)), cookie), routes)
	token, _, list = srv.Engine.CloudflareConfig()
	if token != "cf-token-1234" || list != "list-new" {
		t.Errorf("after keep-empty update: %q/%q", token, list)
	}
}

// ── forensic "Copy as cURL" ──────────────────────────────────────────────

func TestCopyAsCurlInTimeline(t *testing.T) {
	srv, _ := newTestServer(t)
	cookie := loginCookie(t, srv)
	key := v1Fix(t, srv)

	req := withCookie(httptest.NewRequest(http.MethodGet, "/api/v1/actors/"+key, nil), cookie)
	req.Header.Set("HX-Request", "true")
	w := do(req, srv.Routes())
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d", w.Code)
	}
	body := w.Body.String()
	if !strings.Contains(body, "mgCopyCurl") || !strings.Contains(body, "data-replay=") {
		t.Fatal("timeline missing Copy-as-cURL buttons")
	}
	if strings.Contains(body, "#ZgotmplZ") {
		t.Fatal("cURL command was URL-filtered by html/template (attribute name contains 'url')")
	}
	// The rendered command carries method, path, UA and forwarded IP.
	if !strings.Contains(body, "curl -sS -X &#39;POST&#39;") &&
		!strings.Contains(body, "curl -sS -X 'POST'") {
		t.Error("cURL command missing POST method")
	}
	if !strings.Contains(body, "/v1/chat/completions") {
		t.Error("cURL command missing target path")
	}
	if !strings.Contains(body, "python-requests") {
		t.Error("cURL command missing original User-Agent")
	}
	if !strings.Contains(body, "X-Forwarded-For") {
		t.Error("cURL command missing X-Forwarded-For")
	}
}

// ── bootstrap through the full HTTP stack ────────────────────────────────

func TestBootstrapGeneratedPasswordWorksOverHTTP(t *testing.T) {
	// main.go's first-boot path: ADMIN_PASSWORD empty → a cryptographically
	// random password is generated and bcrypt-stored. Verify such a password
	// authenticates through the full HTTP stack.
	srv, st := newTestServer(t)

	generated, err := auth.GeneratePassword(16)
	if err != nil {
		t.Fatal(err)
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(generated), bcrypt.DefaultCost)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateUserPassword("admin", string(hash)); err != nil {
		t.Fatal(err)
	}

	w := do(httptest.NewRequest(http.MethodPost, "/api/v1/auth/login",
		strings.NewReader(`{"username":"admin","password":"`+generated+`"}`)), srv.Routes())
	if w.Code != http.StatusOK {
		t.Fatalf("generated-password login status = %d", w.Code)
	}
	var cookie *http.Cookie
	for _, c := range w.Result().Cookies() {
		if c.Name == auth.SessionCookie {
			cookie = c
		}
	}
	if cookie == nil {
		t.Fatal("no session cookie")
	}
	w = do(withCookie(httptest.NewRequest(http.MethodGet, "/api/v1/settings", nil), cookie), srv.Routes())
	if w.Code != http.StatusOK {
		t.Errorf("settings with generated-password session = %d", w.Code)
	}
}
