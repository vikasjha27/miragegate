// auth.go wires MirageGate's built-in authentication into the HTTP surface:
// the session/bearer middleware, the login page + JSON login endpoint with
// brute-force rate limiting, logout, password change, and API key management.
package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/miragegate/miragegate/core-engine/internal/auth"
)

// authPrincipal identifies the authenticated caller inside request contexts.
type authPrincipal struct {
	Username string // user name (session) or API key name (bearer)
	Via      string // "session" | "apikey"
}

type ctxKey int

const principalKey ctxKey = iota

// principalFrom returns the authenticated principal for a request.
func principalFrom(r *http.Request) (authPrincipal, bool) {
	p, ok := r.Context().Value(principalKey).(authPrincipal)
	return p, ok
}

// authMiddleware protects routes with session cookies or Bearer API keys.
//
//   - Authorization: Bearer <mgak_…> → API key auth (programmatic clients,
//     STIX exports, CI).
//   - mg_session cookie → session auth (dashboard, settings).
//   - Otherwise: API paths get 401 JSON (+ HX-Redirect for HTMX clients),
//     page paths get a 302 to /login.
func (s *Server) authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 1) Bearer API key.
		if h := r.Header.Get("Authorization"); len(h) > 7 &&
			strings.EqualFold(h[:7], "bearer ") {
			key := strings.TrimSpace(h[7:])
			if name, ok := s.Auth.ValidateAPIKey(key); ok {
				next.ServeHTTP(w, r.WithContext(withPrincipal(r,
					authPrincipal{Username: name, Via: "apikey"})))
				return
			}
			// Invalid bearer: fall through to the cookie check, then 401.
		}

		// 2) Session cookie.
		if c, err := r.Cookie(auth.SessionCookie); err == nil && c.Value != "" {
			if username, ok := s.Auth.ValidateSession(c.Value); ok {
				next.ServeHTTP(w, r.WithContext(withPrincipal(r,
					authPrincipal{Username: username, Via: "session"})))
				return
			}
			clearSessionCookie(w) // stale/expired: drop the cookie
		}

		// 3) Unauthenticated. API and HTMX-fragment surfaces answer 401 with
		// an HX-Redirect hint (HTMX clients follow it automatically); page
		// routes get a browser redirect to /login.
		if strings.HasPrefix(r.URL.Path, "/api/") || strings.HasPrefix(r.URL.Path, "/partials/") {
			w.Header().Set("HX-Redirect", loginPath)
			writeJSON(w, http.StatusUnauthorized, map[string]any{
				"error": "authentication required",
				"login": loginPath,
			})
			return
		}
		http.Redirect(w, r, loginPath, http.StatusFound)
	})
}

const loginPath = "/login"

func withPrincipal(r *http.Request, p authPrincipal) context.Context {
	return context.WithValue(r.Context(), principalKey, p)
}

// ── login page + endpoint ────────────────────────────────────────────────

// handleLogin serves the embedded login page.
func (s *Server) handleLogin(w http.ResponseWriter, _ *http.Request) {
	s.renderPage(w, "login.html", "")
}

// v1AuthLogin authenticates credentials and sets the session cookie.
// Brute force is rate limited per IP (auth.MaxLoginFailures per
// auth.LoginWindow).
func (s *Server) v1AuthLogin(w http.ResponseWriter, r *http.Request) {
	ip := requestIP(r)

	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		return
	}

	if !s.Auth.AllowAttempt(ip) {
		retry := int(s.Auth.RetryAfter(ip).Seconds()) + 1
		w.Header().Set("Retry-After", strconv.Itoa(retry))
		writeJSON(w, http.StatusTooManyRequests, map[string]any{
			"error":         "too many failed attempts — slow down",
			"retry_after_s": retry,
		})
		return
	}

	token, err := s.Auth.Login(body.Username, body.Password, ip)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "invalid credentials"})
		return
	}

	setSessionCookie(w, token, r)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "username": body.Username})
}

// handleLogout clears the session (works for both form posts and fetch).
func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(auth.SessionCookie); err == nil {
		s.Auth.Logout(c.Value)
	}
	clearSessionCookie(w)
	if wantsJSON(r) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		return
	}
	http.Redirect(w, r, loginPath, http.StatusFound)
}

// v1AuthLogout is the JSON logout for authenticated API clients.
func (s *Server) v1AuthLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(auth.SessionCookie); err == nil {
		s.Auth.Logout(c.Value)
		clearSessionCookie(w)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func setSessionCookie(w http.ResponseWriter, token string, r *http.Request) {
	secure := r.TLS != nil ||
		strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
	http.SetCookie(w, &http.Cookie{
		Name:     auth.SessionCookie,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(auth.SessionTTL.Seconds()),
	})
}

func clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     auth.SessionCookie,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
}

// requestIP extracts the client IP (middleware.RealIP has already normalized
// r.RemoteAddr from X-Forwarded-For when present).
func requestIP(r *http.Request) string {
	if idx := strings.LastIndex(r.RemoteAddr, ":"); idx != -1 {
		return r.RemoteAddr[:idx]
	}
	return r.RemoteAddr
}

// decodeJSON decodes a request body, writing a 400 on failure.
func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	if err := json.NewDecoder(r.Body).Decode(dst); err != nil {
		http.Error(w, "invalid JSON body", http.StatusBadRequest)
		return err
	}
	return nil
}

// ── password change ──────────────────────────────────────────────────────

// v1ChangePassword lets an interactive (session) user rotate their password.
// API-key principals are rejected: credential changes require a session.
func (s *Server) v1ChangePassword(w http.ResponseWriter, r *http.Request) {
	principal, ok := principalFrom(r)
	if !ok || principal.Via != "session" {
		writeJSON(w, http.StatusForbidden, map[string]any{
			"error": "password change requires an interactive session",
		})
		return
	}
	var body struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		return
	}
	if err := s.Auth.ChangePassword(principal.Username, body.CurrentPassword, body.NewPassword); err != nil {
		switch err {
		case auth.ErrWeakPassword:
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"error": "new password must be at least " +
					strconv.Itoa(auth.MinPasswordLength) + " characters",
			})
		case auth.ErrInvalidCredentials:
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "current password is incorrect"})
		default:
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "password change failed"})
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "username": principal.Username})
}

// ── API key management ───────────────────────────────────────────────────

// v1ListAPIKeys lists configured API keys (never including plaintext).
func (s *Server) v1ListAPIKeys(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"keys": s.Auth.ListAPIKeys()})
}

// v1CreateAPIKey mints a new key; the plaintext is returned exactly once.
func (s *Server) v1CreateAPIKey(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name string `json:"name"`
	}
	// An empty/absent body is allowed (unnamed key).
	_ = json.NewDecoder(r.Body).Decode(&body)

	plaintext, rec, err := s.Auth.CreateAPIKey(body.Name)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "key creation failed"})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"ok":      true,
		"key":     plaintext, // shown ONCE
		"warning": "store this key now — it is shown only once",
		"record":  rec,
	})
}

// v1RevokeAPIKey disables a key by id.
func (s *Server) v1RevokeAPIKey(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if err := s.Auth.RevokeAPIKey(id); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "revocation failed"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": id})
}
