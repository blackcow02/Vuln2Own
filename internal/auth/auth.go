// Package auth handles users, sessions, CSRF tokens and password hashing.
package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/blackcow02/vuln2own/internal/app/store"
	"github.com/blackcow02/vuln2own/internal/core"
)

const (
	// CookieName is the session cookie name.
	CookieName = "vuln2own_session"
	// CSRFHeader is the header htmx sends with the session CSRF token.
	CSRFHeader = "X-CSRF-Token"
	// CSRFFormField is the form field carrying the CSRF token.
	CSRFFormField = "csrf_token"
	// SessionTTL is how long a sign-in lasts.
	SessionTTL = 12 * time.Hour
	// DemoPassword is the password for all seeded demo accounts.
	DemoPassword = "demo-password"
)

// Authenticator verifies passwords and manages sessions.
type Authenticator struct {
	store        *store.Store
	secureCookie bool
	now          func() time.Time
}

// New returns an Authenticator backed by st. secureCookie should be true
// whenever the app is served over TLS (e.g. on Fly.io).
func New(st *store.Store, secureCookie bool) *Authenticator {
	return &Authenticator{store: st, secureCookie: secureCookie, now: time.Now}
}

// Session is a signed-in session, including the raw token for the cookie.
type Session struct {
	Token     string
	ID        string // hashed id stored in the database
	CSRFToken string
	User      core.User
	ExpiresAt time.Time
}

// HashPassword returns a bcrypt hash of password.
func HashPassword(password string) (string, error) {
	b, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// CheckPassword reports whether password matches hash.
func CheckPassword(hash, password string) bool {
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil
}

// Login verifies credentials and creates a session.
func (a *Authenticator) Login(ctx context.Context, email, password string) (Session, error) {
	rec, err := a.store.GetUserByEmail(ctx, strings.ToLower(strings.TrimSpace(email)))
	if err != nil {
		if errors.Is(err, core.ErrNotFound) {
			return Session{}, core.ErrUnauthorized
		}
		return Session{}, err
	}
	if !rec.Active || !CheckPassword(rec.PasswordHash, password) {
		return Session{}, core.ErrUnauthorized
	}

	raw, err := randomToken(32)
	if err != nil {
		return Session{}, err
	}
	csrf, err := randomToken(24)
	if err != nil {
		return Session{}, err
	}
	now := a.now()
	stored := store.Session{
		ID:        hashToken(raw),
		UserID:    rec.ID,
		CSRFToken: csrf,
		ExpiresAt: now.Add(SessionTTL),
		CreatedAt: now,
	}
	if err := a.store.CreateSession(ctx, stored); err != nil {
		return Session{}, err
	}
	return Session{
		Token:     raw,
		ID:        stored.ID,
		CSRFToken: csrf,
		User:      rec.User,
		ExpiresAt: stored.ExpiresAt,
	}, nil
}

// Authenticate resolves a raw session token to a session and user.
func (a *Authenticator) Authenticate(ctx context.Context, token string) (Session, error) {
	if token == "" {
		return Session{}, core.ErrUnauthorized
	}
	id := hashToken(token)
	stored, err := a.store.GetSession(ctx, id)
	if err != nil {
		if errors.Is(err, core.ErrNotFound) {
			return Session{}, core.ErrUnauthorized
		}
		return Session{}, err
	}
	if a.now().After(stored.ExpiresAt) {
		_ = a.store.DeleteSession(ctx, id)
		return Session{}, core.ErrUnauthorized
	}
	rec, err := a.store.GetUserByID(ctx, stored.UserID)
	if err != nil {
		if errors.Is(err, core.ErrNotFound) {
			return Session{}, core.ErrUnauthorized
		}
		return Session{}, err
	}
	if !rec.Active {
		return Session{}, core.ErrUnauthorized
	}
	return Session{
		Token:     token,
		ID:        stored.ID,
		CSRFToken: stored.CSRFToken,
		User:      rec.User,
		ExpiresAt: stored.ExpiresAt,
	}, nil
}

// Logout deletes a session.
func (a *Authenticator) Logout(ctx context.Context, sessionID string) error {
	return a.store.DeleteSession(ctx, sessionID)
}

// SessionFromRequest reads and validates the session cookie.
func (a *Authenticator) SessionFromRequest(r *http.Request) (Session, error) {
	c, err := r.Cookie(CookieName)
	if err != nil {
		return Session{}, core.ErrUnauthorized
	}
	return a.Authenticate(r.Context(), c.Value)
}

// SetCookie writes the session cookie.
func (a *Authenticator) SetCookie(w http.ResponseWriter, sess Session) {
	http.SetCookie(w, &http.Cookie{
		Name:     CookieName,
		Value:    sess.Token,
		Path:     "/",
		Expires:  sess.ExpiresAt,
		MaxAge:   int(time.Until(sess.ExpiresAt).Seconds()),
		HttpOnly: true,
		Secure:   a.secureCookie,
		SameSite: http.SameSiteLaxMode,
	})
}

// ClearCookie removes the session cookie.
func (a *Authenticator) ClearCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     CookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   a.secureCookie,
		SameSite: http.SameSiteLaxMode,
	})
}

// ValidCSRF reports whether r carries the session's CSRF token, in the header
// (sent by htmx) or the form field.
func ValidCSRF(r *http.Request, sess Session) bool {
	got := r.Header.Get(CSRFHeader)
	if got == "" {
		if strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
			_ = r.ParseMultipartForm(32 << 20)
		} else {
			_ = r.ParseForm()
		}
		got = r.PostFormValue(CSRFFormField)
	}
	if got == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(sess.CSRFToken)) == 1
}

func randomToken(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}
