// Package testutil provides an in-process HTTPS issuer for tests, never Auth0 credentials.
package testutil

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"rsoi/common/auth"
)

type Issuer struct {
	Server    *httptest.Server
	Key       *rsa.PrivateKey
	Validator *auth.Validator
	Audience  string
	Requests  atomic.Int32
}

func NewIssuer(t *testing.T) *Issuer {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := &Issuer{Key: key, Audience: "https://test/api"}
	f.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.Requests.Add(1)
		if r.URL.Path != "/.well-known/jwks.json" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("Authorization") != "" {
			t.Error("Access token sent to JWKS endpoint")
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]string{
			"kty": "RSA", "kid": "test-key", "use": "sig", "alg": "RS256",
			"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
		}}})
	}))
	t.Cleanup(f.Server.Close)
	f.Validator, err = auth.NewValidator(auth.Config{Issuer: f.Server.URL + "/", Audience: f.Audience}, f.Server.Client())
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *Issuer) Claims(subject string) jwt.RegisteredClaims {
	return jwt.RegisteredClaims{Issuer: f.Server.URL + "/", Audience: jwt.ClaimStrings{f.Audience},
		Subject: subject, ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
		IssuedAt: jwt.NewNumericDate(time.Now().Add(-time.Second))}
}

func (f *Issuer) Sign(t *testing.T, claims jwt.Claims) string {
	t.Helper()
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["kid"] = "test-key"
	raw, err := token.SignedString(f.Key)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func (f *Issuer) Token(t *testing.T, subject string) string { return f.Sign(t, f.Claims(subject)) }

// Check every real route before a handler or database can be reached.
func AssertProtectedRoutes(t *testing.T, router *gin.Engine) {
	t.Helper()
	for _, route := range router.Routes() {
		if !strings.HasPrefix(route.Path, "/api/") {
			continue
		}
		for _, header := range []string{"", "Bearer malformed", "Basic credentials"} {
			r := httptest.NewRequest(route.Method, route.Path, nil)
			if header != "" {
				r.Header.Set("Authorization", header)
			}
			r.Header.Set("X-User-Name", "spoofed-user")
			w := httptest.NewRecorder()
			router.ServeHTTP(w, r)
			if w.Code != http.StatusUnauthorized {
				t.Errorf("%s %s: got %d, want 401", route.Method, route.Path, w.Code)
			}
		}
	}
	for _, route := range router.Routes() {
		if !strings.HasPrefix(route.Path, "/api/") {
			continue
		}
		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequest(route.Method, route.Path+"/", nil))
		if w.Code != http.StatusUnauthorized {
			t.Errorf("trailing slash bypassed middleware: %s %s: %d", route.Method, route.Path, w.Code)
		}
	}
	for _, path := range []string{"/api", "/api/unknown", "/api/v1/unknown"} {
		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != http.StatusUnauthorized {
			t.Errorf("%s: got %d, want 401", path, w.Code)
		}
	}
	w := httptest.NewRecorder()
	router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/manage/health", nil))
	if w.Code != http.StatusOK {
		t.Errorf("Health endpoint: got %d, want 200", w.Code)
	}
}
