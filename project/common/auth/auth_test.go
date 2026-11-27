package auth_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"rsoi/common/auth"
	"rsoi/common/testutil"
)

func TestValidation(t *testing.T) {
	f := testutil.NewIssuer(t)
	wrongKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name   string
		change func(*jwt.RegisteredClaims)
	}{
		{"valid", nil},
		{"expired", func(c *jwt.RegisteredClaims) { c.ExpiresAt = jwt.NewNumericDate(time.Now().Add(-time.Second)) }},
		{"missing exp", func(c *jwt.RegisteredClaims) { c.ExpiresAt = nil }},
		{"wrong issuer", func(c *jwt.RegisteredClaims) { c.Issuer = "https://wrong/" }},
		{"missing issuer", func(c *jwt.RegisteredClaims) { c.Issuer = "" }},
		{"wrong audience", func(c *jwt.RegisteredClaims) { c.Audience = jwt.ClaimStrings{"wrong"} }},
		{"missing audience", func(c *jwt.RegisteredClaims) { c.Audience = nil }},
		{"empty sub", func(c *jwt.RegisteredClaims) { c.Subject = "" }},
		{"future nbf", func(c *jwt.RegisteredClaims) { c.NotBefore = jwt.NewNumericDate(time.Now().Add(time.Hour)) }},
		{"future iat", func(c *jwt.RegisteredClaims) { c.IssuedAt = jwt.NewNumericDate(time.Now().Add(time.Hour)) }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			claims := f.Claims("auth0|alice")
			if tt.change != nil {
				tt.change(&claims)
			}
			sub, err := f.Validator.Validate(context.Background(), f.Sign(t, claims))
			if tt.change == nil {
				if err != nil || sub != "auth0|alice" {
					t.Fatalf("valid token: sub=%q err=%v", sub, err)
				}
			} else if err == nil {
				t.Fatal("invalid claims accepted")
			}
		})
	}
	for _, tt := range []struct {
		name, kid string
		method    jwt.SigningMethod
		key       any
	}{
		{"wrong signature", "test-key", jwt.SigningMethodRS256, wrongKey},
		{"missing kid", "", jwt.SigningMethodRS256, f.Key},
		{"unknown kid", "unknown", jwt.SigningMethodRS256, f.Key},
		{"algorithm confusion", "test-key", jwt.SigningMethodHS256, []byte("not-a-public-key")},
		{"unsigned", "test-key", jwt.SigningMethodNone, jwt.UnsafeAllowNoneSignatureType},
	} {
		t.Run(tt.name, func(t *testing.T) {
			token := jwt.NewWithClaims(tt.method, f.Claims("alice"))
			token.Header["kid"] = tt.kid
			raw, err := token.SignedString(tt.key)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := f.Validator.Validate(context.Background(), raw); err == nil {
				t.Fatal("invalid token accepted")
			}
		})
	}
	for _, raw := range []string{"", "broken", strings.Repeat("x", 17000)} {
		if _, err := f.Validator.Validate(context.Background(), raw); err == nil {
			t.Fatal("malformed token accepted")
		}
	}
	if f.Requests.Load() != 1 {
		t.Fatalf("expected one cached JWKS request, got %d", f.Requests.Load())
	}
}

func TestConcurrentCache(t *testing.T) {
	f := testutil.NewIssuer(t)
	raw := f.Token(t, "alice")
	var wg sync.WaitGroup
	for range 30 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := f.Validator.Validate(context.Background(), raw); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if f.Requests.Load() != 1 {
		t.Errorf("concurrent refresh not coalesced: %d", f.Requests.Load())
	}
	f.Server.Close()
	if _, err := f.Validator.Validate(context.Background(), raw); err != nil {
		t.Fatal("cached validation requires IdP:", err)
	}
}

func TestMiddleware(t *testing.T) {
	gin.SetMode(gin.TestMode)
	f := testutil.NewIssuer(t)
	raw := f.Token(t, "auth0|alice")
	router := gin.New()
	router.Use(f.Validator.Middleware())
	router.GET("/api/v1/me", func(c *gin.Context) {
		if auth.Subject(c.Request.Context()) != "auth0|alice" {
			t.Error("subject not taken from verified JWT")
		}
		if auth.Token(c.Request.Context()) != raw {
			t.Error("original token not retained in request context")
		}
		c.Status(http.StatusOK)
	})
	for _, path := range []string{"/api/v1/authorize", "/api/v1/callback", "/manage/health"} {
		router.GET(path, func(c *gin.Context) { c.Status(http.StatusOK) })
	}
	for _, header := range []string{"", "Basic abc", "Bearer", "Bearer bad", "Bearer " + raw + " extra", "bearer " + raw} {
		r := httptest.NewRequest(http.MethodGet, "/api/v1/me", nil)
		r.Header.Set("Authorization", header)
		r.Header.Set("X-User-Name", "other-user")
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		want := http.StatusUnauthorized
		if header == "bearer "+raw {
			want = http.StatusOK
		}
		if w.Code != want {
			t.Errorf("authorization format test: status %d, want %d", w.Code, want)
		}
	}
	r := httptest.NewRequest(http.MethodGet, "/api/v1/me", nil)
	r.Header.Add("Authorization", "Bearer "+raw)
	r.Header.Add("Authorization", "Bearer "+raw)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Error("duplicate authorization headers accepted")
	}
	for _, path := range []string{"/api/v1/authorize", "/api/v1/callback", "/manage/health"} {
		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != http.StatusOK {
			t.Errorf("public path %s rejected", path)
		}
	}
}

func TestConfig(t *testing.T) {
	for _, cfg := range []auth.Config{
		{}, {Issuer: "http://issuer/", Audience: "api"}, {Issuer: "https://issuer", Audience: "api"},
		{Issuer: "https://user:password@issuer/", Audience: "api"},
		{Issuer: "https://issuer/?query=x", Audience: "api"}, {Issuer: "https://issuer/", Audience: ""},
	} {
		if _, err := auth.NewValidator(cfg, nil); err == nil {
			t.Errorf("invalid config accepted: %+v", cfg)
		}
	}
	t.Setenv("OIDC_ISSUER", "https://env-issuer/")
	t.Setenv("OIDC_AUDIENCE", "env-api")
	cfg := (auth.Config{Issuer: "https://file-issuer/", Audience: "file-api"}).FromEnv()
	if cfg.Issuer != "https://env-issuer/" || cfg.Audience != "env-api" {
		t.Error("environment overrides not applied")
	}
}
