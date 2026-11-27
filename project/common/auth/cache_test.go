package auth

import (
	"context"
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

	"github.com/golang-jwt/jwt/v5"
)

func TestJWKSRotationAndFailure(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var kid atomic.Value
	kid.Store("first")
	var fail atomic.Bool
	var requests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if fail.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]string{
			"kty": "RSA", "kid": kid.Load().(string), "alg": "RS256", "use": "sig",
			"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
		}}})
	}))
	defer server.Close()
	v, err := NewValidator(Config{Issuer: server.URL + "/", Audience: "api"}, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	sign := func(id string) string {
		token := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.RegisteredClaims{
			Issuer: server.URL + "/", Audience: jwt.ClaimStrings{"api"}, Subject: "alice",
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
		})
		token.Header["kid"] = id
		raw, err := token.SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	first, second := sign("first"), sign("second")
	if _, err := v.Validate(context.Background(), first); err != nil {
		t.Fatal(err)
	}
	kid.Store("second")
	for range 10 {
		if _, err := v.Validate(context.Background(), second); err == nil {
			t.Fatal("unknown kid accepted before refresh")
		}
	}
	if requests.Load() != 1 {
		t.Error("unknown-kid flood bypassed refresh limit")
	}
	v.lastAttempt = time.Now().Add(-2 * time.Minute)
	if _, err := v.Validate(context.Background(), second); err != nil {
		t.Fatal("rotated key not loaded:", err)
	}
	if requests.Load() != 2 {
		t.Error("key rotation did not refresh JWKS")
	}
	if _, err := v.Validate(context.Background(), first); err == nil {
		t.Fatal("removed key still accepted")
	}
	fail.Store(true)
	if _, err := v.Validate(context.Background(), second); err != nil {
		t.Fatal("cached key stopped working on issuer outage")
	}
	v.fetched = time.Now().Add(-2 * time.Hour)
	v.lastAttempt = time.Now().Add(-2 * time.Minute)
	if _, err := v.Validate(context.Background(), second); err == nil {
		t.Fatal("expired cache accepted during failed refresh")
	}
}

func TestInvalidJWKS(t *testing.T) {
	for _, body := range []string{`not json`, `{"keys":[]}`, `{"keys":[{"kid":"key","kty":"RSA","n":"invalid","e":"AQAB"}]}`, strings.Repeat("x", (1<<20)+1)} {
		t.Run("reject", func(t *testing.T) {
			s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(body)) }))
			defer s.Close()
			v, err := NewValidator(Config{Issuer: s.URL + "/", Audience: "api"}, s.Client())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := v.key(context.Background(), "key"); err == nil {
				t.Fatal("invalid JWKS accepted")
			}
		})
	}
}
