package main

import (
	"github.com/gin-gonic/gin"
	"loyalty-service/api"
	"loyalty-service/models"
	"loyalty-service/service"
	"net/http/httptest"
	"rsoi/common/testutil"
	"strings"
	"testing"
)

type identityLoyaltyStub struct {
	service.LoyaltyService
	seen  string
	calls int
}

func (s *identityLoyaltyStub) GetByUsername(subject string) (models.Loyalty, error) {
	s.seen = subject
	s.calls++
	return models.Loyalty{Username: subject}, nil
}
func (s *identityLoyaltyStub) Create(l models.Loyalty) (models.Loyalty, error) {
	s.seen = l.Username
	s.calls++
	return l, nil
}
func TestLoyaltyIdentityCannotBeSpoofed(t *testing.T) {
	gin.SetMode(gin.TestMode)
	issuer := testutil.NewIssuer(t)
	raw := issuer.Token(t, "auth0|alice")
	stub := &identityLoyaltyStub{}
	router := newRouter(api.NewV1(stub), issuer.Validator)
	for _, tt := range []struct {
		method, path, body string
		status             int
	}{
		{"GET", "/api/v1/loyalty/auth0%7Calice", "", 200},
		{"GET", "/api/v1/loyalty/bob", "", 404},
		{"POST", "/api/v1/loyalty/bob/reservations", "", 404},
		{"DELETE", "/api/v1/loyalty/bob/reservations", "", 404},
		{"POST", "/api/v1/loyalty", `{"username":"bob"}`, 404},
		{"POST", "/api/v1/loyalty", `{"status":"BRONZE","discount":5}`, 201},
	} {
		r := httptest.NewRequest(tt.method, tt.path, strings.NewReader(tt.body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer "+raw)
		r.Header.Set("X-User-Name", "bob")
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		if w.Code != tt.status {
			t.Fatalf("%s %s: got %d, want %d", tt.method, tt.path, w.Code, tt.status)
		}
	}
	if stub.calls != 2 || stub.seen != "auth0|alice" {
		t.Fatalf("untrusted identity reached service: calls=%d subject=%q", stub.calls, stub.seen)
	}
}
