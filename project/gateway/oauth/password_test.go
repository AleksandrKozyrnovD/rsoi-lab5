package oauth

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gin-gonic/gin"
	"rsoi/common/auth"
)

func tokenServer(t *testing.T, upstream http.HandlerFunc) (*PasswordHandler, *gin.Engine) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	server := httptest.NewTLSServer(upstream)
	t.Cleanup(server.Close)
	h, err := NewPasswordHandler(auth.Config{Issuer: server.URL + "/", Audience: "https://lab/api"}, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	router := gin.New()
	router.POST("/oauth/token", h.Handle)
	return h, router
}

func credentials() url.Values {
	return url.Values{
		"grant_type": {"password"}, "clientId": {"test-client"}, "clientSecret": {"secret+&="},
		"username": {"user@example.com"}, "password": {"password+&= пробел"}, "scope": {"openid"},
	}
}

func submit(router http.Handler, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, r)
	return w
}

func TestUnmodifiedCollectionContract(t *testing.T) {
	original := `{"access_token":"original.auth0.token","token_type":"Bearer","expires_in":3600,"id_token":"original.id.token"}`
	_, router := tokenServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/oauth/token" {
			t.Error("wrong Auth0 endpoint")
		}
		if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
			t.Error("caller authentication leaked to IdP")
		}
		if err := r.ParseForm(); err != nil {
			t.Error(err)
		}
		want := url.Values{
			"grant_type": {"password"}, "client_id": {"test-client"}, "client_secret": {"secret+&="},
			"username": {"user@example.com"}, "password": {"password+&= пробел"},
			"scope": {"openid"}, "audience": {"https://lab/api"},
		}
		if r.PostForm.Encode() != want.Encode() {
			t.Error("token parameters not normalized to the configured Auth0 API")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, original)
	})
	form := credentials()
	form.Set("audience", "https://attacker/api")
	form.Set("issuer", "https://attacker/")
	r := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	r.Header.Set("Authorization", "Bearer unrelated-caller-token")
	r.Header.Set("Cookie", "unrelated=cookie")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, r)
	if w.Code != http.StatusOK || w.Body.String() != original {
		t.Fatal("original Auth0 response was not returned unchanged")
	}
	if w.Header().Get("Content-Type") != "application/json" {
		t.Error("token response is not JSON")
	}
	if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Pragma") != "no-cache" {
		t.Error("token response can be cached")
	}
}

func TestStandardOAuthCredentialsAlsoWork(t *testing.T) {
	_, router := tokenServer(t, func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.PostForm.Get("client_id") != "test-client" || r.PostForm.Get("client_secret") != "secret+&=" {
			t.Error("standard OAuth credentials lost")
		}
		if r.PostForm.Get("scope") != "openid profile email" {
			t.Error("default scope not set")
		}
		_, _ = io.WriteString(w, `{"access_token":"auth0.jwt.token","token_type":"Bearer"}`)
	})
	form := credentials()
	form.Set("client_id", form.Get("clientId"))
	form.Del("clientId")
	form.Set("client_secret", form.Get("clientSecret"))
	form.Del("clientSecret")
	form.Del("scope")
	if w := submit(router, form.Encode()); w.Code != http.StatusOK {
		t.Errorf("standard OAuth names rejected: %d", w.Code)
	}
}

func TestInvalidClientRequestsNeverReachProvider(t *testing.T) {
	var calls atomic.Int32
	_, router := tokenServer(t, func(w http.ResponseWriter, r *http.Request) { calls.Add(1) })
	for _, tt := range []struct {
		name   string
		change func(url.Values)
	}{
		{"missing client ID", func(f url.Values) { f.Del("clientId") }},
		{"missing client secret", func(f url.Values) { f.Del("clientSecret") }},
		{"missing username", func(f url.Values) { f.Del("username") }},
		{"missing password", func(f url.Values) { f.Del("password") }},
		{"wrong grant", func(f url.Values) { f.Set("grant_type", "client_credentials") }},
		{"unsupported scope", func(f url.Values) { f.Set("scope", "openid offline_access") }},
		{"duplicate username", func(f url.Values) { f.Add("username", "other-user") }},
		{"conflicting client aliases", func(f url.Values) { f.Set("client_id", "other-client") }},
		{"conflicting secret aliases", func(f url.Values) { f.Set("client_secret", "other-secret") }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			form := credentials()
			tt.change(form)
			if w := submit(router, form.Encode()); w.Code != http.StatusBadRequest {
				t.Errorf("invalid request returned %d", w.Code)
			}
		})
	}
	if w := submit(router, "%invalid"); w.Code != http.StatusBadRequest {
		t.Error("malformed form accepted")
	}
	form := credentials()
	form.Set("password", strings.Repeat("x", maxBody+1))
	if w := submit(router, form.Encode()); w.Code != http.StatusRequestEntityTooLarge {
		t.Error("oversized body accepted")
	}
	r := httptest.NewRequest(http.MethodPost, "/oauth/token?"+credentials().Encode(), nil)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, r)
	if w.Code != http.StatusBadRequest {
		t.Error("credentials in query accepted")
	}
	r = httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(`{"password":"secret"}`))
	r.Header.Set("Content-Type", "application/json")
	w = httptest.NewRecorder()
	router.ServeHTTP(w, r)
	if w.Code != http.StatusUnsupportedMediaType {
		t.Error("unsupported content type accepted")
	}
	if calls.Load() != 0 {
		t.Error("malformed client input was forwarded to Auth0")
	}
}

func TestProviderFailuresDoNotIssueTokensOrLeakCredentials(t *testing.T) {
	for _, tt := range []struct {
		name     string
		upstream int
		body     string
		want     int
	}{
		{"bad client", 401, `{"error":"invalid_client","error_description":"secret+&="}`, 401},
		{"bad password", 403, `{"error":"invalid_grant","error_description":"password+&= пробел"}`, 403},
		{"rate limit", 429, `{"error":"too_many_attempts"}`, 429},
		{"provider outage", 503, `{"error":"unavailable"}`, 502},
		{"invalid response", 200, `not JSON`, 502},
		{"no token", 200, `{"token_type":"Bearer"}`, 502},
		{"wrong type", 200, `{"access_token":"token","token_type":"Basic"}`, 502},
		{"oversized response", 200, strings.Repeat("x", (1<<20)+1), 502},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var calls atomic.Int32
			_, router := tokenServer(t, func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				w.WriteHeader(tt.upstream)
				_, _ = io.WriteString(w, tt.body)
			})
			w := submit(router, credentials().Encode())
			if w.Code != tt.want {
				t.Errorf("got %d, want %d", w.Code, tt.want)
			}
			if strings.Contains(w.Body.String(), "access_token") || strings.Contains(w.Body.String(), "secret+&=") || strings.Contains(w.Body.String(), "password+&=") {
				t.Error("credentials/token leaked in failure response")
			}
			if w.Header().Get("Cache-Control") != "no-store" {
				t.Error("error response can be cached")
			}
			if calls.Load() != 1 {
				t.Error("credential submission retried")
			}
		})
	}
}

func TestCredentialsNeverFollowRedirect(t *testing.T) {
	var leaked atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { leaked.Store(true) }))
	defer target.Close()
	_, router := tokenServer(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	})
	if w := submit(router, credentials().Encode()); w.Code != http.StatusBadGateway {
		t.Error("provider redirect accepted")
	}
	if leaked.Load() {
		t.Error("credentials sent to redirect destination")
	}
}

func TestCancelledRequestIsNotForwarded(t *testing.T) {
	var calls atomic.Int32
	_, router := tokenServer(t, func(w http.ResponseWriter, r *http.Request) { calls.Add(1) })
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(credentials().Encode())).WithContext(ctx)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, r)
	if w.Code != http.StatusBadGateway || calls.Load() != 0 {
		t.Error("cancelled request reached IdP")
	}
}

func TestInvalidProviderConfiguration(t *testing.T) {
	for _, config := range []auth.Config{
		{}, {Issuer: "http://issuer/", Audience: "api"}, {Issuer: "https://issuer/", Audience: ""},
		{Issuer: "https://user:secret@issuer/", Audience: "api"},
	} {
		if _, err := NewPasswordHandler(config, nil); err == nil {
			t.Error("invalid provider configuration accepted")
		}
	}
}
