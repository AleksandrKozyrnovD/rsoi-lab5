// Package oauth adapts the public password-grant contract to Auth0.
// Auth0 remains the only identity provider: this package never signs JWTs or
// validates passwords itself. API requests use local JWKS validation, not this endpoint.
package oauth

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"rsoi/common/auth"
)

const maxBody = 16 << 10

// PasswordHandler holds only public configuration. Client credentials are supplied
// by the OAuth client on each request, never retained or mounted in the gateway.
type PasswordHandler struct {
	endpoint string
	audience string
	client   *http.Client
}

func NewPasswordHandler(config auth.Config, client *http.Client) (*PasswordHandler, error) {
	// Use the same strict issuer/audience configuration checks as API validation.
	if _, err := auth.NewValidator(config, nil); err != nil {
		return nil, err
	}
	if client == nil {
		client = http.DefaultClient
	}
	return &PasswordHandler{
		endpoint: config.Issuer + "oauth/token", audience: config.Audience,
		client: &http.Client{
			Transport: client.Transport, Timeout: 10 * time.Second,
			// A redirect must never forward passwords/client secrets to another URL.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

func oauthError(c *gin.Context, status int, code, description string) {
	c.JSON(status, gin.H{"error": code, "error_description": description})
}

// Handle accepts both the lab's clientId/clientSecret and standard OAuth names.
// Only body fields are accepted; credentials in the URL are never used.
func (h *PasswordHandler) Handle(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	c.Header("Pragma", "no-cache")
	c.Header("X-Content-Type-Options", "nosniff")
	contentType, _, err := mime.ParseMediaType(c.GetHeader("Content-Type"))
	if err != nil || contentType != "application/x-www-form-urlencoded" {
		oauthError(c, http.StatusUnsupportedMediaType, "invalid_request", "Expected application/x-www-form-urlencoded")
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxBody)
	if err := c.Request.ParseForm(); err != nil {
		status := http.StatusBadRequest
		var limit *http.MaxBytesError
		if errors.As(err, &limit) {
			status = http.StatusRequestEntityTooLarge
		}
		oauthError(c, status, "invalid_request", "Cannot parse token request")
		return
	}
	form := c.Request.PostForm
	for _, name := range []string{"grant_type", "clientId", "clientSecret", "client_id", "client_secret", "username", "password", "scope"} {
		if len(form[name]) > 1 {
			oauthError(c, http.StatusBadRequest, "invalid_request", "Duplicate token request parameter")
			return
		}
	}
	if form.Get("grant_type") != "password" {
		oauthError(c, http.StatusBadRequest, "unsupported_grant_type", "Only the password grant is supported")
		return
	}
	// Reject ambiguous aliases instead of giving either set of credentials precedence.
	if (len(form["clientId"]) > 0 && len(form["client_id"]) > 0) ||
		(len(form["clientSecret"]) > 0 && len(form["client_secret"]) > 0) {
		oauthError(c, http.StatusBadRequest, "invalid_request", "Conflicting client credential parameters")
		return
	}
	clientID, clientSecret := form.Get("clientId"), form.Get("clientSecret")
	if clientID == "" {
		clientID = form.Get("client_id")
	}
	if clientSecret == "" {
		clientSecret = form.Get("client_secret")
	}
	if clientID == "" || clientSecret == "" || strings.TrimSpace(form.Get("username")) == "" || form.Get("password") == "" {
		oauthError(c, http.StatusBadRequest, "invalid_request", "Client credentials, username and password are required")
		return
	}
	scope := form.Get("scope")
	if scope == "" {
		scope = "openid profile email"
	}
	for _, value := range strings.Fields(scope) {
		if value != "openid" && value != "profile" && value != "email" {
			oauthError(c, http.StatusBadRequest, "invalid_scope", "Supported scopes: openid profile email")
			return
		}
	}
	// Neither an endpoint nor an audience from untrusted input is forwarded.
	upstream := url.Values{
		"grant_type": {"password"}, "client_id": {clientID}, "client_secret": {clientSecret},
		"username": {form.Get("username")}, "password": {form.Get("password")},
		"audience": {h.audience}, "scope": {scope},
	}
	req, err := http.NewRequestWithContext(c.Request.Context(), http.MethodPost, h.endpoint, strings.NewReader(upstream.Encode()))
	if err != nil {
		oauthError(c, http.StatusBadGateway, "server_error", "Cannot contact identity provider")
		return
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	// Do not retry credential submissions or relay caller cookies/Authorization.
	resp, err := h.client.Do(req)
	if err != nil {
		oauthError(c, http.StatusBadGateway, "server_error", "Cannot contact identity provider")
		return
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
	if err != nil || len(data) > 1<<20 {
		oauthError(c, http.StatusBadGateway, "server_error", "Invalid identity provider response")
		return
	}
	if resp.StatusCode != http.StatusOK {
		status := resp.StatusCode
		if status < 400 || status >= 500 {
			status = http.StatusBadGateway
		}
		var rejected struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(data, &rejected)
		code := "server_error"
		switch rejected.Error {
		case "invalid_request", "invalid_client", "invalid_grant", "unauthorized_client", "access_denied", "invalid_scope", "too_many_attempts":
			if status != http.StatusBadGateway {
				code = rejected.Error
			}
		}
		// Do not reflect an upstream error body that could contain credentials.
		oauthError(c, status, code, "Identity provider rejected the token request")
		return
	}
	var token struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
	}
	if json.Unmarshal(data, &token) != nil || token.AccessToken == "" || !strings.EqualFold(token.TokenType, "Bearer") {
		oauthError(c, http.StatusBadGateway, "server_error", "Invalid identity provider response")
		return
	}
	// Return the actual Auth0 response byte-for-byte; do not create substitute tokens.
	c.Data(http.StatusOK, "application/json", data)
}
