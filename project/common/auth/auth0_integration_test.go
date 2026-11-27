package auth_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"testing"
	"time"

	"rsoi/common/auth"
)

// Opt-in test: no credentials or network access are required by normal unit tests.
func TestAuth0AccessTokenIntegration(t *testing.T) {
	if testing.Short() {
		t.Skip("live Auth0 test")
	}
	path := os.Getenv("AUTH0_INTEGRATION_CONFIG")
	if path == "" {
		t.Skip("set AUTH0_INTEGRATION_CONFIG to private auth0-app.json")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal("cannot read private Auth0 state")
	}
	var state map[string]string
	if err := json.Unmarshal(data, &state); err != nil {
		t.Fatal("invalid private Auth0 state")
	}
	payload, err := json.Marshal(map[string]string{
		"grant_type": "password", "client_id": state["client_id"], "client_secret": state["client_secret"],
		"username": state["username"], "password": state["password"], "audience": state["audience"], "scope": "openid profile email",
	})
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Post(state["issuer"]+"oauth/token", "application/json", bytes.NewReader(payload))
	if err != nil {
		t.Fatal("Auth0 token request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("Auth0 token request returned %d", resp.StatusCode)
	}
	var tokens struct {
		AccessToken string `json:"access_token"`
		IDToken     string `json:"id_token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&tokens); err != nil {
		t.Fatal("invalid token response")
	}
	validator, err := auth.NewValidator(auth.Config{Issuer: state["issuer"], Audience: state["audience"]}, nil)
	if err != nil {
		t.Fatal(err)
	}
	subject, err := validator.Validate(context.Background(), tokens.AccessToken)
	if err != nil || subject != state["subject"] {
		t.Fatal("real Auth0 access token failed local JWKS validation")
	}
	if tokens.IDToken == "" {
		t.Fatal("openid scope did not produce an ID token")
	}
	if _, err := validator.Validate(context.Background(), tokens.IDToken); err == nil {
		t.Fatal("ID token accepted as API access token")
	}
}
