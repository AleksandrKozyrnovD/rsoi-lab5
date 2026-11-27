// Package auth validates API access tokens locally using the issuer's cached JWKS.
package auth

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
)

// Config is public configuration. No OAuth client secret is needed to validate JWTs.
type Config struct {
	Issuer   string `yaml:"issuer"`
	Audience string `yaml:"audience"`
}

// FromEnv lets Compose and CI override file configuration without writing secrets.
func (c Config) FromEnv() Config {
	if value := os.Getenv("OIDC_ISSUER"); value != "" {
		c.Issuer = value
	}
	if value := os.Getenv("OIDC_AUDIENCE"); value != "" {
		c.Audience = value
	}
	return c
}

// Validator is safe for concurrent use. Keys are fetched only from the configured
// issuer, never from a token's jku/x5u header. No introspection/userinfo is used.
type Validator struct {
	config          Config
	client          *http.Client
	jwksURL         string
	mu              sync.Mutex
	keys            map[string]*rsa.PublicKey
	fetched         time.Time
	lastAttempt     time.Time
	cacheTTL        time.Duration
	refreshInterval time.Duration
}

func NewValidator(config Config, client *http.Client) (*Validator, error) {
	u, err := url.Parse(config.Issuer)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || !strings.HasSuffix(config.Issuer, "/") {
		return nil, errors.New("OIDC issuer must be an HTTPS URL ending in / without credentials, query or fragment")
	}
	if strings.TrimSpace(config.Audience) == "" {
		return nil, errors.New("OIDC audience is required")
	}
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	return &Validator{
		config: config, client: client, jwksURL: config.Issuer + ".well-known/jwks.json",
		keys: make(map[string]*rsa.PublicKey), cacheTTL: time.Hour, refreshInterval: time.Minute,
	}, nil
}

func (v *Validator) key(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	// The same lock coalesces concurrent refreshes, including unknown-kid requests.
	v.mu.Lock()
	defer v.mu.Unlock()
	now := time.Now()
	key := v.keys[kid]
	if key != nil && now.Sub(v.fetched) < v.cacheTTL {
		return key, nil
	}
	if now.Sub(v.lastAttempt) < v.refreshInterval {
		return nil, errors.New("JWKS refresh rate limited")
	}
	v.lastAttempt = now
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.jwksURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := v.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch JWKS: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("JWKS returned status %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
	if err != nil || len(data) > 1<<20 {
		return nil, errors.New("cannot read JWKS or response exceeds 1 MiB")
	}
	var document struct {
		Keys []struct {
			KID string `json:"kid"`
			KTY string `json:"kty"`
			Use string `json:"use"`
			Alg string `json:"alg"`
			N   string `json:"n"`
			E   string `json:"e"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(data, &document); err != nil {
		return nil, errors.New("invalid JWKS document")
	}
	keys := make(map[string]*rsa.PublicKey)
	for _, jwk := range document.Keys {
		if jwk.KID == "" || jwk.KTY != "RSA" || (jwk.Use != "" && jwk.Use != "sig") || (jwk.Alg != "" && jwk.Alg != "RS256") {
			continue
		}
		n, errN := base64.RawURLEncoding.DecodeString(jwk.N)
		e, errE := base64.RawURLEncoding.DecodeString(jwk.E)
		if errN != nil || errE != nil || len(e) == 0 || len(e) > 4 {
			continue
		}
		exponent := new(big.Int).SetBytes(e).Int64()
		modulus := new(big.Int).SetBytes(n)
		if modulus.BitLen() < 2048 || modulus.BitLen() > 8192 || exponent < 3 || exponent > 1<<31-1 || exponent%2 == 0 {
			continue
		}
		if _, duplicate := keys[jwk.KID]; duplicate {
			return nil, errors.New("duplicate JWKS key ID")
		}
		keys[jwk.KID] = &rsa.PublicKey{N: modulus, E: int(exponent)}
	}
	if len(keys) == 0 {
		return nil, errors.New("JWKS has no usable signing keys")
	}
	v.keys, v.fetched = keys, now
	key = keys[kid]
	if key == nil {
		return nil, errors.New("unknown JWT key ID")
	}
	return key, nil
}

// Validate requires an RS256 access token with the expected issuer, audience,
// expiration and non-empty subject. It intentionally does not accept ID tokens.
func (v *Validator) Validate(ctx context.Context, raw string) (string, error) {
	if len(raw) == 0 || len(raw) > 16<<10 {
		return "", errors.New("invalid JWT size")
	}
	claims := &jwt.RegisteredClaims{}
	token, err := jwt.ParseWithClaims(raw, claims, func(token *jwt.Token) (any, error) {
		kid, ok := token.Header["kid"].(string)
		if !ok || kid == "" {
			return nil, errors.New("JWT key ID is required")
		}
		return v.key(ctx, kid)
	}, jwt.WithValidMethods([]string{"RS256"}), jwt.WithIssuer(v.config.Issuer),
		jwt.WithAudience(v.config.Audience), jwt.WithExpirationRequired(), jwt.WithIssuedAt())
	if err != nil || !token.Valid {
		return "", errors.New("invalid access token")
	}
	if strings.TrimSpace(claims.Subject) == "" {
		return "", errors.New("JWT subject is required")
	}
	return claims.Subject, nil
}

type contextKey struct{}
type identity struct{ subject, token string }

func Subject(ctx context.Context) string {
	value, _ := ctx.Value(contextKey{}).(identity)
	return value.subject
}

func Token(ctx context.Context) string {
	value, _ := ctx.Value(contextKey{}).(identity)
	return value.token
}

// Middleware is global so that unknown methods/routes under /api also cannot
// bypass authentication. The health endpoint and exact public OAuth paths remain open.
func (v *Validator) Middleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		path := c.Request.URL.Path
		if (path != "/api" && !strings.HasPrefix(path, "/api/")) || path == "/api/v1/authorize" || path == "/api/v1/callback" {
			c.Next()
			return
		}
		headers := c.Request.Header.Values("Authorization")
		if len(headers) != 1 {
			Unauthorized(c)
			return
		}
		parts := strings.Fields(headers[0])
		if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
			Unauthorized(c)
			return
		}
		subject, err := v.Validate(c.Request.Context(), parts[1])
		if err != nil {
			Unauthorized(c)
			return
		}
		ctx := context.WithValue(c.Request.Context(), contextKey{}, identity{subject, parts[1]})
		c.Request = c.Request.WithContext(ctx)
		c.Next()
	}
}

func Unauthorized(c *gin.Context) {
	c.Header("WWW-Authenticate", "Bearer")
	c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"message": "Unauthorized"})
}

// RequireSubject is also a defensive check for handlers called without middleware.
func RequireSubject(c *gin.Context) (string, bool) {
	subject := Subject(c.Request.Context())
	if subject == "" {
		Unauthorized(c)
		return "", false
	}
	return subject, true
}
