package middleware

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestOAuthCredentialsAreNotLogged(t *testing.T) {
	gin.SetMode(gin.TestMode)
	var output bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&output, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	router := gin.New()
	router.Use(SlogMiddleware())
	router.POST("/oauth/token", func(c *gin.Context) { c.Status(http.StatusBadRequest) })
	r := httptest.NewRequest(http.MethodPost, "/oauth/token?password=private-query-secret",
		strings.NewReader("password=private-body-secret&clientSecret=private-client-secret"))
	r.Header.Set("Authorization", "Bearer private-access-token")
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, r)
	for _, secret := range []string{"private-query-secret", "private-body-secret", "private-client-secret", "private-access-token"} {
		if strings.Contains(output.String(), secret) {
			t.Fatal("OAuth credential logged")
		}
	}
	if !strings.Contains(output.String(), "/oauth/token") {
		t.Error("request metadata not logged")
	}
}
