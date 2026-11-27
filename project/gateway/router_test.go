package main

import (
	"gateway/api"
	"gateway/oauth"
	"github.com/gin-gonic/gin"
	"rsoi/common/auth"
	"rsoi/common/testutil"
	"testing"
)

func TestAllAPIRoutesRequireJWT(t *testing.T) {
	gin.SetMode(gin.TestMode)
	issuer := testutil.NewIssuer(t)
	passwordHandler, err := oauth.NewPasswordHandler(auth.Config{Issuer: issuer.Server.URL + "/", Audience: issuer.Audience}, issuer.Server.Client())
	if err != nil {
		t.Fatal(err)
	}
	router := newRouter(api.NewV1(nil, nil, nil), issuer.Validator, passwordHandler)
	testutil.AssertProtectedRoutes(t, router)
	found := false
	for _, route := range router.Routes() {
		if route.Method == "POST" && route.Path == "/oauth/token" {
			found = true
		}
	}
	if !found {
		t.Fatal("public password-grant route is not registered")
	}
}
