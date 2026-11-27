package main

import (
	"gateway/api"
	"github.com/gin-gonic/gin"
	"rsoi/common/testutil"
	"testing"
)

func TestAllAPIRoutesRequireJWT(t *testing.T) {
	gin.SetMode(gin.TestMode)
	issuer := testutil.NewIssuer(t)
	testutil.AssertProtectedRoutes(t, newRouter(api.NewV1(nil, nil, nil), issuer.Validator))
}
