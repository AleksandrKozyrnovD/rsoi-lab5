package main

import (
	"github.com/gin-gonic/gin"
	"reservation-service/api"
	"rsoi/common/testutil"
	"testing"
)

func TestAllAPIRoutesRequireJWT(t *testing.T) {
	gin.SetMode(gin.TestMode)
	issuer := testutil.NewIssuer(t)
	testutil.AssertProtectedRoutes(t, newRouter(api.NewV1(nil), issuer.Validator))
}
