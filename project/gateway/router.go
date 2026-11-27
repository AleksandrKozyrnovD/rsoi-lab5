package main

import (
	"gateway/api"
	"gateway/middleware"
	"gateway/oauth"
	"github.com/gin-gonic/gin"
	"net/http"
	"rsoi/common/auth"
)

func newRouter(controller *api.V1, validator *auth.Validator, passwordHandler *oauth.PasswordHandler) *gin.Engine {
	r := gin.New()
	// Gin's automatic redirects run before middleware; keep /api/** fail-closed.
	r.RedirectTrailingSlash = false
	r.Use(middleware.SlogMiddleware(), gin.Recovery(), validator.Middleware())
	// Public OAuth entry point; Auth0 remains the issuer of the returned tokens.
	r.POST("/oauth/token", passwordHandler.Handle)
	v1 := r.Group("/api/v1")
	v1.GET("/hotels", controller.HandleGetHotels)
	v1.GET("/me", controller.HandleGetMe)
	v1.GET("/reservations", controller.HandleGetReservations)
	v1.POST("/reservations", controller.HandleCreateReservation)
	v1.GET("/reservations/:reservationUid", controller.HandleGetReservationByUid)
	v1.DELETE("/reservations/:reservationUid", controller.HandleCancelReservation)
	v1.GET("/loyalty", controller.HandleGetLoyalty)
	r.GET("/manage/health", func(c *gin.Context) { c.Status(http.StatusOK) })
	return r
}
