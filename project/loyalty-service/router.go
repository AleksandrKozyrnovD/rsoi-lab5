package main

import (
	"github.com/gin-gonic/gin"
	"loyalty-service/api"
	"loyalty-service/middleware"
	"net/http"
	"rsoi/common/auth"
)

func newRouter(controller *api.V1, validator *auth.Validator) *gin.Engine {
	r := gin.New()
	r.RedirectTrailingSlash = false
	r.Use(middleware.SlogMiddleware(), gin.Recovery(), validator.Middleware())
	v1 := r.Group("/api/v1")
	v1.POST("/loyalty", controller.HandleLoyaltyCreate)
	v1.GET("/loyalty/:username", controller.HandleLoyaltyGetByUsername)
	v1.POST("/loyalty/:username/reservations", controller.HandleLoyaltyIncrementReservations)
	v1.DELETE("/loyalty/:username/reservations", controller.HandleLoyaltyDecrementReservations)
	r.GET("/manage/health", func(c *gin.Context) { c.Status(http.StatusOK) })
	return r
}
