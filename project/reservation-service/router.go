package main

import (
	"github.com/gin-gonic/gin"
	"net/http"
	"reservation-service/api"
	"reservation-service/middleware"
	"rsoi/common/auth"
)

func newRouter(controller *api.V1, validator *auth.Validator) *gin.Engine {
	r := gin.New()
	r.RedirectTrailingSlash = false
	r.Use(middleware.SlogMiddleware(), gin.Recovery(), validator.Middleware())
	v1 := r.Group("/api/v1")
	v1.GET("/hotels", controller.HandleHotelsList)
	v1.GET("/reservations", controller.HandleReservationList)
	v1.POST("/reservations", controller.HandleReservationCreate)
	v1.GET("/reservations/:reservationUid", controller.HandleReservationGet)
	v1.DELETE("/reservations/:reservationUid", controller.HandleReservationCancel)
	r.GET("/manage/health", func(c *gin.Context) { c.Status(http.StatusOK) })
	return r
}
