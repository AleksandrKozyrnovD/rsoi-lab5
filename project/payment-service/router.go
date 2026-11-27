package main

import (
	"github.com/gin-gonic/gin"
	"net/http"
	"payment-service/api"
	"payment-service/middleware"
	"rsoi/common/auth"
)

func newRouter(controller *api.V1, validator *auth.Validator) *gin.Engine {
	r := gin.New()
	r.RedirectTrailingSlash = false
	r.Use(middleware.SlogMiddleware(), gin.Recovery(), validator.Middleware())
	v1 := r.Group("/api/v1")
	v1.POST("/payment", controller.HandlePaymentCreate)
	v1.GET("/payment/:paymentUid", controller.HandlePaymentGetByUID)
	v1.DELETE("/payment/:paymentUid", controller.HandlePaymentCancel)
	r.GET("/manage/health", func(c *gin.Context) { c.Status(http.StatusOK) })
	return r
}
