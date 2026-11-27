package main

import (
	"context"
	"fmt"
	"gateway/api"
	"gateway/config"
	"gateway/logger"
	"gateway/oauth"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"rsoi/common/auth"
)

const configPath string = "./config.yml"

func main() {
	logger.Init() // pass settings and/or name/path

	config, err := config.InitConfig(configPath)
	if err != nil {
		log.Fatalf("init config: %v", err)
	}

	validator, err := auth.NewValidator(config.OIDC, nil)
	if err != nil {
		log.Fatalf("init authorization: %v", err)
	}

	// Контроллер
	controller := api.NewV1(
		api.NewLoyaltyClient(config.URLs.Loyalty),
		api.NewReservationClient(config.URLs.Reservation),
		api.NewPaymentClient(config.URLs.Payment),
	)
	port := config.HTTP.Port

	passwordHandler, err := oauth.NewPasswordHandler(config.OIDC, nil)
	if err != nil {
		log.Fatalf("init password grant: %v", err)
	}
	r := newRouter(controller, validator, passwordHandler)

	log.Printf("Running at %s:%d", config.HTTP.Host, config.HTTP.Port)

	srv := &http.Server{
		Addr:    fmt.Sprintf("%s:%d", config.HTTP.Host, config.HTTP.Port),
		Handler: r,
	}

	go func() {
		log.Printf("Server running on port %d", port)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("listen: %s", err)
		}
	}()

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, os.Interrupt, syscall.SIGTERM)
	<-quit
	log.Println("Shutting down server...")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		log.Fatal("Server forced to shutdown:", err)
	}
	log.Println("Server exited")
}
