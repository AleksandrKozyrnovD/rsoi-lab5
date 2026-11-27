package main

import (
	"github.com/gin-gonic/gin"
	"net/http/httptest"
	"reservation-service/api"
	"reservation-service/models"
	"reservation-service/service"
	"rsoi/common/testutil"
	"testing"
)

type identityReservationStub struct {
	service.ReservationService
	seen string
}

func (s *identityReservationStub) ListReservations(subject string) ([]models.ReservationResponse, error) {
	s.seen = subject
	return []models.ReservationResponse{}, nil
}
func TestReservationIdentityComesFromJWT(t *testing.T) {
	gin.SetMode(gin.TestMode)
	issuer := testutil.NewIssuer(t)
	stub := &identityReservationStub{}
	router := newRouter(api.NewV1(stub), issuer.Validator)
	r := httptest.NewRequest("GET", "/api/v1/reservations", nil)
	r.Header.Set("Authorization", "Bearer "+issuer.Token(t, "auth0|alice"))
	r.Header.Set("X-User-Name", "bob")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, r)
	if w.Code != 200 || stub.seen != "auth0|alice" {
		t.Fatalf("unexpected identity/status: %q/%d", stub.seen, w.Code)
	}
}
