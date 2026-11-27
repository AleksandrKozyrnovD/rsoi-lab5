package main

import (
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"net/http/httptest"
	"payment-service/api"
	"payment-service/models"
	"payment-service/service"
	"rsoi/common/testutil"
	"strings"
	"testing"
)

type identityPaymentStub struct {
	service.PaymentService
	owner          string
	createdSubject string
	cancelled      bool
}

func (s *identityPaymentStub) Create(r models.PaymentRequest) (models.Payment, error) {
	s.createdSubject = r.Subject
	return models.Payment{PaymentUID: uuid.New(), Subject: r.Subject, Price: r.Price}, nil
}
func (s *identityPaymentStub) GetByUID(string) (models.Payment, error) {
	return models.Payment{Subject: s.owner}, nil
}
func (s *identityPaymentStub) Cancel(string) (models.Payment, error) {
	s.cancelled = true
	return models.Payment{}, nil
}
func TestPaymentIdentityAndOwnership(t *testing.T) {
	gin.SetMode(gin.TestMode)
	issuer := testutil.NewIssuer(t)
	raw := issuer.Token(t, "auth0|alice")
	stub := &identityPaymentStub{owner: "bob"}
	router := newRouter(api.NewV1(stub), issuer.Validator)
	request := func(method, path, body string) int {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer "+raw)
		r.Header.Set("X-User-Name", "bob")
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		return w.Code
	}
	if got := request("POST", "/api/v1/payment", `{"price":100,"Subject":"bob","username":"bob"}`); got != 201 {
		t.Fatalf("create: %d", got)
	}
	if stub.createdSubject != "auth0|alice" {
		t.Fatal("payment owner not taken from JWT")
	}
	for _, owner := range []string{"bob", ""} {
		stub.owner = owner
		for _, method := range []string{"GET", "DELETE"} {
			if got := request(method, "/api/v1/payment/uid", ""); got != 404 {
				t.Fatalf("other/legacy owner's payment exposed: %d", got)
			}
		}
	}
	if stub.cancelled {
		t.Fatal("another user's payment was cancelled")
	}
	stub.owner = "auth0|alice"
	if got := request("GET", "/api/v1/payment/uid", ""); got != 200 {
		t.Fatalf("own payment read: %d", got)
	}
	if got := request("DELETE", "/api/v1/payment/uid", ""); got != 204 || !stub.cancelled {
		t.Fatalf("own payment cancellation: %d", got)
	}
}
