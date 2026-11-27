package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gateway/models"
	"github.com/gin-gonic/gin"
	"rsoi/common/testutil"
)

func verifiedContext(t *testing.T, issuer *testutil.Issuer, subject string) (context.Context, string) {
	t.Helper()
	raw := issuer.Token(t, subject)
	var ctx context.Context
	router := gin.New()
	router.Use(issuer.Validator.Middleware())
	router.GET("/api/context", func(c *gin.Context) { ctx = c.Request.Context(); c.Status(http.StatusOK) })
	r := httptest.NewRequest(http.MethodGet, "/api/context", nil)
	r.Header.Set("Authorization", "Bearer "+raw)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, r)
	if w.Code != http.StatusOK || ctx == nil {
		t.Fatal("test authentication failed")
	}
	return ctx, raw
}

func TestEveryServiceOperationForwardsBearer(t *testing.T) {
	gin.SetMode(gin.TestMode)
	issuer := testutil.NewIssuer(t)
	ctx, raw := verifiedContext(t, issuer, "auth0|alice")
	var requests atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Header.Get("Authorization") != "Bearer "+raw {
			t.Error("original Bearer token was not forwarded")
		}
		if r.Header.Get("X-User-Name") != "" {
			t.Error("legacy identity header forwarded")
		}
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/api/v1/reservations" && r.Method == http.MethodGet {
			_, _ = w.Write([]byte(`[]`))
		} else {
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	defer upstream.Close()
	l, r, p := NewLoyaltyClient(upstream.URL), NewReservationClient(upstream.URL), NewPaymentClient(upstream.URL)
	operations := []struct {
		name string
		run  func() error
	}{
		{"get loyalty", func() error { _, err := l.GetLoyalty(ctx, "auth0|alice"); return err }},
		{"create loyalty", func() error { _, err := l.CreateLoyalty(ctx, "auth0|alice"); return err }},
		{"increment", func() error { return l.IncrementReservations(ctx, "auth0|alice") }},
		{"decrement", func() error { return l.DecrementReservations(ctx, "auth0|alice") }},
		{"hotels", func() error { _, err := r.ListHotels(ctx, 0, 10); return err }},
		{"reservations", func() error { _, err := r.ListReservations(ctx, "auth0|alice"); return err }},
		{"get reservation", func() error { _, err := r.GetReservation(ctx, "auth0|alice", "uid"); return err }},
		{"create reservation", func() error {
			_, err := r.CreateReservation(ctx, "auth0|alice", models.CreateReservationRequest{})
			return err
		}},
		{"cancel reservation", func() error { return r.CancelReservation(ctx, "auth0|alice", "uid") }},
		{"uncancel reservation", func() error { return r.UncancelReservation(ctx, "auth0|alice", "uid") }},
		{"pay", func() error { _, err := p.Pay(ctx, 100); return err }},
		{"reverse", func() error { return p.Reverse(ctx, "uid") }},
	}
	for _, op := range operations {
		t.Run(op.name, func(t *testing.T) {
			if err := op.run(); err != nil {
				t.Fatal(err)
			}
		})
	}
	if requests.Load() != int32(len(operations)) {
		t.Errorf("unexpected request count %d", requests.Load())
	}
}

func TestUpstreamUnauthorizedIsNotRetriedOrDegraded(t *testing.T) {
	gin.SetMode(gin.TestMode)
	issuer := testutil.NewIssuer(t)
	_, raw := verifiedContext(t, issuer, "alice")
	var calls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer upstream.Close()
	client := NewReservationClient(upstream.URL)
	controller := NewV1(nil, client, nil)
	router := gin.New()
	router.Use(issuer.Validator.Middleware())
	router.GET("/api/v1/hotels", controller.HandleGetHotels)
	// Repeated 401s must not open the availability breaker and turn into a 200 fallback.
	for range 7 {
		r := httptest.NewRequest(http.MethodGet, "/api/v1/hotels", nil)
		r.Header.Set("Authorization", "Bearer "+raw)
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("upstream 401 became %d", w.Code)
		}
	}
	if calls.Load() != 7 {
		t.Fatalf("401 was retried or circuit opened: %d calls", calls.Load())
	}
}

func TestConcurrentRequestsDoNotShareTokens(t *testing.T) {
	gin.SetMode(gin.TestMode)
	issuer := testutil.NewIssuer(t)
	alice, aliceToken := verifiedContext(t, issuer, "alice")
	bob, bobToken := verifiedContext(t, issuer, "bob")
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		want := "Bearer " + aliceToken
		if strings.HasSuffix(r.URL.Path, "bob") {
			want = "Bearer " + bobToken
		}
		if r.Header.Get("Authorization") != want {
			t.Error("credential leaked between concurrent requests")
		}
		_, _ = w.Write([]byte(`{}`))
	}))
	defer upstream.Close()
	client := NewLoyaltyClient(upstream.URL)
	var wg sync.WaitGroup
	for range 15 {
		for _, user := range []struct {
			ctx  context.Context
			name string
		}{{alice, "alice"}, {bob, "bob"}} {
			wg.Add(1)
			go func(ctx context.Context, name string) {
				defer wg.Done()
				if _, err := client.GetLoyalty(ctx, name); err != nil {
					t.Error(err)
				}
			}(user.ctx, user.name)
		}
	}
	wg.Wait()
}

func TestRetryCancellationAndMissingContext(t *testing.T) {
	gin.SetMode(gin.TestMode)
	issuer := testutil.NewIssuer(t)
	ctx, raw := verifiedContext(t, issuer, "alice")
	var calls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+raw {
			t.Error("retry lost token")
		}
		if calls.Add(1) == 1 {
			w.WriteHeader(503)
			return
		}
		_, _ = w.Write([]byte(`{}`))
	}))
	defer upstream.Close()
	cfg := DefaultRetryConfig()
	cfg.InitialInterval = time.Millisecond
	cfg.MaxInterval = time.Millisecond
	client := NewPaymentClient(upstream.URL, WithRetryConfig(cfg))
	if _, err := client.Pay(ctx, 10); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 2 {
		t.Error("transient failure was not retried")
	}
	if _, err := client.Pay(context.Background(), 10); !errors.Is(err, ErrUnauthorized) {
		t.Error("missing auth context accepted")
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := client.Pay(cancelled, 10); err == nil {
		t.Error("request cancellation ignored")
	}
	if calls.Load() != 2 {
		t.Error("unauthenticated/cancelled request reached backend")
	}
}

func TestRedirectDoesNotForwardCredential(t *testing.T) {
	gin.SetMode(gin.TestMode)
	issuer := testutil.NewIssuer(t)
	ctx, _ := verifiedContext(t, issuer, "alice")
	var redirected atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { redirected.Store(true) }))
	defer target.Close()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, target.URL, 302) }))
	defer upstream.Close()
	if _, err := NewPaymentClient(upstream.URL).Pay(ctx, 10); err == nil {
		t.Error("unexpected redirect accepted")
	}
	if redirected.Load() {
		t.Error("Bearer credential followed redirect")
	}
}

func TestRollbackKeepsOriginalToken(t *testing.T) {
	gin.SetMode(gin.TestMode)
	issuer := testutil.NewIssuer(t)
	_, raw := verifiedContext(t, issuer, "alice")
	var reversed atomic.Bool
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+raw {
			t.Error("compound operation lost original token")
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasPrefix(r.URL.Path, "/api/v1/loyalty/"):
			_, _ = w.Write([]byte(`{"status":"BRONZE","discount":5}`))
		case r.URL.Path == "/api/v1/hotels":
			_, _ = w.Write([]byte(`{"items":[{"hotelUid":"hotel","price":100}]}`))
		case r.URL.Path == "/api/v1/payment" && r.Method == http.MethodPost:
			_, _ = w.Write([]byte(`{"paymentUid":"payment-uid","status":"PAID"}`))
		case r.URL.Path == "/api/v1/reservations":
			w.WriteHeader(http.StatusServiceUnavailable)
		case r.URL.Path == "/api/v1/payment/payment-uid" && r.Method == http.MethodDelete:
			reversed.Store(true)
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected upstream operation: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer upstream.Close()
	cfg := DefaultRetryConfig()
	cfg.MaxRetries = 0
	controller := NewV1(NewLoyaltyClient(upstream.URL),
		NewReservationClient(upstream.URL, WithRetryConfig(cfg)), NewPaymentClient(upstream.URL))
	router := gin.New()
	router.Use(issuer.Validator.Middleware())
	router.POST("/api/v1/reservations", controller.HandleCreateReservation)
	r := httptest.NewRequest(http.MethodPost, "/api/v1/reservations",
		strings.NewReader(`{"hotelUid":"hotel","startDate":"2026-12-01","endDate":"2026-12-02"}`))
	r.Header.Set("Authorization", "Bearer "+raw)
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, r)
	if w.Code != http.StatusServiceUnavailable || !reversed.Load() {
		t.Fatalf("rollback was not executed with authentication: status=%d reversed=%v", w.Code, reversed.Load())
	}
}

// Compile-time assertions keep HTTP clients and handler interfaces in sync.
var _ LoyaltyService = (*LoyaltyClient)(nil)
var _ ReservationService = (*ReservationClient)(nil)
var _ PaymentService = (*PaymentClient)(nil)
