package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"gateway/models"
	"github.com/cenkalti/backoff/v4"
	"rsoi/common/auth"
)

var (
	ErrNotFound           = errors.New("not found")
	ErrAlreadyCanceled    = errors.New("already canceled")
	ErrServiceUnavailable = errors.New("service unavailable")
	ErrUnauthorized       = errors.New("unauthorized")
)

type ClientOption func(*serviceClient)

func WithRetryConfig(cfg RetryConfig) ClientOption {
	return func(s *serviceClient) { s.retryCfg = cfg }
}

func WithCircuitBreakerConfig(cfg CircuitBreakerConfig) ClientOption {
	return func(s *serviceClient) { s.cbCfg = cfg; s.cb = newCircuitBreaker[any](s.baseURL, cfg) }
}

type serviceClient struct {
	baseURL  string
	http     *http.Client
	retryCfg RetryConfig
	cbCfg    CircuitBreakerConfig
	cb       *CircuitBreaker[any]
}

func newServiceClient(baseURL string, opts ...ClientOption) *serviceClient {
	s := &serviceClient{baseURL: baseURL, http: &http.Client{
		Timeout: 10 * time.Second,
		// Never forward a user's credential to a redirect target.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, retryCfg: DefaultRetryConfig(), cbCfg: DefaultCircuitBreakerConfig(),
		cb: newCircuitBreaker[any](baseURL, DefaultCircuitBreakerConfig())}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

// Every attempt (including compensation and retries) uses this request's original
// verified token. No per-user data is written to the shared client.
func (s *serviceClient) forwardRequestRaw(ctx context.Context, method, path string, body, out any) (int, error) {
	token := auth.Token(ctx)
	if token == "" {
		return http.StatusUnauthorized, ErrUnauthorized
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	var status int
	err := retryExecute(ctx, s.retryCfg, func() error {
		var reader io.Reader
		if body != nil {
			data, err := json.Marshal(body)
			if err != nil {
				return backoff.Permanent(err)
			}
			reader = bytes.NewReader(data)
		}
		req, err := http.NewRequestWithContext(ctx, method, s.baseURL+path, reader)
		if err != nil {
			return backoff.Permanent(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := s.http.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode >= 500 {
			return fmt.Errorf("server error %d", resp.StatusCode)
		}
		status = resp.StatusCode
		if status == http.StatusUnauthorized {
			return backoff.Permanent(ErrUnauthorized)
		}
		if status >= 300 && status < 400 {
			return backoff.Permanent(errors.New("unexpected upstream redirect"))
		}
		if out != nil && status < 400 {
			data, err := io.ReadAll(resp.Body)
			if err != nil {
				return err
			}
			if len(data) > 0 {
				if err := json.Unmarshal(data, out); err != nil {
					return backoff.Permanent(err)
				}
			}
		}
		return nil
	})
	if errors.Is(err, ErrUnauthorized) {
		return http.StatusUnauthorized, ErrUnauthorized
	}
	if err != nil {
		return 0, ErrServiceUnavailable
	}
	return status, nil
}

func (s *serviceClient) forwardRequest(ctx context.Context, method, path string, body, out any, useCB bool) (int, error) {
	if !useCB {
		return s.forwardRequestRaw(ctx, method, path, body, out)
	}
	var status int
	var innerErr error
	_, cbErr := s.cb.Execute(func() (any, error) {
		status, innerErr = s.forwardRequestRaw(ctx, method, path, body, out)
		// An authentication failure must not trip the availability circuit breaker.
		if errors.Is(innerErr, ErrUnauthorized) {
			return nil, nil
		}
		return nil, innerErr
	})
	if errors.Is(innerErr, ErrUnauthorized) {
		return http.StatusUnauthorized, ErrUnauthorized
	}
	if cbErr != nil {
		return 0, ErrServiceUnavailable
	}
	return status, innerErr
}

func responseError(service string, status int, err error) error {
	if err != nil {
		return err
	}
	if status == http.StatusUnauthorized {
		return ErrUnauthorized
	}
	if status >= 400 {
		return fmt.Errorf("%s service returned status %d", service, status)
	}
	return nil
}

type LoyaltyClient struct{ svc *serviceClient }

func NewLoyaltyClient(baseURL string, opts ...ClientOption) *LoyaltyClient {
	return &LoyaltyClient{svc: newServiceClient(baseURL, opts...)}
}

func (l *LoyaltyClient) GetLoyalty(ctx context.Context, username string) (*models.LoyaltyInfoResponse, error) {
	var out models.LoyaltyInfoResponse
	status, err := l.svc.forwardRequest(ctx, http.MethodGet, "/api/v1/loyalty/"+url.PathEscape(username), nil, &out, true)
	if err == nil && status == http.StatusNotFound {
		return nil, ErrNotFound
	}
	return &out, responseError("loyalty", status, err)
}
func (l *LoyaltyClient) CreateLoyalty(ctx context.Context, username string) (*models.LoyaltyInfoResponse, error) {
	var out models.LoyaltyInfoResponse
	req := models.LoyaltyRequest{Username: username, Status: models.StatusBronze, Discount: 5}
	status, err := l.svc.forwardRequest(ctx, http.MethodPost, "/api/v1/loyalty", req, &out, false)
	return &out, responseError("loyalty", status, err)
}
func (l *LoyaltyClient) IncrementReservations(ctx context.Context, username string) error {
	status, err := l.svc.forwardRequest(ctx, http.MethodPost, "/api/v1/loyalty/"+url.PathEscape(username)+"/reservations", nil, nil, false)
	return responseError("loyalty", status, err)
}
func (l *LoyaltyClient) DecrementReservations(ctx context.Context, username string) error {
	status, err := l.svc.forwardRequest(ctx, http.MethodDelete, "/api/v1/loyalty/"+url.PathEscape(username)+"/reservations", nil, nil, false)
	return responseError("loyalty", status, err)
}

type ReservationClient struct{ svc *serviceClient }

func NewReservationClient(baseURL string, opts ...ClientOption) *ReservationClient {
	return &ReservationClient{svc: newServiceClient(baseURL, opts...)}
}
func (r *ReservationClient) ListHotels(ctx context.Context, page, size int) (*models.PaginationResponse, error) {
	var out models.PaginationResponse
	status, err := r.svc.forwardRequest(ctx, http.MethodGet, fmt.Sprintf("/api/v1/hotels?page=%d&size=%d", page, size), nil, &out, true)
	return &out, responseError("reservation", status, err)
}
func (r *ReservationClient) ListReservations(ctx context.Context, username string) ([]models.ReservationResponse, error) {
	out := []models.ReservationResponse{}
	status, err := r.svc.forwardRequest(ctx, http.MethodGet, "/api/v1/reservations", nil, &out, true)
	if out == nil {
		out = []models.ReservationResponse{}
	}
	return out, responseError("reservation", status, err)
}
func (r *ReservationClient) GetReservation(ctx context.Context, username, uid string) (*models.ReservationResponse, error) {
	var out models.ReservationResponse
	status, err := r.svc.forwardRequest(ctx, http.MethodGet, "/api/v1/reservations/"+url.PathEscape(uid), nil, &out, true)
	if err == nil && status == http.StatusNotFound {
		return nil, ErrNotFound
	}
	return &out, responseError("reservation", status, err)
}
func (r *ReservationClient) CreateReservation(ctx context.Context, username string, req models.CreateReservationRequest) (*models.CreateReservationResponse, error) {
	var out models.CreateReservationResponse
	status, err := r.svc.forwardRequest(ctx, http.MethodPost, "/api/v1/reservations", req, &out, false)
	return &out, responseError("reservation", status, err)
}
func (r *ReservationClient) CancelReservation(ctx context.Context, username, uid string) error {
	status, err := r.svc.forwardRequest(ctx, http.MethodDelete, "/api/v1/reservations/"+url.PathEscape(uid), nil, nil, false)
	if err == nil {
		if status == http.StatusNotFound {
			return ErrNotFound
		}
		if status == http.StatusBadRequest {
			return ErrAlreadyCanceled
		}
	}
	return responseError("reservation", status, err)
}
func (r *ReservationClient) UncancelReservation(ctx context.Context, username, uid string) error {
	status, err := r.svc.forwardRequest(ctx, http.MethodPatch, "/api/v1/reservations/"+url.PathEscape(uid)+"/uncancel", nil, nil, false)
	return responseError("reservation", status, err)
}

type PaymentClient struct{ svc *serviceClient }

func NewPaymentClient(baseURL string, opts ...ClientOption) *PaymentClient {
	return &PaymentClient{svc: newServiceClient(baseURL, opts...)}
}
func (p *PaymentClient) Pay(ctx context.Context, price int) (*models.PaymentResponse, error) {
	var out models.PaymentResponse
	status, err := p.svc.forwardRequest(ctx, http.MethodPost, "/api/v1/payment", models.PaymentRequest{Price: price}, &out, false)
	return &out, responseError("payment", status, err)
}
func (p *PaymentClient) Reverse(ctx context.Context, uid string) error {
	// Payment service exposes DELETE for cancellation (not POST .../reverse).
	status, err := p.svc.forwardRequest(ctx, http.MethodDelete, "/api/v1/payment/"+url.PathEscape(uid), nil, nil, false)
	return responseError("payment", status, err)
}
