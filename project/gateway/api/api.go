package api

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"sync"
	"time"

	"gateway/models"
	"github.com/gin-gonic/gin"
	"rsoi/common/auth"
)

// Context carries the verified identity, original access token and cancellation.
// Tokens are never stored in shared service clients or pending compensation state.
type LoyaltyService interface {
	GetLoyalty(context.Context, string) (*models.LoyaltyInfoResponse, error)
	CreateLoyalty(context.Context, string) (*models.LoyaltyInfoResponse, error)
	IncrementReservations(context.Context, string) error
	DecrementReservations(context.Context, string) error
}

type ReservationService interface {
	ListHotels(context.Context, int, int) (*models.PaginationResponse, error)
	ListReservations(context.Context, string) ([]models.ReservationResponse, error)
	GetReservation(context.Context, string, string) (*models.ReservationResponse, error)
	CreateReservation(context.Context, string, models.CreateReservationRequest) (*models.CreateReservationResponse, error)
	CancelReservation(context.Context, string, string) error
	UncancelReservation(context.Context, string, string) error
}

type PaymentService interface {
	Pay(context.Context, int) (*models.PaymentResponse, error)
	Reverse(context.Context, string) error
}

type V1 struct {
	loyalty           LoyaltyService
	reservations      ReservationService
	payments          PaymentService
	mu                sync.Mutex
	pendingDecrements map[string]int
}

func NewV1(loyalty LoyaltyService, reservations ReservationService, payments PaymentService) *V1 {
	return &V1{loyalty: loyalty, reservations: reservations, payments: payments,
		pendingDecrements: make(map[string]int)}
}

func getUserName(c *gin.Context) (string, bool) { return auth.RequireSubject(c) }

func writeError(c *gin.Context, err error) {
	if errors.Is(err, ErrUnauthorized) {
		auth.Unauthorized(c)
		return
	}
	c.JSON(http.StatusInternalServerError, models.ErrorResponse{Message: err.Error()})
}

func (a *V1) getLoyalty(ctx context.Context, username string) (*models.LoyaltyInfoResponse, error) {
	if err := a.flushPendingDecrements(ctx, username); err != nil {
		return nil, err
	}
	loyalty, err := a.loyalty.GetLoyalty(ctx, username)
	if errors.Is(err, ErrNotFound) {
		return a.loyalty.CreateLoyalty(ctx, username)
	}
	return loyalty, err
}

func (a *V1) findHotel(ctx context.Context, hotelUid string) (*models.HotelResponse, error) {
	page, err := a.reservations.ListHotels(ctx, 0, 100)
	if err != nil {
		return nil, err
	}
	for i := range page.Items {
		if page.Items[i].HotelUid == hotelUid {
			return &page.Items[i], nil
		}
	}
	return nil, nil
}

func nightsBetween(start, end string) (int, error) {
	s, err := time.Parse("2006-01-02", start)
	if err != nil {
		return 0, err
	}
	e, err := time.Parse("2006-01-02", end)
	if err != nil {
		return 0, err
	}
	return int(e.Sub(s).Hours() / 24), nil
}

func writeValidationError(c *gin.Context, errs ...models.ErrorDescription) {
	c.JSON(http.StatusBadRequest, models.ValidationErrorResponse{Message: "Invalid data", Errors: errs})
}

func (a *V1) queueDecrement(username string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.pendingDecrements[username]++
}

// Retry with this subject's current verified token, never with a retained old token.
func (a *V1) flushPendingDecrements(ctx context.Context, username string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	for a.pendingDecrements[username] > 0 {
		if err := a.loyalty.DecrementReservations(ctx, username); err != nil {
			if errors.Is(err, ErrUnauthorized) {
				return err
			}
			return nil
		}
		a.pendingDecrements[username]--
	}
	delete(a.pendingDecrements, username)
	return nil
}

func (a *V1) HandleGetHotels(c *gin.Context) {
	page, err := strconv.Atoi(c.DefaultQuery("page", "1"))
	if err != nil || page < 1 {
		writeValidationError(c, models.ErrorDescription{Field: "page", Error: "must be a positive integer"})
		return
	}
	size, err := strconv.Atoi(c.DefaultQuery("size", "10"))
	if err != nil || size < 1 || size > 100 {
		writeValidationError(c, models.ErrorDescription{Field: "size", Error: "must be between 1 and 100"})
		return
	}
	resp, err := a.reservations.ListHotels(c.Request.Context(), page-1, size)
	if err != nil {
		if errors.Is(err, ErrServiceUnavailable) {
			c.JSON(http.StatusOK, models.PaginationResponse{Page: page, PageSize: size, Items: []models.HotelResponse{}})
			return
		}
		writeError(c, err)
		return
	}
	resp.Page = page
	c.JSON(http.StatusOK, resp)
}

func (a *V1) HandleGetMe(c *gin.Context) {
	username, ok := getUserName(c)
	if !ok {
		return
	}
	ctx := c.Request.Context()
	reservations, err := a.reservations.ListReservations(ctx, username)
	if err != nil {
		if errors.Is(err, ErrServiceUnavailable) {
			reservations = []models.ReservationResponse{}
		} else {
			writeError(c, err)
			return
		}
	}
	loyalty, err := a.getLoyalty(ctx, username)
	if err != nil {
		if errors.Is(err, ErrServiceUnavailable) {
			c.JSON(http.StatusOK, gin.H{"reservations": reservations, "loyalty": gin.H{}})
			return
		}
		writeError(c, err)
		return
	}
	c.JSON(http.StatusOK, models.MeResponse{Reservations: reservations, Loyalty: loyalty})
}

func (a *V1) HandleGetReservations(c *gin.Context) {
	username, ok := getUserName(c)
	if !ok {
		return
	}
	reservations, err := a.reservations.ListReservations(c.Request.Context(), username)
	if err != nil {
		if errors.Is(err, ErrServiceUnavailable) {
			reservations = []models.ReservationResponse{}
		} else {
			writeError(c, err)
			return
		}
	}
	c.JSON(http.StatusOK, reservations)
}

func (a *V1) HandleCreateReservation(c *gin.Context) {
	username, ok := getUserName(c)
	if !ok {
		return
	}
	ctx := c.Request.Context()
	var req struct {
		HotelUid  string `json:"hotelUid"`
		StartDate string `json:"startDate"`
		EndDate   string `json:"endDate"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		writeValidationError(c, models.ErrorDescription{Field: "body", Error: err.Error()})
		return
	}
	errs := []models.ErrorDescription{}
	if req.HotelUid == "" {
		errs = append(errs, models.ErrorDescription{Field: "hotelUid", Error: "hotelUid is required"})
	}
	if req.StartDate == "" {
		errs = append(errs, models.ErrorDescription{Field: "startDate", Error: "startDate is required"})
	}
	if req.EndDate == "" {
		errs = append(errs, models.ErrorDescription{Field: "endDate", Error: "endDate is required"})
	}
	if len(errs) > 0 {
		writeValidationError(c, errs...)
		return
	}

	loyalty, err := a.getLoyalty(ctx, username)
	if err != nil {
		if errors.Is(err, ErrServiceUnavailable) {
			c.JSON(http.StatusServiceUnavailable, models.ErrorResponse{Message: "Loyalty Service unavailable"})
		} else {
			writeError(c, err)
		}
		return
	}
	hotel, err := a.findHotel(ctx, req.HotelUid)
	if err != nil {
		if errors.Is(err, ErrServiceUnavailable) {
			c.JSON(http.StatusServiceUnavailable, models.ErrorResponse{Message: "hotel service temporarily unavailable"})
		} else {
			writeError(c, err)
		}
		return
	}
	if hotel == nil {
		writeValidationError(c, models.ErrorDescription{Field: "hotelUid", Error: "hotel not found"})
		return
	}
	nights, err := nightsBetween(req.StartDate, req.EndDate)
	if err != nil {
		writeValidationError(c, models.ErrorDescription{Field: "startDate", Error: "invalid date format, expected YYYY-MM-DD"})
		return
	}
	if nights <= 0 {
		writeValidationError(c, models.ErrorDescription{Field: "endDate", Error: "endDate must be after startDate"})
		return
	}
	price := hotel.Price * nights * (100 - loyalty.Discount) / 100
	payment, err := a.payments.Pay(ctx, price)
	if err != nil {
		if errors.Is(err, ErrServiceUnavailable) {
			c.JSON(http.StatusServiceUnavailable, models.ErrorResponse{Message: "payment service temporarily unavailable"})
		} else {
			writeError(c, err)
		}
		return
	}
	created, err := a.reservations.CreateReservation(ctx, username, models.CreateReservationRequest{
		HotelUid: req.HotelUid, StartDate: req.StartDate, EndDate: req.EndDate,
		Discount: loyalty.Discount, Price: price, Status: models.ReservationStatusPaid, PaymentStatus: payment.Status,
	})
	if err != nil {
		_ = a.payments.Reverse(ctx, payment.PaymentUID)
		if errors.Is(err, ErrServiceUnavailable) {
			c.JSON(http.StatusServiceUnavailable, models.ErrorResponse{Message: "reservation service temporarily unavailable"})
		} else {
			writeError(c, err)
		}
		return
	}
	if err := a.loyalty.IncrementReservations(ctx, username); err != nil {
		_ = a.reservations.CancelReservation(ctx, username, created.ReservationUid)
		_ = a.payments.Reverse(ctx, payment.PaymentUID)
		if errors.Is(err, ErrUnauthorized) {
			auth.Unauthorized(c)
		} else {
			c.JSON(http.StatusInternalServerError, models.ErrorResponse{Message: "failed to update loyalty, operation rolled back"})
		}
		return
	}
	c.JSON(http.StatusOK, created)
}

func (a *V1) HandleGetReservationByUid(c *gin.Context) {
	username, ok := getUserName(c)
	if !ok {
		return
	}
	uid := c.Param("reservationUid")
	if uid == "" {
		c.JSON(http.StatusBadRequest, models.ErrorResponse{Message: "reservationUid is required"})
		return
	}
	reservation, err := a.reservations.GetReservation(c.Request.Context(), username, uid)
	if err != nil {
		switch {
		case errors.Is(err, ErrNotFound):
			c.JSON(http.StatusNotFound, models.ErrorResponse{Message: "Reservation not found"})
		case errors.Is(err, ErrServiceUnavailable):
			c.JSON(http.StatusOK, models.ReservationResponse{ReservationUid: uid})
		default:
			writeError(c, err)
		}
		return
	}
	c.JSON(http.StatusOK, reservation)
}

func (a *V1) HandleCancelReservation(c *gin.Context) {
	username, ok := getUserName(c)
	if !ok {
		return
	}
	ctx := c.Request.Context()
	uid := c.Param("reservationUid")
	if uid == "" {
		c.JSON(http.StatusBadRequest, models.ErrorResponse{Message: "reservationUid is required"})
		return
	}
	if err := a.reservations.CancelReservation(ctx, username, uid); err != nil {
		switch {
		case errors.Is(err, ErrNotFound):
			c.JSON(http.StatusNotFound, models.ErrorResponse{Message: "Reservation not found"})
		case errors.Is(err, ErrAlreadyCanceled):
			c.JSON(http.StatusBadRequest, models.ErrorResponse{Message: "Reservation already canceled"})
		case errors.Is(err, ErrServiceUnavailable):
			c.JSON(http.StatusServiceUnavailable, models.ErrorResponse{Message: "reservation service temporarily unavailable"})
		default:
			writeError(c, err)
		}
		return
	}
	if err := a.loyalty.DecrementReservations(ctx, username); err != nil {
		if errors.Is(err, ErrUnauthorized) {
			auth.Unauthorized(c)
			return
		}
		a.queueDecrement(username)
	}
	c.Status(http.StatusNoContent)
}

func (a *V1) HandleGetLoyalty(c *gin.Context) {
	username, ok := getUserName(c)
	if !ok {
		return
	}
	loyalty, err := a.getLoyalty(c.Request.Context(), username)
	if err != nil {
		if errors.Is(err, ErrServiceUnavailable) {
			c.JSON(http.StatusServiceUnavailable, models.ErrorResponse{Message: "Loyalty Service unavailable"})
		} else {
			writeError(c, err)
		}
		return
	}
	c.JSON(http.StatusOK, loyalty)
}
