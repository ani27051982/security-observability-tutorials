// Package payments is the Go version of the manual-spans lesson: a payments handler traced by hand,
// with attributes, events, a recorded error, span links, span limits and an exporter that redacts.
// Author: Animesh Kumar Dubey
package payments

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"
)

// Limits caps what one span can cost. The SDK does not cut values (-1): it would do so before any exporter runs, and
// the redactor would see half a card number. RedactingExporter cuts at MaxValueLength after it has redacted.
var Limits = sdktrace.SpanLimits{
	AttributeValueLengthLimit:   -1,
	AttributeCountLimit:         32,
	EventCountLimit:             16,
	LinkCountLimit:              64,
	AttributePerEventCountLimit: 16,
	AttributePerLinkCountLimit:  4,
}

// ErrGatewayTimeout is what the simulated acquirer returns for cards ending in 0005.
var ErrGatewayTimeout = errors.New("acquirer did not answer in 3000 ms")

// NewProvider wires an exporter (wrapped in the redactor when redact is true) with the limits above.
func NewProvider(exp sdktrace.SpanExporter, redact bool) *sdktrace.TracerProvider {
	if redact {
		exp = NewRedactingExporter(exp)
	}
	return sdktrace.NewTracerProvider(
		sdktrace.WithSyncer(exp),
		sdktrace.WithRawSpanLimits(Limits),
		sdktrace.WithResource(resource.NewSchemaless(attribute.String("service.name", "payments-go"))),
	)
}

// PayRequest is the body of POST /pay.
type PayRequest struct {
	CardNumber  string `json:"card_number"`
	AmountCents int64  `json:"amount_cents"`
	Currency    string `json:"currency"`
	Email       string `json:"email"`
}

// Service holds the tracer and the authorizations waiting for settlement.
type Service struct {
	tracer    trace.Tracer
	DebugBody bool
	mu        sync.Mutex
	pending   []trace.SpanContext
}

// New returns a Service that creates its spans with tp.
func New(tp trace.TracerProvider) *Service {
	return &Service{tracer: tp.Tracer("payments-go", trace.WithInstrumentationVersion("2.0.0"))}
}

// Brand is the card network, from the first digit.
func Brand(card string) string {
	switch {
	case strings.HasPrefix(card, "4"):
		return "visa"
	case strings.HasPrefix(card, "5"):
		return "mastercard"
	}
	return "other"
}

// FraudScore is a stand-in model: bigger amounts and .test addresses score higher.
func FraudScore(amount int64, email string) float64 {
	score := float64(amount) / 100_000
	if score > 0.9 {
		score = 0.9
	}
	if strings.HasSuffix(email, ".test") {
		score += 0.1
	}
	return float64(int(score*100+0.5)) / 100
}

func gateway(card string) (string, error) {
	if strings.HasSuffix(card, "0005") {
		return "", ErrGatewayTimeout
	}
	return "auth-" + card[len(card)-4:], nil
}

// Pay authorizes one payment inside the caller's span and returns the HTTP status and body.
func (s *Service) Pay(ctx context.Context, req PayRequest) (int, map[string]any) {
	card := strings.ReplaceAll(req.CardNumber, " ", "")
	ctx, span := s.tracer.Start(ctx, "payment.authorize", trace.WithAttributes(
		attribute.Int64("app.payment.amount_cents", req.AmountCents),
		attribute.String("app.payment.currency", req.Currency),
		attribute.String("app.card.brand", Brand(card)),
		attribute.String("app.card.last4", card[len(card)-4:]),
	))
	defer span.End()
	if s.DebugBody {
		body, _ := json.Marshal(req)
		span.SetAttributes(attribute.String("app.request.body", string(body))) // the leak the redactor exists for
	}
	score := FraudScore(req.AmountCents, req.Email)
	span.AddEvent("fraud.checked", trace.WithAttributes(
		attribute.Float64("app.fraud.score", score), attribute.String("app.customer.email", req.Email)))
	if score >= 0.8 {
		span.SetAttributes(attribute.String("app.payment.outcome", "blocked")) // an outcome, not an error
		return http.StatusPaymentRequired, map[string]any{"status": "blocked"}
	}
	_, client := s.tracer.Start(ctx, "POST", trace.WithSpanKind(trace.SpanKindClient), trace.WithAttributes(
		attribute.String("http.request.method", "POST"), attribute.String("server.address", "acquirer.example"),
		attribute.Int("server.port", 443)))
	auth, err := gateway(card)
	if err != nil {
		client.RecordError(err) // an "exception" event with exception.type and exception.message
		client.SetStatus(codes.Error, "gateway timeout")
		client.SetAttributes(attribute.String("error.type", "GatewayTimeout"))
		client.End()
		span.SetStatus(codes.Error, "authorization failed")
		span.SetAttributes(attribute.String("app.payment.outcome", "error"))
		return http.StatusGatewayTimeout, map[string]any{"status": "gateway timeout"}
	}
	client.End()
	span.SetAttributes(attribute.String("app.payment.outcome", "authorized"))
	s.mu.Lock()
	s.pending = append(s.pending, span.SpanContext())
	s.mu.Unlock()
	return http.StatusCreated, map[string]any{"status": "authorized", "auth": auth}
}

// Settle starts a new trace whose span links to every authorization it settles.
func (s *Service) Settle(ctx context.Context) int {
	s.mu.Lock()
	pending := s.pending
	s.pending = nil
	s.mu.Unlock()
	links := make([]trace.Link, 0, len(pending))
	for _, sc := range pending {
		links = append(links, trace.Link{SpanContext: sc, Attributes: []attribute.KeyValue{
			attribute.String("app.link.reason", "settles")}})
	}
	_, span := s.tracer.Start(ctx, "settlement.batch", trace.WithNewRoot(), trace.WithLinks(links...),
		trace.WithSpanKind(trace.SpanKindConsumer), trace.WithAttributes(attribute.Int("app.settlement.count", len(pending))))
	span.End()
	return len(pending)
}

// Handler serves POST /pay, POST /settle and GET /healthz, each request inside a SERVER span.
func (s *Service) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
	})
	mux.HandleFunc("POST /pay", func(w http.ResponseWriter, r *http.Request) {
		ctx, span := s.tracer.Start(r.Context(), "POST /pay", trace.WithSpanKind(trace.SpanKindServer),
			trace.WithAttributes(attribute.String("http.request.method", "POST"), attribute.String("http.route", "/pay")))
		defer span.End()
		var req PayRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || len(req.CardNumber) < 4 {
			span.SetAttributes(attribute.Int("http.response.status_code", http.StatusBadRequest))
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "bad request"})
			return
		}
		code, body := s.Pay(ctx, req)
		span.SetAttributes(attribute.Int("http.response.status_code", code))
		if code >= 500 {
			span.SetStatus(codes.Error, "")
		}
		writeJSON(w, code, body)
	})
	mux.HandleFunc("POST /settle", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"settled": s.Settle(r.Context())})
	})
	return mux
}

func writeJSON(w http.ResponseWriter, code int, body map[string]any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(body)
}
