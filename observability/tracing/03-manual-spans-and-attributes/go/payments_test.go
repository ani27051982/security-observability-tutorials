// Tests for the Go payments lesson: span tree, attributes, events, error recording, links, limits, redaction.
// Author: Animesh Kumar Dubey
package payments

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

const card = "4111 1111 1111 1111"

func setup(t *testing.T, redact, debug bool) (*Service, *tracetest.InMemoryExporter, *sdktrace.TracerProvider) {
	t.Helper()
	exp := tracetest.NewInMemoryExporter()
	tp := NewProvider(exp, redact)
	svc := New(tp)
	svc.DebugBody = debug
	return svc, exp, tp
}

func post(t *testing.T, h http.Handler, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	b, _ := json.Marshal(body)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, bytes.NewReader(b)))
	return rec
}

func byName(spans tracetest.SpanStubs) map[string]tracetest.SpanStub {
	m := map[string]tracetest.SpanStub{}
	for _, s := range spans {
		m[s.Name] = s
	}
	return m
}

func attrs(kvs []attribute.KeyValue) map[string]string {
	m := map[string]string{}
	for _, kv := range kvs {
		m[string(kv.Key)] = kv.Value.Emit()
	}
	return m
}

func allValues(spans tracetest.SpanStubs) string {
	var b strings.Builder
	for _, s := range spans {
		for _, v := range attrs(s.Attributes) {
			b.WriteString(v + " ")
		}
		for _, e := range s.Events {
			for _, v := range attrs(e.Attributes) {
				b.WriteString(v + " ")
			}
		}
	}
	return b.String()
}

func TestAuthorizedPaymentIsOneTrace(t *testing.T) {
	svc, exp, _ := setup(t, true, false)
	rec := post(t, svc.Handler(), "/pay", PayRequest{CardNumber: card, AmountCents: 4999, Currency: "EUR", Email: "ana@shop.example"})
	if rec.Code != http.StatusCreated || !strings.Contains(rec.Body.String(), "auth-1111") {
		t.Fatalf("got %d %s", rec.Code, rec.Body)
	}
	spans := byName(exp.GetSpans())
	server, auth, client := spans["POST /pay"], spans["payment.authorize"], spans["POST"]
	if auth.Parent.SpanID() != server.SpanContext.SpanID() || client.Parent.SpanID() != auth.SpanContext.SpanID() {
		t.Fatal("expected POST /pay -> payment.authorize -> POST")
	}
	want := map[string]string{"app.payment.amount_cents": "4999", "app.payment.currency": "EUR",
		"app.card.brand": "visa", "app.card.last4": "1111", "app.payment.outcome": "authorized"}
	if got := attrs(auth.Attributes); !reflect.DeepEqual(got, want) {
		t.Fatalf("attributes %v", got)
	}
	if len(auth.Events) != 1 || auth.Events[0].Name != "fraud.checked" {
		t.Fatalf("events %v", auth.Events)
	}
	if attrs(server.Attributes)["http.response.status_code"] != "201" {
		t.Fatal("status code attribute")
	}
}

func TestGatewayTimeoutIsRecordedOnceWithAnErrorStatus(t *testing.T) {
	svc, exp, _ := setup(t, true, false)
	rec := post(t, svc.Handler(), "/pay", PayRequest{CardNumber: "4000000000000005", AmountCents: 1000})
	if rec.Code != http.StatusGatewayTimeout {
		t.Fatalf("got %d", rec.Code)
	}
	spans := byName(exp.GetSpans())
	client := spans["POST"]
	if client.Status.Code != codes.Error || client.Status.Description != "gateway timeout" {
		t.Fatalf("status %v", client.Status)
	}
	if len(client.Events) != 1 || client.Events[0].Name != "exception" ||
		attrs(client.Events[0].Attributes)["exception.message"] != ErrGatewayTimeout.Error() {
		t.Fatalf("events %v", client.Events)
	}
	if spans["POST /pay"].Status.Code != codes.Error || spans["payment.authorize"].Status.Description != "authorization failed" {
		t.Fatal("parent statuses")
	}
}

func TestBlockedIsAnOutcomeNotAnError(t *testing.T) {
	svc, exp, _ := setup(t, true, false)
	rec := post(t, svc.Handler(), "/pay", PayRequest{CardNumber: "5555555555554444", AmountCents: 95000, Email: "x@bad.test"})
	auth := byName(exp.GetSpans())["payment.authorize"]
	if rec.Code != http.StatusPaymentRequired || auth.Status.Code != codes.Unset || attrs(auth.Attributes)["app.payment.outcome"] != "blocked" {
		t.Fatalf("got %d %v", rec.Code, auth.Status)
	}
}

func TestSettlementLinksToEveryPayment(t *testing.T) {
	svc, exp, _ := setup(t, true, false)
	h := svc.Handler()
	for i := 0; i < 3; i++ {
		post(t, h, "/pay", PayRequest{CardNumber: card, AmountCents: 100})
	}
	if rec := post(t, h, "/settle", nil); !strings.Contains(rec.Body.String(), `"settled":3`) {
		t.Fatalf("settle %s", rec.Body)
	}
	spans := exp.GetSpans()
	batch := spans[len(spans)-1]
	paid := map[string]bool{}
	for _, s := range spans {
		if s.Name == "payment.authorize" {
			paid[s.SpanContext.TraceID().String()] = true
		}
	}
	if batch.Parent.IsValid() || paid[batch.SpanContext.TraceID().String()] || len(batch.Links) != 3 {
		t.Fatal("settlement must be a new root with three links")
	}
	for _, l := range batch.Links {
		if !paid[l.SpanContext.TraceID().String()] {
			t.Fatal("link to an unknown trace")
		}
	}
}

func TestDebugBodyLeaksWithoutRedactionAndNotWith(t *testing.T) {
	req := PayRequest{CardNumber: card, AmountCents: 4999, Email: "ana@shop.example"}
	svc, exp, _ := setup(t, false, true)
	post(t, svc.Handler(), "/pay", req)
	if v := allValues(exp.GetSpans()); !strings.Contains(v, card) || !strings.Contains(v, "ana@shop.example") {
		t.Fatal("expected the leak without the redactor")
	}
	svc, exp, tp := setup(t, true, true)
	post(t, svc.Handler(), "/pay", req)
	v := allValues(exp.GetSpans())
	if strings.Contains(v, card) || strings.Contains(v, "ana@shop.example") || !strings.Contains(v, "[REDACTED:card_number]") {
		t.Fatalf("leaked: %s", v)
	}
	if err := tp.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestRedactionRules(t *testing.T) {
	cases := []struct{ key, in, out, hit string }{
		{"app.order.id", "4111111111111112", "4111111111111112", ""},
		{"app.note", "card " + card, "card [REDACTED:card_number]", "card_number"},
		{"http.request.header.authorization", "Bearer x", "[REDACTED:key]", "key"},
		{"app.t", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhIn0.c2ln", "[REDACTED:jwt]", "jwt"},
		{"app.cfg", "AKIAIOSFODNN7EXAMPLE", "[REDACTED:aws_key_id]", "aws_key_id"},
	}
	for _, c := range cases {
		out, hits := RedactValue(c.key, c.in)
		if out != c.out || (c.hit == "" && len(hits) != 0) || (c.hit != "" && (len(hits) != 1 || hits[0] != c.hit)) {
			t.Errorf("%s: got %q %v", c.key, out, hits)
		}
	}
	// The rules Python and Java share: every address counts, also when two are glued together. Go's regexp package
	// reads a text in linear time whatever the pattern, so the patterns can stay the obvious ones.
	out, hits := RedactValue("app.file", "ana@shop.example_2026 a@b.com.x@c.com session-eyJhbGciOi.eyJzdWIi.c2ln")
	if out != "[REDACTED:email]_2026 [REDACTED:email][REDACTED:email] session-[REDACTED:jwt]" ||
		!reflect.DeepEqual(hits, []string{"jwt", "email", "email", "email"}) {
		t.Errorf("got %q %v", out, hits)
	}
	for in, want := range map[string]string{
		"jos\u00e9@shop.example, ana@b\u00fccher.example": "[REDACTED:email], [REDACTED:email]",
		"email=ana.b%40shop.example&page=2":               "email=[REDACTED:email]&page=2",
		card + " 12/27":                                   "[REDACTED:card_number] 12/27",
		"2026-12-27-4111-1111-1111-1111-9":                "2026-12-27-[REDACTED:card_number]-9",
		"4111111111111112 12/27":                          "4111111111111112 12/27",
		"3782 822463 10005 0, 4222222222222 1":            "[REDACTED:card_number] 0, [REDACTED:card_number] 1",
		"4 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1":                 "[REDACTED:card_number]",
		"\u5361\u53f74111111111111111":                    "\u5361\u53f7[REDACTED:card_number]",
	} {
		if got, _ := RedactValue("app.note", in); got != want {
			t.Errorf("%q: got %q", in, got)
		}
	}
	start := time.Now()
	RedactValue("app.note", strings.Repeat("1234 ", 6_400))
	RedactValue("app.note", strings.Repeat("a.", 16_000))
	if took := time.Since(start); took > time.Second {
		t.Errorf("32,000 crafted characters took %v", took)
	}
	r := NewRedactingExporter(tracetest.NewInMemoryExporter())
	got := redactAttrs([]attribute.KeyValue{attribute.Int("n", 7), attribute.Int("cvv", 123),
		attribute.StringSlice("app.list", []string{"a@b.example", "x"})}, r.Hits)
	if got[0].Value.AsInt64() != 7 || got[1].Value.AsString() != "[REDACTED:key]" ||
		!reflect.DeepEqual(got[2].Value.AsStringSlice(), []string{"[REDACTED:email]", "x"}) {
		t.Fatalf("got %v", got)
	}
}

func TestSpanLimits(t *testing.T) {
	_, exp, tp := setup(t, true, false)
	_, span := tp.Tracer("t").Start(context.Background(), "big")
	span.SetAttributes(attribute.String("app.request.body", strings.Repeat("x", 10_000)))
	for i := 0; i < 40; i++ {
		span.SetAttributes(attribute.Int("app.extra."+string(rune('A'+i)), i))
	}
	span.End()
	s := exp.GetSpans()[0]
	if len(attrs(s.Attributes)["app.request.body"]) != 256 || len(s.Attributes) != 32 || s.DroppedAttributes != 9 {
		t.Fatalf("len=%d attrs=%d dropped=%d", len(attrs(s.Attributes)["app.request.body"]), len(s.Attributes), s.DroppedAttributes)
	}
}

// Cut first, the end of the value would hold half a secret, and no rule knows half a secret.
func TestAValueIsCutAfterItWasRedacted(t *testing.T) {
	for _, secret := range []string{card, "ana.maria@shop.example", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhIn0.c2ln"} {
		_, exp, tp := setup(t, true, false)
		_, span := tp.Tracer("t").Start(context.Background(), "big")
		span.SetAttributes(attribute.String("app.request.body", strings.Repeat("\u00e9", 241)+" "+secret))
		span.SetAttributes(attribute.StringSlice("app.tags", []string{strings.Repeat("y", 300), "z"}))
		span.SetStatus(codes.Error, "declined for ana@shop.example")
		span.End()
		s := exp.GetSpans()[0]
		if v := attrs(s.Attributes)["app.request.body"]; strings.Contains(v, secret[:14]) || len([]rune(v)) != 256 {
			t.Errorf("%d characters: %s", len([]rune(v)), v)
		}
		if v := attrs(s.Attributes)["app.tags"]; v != `["`+strings.Repeat("y", 256)+`","z"]` {
			t.Errorf("app.tags %s", v)
		}
		if s.Status.Description != "declined for [REDACTED:email]" {
			t.Errorf("status %q", s.Status.Description)
		}
	}
}

func TestHealthAndBadRequestAndHelpers(t *testing.T) {
	svc, _, _ := setup(t, true, false)
	rec := httptest.NewRecorder()
	svc.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Fatal("health")
	}
	if post(t, svc.Handler(), "/pay", map[string]string{"card_number": "1"}).Code != http.StatusBadRequest {
		t.Fatal("bad request")
	}
	if Brand("3") != "other" || Brand("51") != "mastercard" || FraudScore(1_000_000, "a@b.test") != 1.0 {
		t.Fatal("helpers")
	}
}
