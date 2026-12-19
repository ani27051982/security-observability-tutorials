// Redaction before export: rules by attribute key and by value (Luhn-checked card numbers, e-mails, JWTs,
// AWS key ids), applied to span and event attributes by an exporter wrapper.
// Author: Animesh Kumar Dubey
package payments

import (
	"context"
	"regexp"
	"sync"

	"go.opentelemetry.io/otel/attribute"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

var (
	keyRule = regexp.MustCompile(`(?i)(authorization|cookie|password|passwd|secret|api[_.-]?key|card\.number|cvv|ssn)`)
	panRule = regexp.MustCompile(`\b\d(?:[ -]?\d){12,18}\b`)
	// Ordered, so the hit counts are deterministic.
	valueRules = []struct {
		name string
		re   *regexp.Regexp
	}{
		{"jwt", regexp.MustCompile(`eyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]+`)},
		{"aws_key_id", regexp.MustCompile(`\b(AKIA|ASIA)[0-9A-Z]{16}\b`)},
		{"email", regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)},
	}
	nonDigit = regexp.MustCompile(`\D`)
)

// Luhn reports whether a string of digits passes the card-number checksum.
func Luhn(digits string) bool {
	sum := 0
	for i := 0; i < len(digits); i++ {
		d := int(digits[len(digits)-1-i] - '0')
		if i%2 == 1 {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
	}
	return sum%10 == 0
}

// RedactValue returns the value to export and the names of the rules that fired.
func RedactValue(key, value string) (string, []string) {
	if keyRule.MatchString(key) {
		return "[REDACTED:key]", []string{"key"}
	}
	var hits []string
	out := panRule.ReplaceAllStringFunc(value, func(m string) string {
		if Luhn(nonDigit.ReplaceAllString(m, "")) {
			hits = append(hits, "card_number")
			return "[REDACTED:card_number]"
		}
		return m
	})
	for _, r := range valueRules {
		n := len(r.re.FindAllStringIndex(out, -1))
		for i := 0; i < n; i++ {
			hits = append(hits, r.name)
		}
		out = r.re.ReplaceAllString(out, "[REDACTED:"+r.name+"]")
	}
	return out, hits
}

func redactAttrs(attrs []attribute.KeyValue, hits map[string]int) []attribute.KeyValue {
	out := make([]attribute.KeyValue, len(attrs))
	for i, kv := range attrs {
		out[i] = kv
		if kv.Value.Type() != attribute.STRING && !keyRule.MatchString(string(kv.Key)) {
			continue
		}
		v, h := RedactValue(string(kv.Key), kv.Value.Emit())
		for _, name := range h {
			hits[name]++
		}
		out[i] = attribute.String(string(kv.Key), v)
	}
	return out
}

// RedactingExporter rewrites span and event attributes before handing spans to Inner.
type RedactingExporter struct {
	Inner sdktrace.SpanExporter
	mu    sync.Mutex
	Hits  map[string]int
}

// NewRedactingExporter wraps inner.
func NewRedactingExporter(inner sdktrace.SpanExporter) *RedactingExporter {
	return &RedactingExporter{Inner: inner, Hits: map[string]int{}}
}

// ExportSpans copies each span (a ReadOnlySpan cannot be changed) with redacted attributes.
func (r *RedactingExporter) ExportSpans(ctx context.Context, spans []sdktrace.ReadOnlySpan) error {
	r.mu.Lock()
	out := make([]sdktrace.ReadOnlySpan, len(spans))
	for i, s := range spans {
		stub := tracetest.SpanStubFromReadOnlySpan(s)
		stub.Attributes = redactAttrs(stub.Attributes, r.Hits)
		for j := range stub.Events {
			stub.Events[j].Attributes = redactAttrs(stub.Events[j].Attributes, r.Hits)
		}
		out[i] = stub.Snapshot()
	}
	r.mu.Unlock()
	return r.Inner.ExportSpans(ctx, out)
}

// Shutdown shuts Inner down.
func (r *RedactingExporter) Shutdown(ctx context.Context) error {
	return r.Inner.Shutdown(ctx)
}
