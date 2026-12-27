// Redaction before export: rules by attribute key and by value (Luhn-checked card numbers, e-mails, JWTs,
// AWS key ids), applied to span and event attributes and to the status text by an exporter wrapper.
// Author: Animesh Kumar Dubey
package payments

import (
	"context"
	"regexp"
	"strings"
	"sync"

	"go.opentelemetry.io/otel/attribute"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

var (
	keyRule = regexp.MustCompile(`(?i)(authorization|cookie|password|passwd|secret|api[_.-]?key|card\.number|cvv|ssn)`)
	// Groups of digits, 13 or more in all; maskCards finds the cards among them.
	digitsRule = regexp.MustCompile(`\b\d(?:[ -]?\d){12,}\b`)
	// Ordered, so the hit counts are deterministic.
	valueRules = []struct {
		name string
		re   *regexp.Regexp
	}{
		{"jwt", regexp.MustCompile(`eyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]+`)},
		{"aws_key_id", regexp.MustCompile(`\b(AKIA|ASIA)[0-9A-Z]{16}\b`)},
		// Letters outside ASCII are ordinary in names, and a query string carries the @ as %40.
		{"email", regexp.MustCompile(strings.NewReplacer("LOCAL", `[A-Za-z0-9._%+\x{80}-\x{10ffff}-]`,
			"DOMAIN", `[A-Za-z0-9.\x{80}-\x{10ffff}-]+\.[A-Za-z\x{80}-\x{10ffff}]{2,}`).
			Replace(`LOCAL+@DOMAIN|LOCAL*?%40DOMAIN`))},
	}
)

const (
	cardMask = "[REDACTED:card_number]"
	// MaxValueLength is where RedactingExporter cuts a string attribute of a span, in characters.
	MaxValueLength = 256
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

// rank says how much a number looks like a card: 16 digits before 15 before any other length from 13 to 19.
func rank(digits string) int {
	switch n := len(digits); {
	case n < 13 || n > 19:
		return 0
	case n == 16:
		return 100
	case n == 15:
		return 99
	default:
		return n
	}
}

// maskCards masks each card in a run of digits. A card is one to five groups: "4111 1111 1111 1111 12/27" is a card
// and a month, and as one number they would fail the Luhn check.
func maskCards(run string) (string, int) {
	var out strings.Builder
	groups := strings.FieldsFunc(run, func(r rune) bool { return r == ' ' || r == '-' })
	pos, hidden, cards := 0, 0, 0 // the groups before index hidden belong to a card already
	for i, group := range groups {
		digits, best, end := "", "", 0
		for j := i; j < min(i+5, len(groups)); j++ {
			digits += groups[j]
			if rank(digits) > rank(best) && Luhn(digits) {
				best, end = digits, j+1
			}
		}
		if i > 0 && i >= hidden {
			out.WriteByte(run[pos-1]) // the separator in front of this group
		}
		pos += len(group) + 1
		if i >= hidden && end > 0 {
			out.WriteString(cardMask)
			cards++
		} else if i >= hidden {
			out.WriteString(group)
		}
		hidden = max(hidden, end)
	}
	if all := strings.Join(groups, ""); hidden == 0 && rank(all) > 0 && Luhn(all) { // written digit by digit
		return cardMask, 1
	}
	return out.String(), cards
}

// RedactValue returns the value to export and the names of the rules that fired.
func RedactValue(key, value string) (string, []string) {
	if keyRule.MatchString(key) {
		return "[REDACTED:key]", []string{"key"}
	}
	var hits []string
	out := digitsRule.ReplaceAllStringFunc(value, func(m string) string {
		masked, cards := maskCards(m)
		for range cards {
			hits = append(hits, "card_number")
		}
		return masked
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
		key := string(kv.Key)
		switch {
		case kv.Value.Type() == attribute.STRING || keyRule.MatchString(key):
			out[i] = attribute.String(key, redactCounted(key, kv.Value.Emit(), hits))
		case kv.Value.Type() == attribute.STRINGSLICE:
			values := kv.Value.AsStringSlice()
			for j, v := range values {
				values[j] = redactCounted(key, v, hits)
			}
			out[i] = attribute.StringSlice(key, values)
		default:
			out[i] = kv
		}
	}
	return out
}

func redactCounted(key, value string, hits map[string]int) string {
	v, h := RedactValue(key, value)
	for _, name := range h {
		hits[name]++
	}
	return v
}

// cut shortens string attributes. It runs after redaction: cut first, a value ends in half a card number or half an
// address, which no rule recognises.
func cut(attrs []attribute.KeyValue) {
	short := func(s string) string {
		if r := []rune(s); len(r) > MaxValueLength {
			return string(r[:MaxValueLength])
		}
		return s
	}
	for i, kv := range attrs {
		switch kv.Value.Type() {
		case attribute.STRING:
			attrs[i].Value = attribute.StringValue(short(kv.Value.AsString()))
		case attribute.STRINGSLICE:
			values := kv.Value.AsStringSlice()
			for j, v := range values {
				values[j] = short(v)
			}
			attrs[i].Value = attribute.StringSliceValue(values)
		}
	}
}

// RedactingExporter rewrites attributes, event attributes and the status text before handing spans to Inner.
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
		cut(stub.Attributes)
		stub.Status.Description = redactCounted("status.description", stub.Status.Description, r.Hits)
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
