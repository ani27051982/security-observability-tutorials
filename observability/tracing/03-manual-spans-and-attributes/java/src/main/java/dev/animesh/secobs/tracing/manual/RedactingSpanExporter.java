/*
 * Wraps an exporter and hands it copies of each span with redacted span and event attributes and a redacted status
 * text. Long values are cut here, after redaction: cut first (the SDK's own length limit), a value ends in half a card
 * number or half an address, which no rule recognises.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.tracing.manual;

import io.opentelemetry.api.common.AttributeKey;
import io.opentelemetry.api.common.AttributeType;
import io.opentelemetry.api.common.Attributes;
import io.opentelemetry.api.common.AttributesBuilder;
import io.opentelemetry.sdk.common.CompletableResultCode;
import io.opentelemetry.sdk.trace.data.DelegatingSpanData;
import io.opentelemetry.sdk.trace.data.EventData;
import io.opentelemetry.sdk.trace.data.SpanData;
import io.opentelemetry.sdk.trace.data.StatusData;
import io.opentelemetry.sdk.trace.export.SpanExporter;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

public class RedactingSpanExporter implements SpanExporter {
    static final int MAX_VALUE_LENGTH = 256;

    private final SpanExporter inner;
    private final Map<String, AtomicInteger> hits = new ConcurrentHashMap<>();

    public RedactingSpanExporter(SpanExporter inner) {
        this.inner = inner;
    }

    public Map<String, Integer> hits() {
        return hits.entrySet().stream().collect(java.util.stream.Collectors.toMap(Map.Entry::getKey, e -> e.getValue().get()));
    }

    private String redact(String key, String value) {
        Redaction.Result r = Redaction.redact(key, value);
        r.hits().forEach(h -> hits.computeIfAbsent(h, k -> new AtomicInteger()).incrementAndGet());
        return r.value().length() > MAX_VALUE_LENGTH ? r.value().substring(0, MAX_VALUE_LENGTH) : r.value();
    }

    @SuppressWarnings("unchecked")
    Attributes redact(Attributes attributes) {
        AttributesBuilder b = Attributes.builder();
        attributes.forEach((key, value) -> {
            boolean secretKey = Redaction.KEY.matcher(key.getKey()).find();
            if (value instanceof String s || secretKey) {
                b.put(AttributeKey.stringKey(key.getKey()), redact(key.getKey(), String.valueOf(value)));
            } else if (key.getType() == AttributeType.STRING_ARRAY) {
                b.put(AttributeKey.stringArrayKey(key.getKey()),
                        ((List<String>) value).stream().map(v -> redact(key.getKey(), v)).toList());
            } else {
                b.put((AttributeKey<Object>) key, value);
            }
        });
        return b.build();
    }

    SpanData copy(SpanData span) {
        Attributes attributes = redact(span.getAttributes());
        List<EventData> events = span.getEvents().stream()
                .map(e -> EventData.create(e.getEpochNanos(), e.getName(), redact(e.getAttributes()),
                        e.getTotalAttributeCount()))
                .toList();
        StatusData status = StatusData.create(span.getStatus().getStatusCode(),
                redact("status.description", span.getStatus().getDescription()));
        return new DelegatingSpanData(span) {
            @Override
            public Attributes getAttributes() {
                return attributes;
            }

            @Override
            public List<EventData> getEvents() {
                return events;
            }

            @Override
            public StatusData getStatus() {
                return status;
            }
        };
    }

    @Override
    public CompletableResultCode export(Collection<SpanData> spans) {
        return inner.export(spans.stream().map(this::copy).toList());
    }

    @Override
    public CompletableResultCode flush() {
        return inner.flush();
    }

    @Override
    public CompletableResultCode shutdown() {
        return inner.shutdown();
    }
}
