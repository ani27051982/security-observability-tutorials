/*
 * Captures the JSON lines the real JsonLayout writes, so tests can read them back.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.capstone;

import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.AppenderBase;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import org.slf4j.LoggerFactory;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

final class LogCapture extends AppenderBase<ILoggingEvent> implements AutoCloseable {

    static final JsonMapper JSON = JsonMapper.builder().build();
    final List<JsonNode> lines = new CopyOnWriteArrayList<>();
    private final JsonLayout layout = new JsonLayout();

    LogCapture() {
        layout.setService("orders-java");
        layout.start();
        start();
        ((Logger) LoggerFactory.getLogger(org.slf4j.Logger.ROOT_LOGGER_NAME)).addAppender(this);
    }

    @Override
    protected void append(ILoggingEvent e) {
        lines.add(JSON.readTree(layout.doLayout(e)));
    }

    List<String> events() {
        return lines.stream().filter(l -> l.has("security")).map(l -> l.get("event").asString()).toList();
    }

    @Override
    public void close() {
        ((Logger) LoggerFactory.getLogger(org.slf4j.Logger.ROOT_LOGGER_NAME)).detachAppender(this);
    }
}
