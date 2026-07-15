package com.burpsuitemcp.port;

import java.time.Instant;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * Narrow application port for appending operator-visible events to an MCP operation timeline.
 */
public interface AuditEventSink {

    Long currentOperationId();

    void record(OperationEvent event);

    static AuditEventSink noop() {
        return NoopHolder.INSTANCE;
    }

    enum Category {
        WEBSOCKET,
        SCANNER
    }

    record OperationEvent(
            Long parentOperationId,
            Instant observedAt,
            Category category,
            String action,
            String summary,
            Map<String, Object> attributes) {

        public OperationEvent {
            Objects.requireNonNull(observedAt);
            Objects.requireNonNull(category);
            Objects.requireNonNull(action);
            Objects.requireNonNull(summary);
            attributes = Collections.unmodifiableMap(new LinkedHashMap<>(attributes));
        }
    }

    final class NoopHolder {
        private static final AuditEventSink INSTANCE = new AuditEventSink() {
            @Override
            public Long currentOperationId() {
                return null;
            }

            @Override
            public void record(OperationEvent event) {
            }
        };

        private NoopHolder() {
        }
    }
}
