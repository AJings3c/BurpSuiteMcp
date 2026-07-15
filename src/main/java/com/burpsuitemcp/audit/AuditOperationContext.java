package com.burpsuitemcp.audit;

/**
 * Propagates the current MCP audit operation across the controlled executor boundary.
 * The context is intentionally not inheritable; every asynchronous boundary must opt in.
 */
public final class AuditOperationContext {

    private static final ThreadLocal<Long> CURRENT_OPERATION = new ThreadLocal<>();

    private AuditOperationContext() {
    }

    public static Long currentOperationId() {
        return CURRENT_OPERATION.get();
    }

    public static Scope open(Long operationId) {
        Long previous = CURRENT_OPERATION.get();
        if (operationId == null) {
            CURRENT_OPERATION.remove();
        }
        else {
            CURRENT_OPERATION.set(operationId);
        }
        return new Scope(previous);
    }

    public static final class Scope implements AutoCloseable {

        private final Long previous;
        private boolean closed;

        private Scope(Long previous) {
            this.previous = previous;
        }

        @Override
        public void close() {
            if (closed) {
                return;
            }
            closed = true;
            if (previous == null) {
                CURRENT_OPERATION.remove();
            }
            else {
                CURRENT_OPERATION.set(previous);
            }
        }
    }
}
