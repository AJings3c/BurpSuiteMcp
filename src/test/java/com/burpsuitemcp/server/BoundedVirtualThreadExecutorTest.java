package com.burpsuitemcp.server;

import com.burpsuitemcp.audit.AuditOperationContext;
import com.burpsuitemcp.audit.McpAuditStore;
import com.burpsuitemcp.port.HttpSendCommand;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Map;
import java.util.concurrent.CompletableFuture;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

class BoundedVirtualThreadExecutorTest {

    @Test
    void propagatesAuditOperationToWorkerAndDoesNotLeakItToTheNextTask() {
        McpAuditStore store = new McpAuditStore();
        long operationId = store.beginToolCall(
                Instant.parse("2026-07-15T00:00:00Z"),
                "client",
                "session",
                "http_send",
                Map.of("host", "example.test"));

        try (BoundedVirtualThreadExecutor executor = new BoundedVirtualThreadExecutor(1)) {
            CompletableFuture<Void> linked;
            try (AuditOperationContext.Scope ignored = AuditOperationContext.open(operationId)) {
                linked = executor.submit(() -> {
                    store.recordActiveHttp(command(), null, null, 5);
                    return null;
                });
            }
            linked.join();
            assertNull(AuditOperationContext.currentOperationId());

            executor.submit(() -> {
                store.recordActiveHttp(command(), null, null, 6);
                return null;
            }).join();
        }

        var entries = store.snapshot().activeHttpEntries();
        assertNull(entries.get(0).operationId());
        assertEquals(operationId, entries.get(1).operationId());
    }

    private static HttpSendCommand command() {
        return new HttpSendCommand(
                "example.test",
                443,
                true,
                "GET /demo HTTP/1.1\r\nHost: example.test\r\n\r\n"
                        .getBytes(StandardCharsets.UTF_8),
                5_000,
                HttpSendCommand.ProtocolMode.AUTO,
                true);
    }
}
