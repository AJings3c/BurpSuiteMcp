package com.burpsuitemcp.audit;

import com.burpsuitemcp.port.HttpExchangeData;
import com.burpsuitemcp.port.HttpSendCommand;
import com.burpsuitemcp.support.HttpEvidenceFixtures;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class McpAuditStoreTest {

    @Test
    void boundsToolCallsAndRedactsSensitiveArguments() {
        McpAuditStore store = new McpAuditStore(2, 2, 1_024 * 1_024);
        for (int index = 0; index < 3; index++) {
            store.recordToolCall(
                    Instant.parse("2026-07-15T00:00:00Z").plusSeconds(index),
                    "client 1.0",
                    "session",
                    index == 2 ? "http_send" : "proxy_history_list",
                    Map.of(
                            "host", "example.test",
                            "authorization", "Bearer secret",
                            "raw_request", "GET /secret HTTP/1.1"),
                    Map.of("ok", true),
                    null,
                    index);
        }

        McpAuditStore.Snapshot snapshot = store.snapshot();
        assertEquals(2, snapshot.toolCalls().size());
        McpAuditStore.ToolCallEntry newest = snapshot.toolCalls().get(0);
        assertEquals(McpAuditStore.ToolKind.ACTIVE, newest.kind());
        assertFalse(newest.argumentsSummary().contains("Bearer secret"));
        assertFalse(newest.argumentsSummary().contains("GET /secret"));
        assertTrue(newest.argumentsSummary().contains("已隐藏"));
    }

    @Test
    void recordsLifecycleAndPreservesExactInputAndOutputForOperatorReview() {
        McpAuditStore store = new McpAuditStore();
        String rawRequest = "POST /login HTTP/1.1\r\n"
                + "Host: example.test\r\n"
                + "Authorization: Bearer secret-value\r\n\r\n"
                + "username=alice&password=hunter2";

        long operationId = store.beginToolCall(
                Instant.parse("2026-07-15T00:00:00Z"),
                "client 1.0",
                "session",
                "http_send",
                Map.of("host", "example.test", "raw_request", rawRequest));

        McpAuditStore.ToolCallEntry running = store.snapshot().toolCalls().get(0);
        assertEquals(operationId, running.id());
        assertEquals(McpAuditStore.OperationStatus.RUNNING, running.status());
        assertTrue(running.detail().fullArguments().contains("Bearer secret-value"));
        assertTrue(running.detail().fullArguments().contains("password=hunter2"));
        assertTrue(running.detail().redactedArguments().contains("POST /login"));
        assertFalse(running.detail().redactedArguments().contains("Bearer secret-value"));
        assertFalse(running.detail().redactedArguments().contains("password=hunter2"));

        store.completeToolCall(
                operationId,
                Map.of("status_code", 200, "body", "token=response-secret"),
                null,
                42);

        McpAuditStore.ToolCallEntry completed = store.snapshot().toolCalls().get(0);
        assertEquals(McpAuditStore.OperationStatus.SUCCEEDED, completed.status());
        assertNotNull(completed.completedAt());
        assertEquals(42, completed.durationMs());
        assertTrue(completed.detail().fullResult().contains("response-secret"));
        assertFalse(completed.detail().redactedResult().contains("response-secret"));
        assertTrue(completed.detail().redactedResult().contains("status_code"));
    }

    @Test
    void marksDetailEvictionWithoutRemovingTheCallIndex() {
        McpAuditStore store = new McpAuditStore(10, 2, 1_024 * 1_024, 64);
        store.recordToolCall(
                Instant.parse("2026-07-15T00:00:00Z"),
                "client",
                "session",
                "http_send",
                Map.of("raw_request", "GET /" + "x".repeat(1_000)),
                Map.of("ok", true),
                null,
                1);

        McpAuditStore.ToolCallEntry entry = store.snapshot().toolCalls().get(0);
        assertTrue(entry.detail().evicted());
        assertEquals(McpAuditStore.OperationStatus.SUCCEEDED, entry.status());
    }

    @Test
    void correlatesCallsThroughArtifactsTasksSessionsAndResourceUris() {
        McpAuditStore store = new McpAuditStore();
        store.recordToolCall(
                Instant.parse("2026-07-15T00:00:00Z"),
                "client",
                "session",
                "http_send",
                Map.of("host", "example.test"),
                Map.of("artifact_id", "artifact-1", "resource_uri", "burp://artifact/artifact-1"),
                null,
                10);
        long sendId = store.snapshot().toolCalls().get(0).id();

        store.recordToolCall(
                Instant.parse("2026-07-15T00:00:01Z"),
                "client",
                "session",
                "resource_read",
                Map.of("uri", "burp://artifact/artifact-1/request/raw/0/1024"),
                Map.of("ok", true),
                null,
                5);
        long readId = store.snapshot().toolCalls().get(0).id();

        store.recordToolCall(
                Instant.parse("2026-07-15T00:00:02Z"),
                "client",
                "session",
                "websocket_connect",
                Map.of("host", "example.test"),
                Map.of("session_id", "ws-1"),
                null,
                6);
        long connectId = store.snapshot().toolCalls().get(0).id();
        store.recordToolCall(
                Instant.parse("2026-07-15T00:00:03Z"),
                "client",
                "session",
                "websocket_send",
                Map.of("session_id", "ws-1", "payload", "hello"),
                Map.of("sequence", 1),
                null,
                2);
        long websocketSendId = store.snapshot().toolCalls().get(0).id();

        assertTrue(store.relatedToolCalls(sendId).stream().anyMatch(entry -> entry.id() == readId));
        assertTrue(store.relatedToolCalls(readId).stream().anyMatch(entry -> entry.id() == sendId));
        assertTrue(store.relatedToolCalls(connectId).stream()
                .anyMatch(entry -> entry.id() == websocketSendId));
        assertTrue(store.snapshot().toolCalls().stream()
                .filter(entry -> entry.id() == sendId)
                .findFirst()
                .orElseThrow()
                .correlations()
                .contains(new McpAuditStore.CorrelationRef(
                        McpAuditStore.CorrelationKind.ARTIFACT,
                        "artifact-1")));
    }

    @Test
    void preservesActiveHttpBytesAndEvictsOldestEntries() {
        McpAuditStore store = new McpAuditStore(10, 2, 1_024 * 1_024);
        HttpSendCommand command = command();
        for (int index = 1; index <= 3; index++) {
            store.recordActiveHttp(command, HttpEvidenceFixtures.exchange(index, true), null, index * 10L);
        }

        McpAuditStore.Snapshot snapshot = store.snapshot();
        assertEquals(2, snapshot.activeHttpEntries().size());
        McpAuditStore.ActiveHttpEntry newest = snapshot.activeHttpEntries().get(0);
        assertEquals("POST", newest.method());
        assertEquals(200, newest.statusCode());
        assertTrue(newest.url().endsWith("/3"));
        assertArrayEquals(
                HttpEvidenceFixtures.exchange(3, true).request().raw(),
                newest.requestBytes());
        assertArrayEquals(
                HttpEvidenceFixtures.exchange(3, true).response().raw(),
                newest.responseBytes());
    }

    @Test
    void recordsFailedSendWithoutAResponse() {
        McpAuditStore store = new McpAuditStore();
        store.recordActiveHttp(command(), null, new IllegalStateException("network failed"), 25);

        McpAuditStore.ActiveHttpEntry entry = store.snapshot().activeHttpEntries().get(0);
        assertEquals("GET", entry.method());
        assertEquals("https://example.test:443/demo", entry.url());
        assertTrue(entry.error().contains("network failed"));
        assertEquals(0, entry.responseBytes().length);
    }

    private static HttpSendCommand command() {
        return new HttpSendCommand(
                "example.test",
                443,
                true,
                "GET /demo HTTP/1.1\r\nHost: example.test\r\n\r\n".getBytes(StandardCharsets.UTF_8),
                5_000,
                HttpSendCommand.ProtocolMode.AUTO,
                true);
    }
}
