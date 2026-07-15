package com.burpsuitemcp.audit;

import com.burpsuitemcp.port.AuditEventSink;
import com.burpsuitemcp.port.HttpSendCommand;
import com.burpsuitemcp.support.HttpEvidenceFixtures;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class EncryptedAuditJournalTest {

    @TempDir
    Path temporaryDirectory;

    @Test
    void encryptsAndRestoresCompleteAuditEvidence() throws Exception {
        Path journal = temporaryDirectory.resolve("audit.enc");
        byte[] requestBytes = "POST /login HTTP/1.1\r\nHost: example.test\r\n\r\npassword=hunter2"
                .getBytes(StandardCharsets.UTF_8);
        McpAuditStore original = new McpAuditStore();
        original.enablePersistence(journal, "test-bearer-token");
        original.recordToolCall(
                Instant.parse("2026-07-15T00:00:00Z"),
                "client",
                "session",
                "http_send",
                Map.of("host", "example.test", "raw_request", new String(requestBytes, StandardCharsets.UTF_8)),
                Map.of("status_code", 200, "body", "token=response-secret"),
                null,
                42);
        original.recordActiveHttp(command(requestBytes), HttpEvidenceFixtures.exchange(9, true), null, 42);
        original.record(new AuditEventSink.OperationEvent(
                1L,
                Instant.parse("2026-07-15T00:00:01Z"),
                AuditEventSink.Category.WEBSOCKET,
                "MESSAGE_RECEIVED",
                "WebSocket message received",
                Map.of("session_id", "ws-1", "payload_preview", "token=event-secret")));
        original.close();

        byte[] encryptedBytes = Files.readAllBytes(journal);
        String encryptedText = new String(encryptedBytes, StandardCharsets.ISO_8859_1);
        assertFalse(encryptedText.contains("hunter2"));
        assertFalse(encryptedText.contains("response-secret"));
        assertFalse(encryptedText.contains("event-secret"));

        McpAuditStore restored = new McpAuditStore();
        restored.enablePersistence(journal, "test-bearer-token");
        McpAuditStore.Snapshot snapshot = restored.snapshot();
        assertEquals(1, snapshot.toolCalls().size());
        assertEquals(1, snapshot.activeHttpEntries().size());
        assertEquals(1, snapshot.operationEvents().size());
        assertTrue(snapshot.toolCalls().get(0).detail().fullArguments().contains("hunter2"));
        assertTrue(snapshot.toolCalls().get(0).detail().fullResult().contains("response-secret"));
        assertTrue(snapshot.operationEvents().get(0).fullDetails().contains("event-secret"));
        assertArrayEquals(
                HttpEvidenceFixtures.exchange(9, true).request().raw(),
                snapshot.activeHttpEntries().get(0).requestBytes());
        assertTrue(restored.persistenceEnabled());
        restored.recordToolCall(
                Instant.parse("2026-07-15T00:00:02Z"),
                "client",
                "session",
                "server_status",
                Map.of(),
                Map.of("state", "RUNNING"),
                null,
                1);
        restored.close();

        McpAuditStore overwritten = new McpAuditStore();
        overwritten.enablePersistence(journal, "test-bearer-token");
        assertEquals(2, overwritten.snapshot().toolCalls().size());
        overwritten.close();
    }

    @Test
    void rejectsWrongTokenAndMarksInterruptedCallsFailedAfterRestore() {
        Path journal = temporaryDirectory.resolve("interrupted.enc");
        McpAuditStore original = new McpAuditStore();
        original.enablePersistence(journal, "correct-token");
        original.beginToolCall(
                Instant.parse("2026-07-15T00:00:00Z"),
                "client",
                "session",
                "websocket_connect",
                Map.of("host", "example.test"));
        original.close();

        McpAuditStore wrongKey = new McpAuditStore();
        assertThrows(
                IllegalStateException.class,
                () -> wrongKey.enablePersistence(journal, "wrong-token"));
        assertFalse(wrongKey.persistenceEnabled());

        McpAuditStore restored = new McpAuditStore();
        restored.enablePersistence(journal, "correct-token");
        McpAuditStore.ToolCallEntry interrupted = restored.snapshot().toolCalls().get(0);
        assertEquals(McpAuditStore.OperationStatus.FAILED, interrupted.status());
        assertTrue(interrupted.error());
        assertTrue(interrupted.resultSummary().contains("扩展"));
        restored.close();
    }

    private static HttpSendCommand command(byte[] requestBytes) {
        return new HttpSendCommand(
                "example.test",
                443,
                true,
                requestBytes,
                5_000,
                HttpSendCommand.ProtocolMode.AUTO,
                true);
    }
}
