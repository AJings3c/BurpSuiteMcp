package com.burpsuitemcp.application;

import com.burpsuitemcp.audit.AuditOperationContext;
import com.burpsuitemcp.audit.McpAuditStore;
import com.burpsuitemcp.evidence.EvidenceAccessException;
import com.burpsuitemcp.evidence.EvidenceStore;
import com.burpsuitemcp.port.ActiveWebSocketGateway;
import com.burpsuitemcp.support.FakeActiveWebSocketGateway;
import com.burpsuitemcp.support.FakeProxyHistoryGateway;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ActiveWebSocketServiceTest {

    @Test
    void requiresOperatorEnablementCurrentScopeAndBlocksMcpEndpoint() {
        Fixture disabled = fixture(false, true, 9876);
        assertEquals("ACTIVE_WEBSOCKETS_DISABLED", assertThrows(
                EvidenceAccessException.class,
                () -> disabled.activeService.connect(request("example.test", 443))).code());

        Fixture outOfScope = fixture(true, false, 9876);
        assertEquals("TARGET_OUT_OF_SCOPE", assertThrows(
                EvidenceAccessException.class,
                () -> outOfScope.activeService.connect(request("example.test", 443))).code());

        Fixture selfTarget = fixture(true, true, 9876);
        assertEquals("MCP_ENDPOINT_BLOCKED", assertThrows(
                EvidenceAccessException.class,
                () -> selfTarget.activeService.connect(request("[::1]", 9876))).code());
    }

    @Test
    void sendsReceivesAndStoresExactTextAndBinaryEvidence() {
        Fixture fixture = fixture(true, true, 9876);
        Map<String, Object> connected = fixture.activeService.connect(request("example.test", 443));
        String sessionId = (String) connected.get("session_id");
        String handshakeArtifactId = (String) connected.get("handshake_artifact_id");
        assertEquals("OPEN", connected.get("state"));

        fixture.activeService.send(
                sessionId,
                ActiveWebSocketGateway.MessageType.TEXT,
                "client text".getBytes(StandardCharsets.UTF_8));
        fixture.activeService.send(
                sessionId,
                ActiveWebSocketGateway.MessageType.BINARY,
                new byte[] {0, 1, 2, (byte) 0xff});
        fixture.gateway.emitText("server text");
        fixture.gateway.emitBinary(new byte[] {9, 8, 7});

        Map<String, Object> first = fixture.activeService.receive(sessionId, null, 2);
        assertEquals(2, first.get("returned"));
        assertTrue((Boolean) first.get("truncated"));
        Map<String, Object> second = fixture.activeService.receive(
                sessionId,
                ((Number) first.get("next_cursor")).longValue(),
                10);
        assertEquals(2, second.get("returned"));
        assertFalse((Boolean) second.get("truncated"));

        List<?> messages = (List<?>) second.get("messages");
        Map<?, ?> serverText = (Map<?, ?>) messages.get(0);
        assertEquals("SERVER_TO_CLIENT", serverText.get("direction"));
        assertEquals("server text", serverText.get("payload_preview"));
        String serverTextArtifactId = (String) serverText.get("artifact_id");

        assertArrayEquals(
                upgradeRequest("example.test"),
                fixture.evidenceService.readRaw(handshakeArtifactId, "request", 0, 4096).bytes());
        assertArrayEquals(
                "server text".getBytes(StandardCharsets.UTF_8),
                fixture.evidenceService.readRaw(serverTextArtifactId, "payload", 0, 4096).bytes());
        assertEquals(
                "ACTIVE_WEBSOCKET_MESSAGE",
                fixture.evidenceService.getArtifact(serverTextArtifactId).data().get("type"));
        assertArrayEquals(
                "client text".getBytes(StandardCharsets.UTF_8),
                fixture.gateway.sentPayloads().get(0));
        assertArrayEquals(
                new byte[] {0, 1, 2, (byte) 0xff},
                fixture.gateway.sentPayloads().get(1));
    }

    @Test
    void disablingStopsNewSendsButStillAllowsStatusReceiveAndClose() {
        Fixture fixture = fixture(true, true, 9876);
        String sessionId = (String) fixture.activeService
                .connect(request("example.test", 443))
                .get("session_id");
        fixture.gateway.emitText("pending");
        fixture.policy.setActiveWebSocketsEnabled(false);

        assertEquals("ACTIVE_WEBSOCKETS_DISABLED", assertThrows(
                EvidenceAccessException.class,
                () -> fixture.activeService.send(
                        sessionId,
                        ActiveWebSocketGateway.MessageType.TEXT,
                        new byte[0])).code());
        assertEquals(1, fixture.activeService.receive(sessionId, null, 10).get("returned"));
        assertEquals("OPEN", fixture.activeService.status(sessionId).get("state"));
        assertEquals("CLOSED", fixture.activeService.closeSession(sessionId).get("state"));
        assertTrue(fixture.gateway.closed());
    }

    @Test
    void scopeTighteningRevokesSessionAndArtifactReads() {
        Fixture fixture = fixture(true, true, 9876);
        String sessionId = (String) fixture.activeService
                .connect(request("example.test", 443))
                .get("session_id");
        Map<String, Object> sent = fixture.activeService.send(
                sessionId,
                ActiveWebSocketGateway.MessageType.TEXT,
                "secret".getBytes(StandardCharsets.UTF_8));
        String artifactId = (String) ((Map<?, ?>) sent.get("message")).get("artifact_id");
        fixture.gateway.setInScope(false);

        assertEquals("TARGET_OUT_OF_SCOPE", assertThrows(
                EvidenceAccessException.class,
                () -> fixture.activeService.status(sessionId)).code());
        assertEquals("SCOPE_POLICY_DENIED", assertThrows(
                EvidenceAccessException.class,
                () -> fixture.evidenceService.getArtifact(artifactId)).code());
        assertEquals("CLOSED", fixture.activeService.closeSession(sessionId).get("state"));
    }

    @Test
    void redactedProfileMasksTextSecretsAndOmitsBinaryPreview() {
        Fixture fixture = fixture(true, true, 9876, DataExposureProfile.REDACTED);
        String sessionId = (String) fixture.activeService
                .connect(request("example.test", 443))
                .get("session_id");
        fixture.gateway.emitText("{\"token\":\"top-secret\"}");
        fixture.gateway.emitBinary(new byte[] {1, 2, 3});

        List<?> messages = (List<?>) fixture.activeService.receive(sessionId, null, 10).get("messages");
        Map<?, ?> text = (Map<?, ?>) messages.get(0);
        Map<?, ?> binary = (Map<?, ?>) messages.get(1);
        assertFalse(text.get("payload_preview").toString().contains("top-secret"));
        assertEquals("binary content is omitted in REDACTED profile", binary.get("payload_preview_omitted"));
        assertFalse(binary.containsKey("payload_preview"));
    }

    @Test
    void rejectsFutureCursorAndReportsEvictedHistory() {
        Fixture fixture = fixture(true, true, 9876, DataExposureProfile.FULL_FIDELITY, 2);
        String sessionId = (String) fixture.activeService
                .connect(request("example.test", 443))
                .get("session_id");
        fixture.gateway.emitText("one");
        fixture.gateway.emitText("two");
        fixture.gateway.emitText("three");

        Map<String, Object> received = fixture.activeService.receive(sessionId, 0L, 10);
        assertTrue((Boolean) received.get("history_truncated"));
        assertEquals(2L, received.get("first_available_sequence"));
        assertEquals(1L, received.get("evicted_message_count"));
        assertThrows(
                IllegalArgumentException.class,
                () -> fixture.activeService.receive(sessionId, 99L, 10));
    }

    @Test
    void recordsListenerEventsAgainstTheCreatingMcpOperation() {
        Fixture fixture = fixture(true, true, 9876);
        long operationId = fixture.auditStore.beginToolCall(
                Instant.parse("2026-07-15T00:00:00Z"),
                "client",
                "mcp-session",
                "websocket_connect",
                Map.of("host", "example.test"));
        Map<String, Object> connected;
        try (AuditOperationContext.Scope ignored = AuditOperationContext.open(operationId)) {
            connected = fixture.activeService.connect(request("example.test", 443));
        }
        fixture.auditStore.completeToolCall(operationId, connected, null, 10);

        fixture.gateway.emitText("server event");
        fixture.activeService.closeSession((String) connected.get("session_id"));

        List<McpAuditStore.AuditEventEntry> events = fixture.auditStore.relatedEvents(operationId);
        assertTrue(events.stream().anyMatch(event -> event.action().equals("SESSION_OPENED")));
        McpAuditStore.AuditEventEntry received = events.stream()
                .filter(event -> event.action().equals("MESSAGE_RECEIVED"))
                .findFirst()
                .orElseThrow();
        assertEquals(operationId, received.parentOperationId());
        assertTrue(received.fullDetails().contains("server event"));
        assertTrue(events.stream().anyMatch(event -> event.action().equals("SESSION_CLOSED")));
    }

    private static Fixture fixture(boolean enabled, boolean inScope, int blockedPort) {
        return fixture(enabled, inScope, blockedPort, DataExposureProfile.FULL_FIDELITY);
    }

    private static Fixture fixture(
            boolean enabled,
            boolean inScope,
            int blockedPort,
            DataExposureProfile profile) {
        return fixture(enabled, inScope, blockedPort, profile, 100);
    }

    private static Fixture fixture(
            boolean enabled,
            boolean inScope,
            int blockedPort,
            DataExposureProfile profile,
            int maximumMessages) {
        DataAccessPolicy policy = new DataAccessPolicy(
                profile,
                ScopeMode.SUITE_SCOPE_ONLY,
                false,
                false,
                false,
                enabled);
        EvidenceStore store = new EvidenceStore(Duration.ofMinutes(30), 500);
        FakeActiveWebSocketGateway gateway = new FakeActiveWebSocketGateway(inScope);
        McpAuditStore auditStore = new McpAuditStore();
        ActiveWebSocketService activeService = new ActiveWebSocketService(
                gateway,
                store,
                policy,
                "active-websocket-test-principal",
                "127.0.0.1",
                blockedPort,
                Duration.ofMinutes(30),
                20,
                maximumMessages,
                auditStore);
        HttpEvidenceService evidenceService = new HttpEvidenceService(
                new FakeProxyHistoryGateway(List.of(), List.of()),
                store,
                policy,
                "active-websocket-test-principal",
                null,
                "127.0.0.1",
                blockedPort,
                null,
                null,
                null,
                null,
                null,
                activeService);
        return new Fixture(policy, gateway, activeService, evidenceService, auditStore);
    }

    private static ActiveWebSocketConnectRequest request(String host, int port) {
        return new ActiveWebSocketConnectRequest(
                host,
                port,
                true,
                upgradeRequest(host));
    }

    private static byte[] upgradeRequest(String host) {
        return ("GET /socket HTTP/1.1\r\n"
                + "Host: " + host + "\r\n"
                + "Connection: Upgrade\r\n"
                + "Upgrade: websocket\r\n"
                + "Sec-WebSocket-Version: 13\r\n"
                + "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n")
                .getBytes(StandardCharsets.UTF_8);
    }

    private record Fixture(
            DataAccessPolicy policy,
            FakeActiveWebSocketGateway gateway,
            ActiveWebSocketService activeService,
            HttpEvidenceService evidenceService,
            McpAuditStore auditStore) {
    }
}
