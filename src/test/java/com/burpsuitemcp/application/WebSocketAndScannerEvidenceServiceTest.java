package com.burpsuitemcp.application;

import com.burpsuitemcp.evidence.EvidenceAccessException;
import com.burpsuitemcp.evidence.EvidenceStore;
import com.burpsuitemcp.port.ScannerIssueData;
import com.burpsuitemcp.port.WebSocketMessageData;
import com.burpsuitemcp.support.FakeProxyHistoryGateway;
import com.burpsuitemcp.support.FakeScannerIssueGateway;
import com.burpsuitemcp.support.FakeWebSocketHistoryGateway;
import com.burpsuitemcp.support.ScannerEvidenceFixtures;
import com.burpsuitemcp.support.WebSocketEvidenceFixtures;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class WebSocketAndScannerEvidenceServiceTest {

    @Test
    void paginatesWebSocketMessagesAndExposesExactPayloadOnlyInFullFidelity() {
        DataAccessPolicy policy = new DataAccessPolicy(
                DataExposureProfile.REDACTED,
                ScopeMode.SUITE_SCOPE_ONLY);
        HttpEvidenceService service = service(policy, true);

        WebSocketHistoryPage first = service.listWebSocketHistory(new WebSocketHistoryRequest(
                null, 2, null, null, null, null));
        assertEquals(2, first.items().size());
        assertNotNull(first.nextCursor());
        assertEquals(3, first.items().get(0).get("message_id"));

        WebSocketHistoryPage second = service.listWebSocketHistory(new WebSocketHistoryRequest(
                first.nextCursor(), 2, null, null, null, null));
        assertEquals(1, second.items().size());

        String artifactId = (String) first.items().get(0).get("artifact_id");
        ArtifactDocument redacted = service.getArtifact(artifactId);
        assertFalse(redacted.data().toString().contains("websocket-secret"));
        assertTrue(redacted.linkedResourceUris().isEmpty());

        policy.setProfile(DataExposureProfile.FULL_FIDELITY);
        ArtifactDocument full = service.getArtifact(artifactId);
        assertEquals(3, full.linkedResourceUris().size());
        WebSocketMessageData fixture = WebSocketEvidenceFixtures.message(3, true);
        assertArrayEquals(fixture.payload(), service.readRaw(artifactId, "payload", 0, 1024).bytes());
        assertArrayEquals(
                fixture.upgradeRequest().raw(),
                service.readRaw(artifactId, "request", 0, 1024).bytes());
        assertTrue(full.data().toString().contains("per-message RTT"));
    }

    @Test
    void rechecksWebSocketScopeWhenReadingAnArtifact() {
        DataAccessPolicy policy = new DataAccessPolicy(
                DataExposureProfile.REDACTED,
                ScopeMode.ALL_PROXY_HISTORY);
        HttpEvidenceService service = service(policy, false);
        String artifactId = (String) service.listWebSocketHistory(new WebSocketHistoryRequest(
                null, 1, null, null, false, null)).items().get(0).get("artifact_id");

        policy.setScopeMode(ScopeMode.SUITE_SCOPE_ONLY);
        assertEquals("SCOPE_POLICY_DENIED", assertThrows(
                EvidenceAccessException.class,
                () -> service.getArtifact(artifactId)).code());
    }

    @Test
    void returnsScannerDetailMarkersAndLinkedHttpAndOastEvidence() {
        DataAccessPolicy policy = new DataAccessPolicy(
                DataExposureProfile.REDACTED,
                ScopeMode.SUITE_SCOPE_ONLY,
                false,
                false);
        HttpEvidenceService service = service(policy, true);

        ScannerIssuePage first = service.listScannerIssues(new ScannerIssueRequest(
                null, 1, null, null, null, null, null));
        assertEquals(1, first.items().size());
        assertNotNull(first.nextCursor());
        assertEquals("HIGH", first.items().get(0).get("severity"));

        String issueArtifactId = (String) first.items().get(0).get("artifact_id");
        ArtifactDocument issue = service.getArtifact(issueArtifactId);
        assertFalse(issue.data().toString().contains("hunter2"));
        assertFalse(issue.data().toString().contains("scanner-secret"));
        assertEquals(2, issue.linkedResourceUris().size());

        List<?> httpEvidence = (List<?>) issue.data().get("http_evidence");
        Map<?, ?> httpLink = (Map<?, ?>) httpEvidence.get(0);
        assertEquals(1, httpLink.get("request_marker_count"));
        ArtifactDocument http = service.getArtifact((String) httpLink.get("artifact_id"));
        assertEquals("HTTP_EXCHANGE", http.data().get("type"));

        List<?> interactions = (List<?>) issue.data().get("collaborator_interactions");
        Map<?, ?> interactionLink = (Map<?, ?>) interactions.get(0);
        ArtifactDocument interaction = service.getArtifact((String) interactionLink.get("artifact_id"));
        assertEquals("DNS", interaction.data().get("interaction_type"));

        policy.setProfile(DataExposureProfile.FULL_FIDELITY);
        ArtifactDocument full = service.getArtifact(issueArtifactId);
        assertEquals(6, full.linkedResourceUris().size());
        ScannerIssueData fixture = ScannerEvidenceFixtures.issue('a', true);
        assertArrayEquals(
                fixture.detail().getBytes(StandardCharsets.UTF_8),
                service.readRaw(issueArtifactId, "issue_detail", 0, 1024).bytes());
    }

    @Test
    void rechecksScannerScopeForIssueAndLinkedEvidence() {
        DataAccessPolicy policy = new DataAccessPolicy(
                DataExposureProfile.REDACTED,
                ScopeMode.ALL_PROXY_HISTORY);
        HttpEvidenceService service = service(policy, false);
        String issueArtifactId = (String) service.listScannerIssues(new ScannerIssueRequest(
                null, 1, null, null, null, false, null)).items().get(0).get("artifact_id");
        ArtifactDocument issue = service.getArtifact(issueArtifactId);
        String httpArtifactId = (String) ((Map<?, ?>) ((List<?>) issue.data().get("http_evidence"))
                .get(0)).get("artifact_id");

        policy.setScopeMode(ScopeMode.SUITE_SCOPE_ONLY);
        assertEquals("SCOPE_POLICY_DENIED", assertThrows(
                EvidenceAccessException.class,
                () -> service.getArtifact(issueArtifactId)).code());
        assertEquals("SCOPE_POLICY_DENIED", assertThrows(
                EvidenceAccessException.class,
                () -> service.getArtifact(httpArtifactId)).code());
    }

    private static HttpEvidenceService service(DataAccessPolicy policy, boolean inScope) {
        List<WebSocketMessageData> messages = List.of(
                WebSocketEvidenceFixtures.message(1, inScope),
                WebSocketEvidenceFixtures.message(2, inScope),
                WebSocketEvidenceFixtures.message(3, inScope));
        FakeWebSocketHistoryGateway webSockets = new FakeWebSocketHistoryGateway(
                List.of(
                        WebSocketEvidenceFixtures.summary(1, inScope),
                        WebSocketEvidenceFixtures.summary(2, inScope),
                        WebSocketEvidenceFixtures.summary(3, inScope)),
                messages);
        FakeScannerIssueGateway scanner = new FakeScannerIssueGateway(List.of(
                ScannerEvidenceFixtures.issue('a', inScope),
                ScannerEvidenceFixtures.issue('b', inScope)));
        return new HttpEvidenceService(
                new FakeProxyHistoryGateway(List.of(), List.of()),
                new EvidenceStore(Duration.ofMinutes(30), 500),
                policy,
                "websocket-scanner-principal",
                null,
                null,
                -1,
                null,
                webSockets,
                scanner);
    }
}
