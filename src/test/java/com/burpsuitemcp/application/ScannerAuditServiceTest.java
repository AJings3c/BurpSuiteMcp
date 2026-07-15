package com.burpsuitemcp.application;

import com.burpsuitemcp.audit.AuditOperationContext;
import com.burpsuitemcp.audit.McpAuditStore;
import com.burpsuitemcp.evidence.EvidenceAccessException;
import com.burpsuitemcp.evidence.EvidenceStore;
import com.burpsuitemcp.support.FakeProxyHistoryGateway;
import com.burpsuitemcp.support.FakeScannerAuditGateway;
import com.burpsuitemcp.support.HttpEvidenceFixtures;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ScannerAuditServiceTest {

    @Test
    void requiresOperatorEnablementAndCurrentSuiteScope() {
        DataAccessPolicy disabledPolicy = policy(ScopeMode.SUITE_SCOPE_ONLY, false);
        HttpEvidenceService disabledEvidence = evidence(disabledPolicy, 81, true);
        String disabledArtifact = artifactId(disabledEvidence);
        ScannerAuditService disabled = service(
                disabledEvidence, new FakeScannerAuditGateway(true), disabledPolicy, 10);
        assertEquals("SCANNER_AUDIT_DISABLED", assertThrows(
                EvidenceAccessException.class,
                () -> disabled.start(disabledArtifact)).code());

        DataAccessPolicy broadReadPolicy = policy(ScopeMode.ALL_PROXY_HISTORY, true);
        HttpEvidenceService broadReadEvidence = evidence(broadReadPolicy, 82, false);
        String outOfScopeArtifact = artifactId(broadReadEvidence);
        ScannerAuditService outOfScope = service(
                broadReadEvidence, new FakeScannerAuditGateway(false), broadReadPolicy, 10);
        assertEquals("TARGET_OUT_OF_SCOPE", assertThrows(
                EvidenceAccessException.class,
                () -> outOfScope.start(outOfScopeArtifact)).code());
    }

    @Test
    void startsReportsAndCancelsBoundedAuditTask() {
        DataAccessPolicy policy = policy(ScopeMode.SUITE_SCOPE_ONLY, true);
        HttpEvidenceService evidence = evidence(policy, 83, true);
        String artifactId = artifactId(evidence);
        FakeScannerAuditGateway gateway = new FakeScannerAuditGateway(true);
        ScannerAuditService service = service(evidence, gateway, policy, 10);

        Map<String, Object> started = service.start(artifactId);
        String taskId = (String) started.get("task_id");
        assertEquals(artifactId, started.get("target_artifact_id"));
        assertEquals(7, started.get("request_count"));
        assertEquals(2, started.get("issue_count"));
        assertArrayEquals(
                HttpEvidenceFixtures.exchange(83, true).request().raw(),
                gateway.lastCommand().requestBytes());
        assertEquals(1, service.list().get("returned"));

        ArtifactDocument taskArtifact = evidence.getArtifact((String) started.get("artifact_id"));
        assertEquals("SCANNER_TASK", taskArtifact.data().get("type"));
        assertEquals(3, taskArtifact.linkedResourceUris().size());
        Map<?, ?> firstIssue = (Map<?, ?>) ((List<?>) started.get("issues")).get(0);
        String issueArtifactId = (String) firstIssue.get("artifact_id");
        ArtifactDocument issueArtifact = evidence.getArtifact(issueArtifactId);
        assertEquals("SCANNER_TASK_ISSUE", issueArtifact.data().get("type"));
        assertEquals(1, issueArtifact.data().get("http_evidence_total"));
        assertEquals(1, issueArtifact.data().get("collaborator_interactions_total"));
        Map<?, ?> linkedHttp = (Map<?, ?>) ((List<?>) issueArtifact.data().get("http_evidence"))
                .get(0);
        assertArrayEquals(
                HttpEvidenceFixtures.exchange(91, true).request().raw(),
                evidence.readRaw((String) linkedHttp.get("artifact_id"), "request", 0, 4096).bytes());

        Map<String, Object> limited = service.status(taskId, 1);
        assertEquals(1, limited.get("returned_issues"));
        assertTrue((Boolean) limited.get("issues_truncated"));

        policy.setProfile(DataExposureProfile.REDACTED);
        Map<String, Object> redacted = service.status(taskId, 1);
        Map<?, ?> redactedIssue = (Map<?, ?>) ((List<?>) redacted.get("issues")).get(0);
        assertTrue(((String) redactedIssue.get("detail_preview")).contains("token=[REDACTED]"));

        gateway.setInScope(false);
        assertEquals("TARGET_OUT_OF_SCOPE", assertThrows(
                EvidenceAccessException.class,
                () -> service.status(taskId, null)).code());
        assertEquals("SCOPE_POLICY_DENIED", assertThrows(
                EvidenceAccessException.class,
                () -> evidence.getArtifact(issueArtifactId)).code());

        policy.setScannerAuditEnabled(false);
        Map<String, Object> cancelled = service.cancel(taskId);
        assertTrue((Boolean) cancelled.get("cancelled"));
        assertFalse((Boolean) cancelled.get("operator_enabled"));
        assertEquals("TARGET_OUT_OF_SCOPE", cancelled.get("issue_access"));
        assertEquals(0, cancelled.get("returned_issues"));
        assertTrue(gateway.tasks().get(0).cancelled());
    }

    @Test
    void cancelsEldestTaskWhenRegistryIsFull() {
        DataAccessPolicy policy = policy(ScopeMode.SUITE_SCOPE_ONLY, true);
        HttpEvidenceService evidence = evidence(policy, 84, true);
        String artifactId = artifactId(evidence);
        FakeScannerAuditGateway gateway = new FakeScannerAuditGateway(true);
        ScannerAuditService service = service(evidence, gateway, policy, 1);

        String firstTaskId = (String) service.start(artifactId).get("task_id");
        service.start(artifactId);

        assertTrue(gateway.tasks().get(0).cancelled());
        assertEquals("SCANNER_TASK_NOT_FOUND", assertThrows(
                EvidenceAccessException.class,
                () -> service.status(firstTaskId, null)).code());
    }

    @Test
    void recordsScannerLifecycleAgainstTheStartingMcpOperation() {
        DataAccessPolicy policy = policy(ScopeMode.SUITE_SCOPE_ONLY, true);
        HttpEvidenceService evidence = evidence(policy, 85, true);
        String artifactId = artifactId(evidence);
        McpAuditStore auditStore = new McpAuditStore();
        ScannerAuditService service = new ScannerAuditService(
                evidence,
                new FakeScannerAuditGateway(true),
                policy,
                "127.0.0.1",
                9876,
                Duration.ofHours(2),
                10,
                auditStore);
        long operationId = auditStore.beginToolCall(
                Instant.parse("2026-07-15T00:00:00Z"),
                "client",
                "mcp-session",
                "scanner_audit_start",
                Map.of("artifact_id", artifactId));
        Map<String, Object> started;
        try (AuditOperationContext.Scope ignored = AuditOperationContext.open(operationId)) {
            started = service.start(artifactId);
        }
        auditStore.completeToolCall(operationId, started, null, 20);
        service.cancel((String) started.get("task_id"));

        List<McpAuditStore.AuditEventEntry> events = auditStore.relatedEvents(operationId);
        assertTrue(events.stream().allMatch(event -> event.parentOperationId() == operationId));
        assertTrue(events.stream().anyMatch(event -> event.action().equals("TASK_STARTED")));
        McpAuditStore.AuditEventEntry progress = events.stream()
                .filter(event -> event.action().equals("TASK_PROGRESS_CHANGED"))
                .findFirst()
                .orElseThrow();
        assertTrue(progress.fullDetails().contains("request_count"));
        assertTrue(events.stream().anyMatch(event -> event.action().equals("TASK_CANCELLED")));
    }

    private static DataAccessPolicy policy(ScopeMode scopeMode, boolean scannerEnabled) {
        return new DataAccessPolicy(
                DataExposureProfile.FULL_FIDELITY,
                scopeMode,
                false,
                false,
                scannerEnabled);
    }

    private static HttpEvidenceService evidence(
            DataAccessPolicy policy,
            int historyId,
            boolean inScope) {
        return new HttpEvidenceService(
                new FakeProxyHistoryGateway(
                        List.of(HttpEvidenceFixtures.summary(historyId, inScope)),
                        List.of(HttpEvidenceFixtures.exchange(historyId, inScope))),
                new EvidenceStore(Duration.ofMinutes(30), 20),
                policy,
                "scanner-audit-test-principal");
    }

    private static String artifactId(HttpEvidenceService evidence) {
        return evidence.listProxyHistory(new ProxyHistoryRequest(
                        null, 1, null, null, null, null, null, null))
                .entries().get(0).artifactId();
    }

    private static ScannerAuditService service(
            HttpEvidenceService evidence,
            FakeScannerAuditGateway gateway,
            DataAccessPolicy policy,
            int maximumTasks) {
        return new ScannerAuditService(
                evidence,
                gateway,
                policy,
                "127.0.0.1",
                9876,
                Duration.ofHours(2),
                maximumTasks);
    }
}
