package com.burpsuitemcp.application;

import com.burpsuitemcp.evidence.EvidenceAccessException;
import com.burpsuitemcp.evidence.EvidenceStore;
import com.burpsuitemcp.support.FakeCollaboratorGateway;
import com.burpsuitemcp.support.FakeProxyHistoryGateway;
import com.burpsuitemcp.support.OastEvidenceFixtures;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CollaboratorEvidenceServiceTest {

    @Test
    void requiresOperatorEnablementAndNeverExposesTheSecretKey() {
        DataAccessPolicy disabled = new DataAccessPolicy(
                DataExposureProfile.REDACTED,
                ScopeMode.SUITE_SCOPE_ONLY,
                false,
                false);
        HttpEvidenceService disabledService = service(disabled, new FakeCollaboratorGateway(List.of()));
        assertEquals("OAST_DISABLED", assertThrows(
                EvidenceAccessException.class,
                disabledService::createCollaboratorClient).code());

        DataAccessPolicy enabled = new DataAccessPolicy(
                DataExposureProfile.REDACTED,
                ScopeMode.SUITE_SCOPE_ONLY,
                false,
                true);
        HttpEvidenceService service = service(enabled, new FakeCollaboratorGateway(List.of()));
        Map<String, Object> client = service.createCollaboratorClient();
        assertEquals(FakeCollaboratorGateway.CLIENT_HANDLE, client.get("client_handle"));
        assertEquals(false, client.get("secret_key_exposed"));
        assertFalse(client.toString().toLowerCase().contains("secret_key="));

        Map<String, Object> payload = service.generateCollaboratorPayload(
                FakeCollaboratorGateway.CLIENT_HANDLE,
                "sql-command-oob",
                true);
        assertNotNull(payload.get("payload"));
        assertNotNull(payload.get("correlation_id"));
        assertEquals("sql-command-oob", payload.get("custom_data"));
    }

    @Test
    void pollsDnsHttpAndSmtpAsDetailedUnifiedArtifacts() {
        DataAccessPolicy policy = new DataAccessPolicy(
                DataExposureProfile.FULL_FIDELITY,
                ScopeMode.SUITE_SCOPE_ONLY,
                false,
                true);
        FakeCollaboratorGateway gateway = new FakeCollaboratorGateway(List.of(
                OastEvidenceFixtures.dns(),
                OastEvidenceFixtures.http(),
                OastEvidenceFixtures.smtp()));
        HttpEvidenceService service = service(policy, gateway);

        OastPollResult first = service.pollCollaborator(
                FakeCollaboratorGateway.CLIENT_HANDLE,
                null,
                2);
        assertEquals(2, first.data().get("returned"));
        assertEquals(true, first.data().get("has_more"));
        assertEquals(2, first.artifactResourceUris().size());

        OastPollResult second = service.pollCollaborator(
                FakeCollaboratorGateway.CLIENT_HANDLE,
                (String) first.data().get("next_cursor"),
                2);
        assertEquals(1, second.data().get("returned"));
        assertEquals(false, second.data().get("has_more"));

        List<?> firstItems = (List<?>) first.data().get("items");
        String dnsArtifactId = (String) ((Map<?, ?>) firstItems.get(0)).get("artifact_id");
        ArtifactDocument dns = service.getArtifact(dnsArtifactId);
        Map<?, ?> dnsDetails = (Map<?, ?>) dns.data().get("dns");
        assertEquals("010203ff", dnsDetails.get("raw_query_hex"));
        assertArrayEquals(
                OastEvidenceFixtures.dns().dns().rawQuery(),
                service.readRaw(dnsArtifactId, "dns", 0, 64).bytes());

        String httpArtifactId = (String) ((Map<?, ?>) firstItems.get(1)).get("artifact_id");
        ArtifactDocument http = service.getArtifact(httpArtifactId);
        assertTrue(http.data().get("http") instanceof Map<?, ?>);
        assertEquals(4, http.linkedResourceUris().size());
        assertArrayEquals(
                OastEvidenceFixtures.http().http().request().raw(),
                service.readRaw(httpArtifactId, "request", 0, 1024).bytes());

        List<?> secondItems = (List<?>) second.data().get("items");
        String smtpArtifactId = (String) ((Map<?, ?>) secondItems.get(0)).get("artifact_id");
        ArtifactDocument smtp = service.getArtifact(smtpArtifactId);
        assertTrue(smtp.data().get("smtp").toString().contains("secret-value"));

        OastPollResult empty = service.pollCollaborator(
                FakeCollaboratorGateway.CLIENT_HANDLE,
                (String) second.data().get("next_cursor"),
                20);
        assertEquals(0, empty.data().get("returned"));
        assertNotNull(empty.data().get("next_cursor"));

        policy.setOastEnabled(false);
        assertEquals("OAST_DISABLED", assertThrows(
                EvidenceAccessException.class,
                () -> service.getArtifact(dnsArtifactId)).code());
    }

    @Test
    void redactsSmtpConversationAndWaitTimeoutReturnsAnEmptySuccess() {
        DataAccessPolicy policy = new DataAccessPolicy(
                DataExposureProfile.REDACTED,
                ScopeMode.SUITE_SCOPE_ONLY,
                false,
                true);
        FakeCollaboratorGateway gateway = new FakeCollaboratorGateway(List.of(OastEvidenceFixtures.smtp()));
        HttpEvidenceService service = service(policy, gateway);
        OastPollResult first = service.pollCollaborator(FakeCollaboratorGateway.CLIENT_HANDLE, null, 20);
        String artifactId = (String) ((Map<?, ?>) ((List<?>) first.data().get("items")).get(0))
                .get("artifact_id");
        ArtifactDocument smtp = service.getArtifact(artifactId);
        assertFalse(smtp.data().toString().contains("secret-value"));

        OastPollResult waited = service.waitForCollaborator(
                FakeCollaboratorGateway.CLIENT_HANDLE,
                (String) first.data().get("next_cursor"),
                20,
                0);
        assertEquals(0, waited.data().get("returned"));
    }

    private static HttpEvidenceService service(
            DataAccessPolicy policy,
            FakeCollaboratorGateway collaboratorGateway) {
        return new HttpEvidenceService(
                new FakeProxyHistoryGateway(List.of(), List.of()),
                new EvidenceStore(Duration.ofMinutes(30), 500),
                policy,
                "oast-test-principal",
                null,
                null,
                -1,
                collaboratorGateway);
    }
}
