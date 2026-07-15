package com.burpsuitemcp.application;

import com.burpsuitemcp.evidence.EvidenceAccessException;
import com.burpsuitemcp.evidence.EvidenceStore;
import com.burpsuitemcp.port.HttpExchangeData;
import com.burpsuitemcp.port.ProxyHttpExchangeSummary;
import com.burpsuitemcp.support.FakeProxyHistoryGateway;
import com.burpsuitemcp.support.HttpEvidenceFixtures;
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

class HttpEvidenceServiceTest {

    @Test
    void paginatesHistoryWithStableArtifactsAndRedactsSensitiveEvidence() {
        DataAccessPolicy policy = new DataAccessPolicy(
                DataExposureProfile.REDACTED,
                ScopeMode.SUITE_SCOPE_ONLY);
        HttpEvidenceService service = service(policy, 3, true);

        ProxyHistoryPage first = service.listProxyHistory(new ProxyHistoryRequest(
                null, 2, null, null, null, null, null, null));
        assertEquals(2, first.entries().size());
        assertNotNull(first.nextCursor());
        assertEquals(3, first.entries().get(0).summary().historyId());

        ProxyHistoryPage second = service.listProxyHistory(new ProxyHistoryRequest(
                first.nextCursor(), 2, null, null, null, null, null, null));
        assertEquals(1, second.entries().size());
        assertEquals(1, second.entries().get(0).summary().historyId());

        String artifactId = first.entries().get(0).artifactId();
        ProxyHistoryPage repeated = service.listProxyHistory(new ProxyHistoryRequest(
                null, 1, null, null, null, null, null, null));
        assertEquals(artifactId, repeated.entries().get(0).artifactId());

        ArtifactDocument document = service.getHttpExchange(artifactId);
        Map<?, ?> request = (Map<?, ?>) document.data().get("request");
        List<?> headers = (List<?>) request.get("headers");
        assertTrue(headers.toString().contains("[REDACTED]"));
        assertFalse(headers.toString().contains("super-secret-token"));
        assertFalse(request.toString().contains("hunter2"));

        Map<?, ?> timing = (Map<?, ?>) document.data().get("timing");
        assertEquals(2.15, timing.get("time_to_first_byte_seconds"));
        assertEquals(3.4, timing.get("time_to_complete_seconds"));
        assertTrue(document.linkedResourceUris().isEmpty());
        assertEquals("FULL_FIDELITY_REQUIRED", assertThrows(
                EvidenceAccessException.class,
                () -> service.readRaw(artifactId, "request", 0, 64)).code());
    }

    @Test
    void exposesExactBoundedRawBytesOnlyAfterOperatorEnablesFullFidelity() {
        DataAccessPolicy policy = new DataAccessPolicy(
                DataExposureProfile.REDACTED,
                ScopeMode.SUITE_SCOPE_ONLY);
        HttpEvidenceService service = service(policy, 1, true);
        String artifactId = service.listProxyHistory(new ProxyHistoryRequest(
                null, null, null, null, null, null, null, null))
                .entries().get(0).artifactId();

        policy.setProfile(DataExposureProfile.FULL_FIDELITY);
        ArtifactDocument document = service.getHttpExchange(artifactId);
        assertEquals(4, document.linkedResourceUris().size());

        HttpExchangeData fixture = HttpEvidenceFixtures.exchange(1, true);
        ArtifactChunk first = service.readRaw(artifactId, "request", 0, 17);
        ArtifactChunk remainder = service.readRaw(artifactId, "request", first.nextOffset(), 256 * 1024);
        byte[] combined = new byte[first.bytes().length + remainder.bytes().length];
        System.arraycopy(first.bytes(), 0, combined, 0, first.bytes().length);
        System.arraycopy(remainder.bytes(), 0, combined, first.bytes().length, remainder.bytes().length);
        assertArrayEquals(fixture.request().raw(), combined);
        assertFalse(first.eof());
        assertTrue(remainder.eof());
        assertEquals(first.sha256(), remainder.sha256());
        assertArrayEquals(
                fixture.request().body(),
                service.readBody(artifactId, "request", 0, 1024).bytes());
    }

    @Test
    void searchesOnlyTheCurrentlyAllowedEvidenceView() {
        DataAccessPolicy policy = new DataAccessPolicy(
                DataExposureProfile.REDACTED,
                ScopeMode.SUITE_SCOPE_ONLY);
        HttpEvidenceService service = service(policy, 1, true);
        String artifactId = service.listProxyHistory(new ProxyHistoryRequest(
                        null, 1, null, null, null, null, null, null))
                .entries().get(0).artifactId();

        Map<String, Object> redacted = service.searchHttpExchange(
                artifactId, "password", "request", false, 10);
        assertEquals(1, redacted.get("returned"));
        assertFalse(redacted.toString().contains("hunter2"));
        assertEquals(0, service.searchHttpExchange(
                artifactId, "hunter2", "request", false, 10).get("returned"));

        policy.setProfile(DataExposureProfile.FULL_FIDELITY);
        Map<String, Object> full = service.searchHttpExchange(
                artifactId, "hunter2", "request", true, 10);
        assertEquals(1, full.get("returned"));
        assertEquals("BYTE", ((Map<?, ?>) ((List<?>) full.get("matches")).get(0))
                .get("offset_unit"));
    }

    @Test
    void rechecksScopeWhenAnArtifactIsRead() {
        DataAccessPolicy policy = new DataAccessPolicy(
                DataExposureProfile.REDACTED,
                ScopeMode.ALL_PROXY_HISTORY);
        HttpEvidenceService service = service(policy, 1, false);
        String artifactId = service.listProxyHistory(new ProxyHistoryRequest(
                null, null, null, null, null, null, false, null))
                .entries().get(0).artifactId();

        policy.setScopeMode(ScopeMode.SUITE_SCOPE_ONLY);
        assertEquals("SCOPE_POLICY_DENIED", assertThrows(
                EvidenceAccessException.class,
                () -> service.getHttpExchange(artifactId)).code());
    }

    private static HttpEvidenceService service(DataAccessPolicy policy, int count, boolean inScope) {
        List<ProxyHttpExchangeSummary> summaries = java.util.stream.IntStream.rangeClosed(1, count)
                .mapToObj(id -> HttpEvidenceFixtures.summary(id, inScope))
                .toList();
        List<HttpExchangeData> exchanges = java.util.stream.IntStream.rangeClosed(1, count)
                .mapToObj(id -> HttpEvidenceFixtures.exchange(id, inScope))
                .toList();
        return new HttpEvidenceService(
                new FakeProxyHistoryGateway(summaries, exchanges),
                new EvidenceStore(Duration.ofMinutes(30), 500),
                policy,
                "test-principal");
    }
}
