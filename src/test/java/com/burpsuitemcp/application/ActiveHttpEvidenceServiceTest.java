package com.burpsuitemcp.application;

import com.burpsuitemcp.evidence.EvidenceAccessException;
import com.burpsuitemcp.evidence.EvidenceStore;
import com.burpsuitemcp.support.FakeProxyHistoryGateway;
import com.burpsuitemcp.support.ScriptedHttpGateway;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ActiveHttpEvidenceServiceTest {

    @Test
    void requiresOperatorEnablementAndBurpScope() {
        DataAccessPolicy disabledPolicy = new DataAccessPolicy(
                DataExposureProfile.REDACTED,
                ScopeMode.SUITE_SCOPE_ONLY,
                false);
        HttpEvidenceService disabledService = service(
                disabledPolicy,
                new ScriptedHttpGateway(true, Map.of("baseline", List.of(outcome(100)))));
        assertEquals("ACTIVE_REQUESTS_DISABLED", assertThrows(
                EvidenceAccessException.class,
                () -> disabledService.sendHttp(request("baseline"))).code());

        DataAccessPolicy enabledPolicy = new DataAccessPolicy(
                DataExposureProfile.REDACTED,
                ScopeMode.ALL_PROXY_HISTORY,
                true);
        HttpEvidenceService outOfScopeService = service(
                enabledPolicy,
                new ScriptedHttpGateway(false, Map.of("baseline", List.of(outcome(100)))));
        assertEquals("TARGET_OUT_OF_SCOPE", assertThrows(
                EvidenceAccessException.class,
                () -> outOfScopeService.sendHttp(request("baseline"))).code());

        HttpSendRequest selfTarget = new HttpSendRequest(
                "[::1]",
                9876,
                false,
                "GET /mcp HTTP/1.1\r\nHost: localhost\r\n\r\n".getBytes(StandardCharsets.UTF_8),
                1_000,
                "HTTP_1",
                false);
        HttpEvidenceService selfBlockingService = service(
                enabledPolicy,
                new ScriptedHttpGateway(true, Map.of("mcp", List.of(outcome(1)))));
        assertEquals("MCP_ENDPOINT_BLOCKED", assertThrows(
                EvidenceAccessException.class,
                () -> selfBlockingService.sendHttp(selfTarget)).code());
    }

    @Test
    void sendsAndStoresAnActiveExchangeWithExactElapsedTimingAndRawBytes() {
        DataAccessPolicy policy = new DataAccessPolicy(
                DataExposureProfile.FULL_FIDELITY,
                ScopeMode.SUITE_SCOPE_ONLY,
                true);
        ScriptedHttpGateway gateway = new ScriptedHttpGateway(
                true,
                Map.of("baseline", List.of(new ScriptedHttpGateway.Outcome(120L, 180L, 195L, true, null))));
        HttpEvidenceService service = service(policy, gateway);

        HttpSendRequest request = request("baseline");
        ArtifactDocument document = service.sendHttp(request);
        assertEquals("ACTIVE_SEND", document.data().get("source"));
        assertEquals(null, document.data().get("proxy"));
        Map<?, ?> timing = (Map<?, ?>) document.data().get("timing");
        assertEquals(0.12, timing.get("time_to_first_byte_seconds"));
        assertEquals(0.195, timing.get("extension_elapsed_seconds"));

        String artifactId = (String) document.data().get("artifact_id");
        ArtifactChunk raw = service.readRaw(artifactId, "request", 0, 1024);
        assertArrayEquals(request.requestBytes(), raw.bytes());
        assertTrue(raw.eof());
    }

    @Test
    void comparesInterleavedSamplesAndReportsObservedDelayInSeconds() {
        DataAccessPolicy policy = new DataAccessPolicy(
                DataExposureProfile.REDACTED,
                ScopeMode.SUITE_SCOPE_ONLY,
                true);
        ScriptedHttpGateway gateway = new ScriptedHttpGateway(true, Map.of(
                "baseline", List.of(outcome(80), outcome(100), outcome(110), outcome(90)),
                "probe", List.of(outcome(2080), outcome(2100), outcome(2110), outcome(2090))));
        HttpEvidenceService service = service(policy, gateway);

        TimingCompareResult result = service.compareTiming(new HttpTimingCompareRequest(
                request("baseline"),
                request("probe"),
                1,
                3,
                TimingMetric.TTFB,
                2_000L));

        assertEquals(2.0, result.data().get("observed_delay_seconds"));
        assertEquals(2_000.0, result.data().get("delta_median_ms"));
        assertEquals(6, result.data().get("completed_samples"));
        assertEquals(0L, result.data().get("failed_samples"));
        assertEquals(7, result.artifactResourceUris().size());
        assertEquals(List.of(
                "baseline", "probe",
                "baseline", "probe",
                "probe", "baseline",
                "baseline", "probe"), gateway.sendOrder());
    }

    @Test
    void preservesNoResponseAndFailedSamplesInsteadOfDroppingThem() {
        DataAccessPolicy policy = new DataAccessPolicy(
                DataExposureProfile.REDACTED,
                ScopeMode.SUITE_SCOPE_ONLY,
                true);
        ScriptedHttpGateway gateway = new ScriptedHttpGateway(true, Map.of(
                "baseline", List.of(outcome(100), outcome(105), outcome(95)),
                "probe", List.of(outcome(2_100), ScriptedHttpGateway.Outcome.noResponse(30_000),
                        ScriptedHttpGateway.Outcome.failure("connection reset"))));
        HttpEvidenceService service = service(policy, gateway);

        TimingCompareResult result = service.compareTiming(new HttpTimingCompareRequest(
                request("baseline"), request("probe"), 0, 3, TimingMetric.TTFB, null));

        assertEquals(4, result.data().get("completed_samples"));
        assertEquals(1L, result.data().get("timeout_samples"));
        assertEquals(2L, result.data().get("failed_samples"));
        Map<?, ?> probe = (Map<?, ?>) result.data().get("probe");
        assertTrue(probe.toString().contains("NO_RESPONSE"));
        assertTrue(probe.toString().contains("FAILED"));
        assertTrue(probe.toString().contains("connection reset"));
        assertFalse(result.artifactResourceUris().isEmpty());
    }

    @Test
    void acceptsHttpArtifactInputAndRegistersTimingExperimentArtifact() {
        DataAccessPolicy policy = new DataAccessPolicy(
                DataExposureProfile.REDACTED,
                ScopeMode.SUITE_SCOPE_ONLY,
                true);
        ScriptedHttpGateway gateway = new ScriptedHttpGateway(true, Map.of(
                "baseline", List.of(outcome(100), outcome(100)),
                "probe", List.of(outcome(2_100))));
        HttpEvidenceService service = service(policy, gateway);
        ArtifactDocument baseline = service.sendHttp(request("baseline"));
        String baselineArtifactId = (String) baseline.data().get("artifact_id");

        TimingCompareResult result = service.compareTiming(new HttpTimingCompareRequest(
                HttpTimingInput.artifact(baselineArtifactId),
                HttpTimingInput.request(request("probe")),
                0,
                1,
                TimingMetric.TTFB,
                2_000L));

        assertEquals("TIMING_EXPERIMENT", result.data().get("type"));
        assertEquals(baselineArtifactId, result.data().get("baseline_input_artifact_id"));
        assertEquals(3, result.artifactResourceUris().size());
        ArtifactDocument experiment = service.getArtifact((String) result.data().get("artifact_id"));
        assertEquals("TIMING_EXPERIMENT", experiment.data().get("source"));
        assertEquals(2, experiment.linkedResourceUris().size());
        assertEquals(2.0, experiment.data().get("observed_delay_seconds"));
    }

    private static HttpEvidenceService service(DataAccessPolicy policy, ScriptedHttpGateway gateway) {
        return new HttpEvidenceService(
                new FakeProxyHistoryGateway(List.of(), List.of()),
                new EvidenceStore(Duration.ofMinutes(30), 500),
                policy,
                "active-test-principal",
                gateway,
                "127.0.0.1",
                9876);
    }

    private static HttpSendRequest request(String marker) {
        String raw = "GET /" + marker + " HTTP/1.1\r\nHost: example.test\r\n\r\n";
        return new HttpSendRequest(
                "example.test",
                443,
                true,
                raw.getBytes(StandardCharsets.UTF_8),
                30_000,
                "AUTO",
                true);
    }

    private static ScriptedHttpGateway.Outcome outcome(long timeToFirstByteMs) {
        return ScriptedHttpGateway.Outcome.success(timeToFirstByteMs, timeToFirstByteMs + 50);
    }
}
