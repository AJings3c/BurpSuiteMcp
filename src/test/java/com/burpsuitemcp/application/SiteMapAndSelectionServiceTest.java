package com.burpsuitemcp.application;

import com.burpsuitemcp.evidence.EvidenceAccessException;
import com.burpsuitemcp.evidence.EvidenceStore;
import com.burpsuitemcp.port.HttpExchangeData;
import com.burpsuitemcp.port.SiteMapSummary;
import com.burpsuitemcp.support.FakeProxyHistoryGateway;
import com.burpsuitemcp.support.FakeSiteMapGateway;
import com.burpsuitemcp.support.SiteMapEvidenceFixtures;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

class SiteMapAndSelectionServiceTest {

    @Test
    void paginatesSiteMapAndReturnsFullHttpArtifacts() {
        DataAccessPolicy policy = new DataAccessPolicy(
                DataExposureProfile.FULL_FIDELITY,
                ScopeMode.SUITE_SCOPE_ONLY);
        OperatorSelectionStore selections = new OperatorSelectionStore(Duration.ofMinutes(30), 20, 100);
        HttpEvidenceService service = service(policy, selections, true);

        SiteMapPage first = service.listSiteMap(new SiteMapRequest(
                null, 1, "example", "POST", 200, "JSON", null, null));
        assertEquals(1, first.items().size());
        assertNotNull(first.nextCursor());
        String artifactId = (String) first.items().get(0).get("artifact_id");
        ArtifactDocument document = service.getHttpExchange(artifactId);
        assertEquals("SITE_MAP", document.data().get("source"));
        assertEquals(2.15, ((Map<?, ?>) document.data().get("timing"))
                .get("time_to_first_byte_seconds"));
        assertArrayEquals(
                SiteMapEvidenceFixtures.exchange(61, true).request().raw(),
                service.readRaw(artifactId, "request", 0, 1024).bytes());

        SiteMapPage second = service.listSiteMap(new SiteMapRequest(
                first.nextCursor(), 1, "example", "POST", 200, "JSON", null, null));
        assertEquals(1, second.items().size());
    }

    @Test
    void capturesExplicitOperatorSelectionsAndRechecksScope() {
        DataAccessPolicy policy = new DataAccessPolicy(
                DataExposureProfile.FULL_FIDELITY,
                ScopeMode.ALL_PROXY_HISTORY);
        OperatorSelectionStore selections = new OperatorSelectionStore(Duration.ofMinutes(30), 20, 100);
        HttpExchangeData inScope = SiteMapEvidenceFixtures.exchange(71, true);
        HttpExchangeData outOfScope = SiteMapEvidenceFixtures.exchange(72, false);
        OperatorSelectionStore.Selection captured = selections.capture(
                "REPEATER:MESSAGE_EDITOR_REQUEST",
                List.of(inScope, outOfScope));
        HttpEvidenceService service = service(policy, selections, true);

        assertEquals(1, ((List<?>) service.listOperatorSelections().get("selections")).size());
        OperatorSelectionResult result = service.getOperatorSelection(captured.selectionId());
        assertEquals(2, result.data().get("returned"));
        String outOfScopeArtifact = (String) ((Map<?, ?>) ((List<?>) result.data().get("items")).get(1))
                .get("artifact_id");

        policy.setScopeMode(ScopeMode.SUITE_SCOPE_ONLY);
        assertEquals("SCOPE_POLICY_DENIED", assertThrows(
                EvidenceAccessException.class,
                () -> service.getArtifact(outOfScopeArtifact)).code());
        OperatorSelectionResult restricted = service.getOperatorSelection(captured.selectionId());
        assertEquals(1, restricted.data().get("returned"));
    }

    private static HttpEvidenceService service(
            DataAccessPolicy policy,
            OperatorSelectionStore selections,
            boolean inScope) {
        SiteMapSummary first = SiteMapEvidenceFixtures.summary('a', 61, inScope);
        SiteMapSummary second = SiteMapEvidenceFixtures.summary('b', 62, inScope);
        FakeSiteMapGateway siteMap = new FakeSiteMapGateway(
                List.of(first, second),
                Map.of(
                        first.fingerprint(), SiteMapEvidenceFixtures.exchange(61, inScope),
                        second.fingerprint(), SiteMapEvidenceFixtures.exchange(62, inScope)));
        return new HttpEvidenceService(
                new FakeProxyHistoryGateway(List.of(), List.of()),
                new EvidenceStore(Duration.ofMinutes(30), 500),
                policy,
                "site-map-selection-principal",
                null,
                null,
                -1,
                null,
                null,
                null,
                siteMap,
                selections);
    }
}
