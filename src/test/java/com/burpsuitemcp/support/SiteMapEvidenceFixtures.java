package com.burpsuitemcp.support;

import com.burpsuitemcp.port.HttpExchangeData;
import com.burpsuitemcp.port.SiteMapSummary;

public final class SiteMapEvidenceFixtures {

    private SiteMapEvidenceFixtures() {
    }

    public static SiteMapSummary summary(char fingerprintCharacter, int id, boolean inScope) {
        return new SiteMapSummary(
                String.valueOf(fingerprintCharacter).repeat(64),
                "POST",
                "https://example.test/site-map/" + id,
                "example.test",
                200,
                true,
                "JSON",
                150,
                256,
                inScope,
                215L,
                340L);
    }

    public static HttpExchangeData exchange(int id, boolean inScope) {
        return HttpEvidenceFixtures.exchange(id, inScope);
    }
}
