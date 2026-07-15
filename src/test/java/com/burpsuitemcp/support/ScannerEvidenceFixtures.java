package com.burpsuitemcp.support;

import com.burpsuitemcp.port.HttpExchangeData;
import com.burpsuitemcp.port.OastInteractionData;
import com.burpsuitemcp.port.ScannerIssueData;
import com.burpsuitemcp.port.ScannerIssueSummary;

import java.util.List;

public final class ScannerEvidenceFixtures {

    private ScannerEvidenceFixtures() {
    }

    public static ScannerIssueData issue(char fingerprintCharacter, boolean inScope) {
        String fingerprint = String.valueOf(fingerprintCharacter).repeat(64);
        ScannerIssueSummary summary = new ScannerIssueSummary(
                fingerprint,
                "SQL injection " + fingerprintCharacter,
                "https://example.test/items?id=1",
                "example.test",
                fingerprintCharacter == 'a' ? "HIGH" : "MEDIUM",
                "CERTAIN",
                inScope,
                1,
                1,
                1048832);
        HttpExchangeData exchange = HttpEvidenceFixtures.exchange(91, inScope);
        ScannerIssueData.ScannerHttpEvidence httpEvidence = new ScannerIssueData.ScannerHttpEvidence(
                exchange,
                List.of(new ScannerIssueData.MarkerRange(10, 20)),
                List.of(new ScannerIssueData.MarkerRange(30, 45)));
        OastInteractionData interaction = OastEvidenceFixtures.dns();
        return new ScannerIssueData(
                summary,
                "The parameter password=hunter2 is vulnerable. token=scanner-secret",
                "Use parameterized queries and remove token=remediation-secret",
                "SQL injection",
                "SQL injection allows database access with token=background-secret",
                "Use safe query APIs",
                "HIGH",
                new HttpExchangeData.Service("example.test", 443, true, "192.0.2.10"),
                List.of(httpEvidence),
                List.of(interaction));
    }
}
