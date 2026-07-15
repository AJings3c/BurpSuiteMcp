package com.burpsuitemcp.port;

import java.util.List;

public record ScannerIssueData(
        ScannerIssueSummary summary,
        String detail,
        String remediation,
        String definitionName,
        String definitionBackground,
        String definitionRemediation,
        String typicalSeverity,
        HttpExchangeData.Service service,
        List<ScannerHttpEvidence> httpEvidence,
        List<OastInteractionData> collaboratorInteractions) {

    public record MarkerRange(int startInclusive, int endExclusive) {
    }

    public record ScannerHttpEvidence(
            HttpExchangeData exchange,
            List<MarkerRange> requestMarkers,
            List<MarkerRange> responseMarkers) {
    }
}
