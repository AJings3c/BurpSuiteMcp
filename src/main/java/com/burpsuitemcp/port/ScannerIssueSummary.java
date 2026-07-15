package com.burpsuitemcp.port;

public record ScannerIssueSummary(
        String fingerprint,
        String name,
        String baseUrl,
        String host,
        String severity,
        String confidence,
        boolean inScope,
        int httpEvidenceCount,
        int collaboratorInteractionCount,
        int definitionTypeIndex) {
}
