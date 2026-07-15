package com.burpsuitemcp.port;

public record ScannerIssueCriteria(
        String afterFingerprint,
        String host,
        String severity,
        String confidence,
        Boolean inScope,
        String searchText) {
}
