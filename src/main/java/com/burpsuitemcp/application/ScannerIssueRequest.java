package com.burpsuitemcp.application;

public record ScannerIssueRequest(
        String cursor,
        Integer pageSize,
        String host,
        String severity,
        String confidence,
        Boolean inScope,
        String searchText) {
}
