package com.burpsuitemcp.port;

import java.util.List;
import java.util.Objects;

public record ScannerAuditSnapshot(
        String statusMessage,
        int requestCount,
        int errorCount,
        int insertionPointCount,
        int issueCount,
        List<ScannerIssueData> issues) {

    public ScannerAuditSnapshot {
        issues = List.copyOf(Objects.requireNonNull(issues));
    }
}
