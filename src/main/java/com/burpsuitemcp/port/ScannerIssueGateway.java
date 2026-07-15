package com.burpsuitemcp.port;

import java.util.List;
import java.util.Optional;

public interface ScannerIssueGateway {

    List<ScannerIssueSummary> list(ScannerIssueCriteria criteria, int limit);

    Optional<ScannerIssueData> find(String fingerprint);
}
