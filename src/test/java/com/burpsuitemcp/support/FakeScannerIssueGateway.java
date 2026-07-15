package com.burpsuitemcp.support;

import com.burpsuitemcp.port.ScannerIssueCriteria;
import com.burpsuitemcp.port.ScannerIssueData;
import com.burpsuitemcp.port.ScannerIssueGateway;
import com.burpsuitemcp.port.ScannerIssueSummary;

import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.function.Function;
import java.util.stream.Collectors;

public final class FakeScannerIssueGateway implements ScannerIssueGateway {

    private final List<ScannerIssueSummary> summaries;
    private final Map<String, ScannerIssueData> issues;

    public FakeScannerIssueGateway(List<ScannerIssueData> issues) {
        this.summaries = issues.stream().map(ScannerIssueData::summary).toList();
        this.issues = issues.stream().collect(Collectors.toMap(
                issue -> issue.summary().fingerprint(),
                Function.identity()));
    }

    @Override
    public List<ScannerIssueSummary> list(ScannerIssueCriteria criteria, int limit) {
        return summaries.stream()
                .filter(summary -> criteria.afterFingerprint() == null
                        || summary.fingerprint().compareTo(criteria.afterFingerprint()) > 0)
                .filter(summary -> !hasText(criteria.host())
                        || summary.host().toLowerCase(Locale.ROOT)
                        .contains(criteria.host().toLowerCase(Locale.ROOT)))
                .filter(summary -> !hasText(criteria.severity())
                        || summary.severity().equalsIgnoreCase(criteria.severity()))
                .filter(summary -> !hasText(criteria.confidence())
                        || summary.confidence().equalsIgnoreCase(criteria.confidence()))
                .filter(summary -> criteria.inScope() == null
                        || criteria.inScope() == summary.inScope())
                .filter(summary -> !hasText(criteria.searchText())
                        || summary.name().toLowerCase(Locale.ROOT)
                        .contains(criteria.searchText().toLowerCase(Locale.ROOT)))
                .sorted(Comparator.comparing(ScannerIssueSummary::fingerprint))
                .limit(limit)
                .toList();
    }

    @Override
    public Optional<ScannerIssueData> find(String fingerprint) {
        return Optional.ofNullable(issues.get(fingerprint));
    }

    private static boolean hasText(String value) {
        return value != null && !value.isBlank();
    }
}
