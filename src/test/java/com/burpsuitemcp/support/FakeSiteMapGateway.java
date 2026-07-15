package com.burpsuitemcp.support;

import com.burpsuitemcp.port.HttpExchangeData;
import com.burpsuitemcp.port.SiteMapCriteria;
import com.burpsuitemcp.port.SiteMapGateway;
import com.burpsuitemcp.port.SiteMapSummary;

import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.function.Function;
import java.util.stream.Collectors;

public final class FakeSiteMapGateway implements SiteMapGateway {

    private final List<SiteMapSummary> summaries;
    private final Map<String, HttpExchangeData> exchanges;

    public FakeSiteMapGateway(List<SiteMapSummary> summaries, Map<String, HttpExchangeData> exchanges) {
        this.summaries = List.copyOf(summaries);
        this.exchanges = Map.copyOf(exchanges);
    }

    @Override
    public List<SiteMapSummary> list(SiteMapCriteria criteria, int limit) {
        return summaries.stream()
                .filter(summary -> criteria.afterFingerprint() == null
                        || summary.fingerprint().compareTo(criteria.afterFingerprint()) > 0)
                .filter(summary -> !hasText(criteria.host())
                        || summary.host().toLowerCase(Locale.ROOT)
                        .contains(criteria.host().toLowerCase(Locale.ROOT)))
                .filter(summary -> !hasText(criteria.method())
                        || summary.method().equalsIgnoreCase(criteria.method()))
                .filter(summary -> criteria.statusCode() == null
                        || criteria.statusCode().equals(summary.statusCode()))
                .filter(summary -> !hasText(criteria.mimeType())
                        || criteria.mimeType().equalsIgnoreCase(summary.mimeType()))
                .filter(summary -> criteria.inScope() == null
                        || criteria.inScope() == summary.inScope())
                .filter(summary -> !hasText(criteria.searchText())
                        || summary.url().contains(criteria.searchText()))
                .sorted(Comparator.comparing(SiteMapSummary::fingerprint))
                .limit(limit)
                .toList();
    }

    @Override
    public Optional<HttpExchangeData> find(String fingerprint) {
        return Optional.ofNullable(exchanges.get(fingerprint));
    }

    private static boolean hasText(String value) {
        return value != null && !value.isBlank();
    }
}
