package com.burpsuitemcp.support;

import com.burpsuitemcp.port.HttpExchangeData;
import com.burpsuitemcp.port.ProxyHistoryCriteria;
import com.burpsuitemcp.port.ProxyHistoryGateway;
import com.burpsuitemcp.port.ProxyHttpExchangeSummary;

import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.function.Function;
import java.util.stream.Collectors;

public final class FakeProxyHistoryGateway implements ProxyHistoryGateway {

    private final List<ProxyHttpExchangeSummary> summaries;
    private final Map<Integer, HttpExchangeData> exchanges;

    public FakeProxyHistoryGateway(List<ProxyHttpExchangeSummary> summaries, List<HttpExchangeData> exchanges) {
        this.summaries = List.copyOf(summaries);
        this.exchanges = exchanges.stream().collect(Collectors.toMap(
                exchange -> exchange.proxy().historyId(),
                Function.identity()));
    }

    @Override
    public List<ProxyHttpExchangeSummary> list(ProxyHistoryCriteria criteria, int limit) {
        return summaries.stream()
                .filter(summary -> criteria.maximumHistoryIdExclusive() == null
                        || summary.historyId() < criteria.maximumHistoryIdExclusive())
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
                        || summary.url().toLowerCase(Locale.ROOT)
                        .contains(criteria.searchText().toLowerCase(Locale.ROOT)))
                .sorted(Comparator.comparingInt(ProxyHttpExchangeSummary::historyId).reversed())
                .limit(limit)
                .toList();
    }

    @Override
    public Optional<HttpExchangeData> findByHistoryId(int historyId) {
        return Optional.ofNullable(exchanges.get(historyId));
    }

    private static boolean hasText(String value) {
        return value != null && !value.isBlank();
    }
}
