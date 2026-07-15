package com.burpsuitemcp.support;

import com.burpsuitemcp.port.WebSocketHistoryCriteria;
import com.burpsuitemcp.port.WebSocketHistoryGateway;
import com.burpsuitemcp.port.WebSocketMessageData;
import com.burpsuitemcp.port.WebSocketMessageSummary;

import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.function.Function;
import java.util.stream.Collectors;

public final class FakeWebSocketHistoryGateway implements WebSocketHistoryGateway {

    private final List<WebSocketMessageSummary> summaries;
    private final Map<String, WebSocketMessageData> messages;

    public FakeWebSocketHistoryGateway(
            List<WebSocketMessageSummary> summaries,
            List<WebSocketMessageData> messages) {
        this.summaries = List.copyOf(summaries);
        this.messages = messages.stream().collect(Collectors.toMap(
                message -> key(message.webSocketId(), message.messageId()),
                Function.identity()));
    }

    @Override
    public List<WebSocketMessageSummary> list(WebSocketHistoryCriteria criteria, int limit) {
        return summaries.stream()
                .filter(summary -> criteria.maximumMessageIdExclusive() == null
                        || summary.messageId() < criteria.maximumMessageIdExclusive())
                .filter(summary -> !hasText(criteria.host())
                        || summary.host().toLowerCase(Locale.ROOT)
                        .contains(criteria.host().toLowerCase(Locale.ROOT)))
                .filter(summary -> !hasText(criteria.direction())
                        || summary.direction().equalsIgnoreCase(criteria.direction()))
                .filter(summary -> criteria.inScope() == null
                        || criteria.inScope() == summary.inScope())
                .filter(summary -> !hasText(criteria.searchText())
                        || summary.url().contains(criteria.searchText()))
                .sorted(Comparator.comparingInt(WebSocketMessageSummary::messageId).reversed())
                .limit(limit)
                .toList();
    }

    @Override
    public Optional<WebSocketMessageData> find(int webSocketId, int messageId) {
        return Optional.ofNullable(messages.get(key(webSocketId, messageId)));
    }

    private static String key(int webSocketId, int messageId) {
        return webSocketId + ":" + messageId;
    }

    private static boolean hasText(String value) {
        return value != null && !value.isBlank();
    }
}
