package com.burpsuitemcp.montoya;

import burp.api.montoya.core.Annotations;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.proxy.Proxy;
import burp.api.montoya.proxy.ProxyWebSocketMessage;
import burp.api.montoya.scope.Scope;
import com.burpsuitemcp.port.HttpExchangeData;
import com.burpsuitemcp.port.WebSocketHistoryCriteria;
import com.burpsuitemcp.port.WebSocketHistoryGateway;
import com.burpsuitemcp.port.WebSocketMessageData;
import com.burpsuitemcp.port.WebSocketMessageSummary;

import java.time.Instant;
import java.time.ZonedDateTime;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;

public final class MontoyaWebSocketHistoryGateway implements WebSocketHistoryGateway {

    private final Proxy proxy;
    private final Scope scope;

    public MontoyaWebSocketHistoryGateway(Proxy proxy, Scope scope) {
        this.proxy = Objects.requireNonNull(proxy);
        this.scope = Objects.requireNonNull(scope);
    }

    @Override
    public List<WebSocketMessageSummary> list(WebSocketHistoryCriteria criteria, int limit) {
        Objects.requireNonNull(criteria);
        if (limit < 1) {
            throw new IllegalArgumentException("limit must be positive");
        }
        return proxy.webSocketHistory().stream()
                .filter(message -> matches(message, criteria))
                .sorted(Comparator.comparingInt(ProxyWebSocketMessage::id).reversed())
                .limit(limit)
                .map(this::toSummary)
                .toList();
    }

    @Override
    public Optional<WebSocketMessageData> find(int webSocketId, int messageId) {
        return proxy.webSocketHistory().stream()
                .filter(message -> message.webSocketId() == webSocketId && message.id() == messageId)
                .findFirst()
                .map(this::toData);
    }

    private boolean matches(ProxyWebSocketMessage message, WebSocketHistoryCriteria criteria) {
        HttpRequest upgrade = message.upgradeRequest();
        if (criteria.maximumMessageIdExclusive() != null
                && message.id() >= criteria.maximumMessageIdExclusive()) {
            return false;
        }
        if (hasText(criteria.host())
                && !upgrade.httpService().host().toLowerCase(Locale.ROOT)
                .contains(criteria.host().toLowerCase(Locale.ROOT))) {
            return false;
        }
        if (hasText(criteria.direction())
                && !message.direction().name().equalsIgnoreCase(criteria.direction())) {
            return false;
        }
        boolean inScope = scope.isInScope(upgrade.url());
        if (criteria.inScope() != null && criteria.inScope() != inScope) {
            return false;
        }
        return !hasText(criteria.searchText()) || message.contains(criteria.searchText(), false);
    }

    private WebSocketMessageSummary toSummary(ProxyWebSocketMessage message) {
        HttpRequest upgrade = message.upgradeRequest();
        Annotations annotations = message.annotations();
        byte[] edited = bytesOrNull(message.editedPayload());
        return new WebSocketMessageSummary(
                message.id(),
                message.webSocketId(),
                toInstant(message.time()),
                message.direction().name(),
                upgrade.httpService().host(),
                upgrade.url(),
                message.listenerPort(),
                scope.isInScope(upgrade.url()),
                message.payload().length(),
                edited == null ? null : edited.length,
                annotationNotes(annotations),
                annotationHighlight(annotations));
    }

    private WebSocketMessageData toData(ProxyWebSocketMessage message) {
        HttpRequest upgrade = message.upgradeRequest();
        HttpService service = upgrade.httpService();
        Annotations annotations = message.annotations();
        return new WebSocketMessageData(
                message.id(),
                message.webSocketId(),
                toInstant(message.time()),
                message.direction().name(),
                message.listenerPort(),
                scope.isInScope(upgrade.url()),
                annotationNotes(annotations),
                annotationHighlight(annotations),
                new HttpExchangeData.Service(
                        service.host(),
                        service.port(),
                        service.secure(),
                        service.ipAddress()),
                new HttpExchangeData.Request(
                        upgrade.method(),
                        upgrade.url(),
                        upgrade.pathWithoutQuery(),
                        upgrade.query(),
                        upgrade.httpVersion(),
                        upgrade.contentType() == null ? null : upgrade.contentType().name(),
                        headers(upgrade.headers()),
                        upgrade.body().getBytes(),
                        upgrade.toByteArray().getBytes()),
                message.payload().getBytes(),
                bytesOrNull(message.editedPayload()));
    }

    private static byte[] bytesOrNull(burp.api.montoya.core.ByteArray value) {
        return value == null ? null : value.getBytes();
    }

    private static List<HttpExchangeData.Header> headers(List<HttpHeader> headers) {
        return headers.stream()
                .map(header -> new HttpExchangeData.Header(header.name(), header.value()))
                .toList();
    }

    private static boolean hasText(String value) {
        return value != null && !value.isBlank();
    }

    private static String annotationNotes(Annotations annotations) {
        return annotations != null && annotations.hasNotes() ? annotations.notes() : null;
    }

    private static String annotationHighlight(Annotations annotations) {
        return annotations != null && annotations.hasHighlightColor()
                ? annotations.highlightColor().name()
                : null;
    }

    private static Instant toInstant(ZonedDateTime value) {
        return value == null ? null : value.toInstant();
    }
}
