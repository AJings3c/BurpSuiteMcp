package com.burpsuitemcp.montoya;

import burp.api.montoya.core.Annotations;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.handler.TimingData;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.proxy.Proxy;
import burp.api.montoya.proxy.ProxyHttpRequestResponse;
import burp.api.montoya.scope.Scope;
import com.burpsuitemcp.port.HttpExchangeData;
import com.burpsuitemcp.port.ProxyHistoryCriteria;
import com.burpsuitemcp.port.ProxyHistoryGateway;
import com.burpsuitemcp.port.ProxyHttpExchangeSummary;

import java.time.Duration;
import java.time.Instant;
import java.time.ZonedDateTime;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;

public final class MontoyaProxyHistoryGateway implements ProxyHistoryGateway {

    private final Proxy proxy;
    private final Scope scope;

    public MontoyaProxyHistoryGateway(Proxy proxy, Scope scope) {
        this.proxy = Objects.requireNonNull(proxy);
        this.scope = Objects.requireNonNull(scope);
    }

    @Override
    public List<ProxyHttpExchangeSummary> list(ProxyHistoryCriteria criteria, int limit) {
        Objects.requireNonNull(criteria);
        if (limit < 1) {
            throw new IllegalArgumentException("limit must be positive");
        }

        return proxy.history().stream()
                .filter(exchange -> matches(exchange, criteria))
                .sorted(Comparator.comparingInt(ProxyHttpRequestResponse::id).reversed())
                .limit(limit)
                .map(this::toSummary)
                .toList();
    }

    @Override
    public Optional<HttpExchangeData> findByHistoryId(int historyId) {
        return proxy.history().stream()
                .filter(exchange -> exchange.id() == historyId)
                .findFirst()
                .map(this::toExchangeData);
    }

    private boolean matches(ProxyHttpRequestResponse exchange, ProxyHistoryCriteria criteria) {
        HttpRequest request = finalRequest(exchange);
        if (criteria.maximumHistoryIdExclusive() != null
                && exchange.id() >= criteria.maximumHistoryIdExclusive()) {
            return false;
        }
        if (hasText(criteria.host()) && !containsIgnoreCase(request.httpService().host(), criteria.host())) {
            return false;
        }
        if (hasText(criteria.method()) && !request.method().equalsIgnoreCase(criteria.method())) {
            return false;
        }
        if (criteria.statusCode() != null
                && (!exchange.hasResponse() || exchange.response().statusCode() != criteria.statusCode())) {
            return false;
        }
        if (hasText(criteria.mimeType())
                && (exchange.mimeType() == null
                || !exchange.mimeType().name().equalsIgnoreCase(criteria.mimeType()))) {
            return false;
        }

        boolean inScope = scope.isInScope(request.url());
        if (criteria.inScope() != null && criteria.inScope() != inScope) {
            return false;
        }
        return !hasText(criteria.searchText()) || exchange.contains(criteria.searchText(), false);
    }

    private ProxyHttpExchangeSummary toSummary(ProxyHttpRequestResponse exchange) {
        HttpRequest request = finalRequest(exchange);
        HttpResponse response = exchange.hasResponse() ? exchange.response() : null;
        TimingData timing = exchange.timingData();
        Annotations annotations = exchange.annotations();

        return new ProxyHttpExchangeSummary(
                exchange.id(),
                toInstant(exchange.time()),
                exchange.listenerPort(),
                exchange.edited(),
                request.method(),
                request.url(),
                request.httpService().host(),
                response == null ? null : (int) response.statusCode(),
                response != null,
                exchange.mimeType() == null ? null : exchange.mimeType().name(),
                request.toByteArray().length(),
                response == null ? null : response.toByteArray().length(),
                scope.isInScope(request.url()),
                annotationNotes(annotations),
                annotationHighlight(annotations),
                durationMillis(timing == null ? null : timing.timeBetweenRequestSentAndStartOfResponse()),
                durationMillis(timing == null ? null : timing.timeBetweenRequestSentAndEndOfResponse()));
    }

    private HttpExchangeData toExchangeData(ProxyHttpRequestResponse exchange) {
        HttpRequest request = finalRequest(exchange);
        HttpResponse response = exchange.hasResponse() ? exchange.response() : null;
        HttpService service = request.httpService();
        Annotations annotations = exchange.annotations();
        TimingData timing = exchange.timingData();

        return new HttpExchangeData(
                toInstant(exchange.time()),
                scope.isInScope(request.url()),
                new HttpExchangeData.ProxyMetadata(
                        exchange.id(),
                        exchange.listenerPort(),
                        exchange.edited(),
                        annotationNotes(annotations),
                        annotationHighlight(annotations)),
                new HttpExchangeData.Service(
                        service.host(),
                        service.port(),
                        service.secure(),
                        service.ipAddress()),
                new HttpExchangeData.Request(
                        request.method(),
                        request.url(),
                        request.pathWithoutQuery(),
                        request.query(),
                        request.httpVersion(),
                        request.contentType() == null ? null : request.contentType().name(),
                        headers(request.headers()),
                        request.body().getBytes(),
                        request.toByteArray().getBytes()),
                response == null ? null : new HttpExchangeData.Response(
                        response.statusCode(),
                        response.reasonPhrase(),
                        response.httpVersion(),
                        enumName(response.mimeType()),
                        enumName(response.statedMimeType()),
                        enumName(response.inferredMimeType()),
                        headers(response.headers()),
                        response.body().getBytes(),
                        response.toByteArray().getBytes()),
                timing == null ? null : new HttpExchangeData.Timing(
                        toInstant(timing.timeRequestSent()),
                        durationMillis(timing.timeBetweenRequestSentAndStartOfResponse()),
                        durationMillis(timing.timeBetweenRequestSentAndEndOfResponse()),
                        null));
    }

    private static HttpRequest finalRequest(ProxyHttpRequestResponse exchange) {
        HttpRequest request = exchange.finalRequest();
        return request == null ? exchange.request() : request;
    }

    private static List<HttpExchangeData.Header> headers(List<HttpHeader> headers) {
        return headers.stream()
                .map(header -> new HttpExchangeData.Header(header.name(), header.value()))
                .toList();
    }

    private static boolean containsIgnoreCase(String value, String expectedPart) {
        return value != null && value.toLowerCase(Locale.ROOT)
                .contains(expectedPart.toLowerCase(Locale.ROOT));
    }

    private static boolean hasText(String value) {
        return value != null && !value.isBlank();
    }

    private static String enumName(Enum<?> value) {
        return value == null ? null : value.name();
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

    private static Long durationMillis(Duration duration) {
        return duration == null ? null : duration.toMillis();
    }
}
