package com.burpsuitemcp.montoya;

import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.handler.TimingData;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.scope.Scope;
import burp.api.montoya.sitemap.SiteMap;
import com.burpsuitemcp.port.HttpExchangeData;
import com.burpsuitemcp.port.SiteMapCriteria;
import com.burpsuitemcp.port.SiteMapGateway;
import com.burpsuitemcp.port.SiteMapSummary;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.time.Instant;
import java.time.ZonedDateTime;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;

public final class MontoyaSiteMapGateway implements SiteMapGateway {

    private final SiteMap siteMap;
    private final Scope scope;

    public MontoyaSiteMapGateway(SiteMap siteMap, Scope scope) {
        this.siteMap = Objects.requireNonNull(siteMap);
        this.scope = Objects.requireNonNull(scope);
    }

    @Override
    public List<SiteMapSummary> list(SiteMapCriteria criteria, int limit) {
        Objects.requireNonNull(criteria);
        if (limit < 1) {
            throw new IllegalArgumentException("limit must be positive");
        }
        return siteMap.requestResponses().stream()
                .map(exchange -> new ExchangeWithFingerprint(exchange, fingerprint(exchange)))
                .filter(value -> matches(value, criteria))
                .sorted(Comparator.comparing(ExchangeWithFingerprint::fingerprint))
                .limit(limit)
                .map(value -> toSummary(value.exchange(), value.fingerprint()))
                .toList();
    }

    @Override
    public Optional<HttpExchangeData> find(String fingerprint) {
        return siteMap.requestResponses().stream()
                .filter(exchange -> fingerprint(exchange).equals(fingerprint))
                .findFirst()
                .map(this::toData);
    }

    private boolean matches(ExchangeWithFingerprint value, SiteMapCriteria criteria) {
        HttpRequestResponse exchange = value.exchange();
        HttpRequest request = exchange.request();
        HttpResponse response = exchange.hasResponse() ? exchange.response() : null;
        if (criteria.afterFingerprint() != null
                && value.fingerprint().compareTo(criteria.afterFingerprint()) <= 0) {
            return false;
        }
        if (hasText(criteria.host()) && !containsIgnoreCase(request.httpService().host(), criteria.host())) {
            return false;
        }
        if (hasText(criteria.method()) && !request.method().equalsIgnoreCase(criteria.method())) {
            return false;
        }
        if (criteria.statusCode() != null
                && (response == null || response.statusCode() != criteria.statusCode())) {
            return false;
        }
        if (hasText(criteria.mimeType())
                && (response == null || response.mimeType() == null
                || !response.mimeType().name().equalsIgnoreCase(criteria.mimeType()))) {
            return false;
        }
        boolean inScope = scope.isInScope(request.url());
        if (criteria.inScope() != null && criteria.inScope() != inScope) {
            return false;
        }
        return !hasText(criteria.searchText()) || exchange.contains(criteria.searchText(), false);
    }

    private SiteMapSummary toSummary(HttpRequestResponse exchange, String fingerprint) {
        HttpRequest request = exchange.request();
        HttpResponse response = exchange.hasResponse() ? exchange.response() : null;
        TimingData timing = exchange.timingData().orElse(null);
        return new SiteMapSummary(
                fingerprint,
                request.method(),
                request.url(),
                request.httpService().host(),
                response == null ? null : (int) response.statusCode(),
                response != null,
                response == null || response.mimeType() == null ? null : response.mimeType().name(),
                request.toByteArray().length(),
                response == null ? null : response.toByteArray().length(),
                scope.isInScope(request.url()),
                timing == null ? null : durationMillis(timing.timeBetweenRequestSentAndStartOfResponse()),
                timing == null ? null : durationMillis(timing.timeBetweenRequestSentAndEndOfResponse()));
    }

    private HttpExchangeData toData(HttpRequestResponse exchange) {
        HttpRequest request = exchange.request();
        HttpResponse response = exchange.hasResponse() ? exchange.response() : null;
        HttpService service = exchange.httpService();
        TimingData timing = exchange.timingData().orElse(null);
        return new HttpExchangeData(
                timing == null ? null : toInstant(timing.timeRequestSent()),
                scope.isInScope(request.url()),
                null,
                new HttpExchangeData.Service(
                        service.host(), service.port(), service.secure(), service.ipAddress()),
                new HttpExchangeData.Request(
                        request.method(), request.url(), request.pathWithoutQuery(), request.query(),
                        request.httpVersion(),
                        request.contentType() == null ? null : request.contentType().name(),
                        headers(request.headers()), request.body().getBytes(), request.toByteArray().getBytes()),
                response == null ? null : new HttpExchangeData.Response(
                        response.statusCode(), response.reasonPhrase(), response.httpVersion(),
                        enumName(response.mimeType()), enumName(response.statedMimeType()),
                        enumName(response.inferredMimeType()), headers(response.headers()),
                        response.body().getBytes(), response.toByteArray().getBytes()),
                timing == null ? null : new HttpExchangeData.Timing(
                        toInstant(timing.timeRequestSent()),
                        durationMillis(timing.timeBetweenRequestSentAndStartOfResponse()),
                        durationMillis(timing.timeBetweenRequestSentAndEndOfResponse()),
                        null));
    }

    private static String fingerprint(HttpRequestResponse exchange) {
        String responseHash = exchange.hasResponse()
                ? sha256(exchange.response().toByteArray().getBytes())
                : "no-response";
        String canonical = exchange.httpService().host() + '|'
                + exchange.httpService().port() + '|'
                + exchange.httpService().secure() + '|'
                + sha256(exchange.request().toByteArray().getBytes()) + '|'
                + responseHash;
        return sha256(canonical.getBytes(StandardCharsets.UTF_8));
    }

    private static List<HttpExchangeData.Header> headers(List<HttpHeader> headers) {
        return headers.stream()
                .map(header -> new HttpExchangeData.Header(header.name(), header.value()))
                .toList();
    }

    private static String sha256(byte[] bytes) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
        }
        catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException("SHA-256 is unavailable", exception);
        }
    }

    private static boolean hasText(String value) {
        return value != null && !value.isBlank();
    }

    private static boolean containsIgnoreCase(String value, String expected) {
        return value != null && value.toLowerCase(Locale.ROOT)
                .contains(expected.toLowerCase(Locale.ROOT));
    }

    private static String enumName(Enum<?> value) {
        return value == null ? null : value.name();
    }

    private static Instant toInstant(ZonedDateTime value) {
        return value == null ? null : value.toInstant();
    }

    private static Long durationMillis(Duration duration) {
        return duration == null ? null : duration.toMillis();
    }

    private record ExchangeWithFingerprint(HttpRequestResponse exchange, String fingerprint) {
    }
}
