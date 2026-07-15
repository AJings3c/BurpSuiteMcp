package com.burpsuitemcp.montoya;

import burp.api.montoya.http.Http;
import burp.api.montoya.http.HttpMode;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.RequestOptions;
import burp.api.montoya.http.RedirectionMode;
import burp.api.montoya.http.handler.TimingData;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.scope.Scope;
import com.burpsuitemcp.audit.McpAuditStore;
import com.burpsuitemcp.port.HttpExchangeData;
import com.burpsuitemcp.port.HttpGateway;
import com.burpsuitemcp.port.HttpSendCommand;

import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.time.ZonedDateTime;
import java.util.Base64;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

import static burp.api.montoya.core.ByteArray.byteArray;
import static burp.api.montoya.http.HttpService.httpService;
import static burp.api.montoya.http.RequestOptions.requestOptions;
import static burp.api.montoya.http.message.requests.HttpRequest.httpRequest;

public final class MontoyaHttpGateway implements HttpGateway {

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private final Http http;
    private final Scope scope;
    private final McpAuditStore auditStore;
    private final Duration ttl;
    private final int maximumEntries;
    private final LinkedHashMap<String, StoredExchange> exchanges = new LinkedHashMap<>(16, 0.75f, true);

    public MontoyaHttpGateway(
            Http http,
            Scope scope,
            Duration ttl,
            int maximumEntries,
            McpAuditStore auditStore) {
        this.http = Objects.requireNonNull(http);
        this.scope = Objects.requireNonNull(scope);
        this.auditStore = Objects.requireNonNull(auditStore);
        this.ttl = Objects.requireNonNull(ttl);
        if (ttl.isZero() || ttl.isNegative()) {
            throw new IllegalArgumentException("ttl must be positive");
        }
        if (maximumEntries < 1) {
            throw new IllegalArgumentException("maximumEntries must be positive");
        }
        this.maximumEntries = maximumEntries;
    }

    @Override
    public boolean isInScope(HttpSendCommand command) {
        HttpRequest request = createRequest(command);
        String origin = (command.secure() ? "https" : "http")
                + "://" + uriHost(command.host()) + ':' + command.port() + '/';
        return scope.isInScope(origin) && scope.isInScope(request.url());
    }

    @Override
    public SendOutcome send(HttpSendCommand command) {
        HttpRequest request = createRequest(command);
        RequestOptions options = requestOptions()
                .withHttpMode(HttpMode.valueOf(command.protocolMode().name()))
                .withResponseTimeout(command.timeoutMs())
                .withRedirectionMode(RedirectionMode.NEVER);
        if (command.verifyTls()) {
            options = options.withUpstreamTLSVerification();
        }

        long startedNanos = System.nanoTime();
        try {
            HttpRequestResponse result = http.sendRequest(request, options).copyToTempFile();
            long elapsedMs = Duration.ofNanos(System.nanoTime() - startedNanos).toMillis();
            Instant observedAt = Instant.now();
            String handle = randomHandle();
            StoredExchange stored = new StoredExchange(
                    result,
                    observedAt,
                    elapsedMs,
                    observedAt.plus(ttl));
            synchronized (this) {
                removeExpired(observedAt);
                while (exchanges.size() >= maximumEntries) {
                    evictEldest();
                }
                exchanges.put(handle, stored);
            }
            HttpExchangeData exchange = toExchangeData(stored);
            auditStore.recordActiveHttp(command, exchange, null, elapsedMs);
            return new SendOutcome(handle, exchange);
        }
        catch (RuntimeException exception) {
            long elapsedMs = Duration.ofNanos(System.nanoTime() - startedNanos).toMillis();
            auditStore.recordActiveHttp(command, null, exception, elapsedMs);
            throw exception;
        }
    }

    @Override
    public synchronized Optional<HttpExchangeData> findByHandle(String handle) {
        StoredExchange stored = exchanges.get(handle);
        if (stored == null) {
            return Optional.empty();
        }
        if (!Instant.now().isBefore(stored.expiresAt())) {
            exchanges.remove(handle);
            return Optional.empty();
        }
        return Optional.of(toExchangeData(stored));
    }

    @Override
    public synchronized void release(String handle) {
        exchanges.remove(handle);
    }

    @Override
    public synchronized void close() {
        exchanges.clear();
    }

    private static HttpRequest createRequest(HttpSendCommand command) {
        HttpService service = httpService(command.host(), command.port(), command.secure());
        return httpRequest(service, byteArray(command.requestBytes()));
    }

    private HttpExchangeData toExchangeData(StoredExchange stored) {
        HttpRequestResponse exchange = stored.exchange();
        HttpRequest request = exchange.request();
        HttpResponse response = exchange.hasResponse() ? exchange.response() : null;
        HttpService service = exchange.httpService();
        TimingData timing = exchange.timingData().orElse(null);

        return new HttpExchangeData(
                stored.observedAt(),
                scope.isInScope(request.url()),
                null,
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
                new HttpExchangeData.Timing(
                        timing == null ? null : toInstant(timing.timeRequestSent()),
                        timing == null ? null : durationMillis(timing.timeBetweenRequestSentAndStartOfResponse()),
                        timing == null ? null : durationMillis(timing.timeBetweenRequestSentAndEndOfResponse()),
                        stored.extensionElapsedMs()));
    }

    private static List<HttpExchangeData.Header> headers(List<HttpHeader> headers) {
        return headers.stream()
                .map(header -> new HttpExchangeData.Header(header.name(), header.value()))
                .toList();
    }

    private synchronized void removeExpired(Instant now) {
        exchanges.entrySet().removeIf(entry -> !now.isBefore(entry.getValue().expiresAt()));
    }

    private synchronized void evictEldest() {
        Iterator<String> iterator = exchanges.keySet().iterator();
        if (iterator.hasNext()) {
            iterator.next();
            iterator.remove();
        }
    }

    private static String randomHandle() {
        byte[] bytes = new byte[16];
        SECURE_RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private static String uriHost(String host) {
        return host.contains(":") && !host.startsWith("[") ? '[' + host + ']' : host;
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

    private record StoredExchange(
            HttpRequestResponse exchange,
            Instant observedAt,
            long extensionElapsedMs,
            Instant expiresAt) {
    }
}
