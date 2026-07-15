package com.burpsuitemcp.support;

import com.burpsuitemcp.port.HttpExchangeData;
import com.burpsuitemcp.port.HttpGateway;
import com.burpsuitemcp.port.HttpSendCommand;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;

public final class ScriptedHttpGateway implements HttpGateway {

    public record Outcome(
            Long timeToFirstByteMs,
            Long timeToCompleteMs,
            Long extensionElapsedMs,
            boolean hasResponse,
            String failureMessage) {

        public static Outcome success(long timeToFirstByteMs, long timeToCompleteMs) {
            return new Outcome(timeToFirstByteMs, timeToCompleteMs, timeToCompleteMs + 5, true, null);
        }

        public static Outcome noResponse(long extensionElapsedMs) {
            return new Outcome(null, null, extensionElapsedMs, false, null);
        }

        public static Outcome failure(String message) {
            return new Outcome(null, null, null, false, message);
        }
    }

    private final boolean inScope;
    private final Map<String, List<Outcome>> scripts;
    private final Map<String, AtomicInteger> positions = new HashMap<>();
    private final Map<String, HttpExchangeData> stored = new LinkedHashMap<>();
    private final List<String> sendOrder = new ArrayList<>();
    private final AtomicInteger handleSequence = new AtomicInteger();

    public ScriptedHttpGateway(boolean inScope, Map<String, List<Outcome>> scripts) {
        this.inScope = inScope;
        this.scripts = Map.copyOf(scripts);
    }

    @Override
    public boolean isInScope(HttpSendCommand command) {
        return inScope;
    }

    @Override
    public synchronized SendOutcome send(HttpSendCommand command) {
        String requestText = new String(command.requestBytes(), StandardCharsets.UTF_8);
        String key = scripts.keySet().stream()
                .filter(requestText::contains)
                .findFirst()
                .orElseThrow(() -> new IllegalStateException("No scripted outcome for request"));
        sendOrder.add(key);
        List<Outcome> outcomes = scripts.get(key);
        int position = positions.computeIfAbsent(key, ignored -> new AtomicInteger()).getAndIncrement();
        Outcome outcome = outcomes.get(Math.min(position, outcomes.size() - 1));
        if (outcome.failureMessage() != null) {
            throw new IllegalStateException(outcome.failureMessage());
        }

        String handle = String.format("activehandle%010d", handleSequence.incrementAndGet());
        HttpExchangeData exchange = exchange(command, outcome);
        stored.put(handle, exchange);
        return new SendOutcome(handle, exchange);
    }

    @Override
    public synchronized Optional<HttpExchangeData> findByHandle(String handle) {
        return Optional.ofNullable(stored.get(handle));
    }

    @Override
    public synchronized void release(String handle) {
        stored.remove(handle);
    }

    public synchronized List<String> sendOrder() {
        return List.copyOf(sendOrder);
    }

    private static HttpExchangeData exchange(HttpSendCommand command, Outcome outcome) {
        byte[] requestRaw = command.requestBytes();
        byte[] responseRaw = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nok"
                .getBytes(StandardCharsets.UTF_8);
        return new HttpExchangeData(
                Instant.parse("2026-07-14T08:00:00Z"),
                true,
                null,
                new HttpExchangeData.Service(command.host(), command.port(), command.secure(), "192.0.2.20"),
                new HttpExchangeData.Request(
                        "GET",
                        (command.secure() ? "https" : "http") + "://" + command.host() + "/",
                        "/",
                        "",
                        "HTTP/1.1",
                        "NONE",
                        List.of(new HttpExchangeData.Header("Host", command.host())),
                        new byte[0],
                        requestRaw),
                outcome.hasResponse() ? new HttpExchangeData.Response(
                        200,
                        "OK",
                        "HTTP/1.1",
                        "PLAIN_TEXT",
                        "PLAIN_TEXT",
                        "PLAIN_TEXT",
                        List.of(new HttpExchangeData.Header("Content-Type", "text/plain")),
                        "ok".getBytes(StandardCharsets.UTF_8),
                        responseRaw) : null,
                new HttpExchangeData.Timing(
                        Instant.parse("2026-07-14T08:00:00Z"),
                        outcome.timeToFirstByteMs(),
                        outcome.timeToCompleteMs(),
                        outcome.extensionElapsedMs()));
    }
}
