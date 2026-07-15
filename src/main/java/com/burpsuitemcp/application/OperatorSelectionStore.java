package com.burpsuitemcp.application;

import com.burpsuitemcp.port.HttpExchangeData;

import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

public final class OperatorSelectionStore implements AutoCloseable {

    public record Selection(
            String selectionId,
            Instant capturedAt,
            Instant expiresAt,
            String source,
            List<HttpExchangeData> exchanges) {
    }

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private final Duration ttl;
    private final int maximumSelections;
    private final int maximumMessagesPerSelection;
    private final LinkedHashMap<String, Selection> selections = new LinkedHashMap<>(16, 0.75f, true);

    public OperatorSelectionStore(Duration ttl, int maximumSelections, int maximumMessagesPerSelection) {
        this.ttl = Objects.requireNonNull(ttl);
        if (ttl.isZero() || ttl.isNegative() || maximumSelections < 1 || maximumMessagesPerSelection < 1) {
            throw new IllegalArgumentException("Selection store limits must be positive");
        }
        this.maximumSelections = maximumSelections;
        this.maximumMessagesPerSelection = maximumMessagesPerSelection;
    }

    public synchronized Selection capture(String source, List<HttpExchangeData> exchanges) {
        Objects.requireNonNull(source);
        Objects.requireNonNull(exchanges);
        if (exchanges.isEmpty()) {
            throw new IllegalArgumentException("No HTTP messages were selected");
        }
        removeExpired();
        while (selections.size() >= maximumSelections) {
            evictEldest();
        }
        Instant now = Instant.now();
        Selection selection = new Selection(
                randomId(),
                now,
                now.plus(ttl),
                source,
                List.copyOf(exchanges.subList(0, Math.min(exchanges.size(), maximumMessagesPerSelection))));
        selections.put(selection.selectionId(), selection);
        return selection;
    }

    public synchronized List<Selection> list() {
        removeExpired();
        List<Selection> values = new ArrayList<>(selections.values());
        java.util.Collections.reverse(values);
        return List.copyOf(values);
    }

    public synchronized Optional<HttpExchangeData> find(String selectionId, int index) {
        removeExpired();
        Selection selection = selections.get(selectionId);
        if (selection == null || index < 0 || index >= selection.exchanges().size()) {
            return Optional.empty();
        }
        return Optional.of(selection.exchanges().get(index));
    }

    @Override
    public synchronized void close() {
        selections.clear();
    }

    private void removeExpired() {
        Instant now = Instant.now();
        selections.entrySet().removeIf(entry -> !now.isBefore(entry.getValue().expiresAt()));
    }

    private void evictEldest() {
        Iterator<String> iterator = selections.keySet().iterator();
        if (iterator.hasNext()) {
            iterator.next();
            iterator.remove();
        }
    }

    private static String randomId() {
        byte[] bytes = new byte[16];
        SECURE_RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }
}
