package com.burpsuitemcp.evidence;

import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class EvidenceStoreTest {

    @Test
    void reusesLocatorsPerPrincipalAndEnforcesPrincipalBinding() {
        MutableClock clock = new MutableClock(Instant.parse("2026-07-14T00:00:00Z"));
        EvidenceStore store = store(clock, 5);

        EvidenceStore.Artifact first = store.getOrCreate(
                "principal-a",
                EvidenceStore.ArtifactType.HTTP_EXCHANGE,
                EvidenceStore.ArtifactSource.PROXY_HISTORY,
                new EvidenceStore.ProxyHistoryLocator(7));
        EvidenceStore.Artifact reused = store.getOrCreate(
                "principal-a",
                EvidenceStore.ArtifactType.HTTP_EXCHANGE,
                EvidenceStore.ArtifactSource.PROXY_HISTORY,
                new EvidenceStore.ProxyHistoryLocator(7));
        EvidenceStore.Artifact otherPrincipal = store.getOrCreate(
                "principal-b",
                EvidenceStore.ArtifactType.HTTP_EXCHANGE,
                EvidenceStore.ArtifactSource.PROXY_HISTORY,
                new EvidenceStore.ProxyHistoryLocator(7));

        assertEquals(first.artifactId(), reused.artifactId());
        assertNotEquals(first.artifactId(), otherPrincipal.artifactId());
        EvidenceAccessException denied = assertThrows(
                EvidenceAccessException.class,
                () -> store.resolve("principal-b", first.artifactId()));
        assertEquals("ARTIFACT_NOT_FOUND", denied.code());
    }

    @Test
    void reportsExpirationAndEvictsLeastRecentlyUsedArtifact() {
        MutableClock clock = new MutableClock(Instant.parse("2026-07-14T00:00:00Z"));
        EvidenceStore store = store(clock, 2);
        EvidenceStore.Artifact first = artifact(store, 1);
        EvidenceStore.Artifact second = artifact(store, 2);
        store.resolve("principal", first.artifactId());
        EvidenceStore.Artifact third = artifact(store, 3);

        assertEquals(first.artifactId(), store.resolve("principal", first.artifactId()).artifactId());
        assertEquals(third.artifactId(), store.resolve("principal", third.artifactId()).artifactId());
        assertEquals("ARTIFACT_NOT_FOUND", assertThrows(
                EvidenceAccessException.class,
                () -> store.resolve("principal", second.artifactId())).code());

        clock.advance(Duration.ofMinutes(31));
        assertEquals(0, store.size());
        assertEquals("ARTIFACT_EXPIRED", assertThrows(
                EvidenceAccessException.class,
                () -> store.resolve("principal", first.artifactId())).code());
    }

    @Test
    void enforcesByteBudgetAndRunsCleanupOnEvictionAndClose() {
        MutableClock clock = new MutableClock(Instant.parse("2026-07-14T00:00:00Z"));
        AtomicInteger ids = new AtomicInteger();
        AtomicInteger cleanups = new AtomicInteger();
        EvidenceStore store = new EvidenceStore(
                Duration.ofMinutes(30),
                5,
                10,
                8,
                clock,
                () -> String.format("%022d", ids.incrementAndGet()),
                false);

        EvidenceStore.Artifact first = store.createOwned(
                "principal",
                EvidenceStore.ArtifactType.HTTP_EXCHANGE,
                EvidenceStore.ArtifactSource.ACTIVE_SEND,
                new EvidenceStore.ActiveHttpExchangeLocator("first"),
                6,
                cleanups::incrementAndGet);
        store.createOwned(
                "principal",
                EvidenceStore.ArtifactType.HTTP_EXCHANGE,
                EvidenceStore.ArtifactSource.ACTIVE_SEND,
                new EvidenceStore.ActiveHttpExchangeLocator("second"),
                6,
                cleanups::incrementAndGet);

        assertEquals(1, cleanups.get());
        assertEquals(6, store.totalWeightBytes());
        assertEquals("ARTIFACT_NOT_FOUND", assertThrows(
                EvidenceAccessException.class,
                () -> store.resolve("principal", first.artifactId())).code());
        assertThrows(IllegalArgumentException.class, () -> store.createOwned(
                "principal",
                EvidenceStore.ArtifactType.HTTP_EXCHANGE,
                EvidenceStore.ArtifactSource.ACTIVE_SEND,
                new EvidenceStore.ActiveHttpExchangeLocator("oversized"),
                9,
                () -> { }));

        store.close();
        assertEquals(2, cleanups.get());
        assertTrue(store.totalWeightBytes() == 0);
    }

    private static EvidenceStore.Artifact artifact(EvidenceStore store, int historyId) {
        return store.getOrCreate(
                "principal",
                EvidenceStore.ArtifactType.HTTP_EXCHANGE,
                EvidenceStore.ArtifactSource.PROXY_HISTORY,
                new EvidenceStore.ProxyHistoryLocator(historyId));
    }

    private static EvidenceStore store(Clock clock, int maximumEntries) {
        AtomicInteger sequence = new AtomicInteger();
        return new EvidenceStore(
                Duration.ofMinutes(30),
                maximumEntries,
                clock,
                () -> String.format("%022d", sequence.incrementAndGet()));
    }

    private static final class MutableClock extends Clock {

        private Instant instant;

        private MutableClock(Instant instant) {
            this.instant = instant;
        }

        private void advance(Duration duration) {
            instant = instant.plus(duration);
        }

        @Override
        public ZoneId getZone() {
            return ZoneId.of("UTC");
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return instant;
        }
    }
}
