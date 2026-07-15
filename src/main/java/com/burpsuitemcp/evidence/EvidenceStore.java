package com.burpsuitemcp.evidence;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.HashMap;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.function.Supplier;

public final class EvidenceStore implements AutoCloseable {

    public static final long DEFAULT_MAXIMUM_TOTAL_BYTES = 256L * 1024 * 1024;
    public static final long DEFAULT_MAXIMUM_ARTIFACT_BYTES = DEFAULT_MAXIMUM_TOTAL_BYTES;

    public enum ArtifactType {
        HTTP_EXCHANGE,
        COLLABORATOR_INTERACTION,
        WEBSOCKET_MESSAGE,
        ACTIVE_WEBSOCKET_MESSAGE,
        SCANNER_ISSUE,
        TIMING_EXPERIMENT,
        SCANNER_TASK,
        SCANNER_TASK_ISSUE
    }

    public enum ArtifactSource {
        PROXY_HISTORY,
        ACTIVE_SEND,
        ACTIVE_WEBSOCKET,
        COLLABORATOR,
        WEBSOCKET_HISTORY,
        SCANNER,
        SITE_MAP,
        OPERATOR_SELECTION,
        TIMING_EXPERIMENT,
        SCANNER_TASK
    }

    public sealed interface Locator permits ProxyHistoryLocator, ActiveHttpExchangeLocator,
            CollaboratorInteractionLocator, WebSocketMessageLocator, ScannerIssueLocator,
            ScannerHttpExchangeLocator, ScannerInteractionLocator, SiteMapHttpExchangeLocator,
            SelectedHttpExchangeLocator, TimingExperimentLocator, ScannerTaskLocator,
            ScannerTaskIssueLocator, ScannerTaskHttpExchangeLocator,
            ScannerTaskInteractionLocator, ActiveWebSocketHandshakeLocator,
            ActiveWebSocketMessageLocator {
        String reuseKey();
    }

    public record ActiveHttpExchangeLocator(String handle) implements Locator {
        public ActiveHttpExchangeLocator {
            Objects.requireNonNull(handle);
            if (handle.isBlank()) {
                throw new IllegalArgumentException("handle must not be blank");
            }
        }

        @Override
        public String reuseKey() {
            return "active-http:" + handle;
        }
    }

    public record ActiveWebSocketHandshakeLocator(String sessionId) implements Locator {
        public ActiveWebSocketHandshakeLocator {
            Objects.requireNonNull(sessionId);
            if (sessionId.isBlank()) {
                throw new IllegalArgumentException("sessionId must not be blank");
            }
        }

        @Override
        public String reuseKey() {
            return "active-websocket-handshake:" + sessionId;
        }
    }

    public record ActiveWebSocketMessageLocator(String sessionId, long sequence) implements Locator {
        public ActiveWebSocketMessageLocator {
            Objects.requireNonNull(sessionId);
            if (sessionId.isBlank() || sequence < 1) {
                throw new IllegalArgumentException("Active WebSocket locator is invalid");
            }
        }

        @Override
        public String reuseKey() {
            return "active-websocket-message:" + sessionId + ':' + sequence;
        }
    }

    public record CollaboratorInteractionLocator(
            String clientHandle,
            String interactionId) implements Locator {
        public CollaboratorInteractionLocator {
            Objects.requireNonNull(clientHandle);
            Objects.requireNonNull(interactionId);
            if (clientHandle.isBlank() || interactionId.isBlank()) {
                throw new IllegalArgumentException("Collaborator locator values must not be blank");
            }
        }

        @Override
        public String reuseKey() {
            return "collaborator:" + clientHandle + ':' + interactionId;
        }
    }

    public record WebSocketMessageLocator(int webSocketId, int messageId) implements Locator {
        public WebSocketMessageLocator {
            if (webSocketId < 0 || messageId < 0) {
                throw new IllegalArgumentException("WebSocket IDs must not be negative");
            }
        }

        @Override
        public String reuseKey() {
            return "websocket:" + webSocketId + ':' + messageId;
        }
    }

    public record ScannerIssueLocator(String fingerprint) implements Locator {
        public ScannerIssueLocator {
            Objects.requireNonNull(fingerprint);
        }

        @Override
        public String reuseKey() {
            return "scanner-issue:" + fingerprint;
        }
    }

    public record ScannerHttpExchangeLocator(String issueFingerprint, int evidenceIndex) implements Locator {
        public ScannerHttpExchangeLocator {
            Objects.requireNonNull(issueFingerprint);
            if (evidenceIndex < 0) {
                throw new IllegalArgumentException("evidenceIndex must not be negative");
            }
        }

        @Override
        public String reuseKey() {
            return "scanner-http:" + issueFingerprint + ':' + evidenceIndex;
        }
    }

    public record ScannerInteractionLocator(String issueFingerprint, int interactionIndex) implements Locator {
        public ScannerInteractionLocator {
            Objects.requireNonNull(issueFingerprint);
            if (interactionIndex < 0) {
                throw new IllegalArgumentException("interactionIndex must not be negative");
            }
        }

        @Override
        public String reuseKey() {
            return "scanner-oast:" + issueFingerprint + ':' + interactionIndex;
        }
    }

    public record SiteMapHttpExchangeLocator(String fingerprint) implements Locator {
        public SiteMapHttpExchangeLocator {
            Objects.requireNonNull(fingerprint);
        }

        @Override
        public String reuseKey() {
            return "site-map:" + fingerprint;
        }
    }

    public record SelectedHttpExchangeLocator(String selectionId, int index) implements Locator {
        public SelectedHttpExchangeLocator {
            Objects.requireNonNull(selectionId);
            if (index < 0) {
                throw new IllegalArgumentException("index must not be negative");
            }
        }

        @Override
        public String reuseKey() {
            return "selection:" + selectionId + ':' + index;
        }
    }

    public record TimingExperimentLocator(String handle) implements Locator {
        public TimingExperimentLocator {
            Objects.requireNonNull(handle);
            if (handle.isBlank()) {
                throw new IllegalArgumentException("handle must not be blank");
            }
        }

        @Override
        public String reuseKey() {
            return "timing-experiment:" + handle;
        }
    }

    public record ScannerTaskLocator(String taskId) implements Locator {
        public ScannerTaskLocator {
            Objects.requireNonNull(taskId);
        }

        @Override
        public String reuseKey() {
            return "scanner-task:" + taskId;
        }
    }

    public record ScannerTaskIssueLocator(String taskId, String issueFingerprint) implements Locator {
        public ScannerTaskIssueLocator {
            Objects.requireNonNull(taskId);
            Objects.requireNonNull(issueFingerprint);
        }

        @Override
        public String reuseKey() {
            return "scanner-task-issue:" + taskId + ':' + issueFingerprint;
        }
    }

    public record ScannerTaskHttpExchangeLocator(
            String taskId,
            String issueFingerprint,
            int evidenceIndex) implements Locator {
        public ScannerTaskHttpExchangeLocator {
            Objects.requireNonNull(taskId);
            Objects.requireNonNull(issueFingerprint);
            if (evidenceIndex < 0) {
                throw new IllegalArgumentException("evidenceIndex must not be negative");
            }
        }

        @Override
        public String reuseKey() {
            return "scanner-task-http:" + taskId + ':' + issueFingerprint + ':' + evidenceIndex;
        }
    }

    public record ScannerTaskInteractionLocator(
            String taskId,
            String issueFingerprint,
            int interactionIndex) implements Locator {
        public ScannerTaskInteractionLocator {
            Objects.requireNonNull(taskId);
            Objects.requireNonNull(issueFingerprint);
            if (interactionIndex < 0) {
                throw new IllegalArgumentException("interactionIndex must not be negative");
            }
        }

        @Override
        public String reuseKey() {
            return "scanner-task-oast:" + taskId + ':' + issueFingerprint + ':' + interactionIndex;
        }
    }

    public record ProxyHistoryLocator(int historyId) implements Locator {
        public ProxyHistoryLocator {
            if (historyId < 0) {
                throw new IllegalArgumentException("historyId must not be negative");
            }
        }

        @Override
        public String reuseKey() {
            return "proxy-history:" + historyId;
        }
    }

    public record Artifact(
            String artifactId,
            String principalId,
            ArtifactType type,
            ArtifactSource source,
            Locator locator,
            Instant createdAt,
            Instant expiresAt) {
    }

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private final Duration ttl;
    private final int maximumEntries;
    private final long maximumTotalBytes;
    private final long maximumArtifactBytes;
    private final Clock clock;
    private final Supplier<String> idGenerator;
    private final ScheduledExecutorService expiryExecutor;
    private final LinkedHashMap<String, StoredArtifact> artifacts = new LinkedHashMap<>(16, 0.75f, true);
    private final Map<String, String> reusableArtifacts = new HashMap<>();
    private final LinkedHashMap<String, String> expiredArtifacts = new LinkedHashMap<>();
    private long totalWeightBytes;

    public EvidenceStore(Duration ttl, int maximumEntries) {
        this(
                ttl,
                maximumEntries,
                DEFAULT_MAXIMUM_TOTAL_BYTES,
                DEFAULT_MAXIMUM_ARTIFACT_BYTES,
                Clock.systemUTC(),
                EvidenceStore::randomArtifactId,
                true);
    }

    public EvidenceStore(
            Duration ttl,
            int maximumEntries,
            long maximumTotalBytes,
            long maximumArtifactBytes) {
        this(
                ttl,
                maximumEntries,
                maximumTotalBytes,
                maximumArtifactBytes,
                Clock.systemUTC(),
                EvidenceStore::randomArtifactId,
                true);
    }

    EvidenceStore(Duration ttl, int maximumEntries, Clock clock, Supplier<String> idGenerator) {
        this(
                ttl,
                maximumEntries,
                DEFAULT_MAXIMUM_TOTAL_BYTES,
                DEFAULT_MAXIMUM_ARTIFACT_BYTES,
                clock,
                idGenerator,
                false);
    }

    EvidenceStore(
            Duration ttl,
            int maximumEntries,
            long maximumTotalBytes,
            long maximumArtifactBytes,
            Clock clock,
            Supplier<String> idGenerator,
            boolean scheduleExpiry) {
        this.ttl = Objects.requireNonNull(ttl);
        this.clock = Objects.requireNonNull(clock);
        this.idGenerator = Objects.requireNonNull(idGenerator);
        if (ttl.isZero() || ttl.isNegative()) {
            throw new IllegalArgumentException("ttl must be positive");
        }
        if (maximumEntries < 1) {
            throw new IllegalArgumentException("maximumEntries must be positive");
        }
        if (maximumTotalBytes < 1 || maximumArtifactBytes < 1
                || maximumArtifactBytes > maximumTotalBytes) {
            throw new IllegalArgumentException(
                    "Evidence byte limits must be positive and artifact bytes must not exceed total bytes");
        }
        this.maximumEntries = maximumEntries;
        this.maximumTotalBytes = maximumTotalBytes;
        this.maximumArtifactBytes = maximumArtifactBytes;
        if (scheduleExpiry) {
            this.expiryExecutor = Executors.newSingleThreadScheduledExecutor(runnable -> {
                Thread thread = new Thread(runnable, "burp-mcp-evidence-expiry");
                thread.setDaemon(true);
                return thread;
            });
            long intervalMillis = Math.max(
                    1_000,
                    Math.min(Duration.ofMinutes(1).toMillis(), ttl.toMillis()));
            expiryExecutor.scheduleAtFixedRate(
                    this::removeExpiredQuietly,
                    intervalMillis,
                    intervalMillis,
                    TimeUnit.MILLISECONDS);
        }
        else {
            this.expiryExecutor = null;
        }
    }

    public synchronized Artifact getOrCreate(
            String principalId,
            ArtifactType type,
            ArtifactSource source,
            Locator locator) {
        Objects.requireNonNull(principalId);
        Objects.requireNonNull(type);
        Objects.requireNonNull(source);
        Objects.requireNonNull(locator);

        Instant now = clock.instant();
        removeExpired(now);
        String reusableKey = reusableKey(principalId, type, source, locator);
        String existingId = reusableArtifacts.get(reusableKey);
        if (existingId != null) {
            StoredArtifact existing = artifacts.get(existingId);
            if (existing != null) {
                return existing.artifact();
            }
            reusableArtifacts.remove(reusableKey);
        }

        Artifact artifact = createStoredArtifact(
                principalId, type, source, locator, 0, () -> { }, now, ttl);
        reusableArtifacts.put(reusableKey, artifact.artifactId());
        return artifact;
    }

    public synchronized Artifact createOwned(
            String principalId,
            ArtifactType type,
            ArtifactSource source,
            Locator locator,
            long weightBytes,
            Runnable cleanup) {
        return createOwned(principalId, type, source, locator, weightBytes, ttl, cleanup);
    }

    public synchronized Artifact createOwned(
            String principalId,
            ArtifactType type,
            ArtifactSource source,
            Locator locator,
            long weightBytes,
            Duration artifactTtl,
            Runnable cleanup) {
        Objects.requireNonNull(principalId);
        Objects.requireNonNull(type);
        Objects.requireNonNull(source);
        Objects.requireNonNull(locator);
        Objects.requireNonNull(artifactTtl);
        Objects.requireNonNull(cleanup);
        if (artifactTtl.isZero() || artifactTtl.isNegative()) {
            throw new IllegalArgumentException("artifactTtl must be positive");
        }
        return createStoredArtifact(
                principalId,
                type,
                source,
                locator,
                weightBytes,
                cleanup,
                clock.instant(),
                artifactTtl);
    }

    public synchronized Artifact resolve(String principalId, String artifactId) {
        Objects.requireNonNull(principalId);
        Objects.requireNonNull(artifactId);

        StoredArtifact stored = artifacts.get(artifactId);
        if (stored == null) {
            String expiredPrincipal = expiredArtifacts.get(artifactId);
            if (expiredPrincipal != null
                    && MessageDigestSupport.constantTimeEquals(expiredPrincipal, principalId)) {
                throw new EvidenceAccessException("ARTIFACT_EXPIRED", "Artifact has expired");
            }
            throw new EvidenceAccessException("ARTIFACT_NOT_FOUND", "Artifact was not found");
        }
        Artifact artifact = stored.artifact();
        if (!MessageDigestSupport.constantTimeEquals(artifact.principalId(), principalId)) {
            throw new EvidenceAccessException("ARTIFACT_NOT_FOUND", "Artifact was not found");
        }
        if (!clock.instant().isBefore(artifact.expiresAt())) {
            removeExpiredArtifact(artifact);
            throw new EvidenceAccessException("ARTIFACT_EXPIRED", "Artifact has expired");
        }
        return artifact;
    }

    public synchronized int size() {
        removeExpired(clock.instant());
        return artifacts.size();
    }

    public synchronized long totalWeightBytes() {
        removeExpired(clock.instant());
        return totalWeightBytes;
    }

    public synchronized void remove(String principalId, String artifactId) {
        Objects.requireNonNull(principalId);
        Objects.requireNonNull(artifactId);
        StoredArtifact stored = artifacts.get(artifactId);
        if (stored == null || !MessageDigestSupport.constantTimeEquals(
                stored.artifact().principalId(), principalId)) {
            return;
        }
        artifacts.remove(artifactId);
        reusableArtifacts.remove(reusableKey(stored.artifact()));
        release(stored);
    }

    public synchronized void clearPrincipal(String principalId) {
        Iterator<StoredArtifact> iterator = artifacts.values().iterator();
        while (iterator.hasNext()) {
            StoredArtifact stored = iterator.next();
            Artifact artifact = stored.artifact();
            if (MessageDigestSupport.constantTimeEquals(artifact.principalId(), principalId)) {
                iterator.remove();
                reusableArtifacts.remove(reusableKey(artifact));
                release(stored);
            }
        }
        expiredArtifacts.entrySet().removeIf(entry ->
                MessageDigestSupport.constantTimeEquals(entry.getValue(), principalId));
    }

    @Override
    public void close() {
        if (expiryExecutor != null) {
            expiryExecutor.shutdownNow();
        }
        synchronized (this) {
            artifacts.values().forEach(this::release);
            artifacts.clear();
            reusableArtifacts.clear();
            expiredArtifacts.clear();
            totalWeightBytes = 0;
        }
    }

    private void removeExpired(Instant now) {
        Iterator<StoredArtifact> iterator = artifacts.values().iterator();
        while (iterator.hasNext()) {
            StoredArtifact stored = iterator.next();
            Artifact artifact = stored.artifact();
            if (!now.isBefore(artifact.expiresAt())) {
                iterator.remove();
                reusableArtifacts.remove(reusableKey(artifact));
                rememberExpiration(artifact);
                release(stored);
            }
        }
    }

    private void evictEldest() {
        Iterator<StoredArtifact> iterator = artifacts.values().iterator();
        if (iterator.hasNext()) {
            StoredArtifact stored = iterator.next();
            Artifact artifact = stored.artifact();
            iterator.remove();
            reusableArtifacts.remove(reusableKey(artifact));
            release(stored);
        }
    }

    private void removeExpiredArtifact(Artifact artifact) {
        StoredArtifact stored = artifacts.remove(artifact.artifactId());
        reusableArtifacts.remove(reusableKey(artifact));
        rememberExpiration(artifact);
        if (stored != null) {
            release(stored);
        }
    }

    private void rememberExpiration(Artifact artifact) {
        expiredArtifacts.put(artifact.artifactId(), artifact.principalId());
        while (expiredArtifacts.size() > maximumEntries * 2) {
            Iterator<String> iterator = expiredArtifacts.keySet().iterator();
            if (iterator.hasNext()) {
                iterator.next();
                iterator.remove();
            }
        }
    }

    private String nextUniqueId() {
        for (int attempt = 0; attempt < 10; attempt++) {
            String candidate = idGenerator.get();
            if (candidate != null
                    && candidate.matches("[A-Za-z0-9_-]{22,128}")
                    && !artifacts.containsKey(candidate)
                    && !expiredArtifacts.containsKey(candidate)) {
                return candidate;
            }
        }
        throw new IllegalStateException("Unable to generate a unique artifact ID");
    }

    private Artifact createStoredArtifact(
            String principalId,
            ArtifactType type,
            ArtifactSource source,
            Locator locator,
            long weightBytes,
            Runnable cleanup,
            Instant now,
            Duration artifactTtl) {
        if (weightBytes < 0 || weightBytes > maximumArtifactBytes) {
            throw new IllegalArgumentException(
                    "artifact weight must be between 0 and " + maximumArtifactBytes);
        }
        removeExpired(now);
        while (artifacts.size() >= maximumEntries
                || totalWeightBytes + weightBytes > maximumTotalBytes) {
            if (artifacts.isEmpty()) {
                throw new IllegalStateException("Evidence byte budget cannot admit the artifact");
            }
            evictEldest();
        }
        String artifactId = nextUniqueId();
        Artifact artifact = new Artifact(
                artifactId,
                principalId,
                type,
                source,
                locator,
                now,
                now.plus(artifactTtl));
        artifacts.put(artifactId, new StoredArtifact(artifact, weightBytes, cleanup));
        totalWeightBytes += weightBytes;
        return artifact;
    }

    private void release(StoredArtifact stored) {
        totalWeightBytes = Math.max(0, totalWeightBytes - stored.weightBytes());
        try {
            stored.cleanup().run();
        }
        catch (RuntimeException ignored) {
            // Cleanup is best effort; store invariants must still be restored.
        }
    }

    private synchronized void removeExpiredQuietly() {
        removeExpired(clock.instant());
    }

    private static String reusableKey(String principalId, ArtifactType type, ArtifactSource source, Locator locator) {
        return principalId + '|' + type + '|' + source + '|' + locator.reuseKey();
    }

    private static String reusableKey(Artifact artifact) {
        return reusableKey(artifact.principalId(), artifact.type(), artifact.source(), artifact.locator());
    }

    private static String randomArtifactId() {
        byte[] bytes = new byte[16];
        SECURE_RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private record StoredArtifact(Artifact artifact, long weightBytes, Runnable cleanup) {
    }

    private static final class MessageDigestSupport {

        private MessageDigestSupport() {
        }

        private static boolean constantTimeEquals(String left, String right) {
            return java.security.MessageDigest.isEqual(
                    left.getBytes(java.nio.charset.StandardCharsets.UTF_8),
                    right.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        }
    }
}
