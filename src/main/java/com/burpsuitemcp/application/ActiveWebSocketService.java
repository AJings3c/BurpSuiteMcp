package com.burpsuitemcp.application;

import com.burpsuitemcp.evidence.EvidenceAccessException;
import com.burpsuitemcp.evidence.EvidenceStore;
import com.burpsuitemcp.port.ActiveWebSocketEvidenceGateway;
import com.burpsuitemcp.port.ActiveWebSocketGateway;
import com.burpsuitemcp.port.ActiveWebSocketMessageData;
import com.burpsuitemcp.port.AuditEventSink;
import com.burpsuitemcp.port.HttpExchangeData;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.TreeMap;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public final class ActiveWebSocketService implements ActiveWebSocketEvidenceGateway, AutoCloseable {

    public static final int MAXIMUM_UPGRADE_REQUEST_BYTES = 1024 * 1024;
    public static final int MAXIMUM_MESSAGE_BYTES = 1024 * 1024;
    public static final int DEFAULT_RECEIVE_LIMIT = 20;
    public static final int MAXIMUM_RECEIVE_LIMIT = 100;

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();
    private static final Pattern SENSITIVE_ASSIGNMENT = Pattern.compile(
            "(?i)(\\\"?(?:password|passwd|token|access_token|refresh_token|api[_-]?key|secret|session)\\\"?\\s*[:=]\\s*\\\"?)([^\\\"&\\s,}]+)");
    private static final Pattern BEARER_VALUE = Pattern.compile(
            "(?i)(bearer\\s+)[A-Za-z0-9._~+/-]+=*");

    private final ActiveWebSocketGateway gateway;
    private final EvidenceStore store;
    private final DataAccessPolicy policy;
    private final String principalId;
    private final String blockedHost;
    private final int blockedPort;
    private final Duration ttl;
    private final int maximumSessions;
    private final int maximumMessagesPerSession;
    private final AuditEventSink auditEvents;
    private final ScheduledExecutorService expiryExecutor;
    private final LinkedHashMap<String, Session> sessions = new LinkedHashMap<>(16, 0.75f, true);

    public ActiveWebSocketService(
            ActiveWebSocketGateway gateway,
            EvidenceStore store,
            DataAccessPolicy policy,
            String principalId,
            String blockedHost,
            int blockedPort,
            Duration ttl,
            int maximumSessions,
            int maximumMessagesPerSession) {
        this(
                gateway,
                store,
                policy,
                principalId,
                blockedHost,
                blockedPort,
                ttl,
                maximumSessions,
                maximumMessagesPerSession,
                AuditEventSink.noop());
    }

    public ActiveWebSocketService(
            ActiveWebSocketGateway gateway,
            EvidenceStore store,
            DataAccessPolicy policy,
            String principalId,
            String blockedHost,
            int blockedPort,
            Duration ttl,
            int maximumSessions,
            int maximumMessagesPerSession,
            AuditEventSink auditEvents) {
        this.gateway = Objects.requireNonNull(gateway);
        this.store = Objects.requireNonNull(store);
        this.policy = Objects.requireNonNull(policy);
        this.principalId = Objects.requireNonNull(principalId);
        this.blockedHost = blockedHost;
        this.blockedPort = blockedPort;
        this.ttl = Objects.requireNonNull(ttl);
        if (ttl.isZero() || ttl.isNegative()) {
            throw new IllegalArgumentException("ttl must be positive");
        }
        if (maximumSessions < 1 || maximumMessagesPerSession < 1) {
            throw new IllegalArgumentException("WebSocket registry limits must be positive");
        }
        this.maximumSessions = maximumSessions;
        this.maximumMessagesPerSession = maximumMessagesPerSession;
        this.auditEvents = Objects.requireNonNull(auditEvents);
        this.expiryExecutor = Executors.newSingleThreadScheduledExecutor(runnable -> {
            Thread thread = new Thread(runnable, "burp-mcp-active-websocket-expiry");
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

    public Map<String, Object> connect(ActiveWebSocketConnectRequest request) {
        Objects.requireNonNull(request);
        requireEnabled();
        validateTarget(request.host(), request.port(), request.upgradeRequestBytes());
        ActiveWebSocketGateway.ConnectCommand command = new ActiveWebSocketGateway.ConnectCommand(
                request.host(), request.port(), request.secure(), request.upgradeRequestBytes());
        requireScope(command);
        requireEnabled();

        ActiveWebSocketGateway.ConnectOutcome outcome;
        try {
            outcome = gateway.connect(command);
        }
        catch (RuntimeException exception) {
            throw new EvidenceAccessException(
                    "WEBSOCKET_CONNECT_FAILED",
                    messageOrDefault(exception, "Burp failed to create the WebSocket connection"));
        }
        if (!outcome.successful()) {
            throw new EvidenceAccessException(
                    "WEBSOCKET_CONNECT_FAILED",
                    "Burp WebSocket creation failed with status " + outcome.status());
        }

        Instant now = Instant.now();
        String sessionId = randomId();
        Long parentOperationId = auditEvents.currentOperationId();
        Session session = new Session(
                sessionId,
                parentOperationId,
                command,
                outcome.exchange(),
                outcome.connection(),
                now,
                now.plus(ttl));
        try {
            outcome.connection().registerListener(new ActiveWebSocketGateway.Listener() {
                @Override
                public void onMessage(ActiveWebSocketGateway.IncomingMessage message) {
                    recordIncoming(session, message);
                }

                @Override
                public void onClose() {
                    markClosed(session);
                }
            });

            synchronized (this) {
                removeExpired(now);
                while (sessions.size() >= maximumSessions) {
                    evictEldest();
                }
                sessions.put(sessionId, session);
            }
            EvidenceStore.Artifact handshake = store.createOwned(
                    principalId,
                    EvidenceStore.ArtifactType.HTTP_EXCHANGE,
                    EvidenceStore.ArtifactSource.ACTIVE_WEBSOCKET,
                    new EvidenceStore.ActiveWebSocketHandshakeLocator(sessionId),
                    exchangeWeight(outcome.exchange()),
                    () -> clearHandshakeArtifact(session));
            session.handshakeArtifactId = handshake.artifactId();
            emitEvent(
                    session,
                    now,
                    "SESSION_OPENED",
                    "WebSocket session opened",
                    Map.of("handshake_artifact_id", handshake.artifactId()));
            return sessionMap(session, true);
        }
        catch (RuntimeException exception) {
            synchronized (this) {
                sessions.remove(sessionId);
            }
            closeQuietly(session, "SESSION_SETUP_FAILED", "WebSocket session setup failed");
            removeSessionArtifacts(session);
            if (exception instanceof EvidenceAccessException evidenceAccessException) {
                throw evidenceAccessException;
            }
            throw new EvidenceAccessException(
                    "WEBSOCKET_SESSION_REGISTRATION_FAILED",
                    messageOrDefault(exception, "The active WebSocket session could not be registered"));
        }
    }

    public Map<String, Object> send(
            String sessionId,
            ActiveWebSocketGateway.MessageType type,
            byte[] payload) {
        Objects.requireNonNull(type);
        Objects.requireNonNull(payload);
        requireEnabled();
        if (payload.length > MAXIMUM_MESSAGE_BYTES) {
            throw new IllegalArgumentException(
                    "payload must not exceed " + MAXIMUM_MESSAGE_BYTES + " bytes");
        }
        Session session = requireSession(sessionId);
        requireOpen(session);
        requireScope(session.command);
        requireEnabled();
        try {
            if (type == ActiveWebSocketGateway.MessageType.TEXT) {
                session.connection.sendText(new String(payload, StandardCharsets.UTF_8));
            }
            else {
                session.connection.sendBinary(payload);
            }
        }
        catch (RuntimeException exception) {
            throw new EvidenceAccessException(
                    "WEBSOCKET_SEND_FAILED",
                    messageOrDefault(exception, "Burp failed to send the WebSocket message"));
        }
        Message message = appendMessage(session, Instant.now(), "CLIENT_TO_SERVER", type, payload);
        emitMessageEvent(session, message, "MESSAGE_SENT", "WebSocket message sent by AI");
        return messageResult(session, message);
    }

    public Map<String, Object> receive(String sessionId, Long cursor, Integer requestedLimit) {
        int limit = requestedLimit == null ? DEFAULT_RECEIVE_LIMIT : requestedLimit;
        if (limit < 1 || limit > MAXIMUM_RECEIVE_LIMIT) {
            throw new IllegalArgumentException(
                    "limit must be between 1 and " + MAXIMUM_RECEIVE_LIMIT);
        }
        long afterSequence = cursor == null ? 0 : cursor;
        if (afterSequence < 0) {
            throw new IllegalArgumentException("cursor must not be negative");
        }
        Session session = requireSession(sessionId);
        requireScope(session.command);
        List<Message> available;
        boolean truncated;
        boolean historyTruncated;
        long firstAvailableSequence;
        synchronized (session) {
            if (afterSequence > session.lastSequence) {
                throw new IllegalArgumentException(
                        "cursor must not exceed last_sequence " + session.lastSequence);
            }
            firstAvailableSequence = session.messages.isEmpty()
                    ? session.lastSequence + 1
                    : session.messages.firstKey();
            historyTruncated = afterSequence + 1 < firstAvailableSequence;
            available = session.messages.values().stream()
                    .filter(message -> message.sequence > afterSequence)
                    .toList();
            truncated = available.size() > limit;
            if (truncated) {
                available = available.subList(0, limit);
            }
        }
        List<Map<String, Object>> items = new ArrayList<>();
        for (Message message : available) {
            items.add(messageMap(session, message));
        }
        long nextCursor = available.isEmpty()
                ? historyTruncated ? session.lastSequence : afterSequence
                : available.get(available.size() - 1).sequence;
        Map<String, Object> result = sessionMap(session, false);
        result.put("cursor", afterSequence);
        result.put("next_cursor", nextCursor);
        result.put("first_available_sequence", firstAvailableSequence);
        result.put("history_truncated", historyTruncated);
        result.put("returned", items.size());
        result.put("truncated", truncated);
        result.put("messages", items);
        return result;
    }

    public Map<String, Object> status(String sessionId) {
        Session session = requireSession(sessionId);
        requireScope(session.command);
        return sessionMap(session, false);
    }

    public Map<String, Object> closeSession(String sessionId) {
        Session session = requireSession(sessionId);
        closeQuietly(session, "SESSION_CLOSED", "WebSocket session closed by AI");
        return sessionMap(session, false);
    }

    @Override
    public Optional<HttpExchangeData> findHandshake(String sessionId) {
        Session session = findSession(sessionId);
        if (session == null || !isInScope(session.command)) {
            return Optional.empty();
        }
        return Optional.of(withCurrentScope(session.exchange, true));
    }

    @Override
    public Optional<ActiveWebSocketMessageData> findMessage(String sessionId, long sequence) {
        Session session = findSession(sessionId);
        if (session == null || !isInScope(session.command)) {
            return Optional.empty();
        }
        Message message;
        synchronized (session) {
            message = session.messages.get(sequence);
        }
        if (message == null) {
            return Optional.empty();
        }
        return Optional.of(new ActiveWebSocketMessageData(
                sessionId,
                sequence,
                message.observedAt,
                message.direction,
                message.type,
                true,
                session.exchange.service(),
                message.payload));
    }

    @Override
    public boolean isSessionInScope(String sessionId) {
        Session session = findSession(sessionId);
        return session != null && isInScope(session.command);
    }

    private void recordIncoming(Session session, ActiveWebSocketGateway.IncomingMessage message) {
        synchronized (session) {
            if (session.closed) {
                return;
            }
        }
        if (message.payload().length > MAXIMUM_MESSAGE_BYTES) {
            incrementDroppedMessages(
                    session,
                    message.observedAt(),
                    message.type(),
                    message.payload().length,
                    "MESSAGE_DROPPED_OVERSIZE",
                    "Incoming WebSocket message exceeded the evidence limit");
            return;
        }
        try {
            Message stored = appendMessage(
                    session,
                    message.observedAt(),
                    "SERVER_TO_CLIENT",
                    message.type(),
                    message.payload());
            emitMessageEvent(session, stored, "MESSAGE_RECEIVED", "WebSocket message received");
        }
        catch (RuntimeException exception) {
            incrementDroppedMessages(
                    session,
                    message.observedAt(),
                    message.type(),
                    message.payload().length,
                    "MESSAGE_DROPPED_STORAGE",
                    "Incoming WebSocket message could not be retained");
        }
    }

    private void incrementDroppedMessages(
            Session session,
            Instant observedAt,
            ActiveWebSocketGateway.MessageType type,
            int payloadLength,
            String action,
            String summary) {
        synchronized (session) {
            session.droppedMessageCount++;
        }
        emitEvent(
                session,
                observedAt,
                action,
                summary,
                Map.of(
                        "direction", "SERVER_TO_CLIENT",
                        "message_type", type.name(),
                        "payload_length", payloadLength));
    }

    private Message appendMessage(
            Session session,
            Instant observedAt,
            String direction,
            ActiveWebSocketGateway.MessageType type,
            byte[] payload) {
        Message message;
        synchronized (session) {
            long sequence = ++session.lastSequence;
            message = new Message(sequence, observedAt, direction, type, payload.clone());
            session.messages.put(sequence, message);
        }
        EvidenceStore.Artifact artifact;
        try {
            artifact = store.createOwned(
                    principalId,
                    EvidenceStore.ArtifactType.ACTIVE_WEBSOCKET_MESSAGE,
                    EvidenceStore.ArtifactSource.ACTIVE_WEBSOCKET,
                    new EvidenceStore.ActiveWebSocketMessageLocator(session.sessionId, message.sequence),
                    payload.length,
                    () -> removeMessage(session, message));
        }
        catch (RuntimeException exception) {
            removeMessage(session, message);
            throw exception;
        }
        List<String> removedArtifactIds = new ArrayList<>();
        synchronized (session) {
            if (!message.retained) {
                throw new EvidenceAccessException(
                        "WEBSOCKET_EVIDENCE_UNAVAILABLE",
                        "The WebSocket message could not be retained in the evidence budget");
            }
            message.artifactId = artifact.artifactId();
            while (session.messages.size() > maximumMessagesPerSession) {
                Iterator<Message> iterator = session.messages.values().iterator();
                if (iterator.hasNext()) {
                    Message removed = iterator.next();
                    iterator.remove();
                    removed.retained = false;
                    session.evictedMessageCount++;
                    if (removed.artifactId != null) {
                        removedArtifactIds.add(removed.artifactId);
                    }
                }
            }
        }
        removedArtifactIds.forEach(artifactId -> store.remove(principalId, artifactId));
        return message;
    }

    private static long exchangeWeight(HttpExchangeData exchange) {
        long requestBytes = exchange.request() == null || exchange.request().raw() == null
                ? 0
                : exchange.request().raw().length;
        long responseBytes = exchange.response() == null || exchange.response().raw() == null
                ? 0
                : exchange.response().raw().length;
        return requestBytes + responseBytes;
    }

    private static void clearHandshakeArtifact(Session session) {
        synchronized (session) {
            session.handshakeArtifactId = null;
        }
    }

    private static void removeMessage(Session session, Message message) {
        synchronized (session) {
            if (session.messages.remove(message.sequence, message)) {
                message.retained = false;
                session.evictedMessageCount++;
            }
        }
    }

    private Map<String, Object> messageResult(Session session, Message message) {
        Map<String, Object> result = sessionMap(session, false);
        result.put("message", messageMap(session, message));
        return result;
    }

    private Map<String, Object> sessionMap(Session session, boolean includeHandshake) {
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("session_id", session.sessionId);
        result.put("created_at", session.createdAt.toString());
        result.put("expires_at", session.expiresAt.toString());
        result.put("operator_enabled", policy.activeWebSocketsEnabled());
        result.put("data_profile", policy.profile().name());
        result.put("host", session.command.host());
        result.put("port", session.command.port());
        result.put("secure", session.command.secure());
        synchronized (session) {
            result.put("state", session.closed ? "CLOSED" : "OPEN");
            result.put("closed_at", session.closedAt == null ? null : session.closedAt.toString());
            result.put("message_count", session.messages.size());
            result.put("last_sequence", session.lastSequence);
            result.put("dropped_message_count", session.droppedMessageCount);
            result.put("evicted_message_count", session.evictedMessageCount);
            if (includeHandshake || session.handshakeArtifactId != null) {
                result.put("handshake_artifact_id", session.handshakeArtifactId);
                result.put("handshake_resource_uri", session.handshakeArtifactId == null
                        ? null
                        : HttpEvidenceService.ARTIFACT_URI_PREFIX + session.handshakeArtifactId);
            }
        }
        return result;
    }

    private Map<String, Object> messageMap(Session session, Message message) {
        Map<String, Object> value = new LinkedHashMap<>();
        value.put("sequence", message.sequence);
        value.put("observed_at", message.observedAt.toString());
        value.put("direction", message.direction);
        value.put("message_type", message.type.name());
        value.put("payload_length", message.payload.length);
        value.put("artifact_id", message.artifactId);
        value.put("resource_uri", HttpEvidenceService.ARTIFACT_URI_PREFIX + message.artifactId);
        if (policy.profile() != DataExposureProfile.METADATA_ONLY) {
            int previewLength = Math.min(message.payload.length, 8 * 1024);
            byte[] preview = java.util.Arrays.copyOf(message.payload, previewLength);
            if (message.type == ActiveWebSocketGateway.MessageType.TEXT) {
                value.put("payload_preview", policyText(new String(preview, StandardCharsets.UTF_8)));
                value.put("payload_preview_encoding", "UTF-8");
            }
            else if (policy.profile() == DataExposureProfile.FULL_FIDELITY) {
                value.put("payload_preview", Base64.getEncoder().encodeToString(preview));
                value.put("payload_preview_encoding", "BASE64");
            }
            else {
                value.put("payload_preview_omitted", "binary content is omitted in REDACTED profile");
            }
            value.put("payload_preview_truncated", previewLength < message.payload.length);
        }
        return value;
    }

    private void emitMessageEvent(
            Session session,
            Message message,
            String action,
            String summary) {
        emitEvent(session, message.observedAt, action, summary, messageMap(session, message));
    }

    private void emitEvent(
            Session session,
            Instant observedAt,
            String action,
            String summary,
            Map<String, Object> attributes) {
        Map<String, Object> details = new LinkedHashMap<>();
        details.put("session_id", session.sessionId);
        details.put("host", session.command.host());
        details.put("port", session.command.port());
        details.put("secure", session.command.secure());
        details.putAll(attributes);
        try {
            auditEvents.record(new AuditEventSink.OperationEvent(
                    session.parentOperationId,
                    observedAt == null ? Instant.now() : observedAt,
                    AuditEventSink.Category.WEBSOCKET,
                    action,
                    summary,
                    details));
        }
        catch (RuntimeException ignored) {
            // Observability must not change WebSocket behavior.
        }
    }

    private String policyText(String value) {
        if (policy.profile() != DataExposureProfile.REDACTED) {
            return value;
        }
        Matcher assignment = SENSITIVE_ASSIGNMENT.matcher(value);
        String redacted = assignment.replaceAll("$1[REDACTED]");
        return BEARER_VALUE.matcher(redacted).replaceAll("$1[REDACTED]");
    }

    private Session requireSession(String sessionId) {
        if (sessionId == null || sessionId.isBlank()) {
            throw new IllegalArgumentException("session_id is required");
        }
        Session session = findSession(sessionId);
        if (session == null) {
            throw new EvidenceAccessException("WEBSOCKET_SESSION_NOT_FOUND", "WebSocket session was not found");
        }
        return session;
    }

    private synchronized Session findSession(String sessionId) {
        removeExpired(Instant.now());
        return sessions.get(sessionId);
    }

    private void requireEnabled() {
        if (!policy.activeWebSocketsEnabled()) {
            throw new EvidenceAccessException(
                    "ACTIVE_WEBSOCKETS_DISABLED",
                    "AI-initiated WebSocket actions are disabled in the Burp MCP tab");
        }
    }

    private static void requireOpen(Session session) {
        synchronized (session) {
            if (session.closed) {
                throw new EvidenceAccessException("WEBSOCKET_SESSION_CLOSED", "WebSocket session is closed");
            }
        }
    }

    private void requireScope(ActiveWebSocketGateway.ConnectCommand command) {
        if (!isInScope(command)) {
            throw new EvidenceAccessException(
                    "TARGET_OUT_OF_SCOPE",
                    "AI-initiated WebSocket actions are restricted to targets in Burp suite scope");
        }
    }

    private boolean isInScope(ActiveWebSocketGateway.ConnectCommand command) {
        try {
            return gateway.isInScope(command);
        }
        catch (RuntimeException exception) {
            return false;
        }
    }

    private void validateTarget(String host, int port, byte[] requestBytes) {
        if (host == null || host.isBlank()) {
            throw new IllegalArgumentException("host is required");
        }
        if (port < 1 || port > 65535) {
            throw new IllegalArgumentException("port must be between 1 and 65535");
        }
        if (requestBytes.length < 1 || requestBytes.length > MAXIMUM_UPGRADE_REQUEST_BYTES) {
            throw new IllegalArgumentException(
                    "upgrade request bytes must be between 1 and " + MAXIMUM_UPGRADE_REQUEST_BYTES);
        }
        if (blockedHost != null
                && port == blockedPort
                && sameBlockedHost(host, blockedHost)) {
            throw new EvidenceAccessException(
                    "MCP_ENDPOINT_BLOCKED",
                    "The BurpSuiteMcp endpoint cannot be used as an active WebSocket target");
        }
    }

    private static String normalizedHost(String host) {
        String value = host.trim().toLowerCase(Locale.ROOT);
        return value.startsWith("[") && value.endsWith("]")
                ? value.substring(1, value.length() - 1)
                : value;
    }

    private static boolean sameBlockedHost(String host, String blockedHost) {
        String target = normalizedHost(host);
        String blocked = normalizedHost(blockedHost);
        return target.equals(blocked) || isLoopback(target) && isLoopback(blocked);
    }

    private static boolean isLoopback(String host) {
        return host.equals("localhost")
                || host.equals("127.0.0.1")
                || host.equals("0:0:0:0:0:0:0:1")
                || host.equals("::1");
    }

    private static HttpExchangeData withCurrentScope(HttpExchangeData exchange, boolean inScope) {
        return new HttpExchangeData(
                exchange.observedAt(),
                inScope,
                exchange.proxy(),
                exchange.service(),
                exchange.request(),
                exchange.response(),
                exchange.timing());
    }

    private synchronized void removeExpired(Instant now) {
        Iterator<Session> iterator = sessions.values().iterator();
        while (iterator.hasNext()) {
            Session session = iterator.next();
            if (!now.isBefore(session.expiresAt)) {
                iterator.remove();
                closeQuietly(session, "SESSION_EXPIRED", "WebSocket session expired");
                removeSessionArtifacts(session);
            }
        }
    }

    private synchronized void evictEldest() {
        Iterator<Session> iterator = sessions.values().iterator();
        if (iterator.hasNext()) {
            Session session = iterator.next();
            iterator.remove();
            closeQuietly(session, "SESSION_EVICTED", "WebSocket session evicted by the registry limit");
            removeSessionArtifacts(session);
        }
    }

    private void removeExpiredQuietly() {
        try {
            synchronized (this) {
                removeExpired(Instant.now());
            }
        }
        catch (RuntimeException ignored) {
        }
    }

    private void removeSessionArtifacts(Session session) {
        List<String> artifactIds = new ArrayList<>();
        synchronized (session) {
            if (session.handshakeArtifactId != null) {
                artifactIds.add(session.handshakeArtifactId);
            }
            for (Message message : session.messages.values()) {
                if (message.artifactId != null) {
                    artifactIds.add(message.artifactId);
                }
            }
        }
        artifactIds.forEach(artifactId -> store.remove(principalId, artifactId));
    }

    private void markClosed(Session session) {
        Instant closedAt;
        synchronized (session) {
            if (session.closed) {
                return;
            }
            session.closed = true;
            session.closedAt = Instant.now();
            closedAt = session.closedAt;
        }
        emitEvent(
                session,
                closedAt,
                "SESSION_CLOSED_REMOTE",
                "WebSocket session closed by the remote endpoint",
                Map.of());
    }

    private void closeQuietly(Session session, String action, String summary) {
        Instant closedAt;
        synchronized (session) {
            if (session.closed) {
                return;
            }
            session.closed = true;
            session.closedAt = Instant.now();
            closedAt = session.closedAt;
            try {
                session.connection.close();
            }
            catch (RuntimeException ignored) {
            }
        }
        emitEvent(session, closedAt, action, summary, Map.of());
    }

    private static String randomId() {
        byte[] bytes = new byte[16];
        SECURE_RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private static String messageOrDefault(RuntimeException exception, String defaultMessage) {
        String message = exception.getMessage();
        return message == null || message.isBlank() ? defaultMessage : message;
    }

    @Override
    public synchronized void close() {
        expiryExecutor.shutdownNow();
        sessions.values().forEach(session -> closeQuietly(
                session,
                "SESSION_CLOSED_EXTENSION",
                "WebSocket session closed during extension shutdown"));
        sessions.clear();
        gateway.close();
    }

    private static final class Session {

        private final String sessionId;
        private final Long parentOperationId;
        private final ActiveWebSocketGateway.ConnectCommand command;
        private final HttpExchangeData exchange;
        private final ActiveWebSocketGateway.Connection connection;
        private final Instant createdAt;
        private final Instant expiresAt;
        private final TreeMap<Long, Message> messages = new TreeMap<>();
        private String handshakeArtifactId;
        private long lastSequence;
        private long droppedMessageCount;
        private long evictedMessageCount;
        private boolean closed;
        private Instant closedAt;

        private Session(
                String sessionId,
                Long parentOperationId,
                ActiveWebSocketGateway.ConnectCommand command,
                HttpExchangeData exchange,
                ActiveWebSocketGateway.Connection connection,
                Instant createdAt,
                Instant expiresAt) {
            this.sessionId = sessionId;
            this.parentOperationId = parentOperationId;
            this.command = command;
            this.exchange = exchange;
            this.connection = connection;
            this.createdAt = createdAt;
            this.expiresAt = expiresAt;
        }
    }

    private static final class Message {

        private final long sequence;
        private final Instant observedAt;
        private final String direction;
        private final ActiveWebSocketGateway.MessageType type;
        private final byte[] payload;
        private String artifactId;
        private boolean retained = true;

        private Message(
                long sequence,
                Instant observedAt,
                String direction,
                ActiveWebSocketGateway.MessageType type,
                byte[] payload) {
            this.sequence = sequence;
            this.observedAt = observedAt;
            this.direction = direction;
            this.type = type;
            this.payload = payload;
        }
    }
}
