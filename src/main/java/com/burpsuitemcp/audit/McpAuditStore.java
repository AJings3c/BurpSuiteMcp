package com.burpsuitemcp.audit;

import com.burpsuitemcp.port.HttpExchangeData;
import com.burpsuitemcp.port.HttpSendCommand;
import com.burpsuitemcp.port.AuditEventSink;
import tools.jackson.databind.json.JsonMapper;

import java.io.Serial;
import java.io.Serializable;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.UnaryOperator;
import java.util.regex.Pattern;

public final class McpAuditStore implements AuditEventSink, AutoCloseable {

    public static final int DEFAULT_MAXIMUM_TOOL_CALLS = 1_000;
    public static final int DEFAULT_MAXIMUM_HTTP_EXCHANGES = 200;
    public static final long DEFAULT_MAXIMUM_HTTP_BYTES = 128L * 1024 * 1024;
    public static final long DEFAULT_MAXIMUM_TOOL_DETAIL_BYTES = 128L * 1024 * 1024;
    public static final int DEFAULT_MAXIMUM_OPERATION_EVENTS = 5_000;
    public static final long DEFAULT_MAXIMUM_OPERATION_EVENT_BYTES = 64L * 1024 * 1024;

    private static final int MAXIMUM_SUMMARY_CHARACTERS = 4_096;
    private static final int MAXIMUM_DETAIL_CHARACTERS = 2 * 1024 * 1024;
    private static final int MAXIMUM_EVENT_DETAIL_CHARACTERS = 64 * 1024;
    private static final Pattern SENSITIVE_HEADER = Pattern.compile(
            "(?im)^(authorization|proxy-authorization|cookie|set-cookie|x-api-key|api-key):\\s*.*$");
    private static final Pattern SENSITIVE_ASSIGNMENT = Pattern.compile(
            "(?i)(password|passwd|secret|token|api[_-]?key)(\\s*[=:]\\s*)([^&\\s,;]+)");
    private static final Pattern ARTIFACT_RESOURCE_URI = Pattern.compile("^burp://artifact/([^/]+).*$");
    private static final JsonMapper JSON = JsonMapper.builder().build();

    private final int maximumToolCalls;
    private final int maximumHttpExchanges;
    private final long maximumHttpBytes;
    private final long maximumToolDetailBytes;
    private final AtomicLong identifiers = new AtomicLong();
    private final Deque<ToolCallEntry> toolCalls = new ArrayDeque<>();
    private final Deque<ActiveHttpEntry> activeHttpEntries = new ArrayDeque<>();
    private final Deque<AuditEventEntry> operationEvents = new ArrayDeque<>();

    private long activeHttpBytes;
    private long toolDetailBytes;
    private long operationEventBytes;
    private long version;
    private EncryptedAuditJournal journal;

    public McpAuditStore() {
        this(
                DEFAULT_MAXIMUM_TOOL_CALLS,
                DEFAULT_MAXIMUM_HTTP_EXCHANGES,
                DEFAULT_MAXIMUM_HTTP_BYTES,
                DEFAULT_MAXIMUM_TOOL_DETAIL_BYTES);
    }

    McpAuditStore(int maximumToolCalls, int maximumHttpExchanges, long maximumHttpBytes) {
        this(
                maximumToolCalls,
                maximumHttpExchanges,
                maximumHttpBytes,
                DEFAULT_MAXIMUM_TOOL_DETAIL_BYTES);
    }

    McpAuditStore(
            int maximumToolCalls,
            int maximumHttpExchanges,
            long maximumHttpBytes,
            long maximumToolDetailBytes) {
        if (maximumToolCalls < 1
                || maximumHttpExchanges < 1
                || maximumHttpBytes < 1
                || maximumToolDetailBytes < 1) {
            throw new IllegalArgumentException("Audit limits must be positive");
        }
        this.maximumToolCalls = maximumToolCalls;
        this.maximumHttpExchanges = maximumHttpExchanges;
        this.maximumHttpBytes = maximumHttpBytes;
        this.maximumToolDetailBytes = maximumToolDetailBytes;
    }

    public synchronized void enablePersistence(Path path, String bearerToken) {
        Objects.requireNonNull(path);
        if (journal != null) {
            return;
        }
        EncryptedAuditJournal candidate = new EncryptedAuditJournal(path, bearerToken);
        Optional<Snapshot> restored;
        try {
            restored = candidate.load();
        }
        catch (IOException exception) {
            candidate.close();
            throw new IllegalStateException(
                    "Encrypted audit data could not be opened with the current token",
                    exception);
        }

        boolean empty = toolCalls.isEmpty() && activeHttpEntries.isEmpty() && operationEvents.isEmpty();
        if (empty && restored.isPresent()) {
            restoreSnapshot(restored.get());
        }
        journal = candidate;
        version++;
        if (restored.isEmpty() || !empty) {
            journal.requestSave(this::snapshot);
        }
    }

    public synchronized void disablePersistence() {
        EncryptedAuditJournal current = journal;
        if (current == null) {
            return;
        }
        journal = null;
        current.flush(snapshot());
        current.close();
        version++;
    }

    public synchronized boolean persistenceEnabled() {
        return journal != null;
    }

    public synchronized PersistenceStatus persistenceStatus() {
        if (journal == null) {
            return new PersistenceStatus(
                    false,
                    EncryptedAuditJournal.defaultPath(),
                    EncryptedAuditJournal.SaveState.IDLE,
                    null,
                    null);
        }
        EncryptedAuditJournal.Status status = journal.status();
        return new PersistenceStatus(
                true,
                status.path(),
                status.state(),
                status.lastSavedAt(),
                status.lastError());
    }

    public synchronized long beginToolCall(
            Instant startedAt,
            String client,
            String sessionId,
            String toolName,
            Map<String, Object> arguments) {
        Objects.requireNonNull(startedAt);
        Objects.requireNonNull(toolName);

        CapturedValue capturedArguments = capture(arguments == null ? Map.of() : arguments);
        List<CorrelationRef> correlations = correlationRefs(arguments == null ? Map.of() : arguments);
        long identifier = identifiers.incrementAndGet();
        AuditDetail detail = new AuditDetail(
                capturedArguments.redactedJson(),
                capturedArguments.fullJson(),
                "调用仍在执行。",
                "调用仍在执行。",
                capturedArguments.truncated(),
                false,
                false,
                capturedArguments.storedBytes());
        ToolCallEntry entry = new ToolCallEntry(
                identifier,
                startedAt,
                valueOrUnknown(client),
                valueOrUnknown(sessionId),
                toolName,
                classify(toolName),
                targetSummary(arguments),
                summarize(arguments),
                "执行中",
                false,
                0,
                OperationStatus.RUNNING,
                null,
                detail,
                correlations);
        toolCalls.addFirst(entry);
        toolDetailBytes += detail.storedBytes();
        while (toolCalls.size() > maximumToolCalls) {
            removeOldestToolCall();
        }
        enforceToolDetailBudget();
        changed();
        return identifier;
    }

    public synchronized void completeToolCall(
            long operationId,
            Object result,
            Throwable failure,
            long durationMs) {
        Optional<ToolCallEntry> currentValue = toolCalls.stream()
                .filter(entry -> entry.id() == operationId)
                .findFirst();
        if (currentValue.isEmpty() || currentValue.get().status() != OperationStatus.RUNNING) {
            return;
        }

        ToolCallEntry current = currentValue.get();
        Object resultValue = failure == null ? detailResultView(result) : failureView(failure);
        CapturedValue capturedResult = capture(resultValue);
        List<CorrelationRef> correlations = mergeCorrelations(
                current.correlations(),
                correlationRefs(resultValue));
        boolean error = failure != null || resultIsError(result);
        AuditDetail detail = new AuditDetail(
                current.detail().redactedArguments(),
                current.detail().fullArguments(),
                capturedResult.redactedJson(),
                capturedResult.fullJson(),
                current.detail().argumentsTruncated(),
                capturedResult.truncated(),
                false,
                current.detail().inputStoredBytes() + capturedResult.storedBytes());
        toolDetailBytes -= current.detail().storedBytes();
        toolDetailBytes += detail.storedBytes();
        replaceToolCall(operationId, ignored -> new ToolCallEntry(
                current.id(),
                current.startedAt(),
                current.client(),
                current.sessionId(),
                current.toolName(),
                current.kind(),
                current.target(),
                current.argumentsSummary(),
                failure == null ? summarize(result) : failureSummary(failure),
                error,
                Math.max(0, durationMs),
                error ? OperationStatus.FAILED : OperationStatus.SUCCEEDED,
                Instant.now(),
                detail,
                correlations));
        enforceToolDetailBudget();
        changed();
    }

    public void recordToolCall(
            Instant startedAt,
            String client,
            String sessionId,
            String toolName,
            Map<String, Object> arguments,
            Object result,
            Throwable failure,
            long durationMs) {
        long operationId = beginToolCall(startedAt, client, sessionId, toolName, arguments);
        completeToolCall(operationId, result, failure, durationMs);
    }

    public synchronized void recordActiveHttp(
            HttpSendCommand command,
            HttpExchangeData exchange,
            Throwable failure,
            long durationMs) {
        Objects.requireNonNull(command);

        byte[] requestBytes = exchange == null || exchange.request() == null
                ? command.requestBytes().clone()
                : exchange.request().raw().clone();
        byte[] responseBytes = exchange == null || exchange.response() == null
                ? new byte[0]
                : exchange.response().raw().clone();
        String method = exchange == null || exchange.request() == null
                ? requestMethod(requestBytes)
                : exchange.request().method();
        String url = exchange == null || exchange.request() == null
                ? requestUrl(command, requestBytes)
                : exchange.request().url();
        Integer statusCode = exchange == null || exchange.response() == null
                ? null
                : exchange.response().statusCode();
        long bytes = (long) requestBytes.length + responseBytes.length;

        ActiveHttpEntry entry = new ActiveHttpEntry(
                identifiers.incrementAndGet(),
                AuditOperationContext.currentOperationId(),
                exchange == null || exchange.observedAt() == null ? Instant.now() : exchange.observedAt(),
                command.host(),
                command.port(),
                command.secure(),
                command.protocolMode().name(),
                method,
                url,
                statusCode,
                responseBytes.length,
                Math.max(0, durationMs),
                failure == null ? null : failureSummary(failure),
                requestBytes,
                responseBytes);
        activeHttpEntries.addFirst(entry);
        activeHttpBytes += bytes;
        while (activeHttpEntries.size() > maximumHttpExchanges || activeHttpBytes > maximumHttpBytes) {
            ActiveHttpEntry removed = activeHttpEntries.removeLast();
            activeHttpBytes -= removed.storedBytes();
        }
        changed();
    }

    @Override
    public Long currentOperationId() {
        return AuditOperationContext.currentOperationId();
    }

    @Override
    public synchronized void record(AuditEventSink.OperationEvent event) {
        Objects.requireNonNull(event);
        CapturedValue details = capture(event.attributes(), MAXIMUM_EVENT_DETAIL_CHARACTERS);
        AuditEventEntry entry = new AuditEventEntry(
                identifiers.incrementAndGet(),
                event.parentOperationId(),
                event.observedAt(),
                event.category(),
                event.action(),
                event.summary(),
                details.redactedJson(),
                details.fullJson(),
                details.truncated(),
                details.storedBytes(),
                correlationRefs(event.attributes()));
        operationEvents.addFirst(entry);
        operationEventBytes += entry.storedBytes();
        while (operationEvents.size() > DEFAULT_MAXIMUM_OPERATION_EVENTS
                || operationEventBytes > DEFAULT_MAXIMUM_OPERATION_EVENT_BYTES) {
            AuditEventEntry removed = operationEvents.removeLast();
            operationEventBytes -= removed.storedBytes();
        }
        changed();
    }

    public synchronized Snapshot snapshot() {
        return new Snapshot(
                version,
                List.copyOf(toolCalls),
                List.copyOf(activeHttpEntries),
                List.copyOf(operationEvents));
    }

    public synchronized List<ToolCallEntry> relatedToolCalls(long operationId) {
        ToolCallEntry selected = toolCalls.stream()
                .filter(entry -> entry.id() == operationId)
                .findFirst()
                .orElse(null);
        if (selected == null || selected.correlations().isEmpty()) {
            return List.of();
        }
        return toolCalls.stream()
                .filter(entry -> entry.id() != operationId)
                .filter(entry -> entry.correlations().stream().anyMatch(selected.correlations()::contains))
                .sorted(java.util.Comparator.comparing(ToolCallEntry::startedAt))
                .toList();
    }

    public synchronized List<AuditEventEntry> relatedEvents(long operationId) {
        ToolCallEntry selected = toolCalls.stream()
                .filter(entry -> entry.id() == operationId)
                .findFirst()
                .orElse(null);
        if (selected == null) {
            return List.of();
        }
        return operationEvents.stream()
                .filter(event -> Objects.equals(event.parentOperationId(), operationId)
                        || event.correlations().stream().anyMatch(selected.correlations()::contains))
                .sorted(java.util.Comparator.comparing(AuditEventEntry::observedAt))
                .toList();
    }

    public synchronized void clearToolCalls() {
        toolCalls.clear();
        toolDetailBytes = 0;
        operationEvents.clear();
        operationEventBytes = 0;
        changed();
    }

    public synchronized void clearActiveHttp() {
        activeHttpEntries.clear();
        activeHttpBytes = 0;
        changed();
    }

    private static ToolKind classify(String toolName) {
        if (toolName.equals("http_send")
                || toolName.equals("http_timing_compare")
                || toolName.equals("websocket_connect")
                || toolName.equals("websocket_send")
                || toolName.equals("scanner_audit_start")
                || toolName.equals("collaborator_create")
                || toolName.equals("collaborator_generate_payload")) {
            return ToolKind.ACTIVE;
        }
        if (toolName.endsWith("_cancel") || toolName.endsWith("_close")) {
            return ToolKind.CONTROL;
        }
        return ToolKind.READ_ONLY;
    }

    private static boolean resultIsError(Object result) {
        if (result == null) {
            return false;
        }
        try {
            Object isError = result.getClass().getMethod("isError").invoke(result);
            return Boolean.TRUE.equals(isError);
        }
        catch (ReflectiveOperationException ignored) {
            return false;
        }
    }

    private static String targetSummary(Map<String, Object> arguments) {
        if (arguments == null || arguments.isEmpty()) {
            return "-";
        }
        Object host = arguments.get("host");
        Object port = arguments.get("port");
        if (host instanceof String hostValue) {
            return port instanceof Number ? hostValue + ':' + port : hostValue;
        }
        for (String key : List.of("url", "artifact_id", "task_id", "session_id", "client_handle")) {
            Object value = arguments.get(key);
            if (value != null) {
                return truncate(String.valueOf(value), 160);
            }
        }
        return "-";
    }

    private static String summarize(Object value) {
        try {
            return truncate(JSON.writeValueAsString(redact(resultView(value))), MAXIMUM_SUMMARY_CHARACTERS);
        }
        catch (Exception exception) {
            return truncate(String.valueOf(value), MAXIMUM_SUMMARY_CHARACTERS);
        }
    }

    private static Object resultView(Object value) {
        if (value == null) {
            return null;
        }
        try {
            Object structuredContent = value.getClass().getMethod("structuredContent").invoke(value);
            if (structuredContent != null) {
                return structuredContent;
            }
            Object isError = value.getClass().getMethod("isError").invoke(value);
            return Map.of("is_error", Boolean.TRUE.equals(isError));
        }
        catch (ReflectiveOperationException ignored) {
            return value;
        }
    }

    private static Object detailResultView(Object value) {
        if (value == null) {
            return null;
        }
        Map<String, Object> detail = new LinkedHashMap<>();
        boolean recognized = false;
        for (String method : List.of("isError", "structuredContent", "content", "contents", "meta")) {
            try {
                Object methodValue = value.getClass().getMethod(method).invoke(value);
                detail.put(toSnakeCase(method), methodValue);
                recognized = true;
            }
            catch (ReflectiveOperationException ignored) {
                // The SDK has several result record shapes. Unknown values fall back to Jackson below.
            }
        }
        return recognized ? detail : value;
    }

    private static Map<String, Object> failureView(Throwable failure) {
        Map<String, Object> value = new LinkedHashMap<>();
        value.put("error_type", failure.getClass().getName());
        value.put("message", failure.getMessage());
        return value;
    }

    private static CapturedValue capture(Object value) {
        return capture(value, MAXIMUM_DETAIL_CHARACTERS);
    }

    private static CapturedValue capture(Object value, int maximumCharacters) {
        Object normalized = normalizeForJson(value);
        String full = json(normalized);
        String redacted = json(redactForDisplay(normalized));
        TruncatedText fullCapture = truncateDetail(full, maximumCharacters);
        TruncatedText redactedCapture = truncateDetail(redacted, maximumCharacters);
        long storedBytes = utf8Bytes(fullCapture.value()) + utf8Bytes(redactedCapture.value());
        return new CapturedValue(
                redactedCapture.value(),
                fullCapture.value(),
                fullCapture.truncated() || redactedCapture.truncated(),
                storedBytes);
    }

    private static Object normalizeForJson(Object value) {
        try {
            String serialized = JSON.writeValueAsString(value);
            return JSON.readValue(serialized, Object.class);
        }
        catch (Exception ignored) {
            return String.valueOf(value);
        }
    }

    private static List<CorrelationRef> correlationRefs(Object value) {
        Map<String, CorrelationRef> references = new LinkedHashMap<>();
        collectCorrelationRefs(normalizeForJson(value), null, references, 0);
        return List.copyOf(references.values());
    }

    private static void collectCorrelationRefs(
            Object value,
            String key,
            Map<String, CorrelationRef> references,
            int depth) {
        if (value == null || depth > 20 || references.size() >= 100) {
            return;
        }
        if (value instanceof Map<?, ?> map) {
            for (Map.Entry<?, ?> entry : map.entrySet()) {
                collectCorrelationRefs(
                        entry.getValue(),
                        String.valueOf(entry.getKey()),
                        references,
                        depth + 1);
            }
            return;
        }
        if (value instanceof List<?> list) {
            for (Object item : list) {
                collectCorrelationRefs(item, key, references, depth + 1);
            }
            return;
        }
        if (key == null || value instanceof Boolean || value instanceof Number) {
            return;
        }
        CorrelationRef reference = correlationRef(key, String.valueOf(value));
        if (reference != null) {
            references.put(reference.kind() + "\u0000" + reference.value(), reference);
        }
    }

    private static CorrelationRef correlationRef(String key, String rawValue) {
        if (rawValue.isBlank()) {
            return null;
        }
        String normalizedKey = key.toLowerCase(Locale.ROOT);
        String value = truncate(rawValue, 512);
        if (normalizedKey.endsWith("artifact_id")) {
            return new CorrelationRef(CorrelationKind.ARTIFACT, value);
        }
        if (normalizedKey.equals("uri") || normalizedKey.endsWith("resource_uri")) {
            var matcher = ARTIFACT_RESOURCE_URI.matcher(rawValue);
            if (matcher.matches()) {
                return new CorrelationRef(CorrelationKind.ARTIFACT, matcher.group(1));
            }
            if (rawValue.startsWith("burp://")) {
                return new CorrelationRef(CorrelationKind.RESOURCE, value);
            }
        }
        if (normalizedKey.equals("task_id")) {
            return new CorrelationRef(CorrelationKind.SCANNER_TASK, value);
        }
        if (normalizedKey.equals("session_id")) {
            return new CorrelationRef(CorrelationKind.WEBSOCKET_SESSION, value);
        }
        if (normalizedKey.equals("client_handle")) {
            return new CorrelationRef(CorrelationKind.OAST_CLIENT, value);
        }
        if (normalizedKey.equals("interaction_id")) {
            return new CorrelationRef(CorrelationKind.OAST_INTERACTION, value);
        }
        if (normalizedKey.equals("selection_id")) {
            return new CorrelationRef(CorrelationKind.OPERATOR_SELECTION, value);
        }
        if (normalizedKey.endsWith("issue_fingerprint")) {
            return new CorrelationRef(CorrelationKind.SCANNER_ISSUE, value);
        }
        return null;
    }

    private static List<CorrelationRef> mergeCorrelations(
            List<CorrelationRef> first,
            List<CorrelationRef> second) {
        Map<String, CorrelationRef> merged = new LinkedHashMap<>();
        for (CorrelationRef reference : first) {
            merged.put(reference.kind() + "\u0000" + reference.value(), reference);
        }
        for (CorrelationRef reference : second) {
            merged.put(reference.kind() + "\u0000" + reference.value(), reference);
        }
        return List.copyOf(merged.values());
    }

    private static String json(Object value) {
        try {
            return JSON.writerWithDefaultPrettyPrinter().writeValueAsString(value);
        }
        catch (Exception exception) {
            return String.valueOf(value);
        }
    }

    private static TruncatedText truncateDetail(String value, int maximumCharacters) {
        if (value == null || value.length() <= maximumCharacters) {
            return new TruncatedText(value, false);
        }
        return new TruncatedText(
                value.substring(0, maximumCharacters)
                        + "\n…[审计详情超过单字段上限，后续内容未保存]",
                true);
    }

    private static Object redactForDisplay(Object value) {
        if (value instanceof Map<?, ?> map) {
            Map<String, Object> copy = new LinkedHashMap<>();
            for (Map.Entry<?, ?> entry : map.entrySet()) {
                String key = String.valueOf(entry.getKey());
                copy.put(key, redactDisplayValue(key, entry.getValue()));
            }
            return copy;
        }
        if (value instanceof List<?> list) {
            return list.stream().map(McpAuditStore::redactForDisplay).toList();
        }
        if (value instanceof byte[] bytes) {
            return "[" + bytes.length + " 字节；启用‘显示敏感内容’查看精确值]";
        }
        if (value instanceof String text) {
            return redactInlineSecrets(text);
        }
        return value;
    }

    private static Object redactDisplayValue(String key, Object value) {
        String normalized = key.toLowerCase(Locale.ROOT);
        if (isSensitiveKey(normalized)) {
            return "[已隐藏；启用‘显示敏感内容’查看]";
        }
        if (normalized.endsWith("_base64") && containsContentName(normalized)) {
            int size = value == null ? 0 : String.valueOf(value).length();
            return "[已隐藏的 base64 内容，" + size + " 字符；启用‘显示敏感内容’查看]";
        }
        return redactForDisplay(value);
    }

    private static boolean isSensitiveKey(String normalized) {
        return normalized.contains("token")
                || normalized.contains("authorization")
                || normalized.contains("cookie")
                || normalized.contains("secret")
                || normalized.contains("password");
    }

    private static boolean containsContentName(String normalized) {
        return normalized.contains("request")
                || normalized.contains("response")
                || normalized.contains("payload")
                || normalized.contains("body")
                || normalized.contains("raw");
    }

    private static String redactInlineSecrets(String text) {
        String redactedHeaders = SENSITIVE_HEADER.matcher(text)
                .replaceAll("$1: [已隐藏；启用‘显示敏感内容’查看]");
        return SENSITIVE_ASSIGNMENT.matcher(redactedHeaders)
                .replaceAll("$1$2[已隐藏]");
    }

    private static String toSnakeCase(String value) {
        StringBuilder result = new StringBuilder();
        for (int index = 0; index < value.length(); index++) {
            char character = value.charAt(index);
            if (Character.isUpperCase(character)) {
                result.append('_').append(Character.toLowerCase(character));
            }
            else {
                result.append(character);
            }
        }
        return result.toString();
    }

    private static Object redact(Object value) {
        if (value instanceof Map<?, ?> map) {
            Map<String, Object> copy = new LinkedHashMap<>();
            for (Map.Entry<?, ?> entry : map.entrySet()) {
                String key = String.valueOf(entry.getKey());
                copy.put(key, redactValue(key, entry.getValue()));
            }
            return copy;
        }
        if (value instanceof List<?> list) {
            List<Object> copy = new ArrayList<>();
            int limit = Math.min(list.size(), 50);
            for (int index = 0; index < limit; index++) {
                copy.add(redact(list.get(index)));
            }
            if (list.size() > limit) {
                copy.add("[另有 " + (list.size() - limit) + " 项]");
            }
            return copy;
        }
        if (value instanceof byte[] bytes) {
            return "[" + bytes.length + " 字节]";
        }
        if (value instanceof String text) {
            return truncate(text, 512);
        }
        return value;
    }

    private static Object redactValue(String key, Object value) {
        String normalized = key.toLowerCase(Locale.ROOT);
        if (normalized.contains("token")
                || normalized.contains("authorization")
                || normalized.contains("cookie")
                || normalized.contains("secret")
                || normalized.contains("password")) {
            return "[已隐藏]";
        }
        if (normalized.contains("raw_request")
                || normalized.contains("request_bytes")
                || normalized.contains("payload")
                || normalized.equals("request")
                || normalized.equals("response")
                || normalized.equals("body")
                || normalized.endsWith("_body")
                || normalized.endsWith("_preview")) {
            int size = value instanceof String text
                    ? text.length()
                    : value instanceof byte[] bytes ? bytes.length : String.valueOf(value).length();
            return "[已隐藏，" + size + " 字符/字节]";
        }
        return redact(value);
    }

    private static String failureSummary(Throwable failure) {
        String message = failure.getMessage();
        return failure.getClass().getSimpleName()
                + (message == null || message.isBlank() ? "" : ": " + truncate(message, 1_000));
    }

    private static String requestMethod(byte[] requestBytes) {
        String firstLine = firstLine(requestBytes);
        int separator = firstLine.indexOf(' ');
        return separator > 0 ? firstLine.substring(0, separator) : "?";
    }

    private static String requestUrl(HttpSendCommand command, byte[] requestBytes) {
        String firstLine = firstLine(requestBytes);
        String[] parts = firstLine.split(" ", 3);
        String path = parts.length > 1 ? parts[1] : "/";
        if (path.startsWith("http://") || path.startsWith("https://")) {
            return path;
        }
        String host = command.host().contains(":") && !command.host().startsWith("[")
                ? '[' + command.host() + ']'
                : command.host();
        return (command.secure() ? "https" : "http") + "://" + host + ':' + command.port() + path;
    }

    private static String firstLine(byte[] bytes) {
        String text = new String(bytes, StandardCharsets.ISO_8859_1);
        int end = text.indexOf('\n');
        return (end < 0 ? text : text.substring(0, end)).replace("\r", "").trim();
    }

    private static String valueOrUnknown(String value) {
        return value == null || value.isBlank() ? "未知" : value;
    }

    private void changed() {
        version++;
        EncryptedAuditJournal current = journal;
        if (current != null) {
            current.requestSave(this::snapshot);
        }
    }

    private void restoreSnapshot(Snapshot restored) {
        toolCalls.clear();
        activeHttpEntries.clear();
        operationEvents.clear();
        toolDetailBytes = 0;
        activeHttpBytes = 0;
        operationEventBytes = 0;
        long maximumIdentifier = 0;

        for (ToolCallEntry stored : restored.toolCalls()) {
            ToolCallEntry entry = stored.status() == OperationStatus.RUNNING
                    ? interruptedByRestart(stored)
                    : stored;
            toolCalls.addLast(entry);
            toolDetailBytes += entry.detail().storedBytes();
            maximumIdentifier = Math.max(maximumIdentifier, entry.id());
        }
        while (toolCalls.size() > maximumToolCalls) {
            removeOldestToolCall();
        }
        enforceToolDetailBudget();

        for (ActiveHttpEntry entry : restored.activeHttpEntries()) {
            activeHttpEntries.addLast(entry);
            activeHttpBytes += entry.storedBytes();
            maximumIdentifier = Math.max(maximumIdentifier, entry.id());
        }
        while (activeHttpEntries.size() > maximumHttpExchanges || activeHttpBytes > maximumHttpBytes) {
            ActiveHttpEntry removed = activeHttpEntries.removeLast();
            activeHttpBytes -= removed.storedBytes();
        }

        for (AuditEventEntry entry : restored.operationEvents()) {
            operationEvents.addLast(entry);
            operationEventBytes += entry.storedBytes();
            maximumIdentifier = Math.max(maximumIdentifier, entry.id());
        }
        while (operationEvents.size() > DEFAULT_MAXIMUM_OPERATION_EVENTS
                || operationEventBytes > DEFAULT_MAXIMUM_OPERATION_EVENT_BYTES) {
            AuditEventEntry removed = operationEvents.removeLast();
            operationEventBytes -= removed.storedBytes();
        }

        identifiers.set(maximumIdentifier);
        version = Math.max(version, restored.version());
    }

    private static ToolCallEntry interruptedByRestart(ToolCallEntry entry) {
        CapturedValue result = capture(Map.of(
                "error_type", "EXTENSION_RESTARTED",
                "message", "The extension stopped before this MCP call completed"));
        AuditDetail detail = new AuditDetail(
                entry.detail().redactedArguments(),
                entry.detail().fullArguments(),
                result.redactedJson(),
                result.fullJson(),
                entry.detail().argumentsTruncated(),
                result.truncated(),
                false,
                entry.detail().inputStoredBytes() + result.storedBytes());
        return new ToolCallEntry(
                entry.id(),
                entry.startedAt(),
                entry.client(),
                entry.sessionId(),
                entry.toolName(),
                entry.kind(),
                entry.target(),
                entry.argumentsSummary(),
                "扩展在调用完成前停止",
                true,
                entry.durationMs(),
                OperationStatus.FAILED,
                Instant.now(),
                detail,
                entry.correlations());
    }

    private void removeOldestToolCall() {
        ToolCallEntry removed = toolCalls.removeLast();
        toolDetailBytes -= removed.detail().storedBytes();
    }

    private void enforceToolDetailBudget() {
        while (toolDetailBytes > maximumToolDetailBytes) {
            ToolCallEntry candidate = null;
            var iterator = toolCalls.descendingIterator();
            while (iterator.hasNext()) {
                ToolCallEntry entry = iterator.next();
                if (!entry.detail().evicted()) {
                    candidate = entry;
                    break;
                }
            }
            if (candidate == null) {
                toolDetailBytes = 0;
                return;
            }
            long identifier = candidate.id();
            toolDetailBytes -= candidate.detail().storedBytes();
            replaceToolCall(identifier, entry -> entry.withDetail(AuditDetail.evictedDetail()));
        }
    }

    private void replaceToolCall(long operationId, UnaryOperator<ToolCallEntry> replacement) {
        List<ToolCallEntry> entries = new ArrayList<>(toolCalls);
        for (int index = 0; index < entries.size(); index++) {
            ToolCallEntry entry = entries.get(index);
            if (entry.id() == operationId) {
                entries.set(index, replacement.apply(entry));
                toolCalls.clear();
                toolCalls.addAll(entries);
                return;
            }
        }
    }

    private static long utf8Bytes(String value) {
        return value == null ? 0 : value.getBytes(StandardCharsets.UTF_8).length;
    }

    private static String truncate(String value, int limit) {
        if (value == null || value.length() <= limit) {
            return value;
        }
        return value.substring(0, limit) + "…";
    }

    public enum ToolKind {
        READ_ONLY,
        ACTIVE,
        CONTROL
    }

    public enum OperationStatus {
        RUNNING,
        SUCCEEDED,
        FAILED
    }

    public enum CorrelationKind {
        ARTIFACT,
        RESOURCE,
        SCANNER_TASK,
        SCANNER_ISSUE,
        WEBSOCKET_SESSION,
        OAST_CLIENT,
        OAST_INTERACTION,
        OPERATOR_SELECTION
    }

    public record CorrelationRef(CorrelationKind kind, String value) implements Serializable {
        @Serial
        private static final long serialVersionUID = 1L;

        public CorrelationRef {
            Objects.requireNonNull(kind);
            Objects.requireNonNull(value);
        }
    }

    public record ToolCallEntry(
            long id,
            Instant startedAt,
            String client,
            String sessionId,
            String toolName,
            ToolKind kind,
            String target,
            String argumentsSummary,
            String resultSummary,
            boolean error,
            long durationMs,
            OperationStatus status,
            Instant completedAt,
            AuditDetail detail,
            List<CorrelationRef> correlations) implements Serializable {

        @Serial
        private static final long serialVersionUID = 1L;

        public ToolCallEntry {
            Objects.requireNonNull(status);
            Objects.requireNonNull(detail);
            correlations = List.copyOf(correlations);
        }

        private ToolCallEntry withDetail(AuditDetail replacement) {
            return new ToolCallEntry(
                    id,
                    startedAt,
                    client,
                    sessionId,
                    toolName,
                    kind,
                    target,
                    argumentsSummary,
                    resultSummary,
                    error,
                    durationMs,
                    status,
                    completedAt,
                    replacement,
                    correlations);
        }
    }

    public record AuditDetail(
            String redactedArguments,
            String fullArguments,
            String redactedResult,
            String fullResult,
            boolean argumentsTruncated,
            boolean resultTruncated,
            boolean evicted,
            long storedBytes) implements Serializable {

        @Serial
        private static final long serialVersionUID = 1L;

        private static AuditDetail evictedDetail() {
            String message = "审计详情已因存储预算限制被淘汰；调用索引仍然保留。";
            return new AuditDetail(message, message, message, message, false, false, true, 0);
        }

        private long inputStoredBytes() {
            return utf8Bytes(redactedArguments) + utf8Bytes(fullArguments);
        }
    }

    public record ActiveHttpEntry(
            long id,
            Long operationId,
            Instant observedAt,
            String host,
            int port,
            boolean secure,
            String protocolMode,
            String method,
            String url,
            Integer statusCode,
            int responseLength,
            long durationMs,
            String error,
            byte[] requestBytes,
            byte[] responseBytes) implements Serializable {

        @Serial
        private static final long serialVersionUID = 1L;

        public ActiveHttpEntry {
            requestBytes = requestBytes.clone();
            responseBytes = responseBytes.clone();
        }

        @Override
        public byte[] requestBytes() {
            return requestBytes.clone();
        }

        @Override
        public byte[] responseBytes() {
            return responseBytes.clone();
        }

        long storedBytes() {
            return (long) requestBytes.length + responseBytes.length;
        }
    }

    public record AuditEventEntry(
            long id,
            Long parentOperationId,
            Instant observedAt,
            AuditEventSink.Category category,
            String action,
            String summary,
            String redactedDetails,
            String fullDetails,
            boolean truncated,
            long storedBytes,
            List<CorrelationRef> correlations) implements Serializable {

        @Serial
        private static final long serialVersionUID = 1L;

        public AuditEventEntry {
            Objects.requireNonNull(observedAt);
            Objects.requireNonNull(category);
            Objects.requireNonNull(action);
            Objects.requireNonNull(summary);
            correlations = List.copyOf(correlations);
        }
    }

    public record Snapshot(
            long version,
            List<ToolCallEntry> toolCalls,
            List<ActiveHttpEntry> activeHttpEntries,
            List<AuditEventEntry> operationEvents) implements Serializable {

        @Serial
        private static final long serialVersionUID = 1L;
    }

    public record PersistenceStatus(
            boolean enabled,
            Path path,
            EncryptedAuditJournal.SaveState state,
            Instant lastSavedAt,
            String lastError) {
    }

    @Override
    public synchronized void close() {
        EncryptedAuditJournal current = journal;
        journal = null;
        if (current != null) {
            current.flush(snapshot());
            current.close();
        }
    }

    private record CapturedValue(
            String redactedJson,
            String fullJson,
            boolean truncated,
            long storedBytes) {
    }

    private record TruncatedText(String value, boolean truncated) {
    }
}
