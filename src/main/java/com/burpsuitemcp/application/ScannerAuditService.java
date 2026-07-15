package com.burpsuitemcp.application;

import com.burpsuitemcp.evidence.EvidenceAccessException;
import com.burpsuitemcp.port.HttpExchangeData;
import com.burpsuitemcp.port.ScannerAuditCommand;
import com.burpsuitemcp.port.ScannerAuditGateway;
import com.burpsuitemcp.port.ScannerAuditSnapshot;
import com.burpsuitemcp.port.ScannerIssueData;
import com.burpsuitemcp.port.AuditEventSink;

import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.regex.Pattern;

public final class ScannerAuditService implements AutoCloseable {

    public static final int DEFAULT_ISSUE_LIMIT = 10;
    public static final int MAXIMUM_ISSUE_LIMIT = 20;
    public static final int MAXIMUM_REQUEST_BYTES = 1024 * 1024;

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();
    private static final Pattern SENSITIVE_ASSIGNMENT = Pattern.compile(
            "(?i)(\\\"?(?:password|passwd|token|access_token|refresh_token|api[_-]?key|secret|session)\\\"?\\s*[:=]\\s*\\\"?)([^\\\"&\\s,}]+)");
    private static final Pattern BEARER_VALUE = Pattern.compile(
            "(?i)(bearer\\s+)[A-Za-z0-9._~+/-]+=*");

    private final HttpEvidenceService evidenceService;
    private final ScannerAuditGateway gateway;
    private final DataAccessPolicy policy;
    private final String blockedHost;
    private final int blockedPort;
    private final Duration ttl;
    private final int maximumTasks;
    private final AuditEventSink auditEvents;
    private final LinkedHashMap<String, TaskEntry> tasks = new LinkedHashMap<>(16, 0.75f, true);

    public ScannerAuditService(
            HttpEvidenceService evidenceService,
            ScannerAuditGateway gateway,
            DataAccessPolicy policy,
            String blockedHost,
            int blockedPort,
            Duration ttl,
            int maximumTasks) {
        this(
                evidenceService,
                gateway,
                policy,
                blockedHost,
                blockedPort,
                ttl,
                maximumTasks,
                AuditEventSink.noop());
    }

    public ScannerAuditService(
            HttpEvidenceService evidenceService,
            ScannerAuditGateway gateway,
            DataAccessPolicy policy,
            String blockedHost,
            int blockedPort,
            Duration ttl,
            int maximumTasks,
            AuditEventSink auditEvents) {
        this.evidenceService = Objects.requireNonNull(evidenceService);
        this.gateway = Objects.requireNonNull(gateway);
        this.policy = Objects.requireNonNull(policy);
        this.blockedHost = blockedHost;
        this.blockedPort = blockedPort;
        this.ttl = Objects.requireNonNull(ttl);
        if (ttl.isZero() || ttl.isNegative()) {
            throw new IllegalArgumentException("ttl must be positive");
        }
        if (maximumTasks < 1) {
            throw new IllegalArgumentException("maximumTasks must be positive");
        }
        this.maximumTasks = maximumTasks;
        this.auditEvents = Objects.requireNonNull(auditEvents);
    }

    public Map<String, Object> start(String artifactId) {
        requireEnabled();
        if (artifactId == null || artifactId.isBlank()) {
            throw new IllegalArgumentException("artifact_id is required");
        }

        HttpExchangeData exchange = evidenceService.scannerAuditTarget(artifactId);
        HttpExchangeData.Service service = Objects.requireNonNull(
                exchange.service(), "HTTP service is unavailable");
        HttpExchangeData.Request request = Objects.requireNonNull(
                exchange.request(), "HTTP request is unavailable");
        byte[] rawRequest = request.raw();
        if (rawRequest == null || rawRequest.length < 1 || rawRequest.length > MAXIMUM_REQUEST_BYTES) {
            throw new IllegalArgumentException(
                    "request bytes must be between 1 and " + MAXIMUM_REQUEST_BYTES);
        }
        if (isBlockedEndpoint(service)) {
            throw new EvidenceAccessException(
                    "MCP_ENDPOINT_BLOCKED",
                    "The BurpSuiteMcp endpoint cannot be used as an active Scanner target");
        }

        ScannerAuditCommand command = new ScannerAuditCommand(
                service.host(), service.port(), service.secure(), rawRequest);
        boolean inScope;
        try {
            inScope = gateway.isInScope(command);
        }
        catch (RuntimeException exception) {
            throw new IllegalArgumentException("HTTP artifact could not be parsed by Burp Scanner", exception);
        }
        if (!inScope) {
            throw new EvidenceAccessException(
                    "TARGET_OUT_OF_SCOPE",
                    "AI-initiated Scanner audits are restricted to targets in Burp suite scope");
        }

        // Recheck immediately before starting the network action so a UI toggle change wins.
        requireEnabled();
        ScannerAuditGateway.Task task;
        try {
            task = gateway.start(command);
        }
        catch (RuntimeException exception) {
            String message = exception.getMessage();
            throw new EvidenceAccessException(
                    "SCANNER_AUDIT_START_FAILED",
                    message == null || message.isBlank() ? "Burp failed to start the Scanner audit" : message);
        }

        Instant now = Instant.now();
        String taskId = randomId();
        Long parentOperationId = auditEvents.currentOperationId();
        com.burpsuitemcp.evidence.EvidenceStore.Artifact taskArtifact;
        try {
            taskArtifact = evidenceService.registerScannerTaskArtifact(
                    taskId,
                    rawRequest.length,
                    ttl,
                    () -> isCommandInScope(command),
                    () -> expireFromArtifact(taskId));
        }
        catch (RuntimeException exception) {
            try {
                task.cancel();
            }
            catch (RuntimeException ignored) {
                // Registration failure still takes precedence.
            }
            throw exception;
        }
        TaskEntry entry = new TaskEntry(
                taskId,
                parentOperationId,
                artifactId,
                taskArtifact.artifactId(),
                request.method(),
                request.url(),
                service,
                command,
                task,
                now,
                now.plus(ttl));
        synchronized (this) {
            removeExpired(now);
            while (tasks.size() >= maximumTasks) {
                evictEldest();
            }
            tasks.put(taskId, entry);
        }
        emitEvent(
                entry,
                now,
                "TASK_STARTED",
                "Scanner audit task started",
                Map.of());
        try {
            return status(taskId, DEFAULT_ISSUE_LIMIT);
        }
        catch (RuntimeException exception) {
            evidenceService.removeArtifact(taskArtifact.artifactId());
            throw exception;
        }
    }

    public synchronized Map<String, Object> list() {
        removeExpired(Instant.now());
        List<Map<String, Object>> items = new ArrayList<>();
        List<TaskEntry> values = new ArrayList<>(tasks.values());
        java.util.Collections.reverse(values);
        for (TaskEntry entry : values) {
            if (!isCurrentlyInScope(entry)) {
                continue;
            }
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("task_id", entry.taskId);
            item.put("artifact_id", entry.taskArtifactId);
            item.put("resource_uri", HttpEvidenceService.ARTIFACT_URI_PREFIX + entry.taskArtifactId);
            item.put("target_artifact_id", entry.targetArtifactId);
            item.put("method", entry.method);
            item.put("url", entry.url);
            item.put("created_at", entry.createdAt.toString());
            item.put("expires_at", entry.expiresAt.toString());
            item.put("cancelled", entry.cancelled);
            item.put("status_message", entry.lastSnapshot == null
                    ? null
                    : entry.lastSnapshot.statusMessage());
            item.put("issue_count", entry.lastSnapshot == null
                    ? 0
                    : entry.lastSnapshot.issueCount());
            items.add(item);
        }
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("tasks", items);
        result.put("returned", items.size());
        result.put("maximum_tasks", maximumTasks);
        return result;
    }

    public Map<String, Object> status(String taskId, Integer requestedIssueLimit) {
        int issueLimit = issueLimit(requestedIssueLimit);
        TaskEntry entry = resolve(taskId);
        requireCurrentScope(entry);
        ScannerAuditSnapshot snapshot;
        ScannerAuditSnapshot previous;
        synchronized (entry) {
            previous = entry.lastSnapshot;
            if (!entry.cancelled) {
                try {
                    entry.lastSnapshot = entry.task.snapshot(issueLimit);
                }
                catch (RuntimeException exception) {
                    throw new EvidenceAccessException(
                            "SCANNER_TASK_STATUS_FAILED",
                            messageOrDefault(exception, "Burp failed to read Scanner task status"));
                }
            }
            snapshot = entry.lastSnapshot;
        }
        if (snapshot == null) {
            snapshot = new ScannerAuditSnapshot("Cancelled", 0, 0, 0, 0, List.of());
        }
        Map<String, Object> result = taskMap(entry, snapshot, issueLimit, true);
        if (snapshotChanged(previous, snapshot)) {
            emitSnapshotEvent(entry, snapshot, "TASK_PROGRESS_CHANGED", "Scanner task progress changed");
        }
        return result;
    }

    public Map<String, Object> cancel(String taskId) {
        TaskEntry entry = resolve(taskId);
        boolean newlyCancelled = false;
        synchronized (entry) {
            if (!entry.cancelled) {
                try {
                    entry.lastSnapshot = entry.task.snapshot(DEFAULT_ISSUE_LIMIT);
                }
                catch (RuntimeException ignored) {
                    // Cancellation must remain available even if Burp can no longer report status.
                }
                try {
                    entry.task.cancel();
                }
                catch (RuntimeException exception) {
                    throw new EvidenceAccessException(
                            "SCANNER_TASK_CANCEL_FAILED",
                            messageOrDefault(exception, "Burp failed to cancel the Scanner task"));
                }
                entry.cancelled = true;
                entry.cancelledAt = Instant.now();
                newlyCancelled = true;
            }
        }
        boolean inScope = isCurrentlyInScope(entry);
        ScannerAuditSnapshot snapshot = entry.lastSnapshot;
        if (snapshot == null) {
            snapshot = new ScannerAuditSnapshot("Cancelled", 0, 0, 0, 0, List.of());
        }
        Map<String, Object> result = taskMap(entry, snapshot, DEFAULT_ISSUE_LIMIT, inScope);
        if (newlyCancelled) {
            emitSnapshotEvent(entry, snapshot, "TASK_CANCELLED", "Scanner task cancelled by AI");
        }
        return result;
    }

    private void requireEnabled() {
        if (!policy.scannerAuditEnabled()) {
            throw new EvidenceAccessException(
                    "SCANNER_AUDIT_DISABLED",
                    "Enable AI-initiated Scanner audits in the Burp MCP tab");
        }
    }

    private synchronized TaskEntry resolve(String taskId) {
        if (taskId == null || taskId.isBlank()) {
            throw new IllegalArgumentException("task_id is required");
        }
        Instant now = Instant.now();
        removeExpired(now);
        TaskEntry entry = tasks.get(taskId);
        if (entry == null) {
            throw new EvidenceAccessException(
                    "SCANNER_TASK_NOT_FOUND",
                    "Scanner task is unknown or expired");
        }
        return entry;
    }

    private Map<String, Object> taskMap(
            TaskEntry entry,
            ScannerAuditSnapshot snapshot,
            int issueLimit,
            boolean issuesVisible) {
        Map<String, Object> target = new LinkedHashMap<>();
        target.put("method", entry.method);
        target.put("url", entry.url);
        target.put("host", entry.service.host());
        target.put("port", entry.service.port());
        target.put("secure", entry.service.secure());

        List<ScannerIssueData> visibleIssues = issuesVisible ? snapshot.issues() : List.of();
        List<Map<String, Object>> issues = new ArrayList<>(visibleIssues.size());
        List<String> linkedResources = new ArrayList<>();
        linkedResources.add(HttpEvidenceService.ARTIFACT_URI_PREFIX + entry.targetArtifactId);
        Duration remainingTtl = Duration.between(Instant.now(), entry.expiresAt);
        if (remainingTtl.isZero() || remainingTtl.isNegative()) {
            remainingTtl = Duration.ofSeconds(1);
        }
        for (ScannerIssueData issue : visibleIssues) {
            com.burpsuitemcp.evidence.EvidenceStore.Artifact issueArtifact =
                    evidenceService.registerScannerTaskIssue(
                            entry.taskId,
                            issue,
                            remainingTtl,
                            () -> isCurrentlyInScope(entry));
            String issueResourceUri = HttpEvidenceService.ARTIFACT_URI_PREFIX
                    + issueArtifact.artifactId();
            Map<String, Object> value = new LinkedHashMap<>();
            value.put("artifact_id", issueArtifact.artifactId());
            value.put("resource_uri", issueResourceUri);
            value.put("name", issue.summary().name());
            value.put("base_url", issue.summary().baseUrl());
            value.put("severity", issue.summary().severity());
            value.put("confidence", issue.summary().confidence());
            value.put("detail_preview", preview(policyText(issue.detail())));
            value.put("remediation_preview", preview(policyText(issue.remediation())));
            value.put("http_evidence_count", issue.httpEvidence().size());
            value.put("collaborator_interaction_count", issue.collaboratorInteractions().size());
            issues.add(value);
            linkedResources.add(issueResourceUri);
        }

        Map<String, Object> result = new LinkedHashMap<>();
        result.put("schema_version", "1");
        result.put("task_id", entry.taskId);
        result.put("artifact_id", entry.taskArtifactId);
        result.put("resource_uri", HttpEvidenceService.ARTIFACT_URI_PREFIX + entry.taskArtifactId);
        result.put("type", "SCANNER_TASK");
        result.put("source", "SCANNER_TASK");
        result.put("target_artifact_id", entry.targetArtifactId);
        result.put("target_resource_uri", HttpEvidenceService.ARTIFACT_URI_PREFIX + entry.targetArtifactId);
        result.put("target", target);
        result.put("created_at", entry.createdAt.toString());
        result.put("expires_at", entry.expiresAt.toString());
        result.put("cancelled", entry.cancelled);
        result.put("cancelled_at", entry.cancelledAt == null ? null : entry.cancelledAt.toString());
        result.put("operator_enabled", policy.scannerAuditEnabled());
        result.put("data_profile", policy.profile().name());
        result.put("scope_mode", policy.scopeMode().name());
        result.put("issue_access", issuesVisible ? "ALLOWED" : "TARGET_OUT_OF_SCOPE");
        result.put("status_message", snapshot.statusMessage());
        result.put("request_count", snapshot.requestCount());
        result.put("error_count", snapshot.errorCount());
        result.put("insertion_point_count", snapshot.insertionPointCount());
        result.put("issue_count", snapshot.issueCount());
        result.put("returned_issues", issues.size());
        result.put("issue_limit", issueLimit);
        result.put("issues_truncated", snapshot.issueCount() > issues.size());
        result.put("issues", issues);
        result.put("detail_hint", "Read each issue resource_uri for full detail, markers, HTTP and OAST evidence.");
        evidenceService.updateScannerTaskArtifact(entry.taskId, result, linkedResources);
        return result;
    }

    private static boolean snapshotChanged(
            ScannerAuditSnapshot previous,
            ScannerAuditSnapshot current) {
        return previous == null
                || !Objects.equals(previous.statusMessage(), current.statusMessage())
                || previous.requestCount() != current.requestCount()
                || previous.errorCount() != current.errorCount()
                || previous.insertionPointCount() != current.insertionPointCount()
                || previous.issueCount() != current.issueCount();
    }

    private void emitSnapshotEvent(
            TaskEntry entry,
            ScannerAuditSnapshot snapshot,
            String action,
            String summary) {
        Map<String, Object> attributes = new LinkedHashMap<>();
        attributes.put("status_message", snapshot.statusMessage());
        attributes.put("request_count", snapshot.requestCount());
        attributes.put("error_count", snapshot.errorCount());
        attributes.put("insertion_point_count", snapshot.insertionPointCount());
        attributes.put("issue_count", snapshot.issueCount());
        emitEvent(entry, Instant.now(), action, summary, attributes);
    }

    private void emitEvent(
            TaskEntry entry,
            Instant observedAt,
            String action,
            String summary,
            Map<String, Object> attributes) {
        Map<String, Object> details = new LinkedHashMap<>();
        details.put("task_id", entry.taskId);
        details.put("artifact_id", entry.taskArtifactId);
        details.put("target_artifact_id", entry.targetArtifactId);
        details.put("method", entry.method);
        details.put("url", entry.url);
        details.putAll(attributes);
        try {
            auditEvents.record(new AuditEventSink.OperationEvent(
                    entry.parentOperationId,
                    observedAt == null ? Instant.now() : observedAt,
                    AuditEventSink.Category.SCANNER,
                    action,
                    summary,
                    details));
        }
        catch (RuntimeException ignored) {
            // Observability must not change Scanner task behavior.
        }
    }

    private static String preview(String value) {
        if (value == null || value.length() <= 2_048) {
            return value;
        }
        return value.substring(0, 2_048) + "…";
    }

    private String policyText(String value) {
        if (value == null || policy.profile() == DataExposureProfile.FULL_FIDELITY) {
            return value;
        }
        if (policy.profile() == DataExposureProfile.METADATA_ONLY) {
            return null;
        }
        String redacted = BEARER_VALUE.matcher(value).replaceAll("$1[REDACTED]");
        return SENSITIVE_ASSIGNMENT.matcher(redacted).replaceAll("$1[REDACTED]");
    }

    private void requireCurrentScope(TaskEntry entry) {
        if (!isCurrentlyInScope(entry)) {
            throw new EvidenceAccessException(
                    "TARGET_OUT_OF_SCOPE",
                    "Scanner task target is outside the current Burp suite scope");
        }
    }

    private boolean isCurrentlyInScope(TaskEntry entry) {
        return isCommandInScope(entry.command);
    }

    private boolean isCommandInScope(ScannerAuditCommand command) {
        try {
            return gateway.isInScope(command);
        }
        catch (RuntimeException exception) {
            return false;
        }
    }

    private synchronized void expireFromArtifact(String taskId) {
        TaskEntry entry = tasks.remove(taskId);
        if (entry != null) {
            cancelQuietly(entry, "TASK_ARTIFACT_EXPIRED", "Scanner task artifact expired");
        }
    }

    private boolean isBlockedEndpoint(HttpExchangeData.Service service) {
        return blockedHost != null
                && service.port() == blockedPort
                && normalizedHost(service.host()).equals(normalizedHost(blockedHost));
    }

    private static String normalizedHost(String host) {
        String value = Objects.requireNonNull(host).trim().toLowerCase(java.util.Locale.ROOT);
        return value.startsWith("[") && value.endsWith("]")
                ? value.substring(1, value.length() - 1)
                : value;
    }

    private static int issueLimit(Integer requested) {
        int value = requested == null ? DEFAULT_ISSUE_LIMIT : requested;
        if (value < 1 || value > MAXIMUM_ISSUE_LIMIT) {
            throw new IllegalArgumentException(
                    "issue_limit must be between 1 and " + MAXIMUM_ISSUE_LIMIT);
        }
        return value;
    }

    private synchronized void removeExpired(Instant now) {
        Iterator<Map.Entry<String, TaskEntry>> iterator = tasks.entrySet().iterator();
        while (iterator.hasNext()) {
            TaskEntry entry = iterator.next().getValue();
            if (!now.isBefore(entry.expiresAt)) {
                iterator.remove();
                cancelQuietly(entry, "TASK_EXPIRED", "Scanner task expired");
                evidenceService.removeArtifact(entry.taskArtifactId);
            }
        }
    }

    private synchronized void evictEldest() {
        Iterator<Map.Entry<String, TaskEntry>> iterator = tasks.entrySet().iterator();
        if (iterator.hasNext()) {
            TaskEntry entry = iterator.next().getValue();
            iterator.remove();
            cancelQuietly(entry, "TASK_EVICTED", "Scanner task evicted by the registry limit");
            evidenceService.removeArtifact(entry.taskArtifactId);
        }
    }

    private void cancelQuietly(TaskEntry entry, String action, String summary) {
        ScannerAuditSnapshot snapshot;
        synchronized (entry) {
            if (entry.cancelled) {
                return;
            }
            try {
                entry.task.cancel();
            }
            catch (RuntimeException ignored) {
                // Best effort during expiry, eviction and extension shutdown.
            }
            entry.cancelled = true;
            entry.cancelledAt = Instant.now();
            snapshot = entry.lastSnapshot;
        }
        if (snapshot == null) {
            snapshot = new ScannerAuditSnapshot("Cancelled", 0, 0, 0, 0, List.of());
        }
        emitSnapshotEvent(entry, snapshot, action, summary);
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
        tasks.values().forEach(entry -> cancelQuietly(
                entry,
                "TASK_CANCELLED_EXTENSION",
                "Scanner task cancelled during extension shutdown"));
        tasks.clear();
    }

    private static final class TaskEntry {

        private final String taskId;
        private final Long parentOperationId;
        private final String targetArtifactId;
        private final String taskArtifactId;
        private final String method;
        private final String url;
        private final HttpExchangeData.Service service;
        private final ScannerAuditCommand command;
        private final ScannerAuditGateway.Task task;
        private final Instant createdAt;
        private final Instant expiresAt;
        private ScannerAuditSnapshot lastSnapshot;
        private boolean cancelled;
        private Instant cancelledAt;

        private TaskEntry(
                String taskId,
                Long parentOperationId,
                String targetArtifactId,
                String taskArtifactId,
                String method,
                String url,
                HttpExchangeData.Service service,
                ScannerAuditCommand command,
                ScannerAuditGateway.Task task,
                Instant createdAt,
                Instant expiresAt) {
            this.taskId = taskId;
            this.parentOperationId = parentOperationId;
            this.targetArtifactId = targetArtifactId;
            this.taskArtifactId = taskArtifactId;
            this.method = method;
            this.url = url;
            this.service = service;
            this.command = command;
            this.task = task;
            this.createdAt = createdAt;
            this.expiresAt = expiresAt;
        }
    }
}
