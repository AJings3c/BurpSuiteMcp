package com.burpsuitemcp.application;

import com.burpsuitemcp.evidence.EvidenceAccessException;
import com.burpsuitemcp.evidence.EvidenceStore;
import com.burpsuitemcp.port.HttpExchangeData;
import com.burpsuitemcp.port.HttpGateway;
import com.burpsuitemcp.port.HttpSendCommand;
import com.burpsuitemcp.port.ActiveWebSocketEvidenceGateway;
import com.burpsuitemcp.port.ActiveWebSocketMessageData;
import com.burpsuitemcp.port.CollaboratorGateway;
import com.burpsuitemcp.port.OastInteractionData;
import com.burpsuitemcp.port.ProxyHistoryCriteria;
import com.burpsuitemcp.port.ProxyHistoryGateway;
import com.burpsuitemcp.port.ProxyHttpExchangeSummary;
import com.burpsuitemcp.port.ScannerIssueCriteria;
import com.burpsuitemcp.port.ScannerIssueData;
import com.burpsuitemcp.port.ScannerIssueGateway;
import com.burpsuitemcp.port.ScannerIssueSummary;
import com.burpsuitemcp.port.WebSocketHistoryCriteria;
import com.burpsuitemcp.port.WebSocketHistoryGateway;
import com.burpsuitemcp.port.WebSocketMessageData;
import com.burpsuitemcp.port.WebSocketMessageSummary;
import com.burpsuitemcp.port.SiteMapCriteria;
import com.burpsuitemcp.port.SiteMapGateway;
import com.burpsuitemcp.port.SiteMapSummary;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Comparator;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.UUID;
import java.util.function.BooleanSupplier;

public final class HttpEvidenceService {

    public static final String ARTIFACT_URI_PREFIX = "burp://artifact/";
    public static final int DEFAULT_PAGE_SIZE = 20;
    public static final int MAXIMUM_PAGE_SIZE = 100;
    public static final int DEFAULT_RAW_CHUNK_BYTES = 64 * 1024;
    public static final int MAXIMUM_RAW_CHUNK_BYTES = 256 * 1024;
    public static final int MAXIMUM_ACTIVE_REQUEST_BYTES = 1024 * 1024;
    public static final int DEFAULT_SEND_TIMEOUT_MS = 30_000;
    public static final int MAXIMUM_SEND_TIMEOUT_MS = 120_000;
    public static final int DEFAULT_TIMING_WARMUP_COUNT = 1;
    public static final int DEFAULT_TIMING_SAMPLE_COUNT = 5;
    public static final int MAXIMUM_TIMING_WARMUP_COUNT = 5;
    public static final int MAXIMUM_TIMING_SAMPLE_COUNT = 20;
    public static final long MAXIMUM_TIMING_EXPERIMENT_MS = 9 * 60 * 1000L;
    public static final int DEFAULT_OAST_PAGE_SIZE = 20;
    public static final int MAXIMUM_OAST_PAGE_SIZE = 100;
    public static final int MAXIMUM_OAST_WAIT_MS = 30_000;
    public static final int DEFAULT_WEBSOCKET_PAGE_SIZE = 20;
    public static final int MAXIMUM_WEBSOCKET_PAGE_SIZE = 100;
    public static final int DEFAULT_SCANNER_PAGE_SIZE = 20;
    public static final int MAXIMUM_SCANNER_PAGE_SIZE = 100;
    public static final int DEFAULT_SITE_MAP_PAGE_SIZE = 20;
    public static final int MAXIMUM_SITE_MAP_PAGE_SIZE = 100;
    public static final int MAXIMUM_SCANNER_EVIDENCE_LINKS = 100;
    public static final int DEFAULT_SEARCH_MATCHES = 20;
    public static final int MAXIMUM_SEARCH_MATCHES = 100;

    private static final int PREVIEW_BYTES = 8 * 1024;
    private static final int SCANNER_TEXT_PREVIEW_CHARS = 16 * 1024;
    private static final Pattern SENSITIVE_ASSIGNMENT = Pattern.compile(
            "(?i)(\\\"?(?:password|passwd|token|access_token|refresh_token|api[_-]?key|secret|session)\\\"?\\s*[:=]\\s*\\\"?)([^\\\"&\\s,}]+)");
    private static final Pattern BEARER_VALUE = Pattern.compile("(?i)(bearer\\s+)[A-Za-z0-9._~+/-]+=*");

    private final ProxyHistoryGateway gateway;
    private final EvidenceStore store;
    private final DataAccessPolicy policy;
    private final String principalId;
    private final HttpGateway httpGateway;
    private final String blockedHost;
    private final int blockedPort;
    private final CollaboratorGateway collaboratorGateway;
    private final WebSocketHistoryGateway webSocketGateway;
    private final ScannerIssueGateway scannerGateway;
    private final SiteMapGateway siteMapGateway;
    private final OperatorSelectionStore selectionStore;
    private final ActiveWebSocketEvidenceGateway activeWebSocketGateway;
    private final Map<String, TimingExperimentData> timingExperiments = new LinkedHashMap<>();
    private final Map<String, ScannerTaskDocumentData> scannerTaskDocuments = new LinkedHashMap<>();
    private final Map<String, ScannerTaskIssueData> scannerTaskIssues = new LinkedHashMap<>();

    public HttpEvidenceService(
            ProxyHistoryGateway gateway,
            EvidenceStore store,
            DataAccessPolicy policy,
            String principalId) {
        this(gateway, store, policy, principalId, null, null, -1, null, null, null, null, null, null);
    }

    public HttpEvidenceService(
            ProxyHistoryGateway gateway,
            EvidenceStore store,
            DataAccessPolicy policy,
            String principalId,
            HttpGateway httpGateway,
            String blockedHost,
            int blockedPort) {
        this(
                gateway, store, policy, principalId, httpGateway, blockedHost, blockedPort,
                null, null, null, null, null, null);
    }

    public HttpEvidenceService(
            ProxyHistoryGateway gateway,
            EvidenceStore store,
            DataAccessPolicy policy,
            String principalId,
            HttpGateway httpGateway,
            String blockedHost,
            int blockedPort,
            CollaboratorGateway collaboratorGateway) {
        this(
                gateway,
                store,
                policy,
                principalId,
                httpGateway,
                blockedHost,
                blockedPort,
                collaboratorGateway,
                null,
                null,
                null,
                null,
                null);
    }

    public HttpEvidenceService(
            ProxyHistoryGateway gateway,
            EvidenceStore store,
            DataAccessPolicy policy,
            String principalId,
            HttpGateway httpGateway,
            String blockedHost,
            int blockedPort,
            CollaboratorGateway collaboratorGateway,
            WebSocketHistoryGateway webSocketGateway,
            ScannerIssueGateway scannerGateway) {
        this(
                gateway,
                store,
                policy,
                principalId,
                httpGateway,
                blockedHost,
                blockedPort,
                collaboratorGateway,
                webSocketGateway,
                scannerGateway,
                null,
                null,
                null);
    }

    public HttpEvidenceService(
            ProxyHistoryGateway gateway,
            EvidenceStore store,
            DataAccessPolicy policy,
            String principalId,
            HttpGateway httpGateway,
            String blockedHost,
            int blockedPort,
            CollaboratorGateway collaboratorGateway,
            WebSocketHistoryGateway webSocketGateway,
            ScannerIssueGateway scannerGateway,
            SiteMapGateway siteMapGateway,
            OperatorSelectionStore selectionStore) {
        this(
                gateway,
                store,
                policy,
                principalId,
                httpGateway,
                blockedHost,
                blockedPort,
                collaboratorGateway,
                webSocketGateway,
                scannerGateway,
                siteMapGateway,
                selectionStore,
                null);
    }

    public HttpEvidenceService(
            ProxyHistoryGateway gateway,
            EvidenceStore store,
            DataAccessPolicy policy,
            String principalId,
            HttpGateway httpGateway,
            String blockedHost,
            int blockedPort,
            CollaboratorGateway collaboratorGateway,
            WebSocketHistoryGateway webSocketGateway,
            ScannerIssueGateway scannerGateway,
            SiteMapGateway siteMapGateway,
            OperatorSelectionStore selectionStore,
            ActiveWebSocketEvidenceGateway activeWebSocketGateway) {
        this.gateway = Objects.requireNonNull(gateway);
        this.store = Objects.requireNonNull(store);
        this.policy = Objects.requireNonNull(policy);
        this.principalId = Objects.requireNonNull(principalId);
        this.httpGateway = httpGateway;
        this.blockedHost = blockedHost;
        this.blockedPort = blockedPort;
        this.collaboratorGateway = collaboratorGateway;
        this.webSocketGateway = webSocketGateway;
        this.scannerGateway = scannerGateway;
        this.siteMapGateway = siteMapGateway;
        this.selectionStore = selectionStore;
        this.activeWebSocketGateway = activeWebSocketGateway;
    }

    public ProxyHistoryPage listProxyHistory(ProxyHistoryRequest request) {
        Objects.requireNonNull(request);
        int pageSize = request.pageSize() == null ? DEFAULT_PAGE_SIZE : request.pageSize();
        if (pageSize < 1 || pageSize > MAXIMUM_PAGE_SIZE) {
            throw new IllegalArgumentException("page_size must be between 1 and " + MAXIMUM_PAGE_SIZE);
        }
        if (request.statusCode() != null && (request.statusCode() < 100 || request.statusCode() > 999)) {
            throw new IllegalArgumentException("status_code must be between 100 and 999");
        }
        if (request.inScope() != null && !request.inScope()
                && policy.scopeMode() == ScopeMode.SUITE_SCOPE_ONLY) {
            throw new EvidenceAccessException(
                    "SCOPE_POLICY_DENIED",
                    "Out-of-scope history is disabled in the Burp MCP tab");
        }

        String fingerprint = queryFingerprint(request);
        Integer maximumHistoryId = decodeCursor(request.cursor(), fingerprint);
        Boolean effectiveInScope = policy.scopeMode() == ScopeMode.SUITE_SCOPE_ONLY
                ? Boolean.TRUE
                : request.inScope();
        ProxyHistoryCriteria criteria = new ProxyHistoryCriteria(
                maximumHistoryId,
                blankToNull(request.host()),
                blankToNull(request.method()),
                request.statusCode(),
                blankToNull(request.mimeType()),
                effectiveInScope,
                blankToNull(request.searchText()));

        List<ProxyHttpExchangeSummary> matches = gateway.list(criteria, pageSize + 1);
        boolean hasMore = matches.size() > pageSize;
        List<ProxyHttpExchangeSummary> visible = hasMore ? matches.subList(0, pageSize) : matches;
        List<ProxyHistoryEntry> entries = new ArrayList<>(visible.size());
        for (ProxyHttpExchangeSummary summary : visible) {
            EvidenceStore.Artifact artifact = store.getOrCreate(
                    principalId,
                    EvidenceStore.ArtifactType.HTTP_EXCHANGE,
                    EvidenceStore.ArtifactSource.PROXY_HISTORY,
                    new EvidenceStore.ProxyHistoryLocator(summary.historyId()));
            entries.add(new ProxyHistoryEntry(
                    artifact.artifactId(),
                    artifactUri(artifact.artifactId()),
                    summary));
        }

        String nextCursor = hasMore && !visible.isEmpty()
                ? encodeCursor(visible.get(visible.size() - 1).historyId(), fingerprint)
                : null;
        return new ProxyHistoryPage(
                List.copyOf(entries),
                nextCursor,
                pageSize,
                policy.profile(),
                policy.scopeMode());
    }

    public boolean webSocketAvailable() {
        return webSocketGateway != null;
    }

    public WebSocketHistoryPage listWebSocketHistory(WebSocketHistoryRequest request) {
        Objects.requireNonNull(request);
        if (webSocketGateway == null) {
            throw new EvidenceAccessException("WEBSOCKET_UNAVAILABLE", "WebSocket history is unavailable");
        }
        int pageSize = request.pageSize() == null ? DEFAULT_WEBSOCKET_PAGE_SIZE : request.pageSize();
        if (pageSize < 1 || pageSize > MAXIMUM_WEBSOCKET_PAGE_SIZE) {
            throw new IllegalArgumentException("page_size must be between 1 and " + MAXIMUM_WEBSOCKET_PAGE_SIZE);
        }
        if (hasText(request.direction())
                && !request.direction().equalsIgnoreCase("CLIENT_TO_SERVER")
                && !request.direction().equalsIgnoreCase("SERVER_TO_CLIENT")) {
            throw new IllegalArgumentException("direction must be CLIENT_TO_SERVER or SERVER_TO_CLIENT");
        }
        requirePermittedScopeFilter(request.inScope(), "WebSocket history");

        String fingerprint = webSocketQueryFingerprint(request);
        Integer maximumMessageId = decodeWebSocketCursor(request.cursor(), fingerprint);
        Boolean effectiveInScope = policy.scopeMode() == ScopeMode.SUITE_SCOPE_ONLY
                ? Boolean.TRUE
                : request.inScope();
        List<WebSocketMessageSummary> matches = webSocketGateway.list(
                new WebSocketHistoryCriteria(
                        maximumMessageId,
                        blankToNull(request.host()),
                        blankToNull(request.direction()),
                        effectiveInScope,
                        blankToNull(request.searchText())),
                pageSize + 1);
        boolean hasMore = matches.size() > pageSize;
        List<WebSocketMessageSummary> visible = hasMore ? matches.subList(0, pageSize) : matches;
        List<Map<String, Object>> items = new ArrayList<>(visible.size());
        List<String> resourceUris = new ArrayList<>(visible.size());
        for (WebSocketMessageSummary summary : visible) {
            EvidenceStore.Artifact artifact = store.getOrCreate(
                    principalId,
                    EvidenceStore.ArtifactType.WEBSOCKET_MESSAGE,
                    EvidenceStore.ArtifactSource.WEBSOCKET_HISTORY,
                    new EvidenceStore.WebSocketMessageLocator(summary.webSocketId(), summary.messageId()));
            String resourceUri = artifactUri(artifact.artifactId());
            Map<String, Object> item = webSocketSummaryMap(summary);
            item.put("artifact_id", artifact.artifactId());
            item.put("resource_uri", resourceUri);
            items.add(item);
            resourceUris.add(resourceUri);
        }
        String nextCursor = hasMore && !visible.isEmpty()
                ? encodeWebSocketCursor(visible.get(visible.size() - 1).messageId(), fingerprint)
                : null;
        return new WebSocketHistoryPage(
                List.copyOf(items),
                List.copyOf(resourceUris),
                nextCursor,
                pageSize,
                policy.profile(),
                policy.scopeMode());
    }

    public boolean scannerAvailable() {
        return scannerGateway != null;
    }

    public ScannerIssuePage listScannerIssues(ScannerIssueRequest request) {
        Objects.requireNonNull(request);
        if (scannerGateway == null) {
            throw new EvidenceAccessException("SCANNER_UNAVAILABLE", "Scanner issues are unavailable in this Burp edition");
        }
        int pageSize = request.pageSize() == null ? DEFAULT_SCANNER_PAGE_SIZE : request.pageSize();
        if (pageSize < 1 || pageSize > MAXIMUM_SCANNER_PAGE_SIZE) {
            throw new IllegalArgumentException("page_size must be between 1 and " + MAXIMUM_SCANNER_PAGE_SIZE);
        }
        if (hasText(request.severity()) && !List.of(
                "HIGH", "MEDIUM", "LOW", "INFORMATION", "FALSE_POSITIVE")
                .contains(request.severity().toUpperCase(Locale.ROOT))) {
            throw new IllegalArgumentException("severity is invalid");
        }
        if (hasText(request.confidence()) && !List.of("CERTAIN", "FIRM", "TENTATIVE")
                .contains(request.confidence().toUpperCase(Locale.ROOT))) {
            throw new IllegalArgumentException("confidence is invalid");
        }
        requirePermittedScopeFilter(request.inScope(), "Scanner issues");
        String fingerprint = scannerQueryFingerprint(request);
        String afterFingerprint = decodeScannerCursor(request.cursor(), fingerprint);
        Boolean effectiveInScope = policy.scopeMode() == ScopeMode.SUITE_SCOPE_ONLY
                ? Boolean.TRUE
                : request.inScope();
        List<ScannerIssueSummary> matches = scannerGateway.list(
                new ScannerIssueCriteria(
                        afterFingerprint,
                        blankToNull(request.host()),
                        blankToNull(request.severity()),
                        blankToNull(request.confidence()),
                        effectiveInScope,
                        blankToNull(request.searchText())),
                pageSize + 1);
        boolean hasMore = matches.size() > pageSize;
        List<ScannerIssueSummary> visible = hasMore ? matches.subList(0, pageSize) : matches;
        List<Map<String, Object>> items = new ArrayList<>(visible.size());
        List<String> resourceUris = new ArrayList<>(visible.size());
        for (ScannerIssueSummary summary : visible) {
            EvidenceStore.Artifact artifact = store.getOrCreate(
                    principalId,
                    EvidenceStore.ArtifactType.SCANNER_ISSUE,
                    EvidenceStore.ArtifactSource.SCANNER,
                    new EvidenceStore.ScannerIssueLocator(summary.fingerprint()));
            String resourceUri = artifactUri(artifact.artifactId());
            Map<String, Object> item = scannerSummaryMap(summary);
            item.put("artifact_id", artifact.artifactId());
            item.put("resource_uri", resourceUri);
            items.add(item);
            resourceUris.add(resourceUri);
        }
        String nextCursor = hasMore && !visible.isEmpty()
                ? encodeScannerCursor(visible.get(visible.size() - 1).fingerprint(), fingerprint)
                : null;
        return new ScannerIssuePage(
                List.copyOf(items),
                List.copyOf(resourceUris),
                nextCursor,
                pageSize,
                policy.profile(),
                policy.scopeMode());
    }

    public boolean siteMapAvailable() {
        return siteMapGateway != null;
    }

    public SiteMapPage listSiteMap(SiteMapRequest request) {
        Objects.requireNonNull(request);
        if (siteMapGateway == null) {
            throw new EvidenceAccessException("SITE_MAP_UNAVAILABLE", "Site map is unavailable");
        }
        int pageSize = request.pageSize() == null ? DEFAULT_SITE_MAP_PAGE_SIZE : request.pageSize();
        if (pageSize < 1 || pageSize > MAXIMUM_SITE_MAP_PAGE_SIZE) {
            throw new IllegalArgumentException("page_size must be between 1 and " + MAXIMUM_SITE_MAP_PAGE_SIZE);
        }
        if (request.statusCode() != null && (request.statusCode() < 100 || request.statusCode() > 999)) {
            throw new IllegalArgumentException("status_code must be between 100 and 999");
        }
        requirePermittedScopeFilter(request.inScope(), "Site map entries");
        String fingerprint = siteMapQueryFingerprint(request);
        String afterFingerprint = decodeSiteMapCursor(request.cursor(), fingerprint);
        Boolean effectiveInScope = policy.scopeMode() == ScopeMode.SUITE_SCOPE_ONLY
                ? Boolean.TRUE
                : request.inScope();
        List<SiteMapSummary> matches = siteMapGateway.list(
                new SiteMapCriteria(
                        afterFingerprint,
                        blankToNull(request.host()),
                        blankToNull(request.method()),
                        request.statusCode(),
                        blankToNull(request.mimeType()),
                        effectiveInScope,
                        blankToNull(request.searchText())),
                pageSize + 1);
        boolean hasMore = matches.size() > pageSize;
        List<SiteMapSummary> visible = hasMore ? matches.subList(0, pageSize) : matches;
        List<Map<String, Object>> items = new ArrayList<>(visible.size());
        List<String> resourceUris = new ArrayList<>(visible.size());
        for (SiteMapSummary summary : visible) {
            EvidenceStore.Artifact artifact = store.getOrCreate(
                    principalId,
                    EvidenceStore.ArtifactType.HTTP_EXCHANGE,
                    EvidenceStore.ArtifactSource.SITE_MAP,
                    new EvidenceStore.SiteMapHttpExchangeLocator(summary.fingerprint()));
            String resourceUri = artifactUri(artifact.artifactId());
            Map<String, Object> item = siteMapSummaryMap(summary);
            item.put("artifact_id", artifact.artifactId());
            item.put("resource_uri", resourceUri);
            items.add(item);
            resourceUris.add(resourceUri);
        }
        String nextCursor = hasMore && !visible.isEmpty()
                ? encodeSiteMapCursor(visible.get(visible.size() - 1).fingerprint(), fingerprint)
                : null;
        return new SiteMapPage(
                List.copyOf(items),
                List.copyOf(resourceUris),
                nextCursor,
                pageSize,
                policy.profile(),
                policy.scopeMode());
    }

    public boolean operatorSelectionAvailable() {
        return selectionStore != null;
    }

    public Map<String, Object> listOperatorSelections() {
        if (selectionStore == null) {
            throw new EvidenceAccessException("SELECTION_UNAVAILABLE", "Operator selection capture is unavailable");
        }
        List<Map<String, Object>> selections = selectionStore.list().stream().map(selection -> {
            Map<String, Object> value = new LinkedHashMap<>();
            value.put("selection_id", selection.selectionId());
            value.put("captured_at", selection.capturedAt().toString());
            value.put("expires_at", selection.expiresAt().toString());
            value.put("source", selection.source());
            value.put("message_count", selection.exchanges().size());
            return value;
        }).toList();
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("selections", selections);
        result.put("returned", selections.size());
        result.put("capture_instruction",
                "Right-click an HTTP message or selection in Burp and choose 'Expose selected HTTP message(s) to MCP'.");
        return result;
    }

    public OperatorSelectionResult getOperatorSelection(String requestedSelectionId) {
        if (selectionStore == null) {
            throw new EvidenceAccessException("SELECTION_UNAVAILABLE", "Operator selection capture is unavailable");
        }
        List<OperatorSelectionStore.Selection> selections = selectionStore.list();
        OperatorSelectionStore.Selection selection = requestedSelectionId == null
                ? selections.stream().findFirst().orElseThrow(() -> new EvidenceAccessException(
                "SELECTION_NOT_FOUND",
                "No operator selection has been captured"))
                : selections.stream()
                .filter(candidate -> candidate.selectionId().equals(requestedSelectionId))
                .findFirst()
                .orElseThrow(() -> new EvidenceAccessException(
                        "SELECTION_NOT_FOUND",
                        "Operator selection was not found or has expired"));

        List<Map<String, Object>> items = new ArrayList<>();
        List<String> resourceUris = new ArrayList<>();
        for (int index = 0; index < selection.exchanges().size(); index++) {
            HttpExchangeData exchange = selection.exchanges().get(index);
            if (!policy.permits(exchange.inScope())) {
                continue;
            }
            EvidenceStore.Artifact artifact = store.getOrCreate(
                    principalId,
                    EvidenceStore.ArtifactType.HTTP_EXCHANGE,
                    EvidenceStore.ArtifactSource.OPERATOR_SELECTION,
                    new EvidenceStore.SelectedHttpExchangeLocator(selection.selectionId(), index));
            String resourceUri = artifactUri(artifact.artifactId());
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("index", index);
            item.put("method", exchange.request().method());
            item.put("url", exchange.request().url());
            item.put("status_code", exchange.response() == null ? null : exchange.response().statusCode());
            item.put("in_scope", exchange.inScope());
            item.put("artifact_id", artifact.artifactId());
            item.put("resource_uri", resourceUri);
            items.add(item);
            resourceUris.add(resourceUri);
        }
        Map<String, Object> data = new LinkedHashMap<>();
        data.put("selection_id", selection.selectionId());
        data.put("captured_at", selection.capturedAt().toString());
        data.put("expires_at", selection.expiresAt().toString());
        data.put("source", selection.source());
        data.put("captured_message_count", selection.exchanges().size());
        data.put("returned", items.size());
        data.put("items", items);
        data.put("data_profile", policy.profile().name());
        data.put("scope_mode", policy.scopeMode().name());
        return new OperatorSelectionResult(data, List.copyOf(resourceUris));
    }

    public ArtifactDocument getHttpExchange(String artifactId) {
        EvidenceStore.Artifact artifact = store.resolve(principalId, artifactId);
        if (artifact.type() != EvidenceStore.ArtifactType.HTTP_EXCHANGE) {
            throw new EvidenceAccessException("NOT_HTTP_EXCHANGE", "Artifact is not an HTTP exchange");
        }
        return httpExchangeDocument(artifact, resolveExchange(artifact));
    }

    public Map<String, Object> searchHttpExchange(
            String artifactId,
            String query,
            String requestedSide,
            boolean caseSensitive,
            Integer requestedMaximumMatches) {
        if (query == null || query.isBlank() || query.length() > 512) {
            throw new IllegalArgumentException("query must contain between 1 and 512 characters");
        }
        int maximumMatches = requestedMaximumMatches == null
                ? DEFAULT_SEARCH_MATCHES
                : requestedMaximumMatches;
        if (maximumMatches < 1 || maximumMatches > MAXIMUM_SEARCH_MATCHES) {
            throw new IllegalArgumentException(
                    "max_matches must be between 1 and " + MAXIMUM_SEARCH_MATCHES);
        }
        String side = requestedSide == null ? "both" : requestedSide.toLowerCase(Locale.ROOT);
        if (!side.equals("request") && !side.equals("response") && !side.equals("both")) {
            throw new IllegalArgumentException("side must be request, response or both");
        }

        EvidenceStore.Artifact artifact = store.resolve(principalId, artifactId);
        if (artifact.type() != EvidenceStore.ArtifactType.HTTP_EXCHANGE) {
            throw new EvidenceAccessException("NOT_HTTP_EXCHANGE", "Artifact is not an HTTP exchange");
        }
        HttpExchangeData exchange = resolveExchange(artifact);
        List<Map<String, Object>> matches = new ArrayList<>();
        boolean truncated = false;
        if (side.equals("request") || side.equals("both")) {
            truncated = appendSearchMatches(
                    matches,
                    searchView(exchange, "request"),
                    query,
                    caseSensitive,
                    maximumMatches);
        }
        if (!truncated && matches.size() < maximumMatches
                && exchange.response() != null
                && (side.equals("response") || side.equals("both"))) {
            truncated = appendSearchMatches(
                    matches,
                    searchView(exchange, "response"),
                    query,
                    caseSensitive,
                    maximumMatches);
        }
        else if (!truncated && matches.size() >= maximumMatches
                && exchange.response() != null
                && side.equals("both")) {
            SearchView responseView = searchView(exchange, "response");
            String searchable = caseSensitive
                    ? responseView.content()
                    : responseView.content().toLowerCase(Locale.ROOT);
            String expected = caseSensitive ? query : query.toLowerCase(Locale.ROOT);
            truncated = searchable.contains(expected);
        }

        Map<String, Object> result = new LinkedHashMap<>();
        result.put("artifact_id", artifactId);
        result.put("resource_uri", artifactUri(artifactId));
        result.put("query", query);
        result.put("side", side);
        result.put("case_sensitive", caseSensitive);
        result.put("data_profile", policy.profile().name());
        result.put("returned", matches.size());
        result.put("max_matches", maximumMatches);
        result.put("truncated", truncated);
        result.put("matches", matches);
        return result;
    }

    HttpExchangeData scannerAuditTarget(String artifactId) {
        EvidenceStore.Artifact artifact = store.resolve(principalId, artifactId);
        if (artifact.type() != EvidenceStore.ArtifactType.HTTP_EXCHANGE) {
            throw new EvidenceAccessException("NOT_HTTP_EXCHANGE", "Artifact is not an HTTP exchange");
        }
        return resolveExchange(artifact);
    }

    public ArtifactDocument getArtifact(String artifactId) {
        EvidenceStore.Artifact artifact = store.resolve(principalId, artifactId);
        return switch (artifact.type()) {
            case HTTP_EXCHANGE -> httpExchangeDocument(artifact, resolveExchange(artifact));
            case COLLABORATOR_INTERACTION -> collaboratorDocument(artifact, resolveCollaboratorInteraction(artifact));
            case WEBSOCKET_MESSAGE -> webSocketDocument(artifact, resolveWebSocketMessage(artifact));
            case ACTIVE_WEBSOCKET_MESSAGE -> activeWebSocketDocument(
                    artifact, resolveActiveWebSocketMessage(artifact));
            case SCANNER_ISSUE -> scannerIssueDocument(artifact, resolveScannerIssue(artifact));
            case TIMING_EXPERIMENT -> timingExperimentDocument(artifact);
            case SCANNER_TASK -> scannerTaskDocument(artifact);
            case SCANNER_TASK_ISSUE -> scannerIssueDocument(artifact, resolveScannerIssue(artifact));
        };
    }

    private ArtifactDocument httpExchangeDocument(
            EvidenceStore.Artifact artifact,
            HttpExchangeData exchange) {
        DataExposureProfile profile = policy.profile();

        Map<String, Object> document = new LinkedHashMap<>();
        document.put("schema_version", "1");
        document.put("artifact_id", artifact.artifactId());
        document.put("resource_uri", artifactUri(artifact.artifactId()));
        document.put("type", artifact.type().name());
        document.put("source", artifact.source().name());
        document.put("created_at", artifact.createdAt().toString());
        document.put("expires_at", artifact.expiresAt().toString());
        document.put("observed_at", exchange.observedAt() == null ? null : exchange.observedAt().toString());
        document.put("in_scope", exchange.inScope());
        document.put("data_profile", profile.name());
        document.put("proxy", exchange.proxy() == null ? null : proxyMap(exchange.proxy()));
        document.put("service", serviceMap(exchange.service()));

        List<String> links = new ArrayList<>();
        document.put("request", requestMap(artifact.artifactId(), exchange.request(), profile, links));
        document.put("has_response", exchange.response() != null);
        document.put("response", exchange.response() == null
                ? null
                : responseMap(artifact.artifactId(), exchange.response(), profile, links));
        document.put("timing", timingMap(exchange.timing()));
        return new ArtifactDocument(document, List.copyOf(links));
    }

    private ArtifactDocument timingExperimentDocument(EvidenceStore.Artifact artifact) {
        if (!(artifact.locator() instanceof EvidenceStore.TimingExperimentLocator locator)) {
            throw new EvidenceAccessException(
                    "UNSUPPORTED_ARTIFACT",
                    "Artifact is not a timing experiment");
        }
        TimingExperimentData experiment;
        synchronized (timingExperiments) {
            experiment = timingExperiments.get(locator.handle());
        }
        if (experiment == null) {
            throw new EvidenceAccessException(
                    "ARTIFACT_SOURCE_MISSING",
                    "The timing experiment is no longer available");
        }
        Map<String, Object> document = new LinkedHashMap<>(experiment.data());
        document.put("data_profile", policy.profile().name());
        document.put("scope_mode", policy.scopeMode().name());
        return new ArtifactDocument(document, experiment.linkedResourceUris());
    }

    private ArtifactDocument scannerTaskDocument(EvidenceStore.Artifact artifact) {
        if (!(artifact.locator() instanceof EvidenceStore.ScannerTaskLocator locator)) {
            throw new EvidenceAccessException("UNSUPPORTED_ARTIFACT", "Artifact is not a Scanner task");
        }
        ScannerTaskDocumentData task;
        synchronized (scannerTaskDocuments) {
            task = scannerTaskDocuments.get(locator.taskId());
        }
        if (task == null) {
            throw new EvidenceAccessException(
                    "ARTIFACT_SOURCE_MISSING",
                    "The Scanner task is no longer available");
        }
        if (!task.scopeAllowed().getAsBoolean()) {
            throw new EvidenceAccessException(
                    "SCOPE_POLICY_DENIED",
                    "Scanner task target is outside the current Burp suite scope");
        }
        Map<String, Object> document = new LinkedHashMap<>();
        document.put("schema_version", "1");
        document.put("artifact_id", artifact.artifactId());
        document.put("resource_uri", artifactUri(artifact.artifactId()));
        document.put("type", artifact.type().name());
        document.put("source", artifact.source().name());
        document.put("created_at", artifact.createdAt().toString());
        document.put("expires_at", artifact.expiresAt().toString());
        document.putAll(task.data());
        document.put("data_profile", policy.profile().name());
        document.put("scope_mode", policy.scopeMode().name());
        return new ArtifactDocument(document, task.linkedResourceUris());
    }

    public ArtifactChunk readRaw(String artifactId, String side, Integer offset, Integer requestedLength) {
        if (policy.profile() != DataExposureProfile.FULL_FIDELITY) {
            throw new EvidenceAccessException(
                    "FULL_FIDELITY_REQUIRED",
                    "Raw bytes require the Full fidelity profile in the Burp MCP tab");
        }

        EvidenceStore.Artifact artifact = store.resolve(principalId, artifactId);
        String normalizedSide = Objects.requireNonNull(side, "side is required").toLowerCase(Locale.ROOT);
        byte[] raw;
        raw = switch (artifact.type()) {
            case HTTP_EXCHANGE -> httpRaw(resolveExchange(artifact), normalizedSide);
            case COLLABORATOR_INTERACTION -> interactionRaw(
                    resolveCollaboratorInteraction(artifact),
                    normalizedSide);
            case WEBSOCKET_MESSAGE -> webSocketRaw(resolveWebSocketMessage(artifact), normalizedSide);
            case ACTIVE_WEBSOCKET_MESSAGE -> activeWebSocketRaw(
                    resolveActiveWebSocketMessage(artifact), normalizedSide);
            case SCANNER_ISSUE -> scannerIssueRaw(resolveScannerIssue(artifact), normalizedSide);
            case TIMING_EXPERIMENT -> throw new EvidenceAccessException(
                    "RAW_NOT_AVAILABLE",
                    "Timing experiment artifacts do not contain raw bytes; follow their linked HTTP artifacts");
            case SCANNER_TASK -> throw new EvidenceAccessException(
                    "RAW_NOT_AVAILABLE",
                    "Scanner task artifacts do not contain raw bytes; follow their linked issue artifacts");
            case SCANNER_TASK_ISSUE -> scannerIssueRaw(resolveScannerIssue(artifact), normalizedSide);
        };

        int actualOffset = offset == null ? 0 : offset;
        int length = requestedLength == null ? DEFAULT_RAW_CHUNK_BYTES : requestedLength;
        if (actualOffset < 0 || actualOffset > raw.length) {
            throw new IllegalArgumentException("offset must be between 0 and " + raw.length);
        }
        if (length < 1 || length > MAXIMUM_RAW_CHUNK_BYTES) {
            throw new IllegalArgumentException("length must be between 1 and " + MAXIMUM_RAW_CHUNK_BYTES);
        }

        int end = (int) Math.min(raw.length, (long) actualOffset + length);
        byte[] chunk = java.util.Arrays.copyOfRange(raw, actualOffset, end);
        boolean eof = end >= raw.length;
        return new ArtifactChunk(
                artifactId,
                normalizedSide,
                actualOffset,
                chunk.length,
                raw.length,
                eof ? null : end,
                eof,
                sha256(raw),
                chunk);
    }

    public ArtifactChunk readBody(
            String artifactId,
            String side,
            Integer offset,
            Integer requestedLength) {
        String normalized = Objects.requireNonNull(side, "side is required").toLowerCase(Locale.ROOT);
        if (!normalized.equals("request") && !normalized.equals("response")) {
            throw new IllegalArgumentException("side must be request or response");
        }
        return readRaw(artifactId, normalized + "_body", offset, requestedLength);
    }

    public boolean activeHttpAvailable() {
        return httpGateway != null;
    }

    public boolean oastAvailable() {
        return collaboratorGateway != null;
    }

    public Map<String, Object> createCollaboratorClient() {
        requireOastEnabled();
        try {
            CollaboratorGateway.ClientRegistration client = collaboratorGateway.createClient();
            Map<String, Object> value = new LinkedHashMap<>();
            value.put("client_handle", client.clientHandle());
            value.put("expires_at", client.expiresAt().toString());
            value.put("server_address", client.serverAddress());
            value.put("secret_key_exposed", false);
            return value;
        }
        catch (RuntimeException exception) {
            throw collaboratorFailure(exception);
        }
    }

    public Map<String, Object> generateCollaboratorPayload(
            String clientHandle,
            String customData,
            boolean includeServerLocation) {
        requireOastEnabled();
        if (customData != null && customData.length() > 256) {
            throw new IllegalArgumentException("custom_data must not exceed 256 characters");
        }
        try {
            CollaboratorGateway.Payload payload = collaboratorGateway.generatePayload(
                    clientHandle,
                    blankToNull(customData),
                    includeServerLocation);
            Map<String, Object> value = new LinkedHashMap<>();
            value.put("client_handle", clientHandle);
            value.put("payload", payload.payload());
            value.put("interaction_id", payload.interactionId());
            value.put("correlation_id", payload.correlationId());
            value.put("custom_data", payload.customData());
            return value;
        }
        catch (RuntimeException exception) {
            throw collaboratorFailure(exception);
        }
    }

    public OastPollResult pollCollaborator(
            String clientHandle,
            String cursor,
            Integer requestedPageSize) {
        requireOastEnabled();
        int pageSize = requestedPageSize == null ? DEFAULT_OAST_PAGE_SIZE : requestedPageSize;
        if (pageSize < 1 || pageSize > MAXIMUM_OAST_PAGE_SIZE) {
            throw new IllegalArgumentException("page_size must be between 1 and " + MAXIMUM_OAST_PAGE_SIZE);
        }
        long afterSequence = decodeOastCursor(cursor, clientHandle);
        try {
            List<CollaboratorGateway.SequencedInteraction> interactions = collaboratorGateway.poll(
                    clientHandle,
                    afterSequence,
                    pageSize + 1);
            boolean hasMore = interactions.size() > pageSize;
            List<CollaboratorGateway.SequencedInteraction> visible = hasMore
                    ? interactions.subList(0, pageSize)
                    : interactions;
            List<Map<String, Object>> items = new ArrayList<>(visible.size());
            List<String> resourceUris = new ArrayList<>(visible.size());
            long nextSequence = afterSequence;
            for (CollaboratorGateway.SequencedInteraction sequenced : visible) {
                OastInteractionData interaction = sequenced.interaction();
                EvidenceStore.Artifact artifact = store.getOrCreate(
                        principalId,
                        EvidenceStore.ArtifactType.COLLABORATOR_INTERACTION,
                        EvidenceStore.ArtifactSource.COLLABORATOR,
                        new EvidenceStore.CollaboratorInteractionLocator(
                                clientHandle,
                                interaction.interactionId()));
                String resourceUri = artifactUri(artifact.artifactId());
                Map<String, Object> item = interactionSummaryMap(interaction);
                item.put("sequence", sequenced.sequence());
                item.put("artifact_id", artifact.artifactId());
                item.put("resource_uri", resourceUri);
                items.add(item);
                resourceUris.add(resourceUri);
                nextSequence = sequenced.sequence();
            }

            Map<String, Object> data = new LinkedHashMap<>();
            data.put("client_handle", clientHandle);
            data.put("items", items);
            data.put("returned", items.size());
            data.put("has_more", hasMore);
            data.put("next_cursor", encodeOastCursor(nextSequence, clientHandle));
            data.put("data_profile", policy.profile().name());
            return new OastPollResult(data, List.copyOf(resourceUris));
        }
        catch (RuntimeException exception) {
            if (exception instanceof EvidenceAccessException evidenceAccessException) {
                throw evidenceAccessException;
            }
            throw collaboratorFailure(exception);
        }
    }

    public OastPollResult waitForCollaborator(
            String clientHandle,
            String cursor,
            Integer requestedPageSize,
            int timeoutMs) {
        if (timeoutMs < 0 || timeoutMs > MAXIMUM_OAST_WAIT_MS) {
            throw new IllegalArgumentException("timeout_ms must be between 0 and " + MAXIMUM_OAST_WAIT_MS);
        }
        long deadline = System.nanoTime() + Duration.ofMillis(timeoutMs).toNanos();
        OastPollResult result;
        do {
            result = pollCollaborator(clientHandle, cursor, requestedPageSize);
            if (!((List<?>) result.data().get("items")).isEmpty() || timeoutMs == 0) {
                return result;
            }
            long remainingNanos = deadline - System.nanoTime();
            if (remainingNanos <= 0) {
                return result;
            }
            try {
                Thread.sleep(Math.min(500, Math.max(1, Duration.ofNanos(remainingNanos).toMillis())));
            }
            catch (InterruptedException exception) {
                Thread.currentThread().interrupt();
                throw new EvidenceAccessException("OAST_WAIT_INTERRUPTED", "Collaborator wait was interrupted");
            }
        }
        while (true);
    }

    public ArtifactDocument sendHttp(HttpSendRequest request) {
        HttpGateway.SendOutcome outcome = sendActive(request);
        EvidenceStore.Artifact artifact = registerActiveExchange(outcome.handle(), outcome.exchange());
        return getHttpExchange(artifact.artifactId());
    }

    public TimingCompareResult compareTiming(HttpTimingCompareRequest request) {
        Objects.requireNonNull(request);
        HttpSendRequest baselineRequest = resolveTimingInput(request.baseline());
        HttpSendRequest probeRequest = resolveTimingInput(request.probe());
        if (request.warmupCount() < 0 || request.warmupCount() > MAXIMUM_TIMING_WARMUP_COUNT) {
            throw new IllegalArgumentException(
                    "warmup_count must be between 0 and " + MAXIMUM_TIMING_WARMUP_COUNT);
        }
        if (request.sampleCount() < 1 || request.sampleCount() > MAXIMUM_TIMING_SAMPLE_COUNT) {
            throw new IllegalArgumentException(
                    "sample_count must be between 1 and " + MAXIMUM_TIMING_SAMPLE_COUNT);
        }
        if (request.expectedDelayMs() != null && request.expectedDelayMs() < 0) {
            throw new IllegalArgumentException("expected_delay_ms must not be negative");
        }
        long maximumExperimentMs = 2L * (request.warmupCount() + request.sampleCount())
                * Math.max(baselineRequest.timeoutMs(), probeRequest.timeoutMs());
        if (maximumExperimentMs > MAXIMUM_TIMING_EXPERIMENT_MS) {
            throw new IllegalArgumentException(
                    "timing experiment worst-case duration exceeds " + MAXIMUM_TIMING_EXPERIMENT_MS
                            + " ms; reduce timeout_ms, warmup_count or sample_count");
        }

        validateActiveRequest(baselineRequest);
        validateActiveRequest(probeRequest);

        int warmupFailures = 0;
        for (int round = 0; round < request.warmupCount(); round++) {
            if (round % 2 == 0) {
                warmupFailures += runWarmup(baselineRequest);
                warmupFailures += runWarmup(probeRequest);
            }
            else {
                warmupFailures += runWarmup(probeRequest);
                warmupFailures += runWarmup(baselineRequest);
            }
        }

        List<TimingSample> baselineSamples = new ArrayList<>(request.sampleCount());
        List<TimingSample> probeSamples = new ArrayList<>(request.sampleCount());
        for (int round = 0; round < request.sampleCount(); round++) {
            if (round % 2 == 0) {
                baselineSamples.add(runTimingSample("baseline", round + 1, baselineRequest, request.metric()));
                probeSamples.add(runTimingSample("probe", round + 1, probeRequest, request.metric()));
            }
            else {
                probeSamples.add(runTimingSample("probe", round + 1, probeRequest, request.metric()));
                baselineSamples.add(runTimingSample("baseline", round + 1, baselineRequest, request.metric()));
            }
        }

        List<Long> baselineValues = successfulValues(baselineSamples);
        List<Long> probeValues = successfulValues(probeSamples);
        Statistics baselineStatistics = Statistics.from(baselineValues);
        Statistics probeStatistics = Statistics.from(probeValues);
        Double deltaMedian = baselineStatistics.medianMs() == null || probeStatistics.medianMs() == null
                ? null
                : probeStatistics.medianMs() - baselineStatistics.medianMs();

        Map<String, Object> data = new LinkedHashMap<>();
        data.put("metric", request.metric().name());
        data.put("baseline_input_artifact_id", request.baseline().artifactId());
        data.put("probe_input_artifact_id", request.probe().artifactId());
        data.put("warmup_count", request.warmupCount());
        data.put("sample_count", request.sampleCount());
        data.put("warmup_failures", warmupFailures);
        data.put("baseline", sampleGroupMap(baselineSamples, baselineValues, baselineStatistics));
        data.put("probe", sampleGroupMap(probeSamples, probeValues, probeStatistics));
        data.put("delta_median_ms", deltaMedian);
        data.put("observed_delay_seconds", deltaMedian == null ? null : deltaMedian / 1000.0);
        data.put("expected_delay_ms", request.expectedDelayMs());
        data.put("completed_samples", baselineValues.size() + probeValues.size());
        data.put("timeout_samples", countStatuses(baselineSamples, "NO_RESPONSE")
                + countStatuses(probeSamples, "NO_RESPONSE")
                + countStatuses(baselineSamples, "TIMEOUT")
                + countStatuses(probeSamples, "TIMEOUT"));
        data.put("failed_samples", countFailures(baselineSamples) + countFailures(probeSamples));
        data.put("data_profile", policy.profile().name());

        List<String> resourceUris = new ArrayList<>();
        baselineSamples.stream().map(TimingSample::resourceUri).filter(Objects::nonNull).forEach(resourceUris::add);
        probeSamples.stream().map(TimingSample::resourceUri).filter(Objects::nonNull).forEach(resourceUris::add);
        return registerTimingExperiment(data, resourceUris);
    }

    public DataAccessPolicy policy() {
        return policy;
    }

    EvidenceStore.Artifact registerScannerTaskArtifact(
            String taskId,
            long weightBytes,
            Duration artifactTtl,
            BooleanSupplier scopeAllowed,
            Runnable cleanup) {
        Objects.requireNonNull(taskId);
        Objects.requireNonNull(scopeAllowed);
        Objects.requireNonNull(cleanup);
        EvidenceStore.Artifact artifact = store.createOwned(
                principalId,
                EvidenceStore.ArtifactType.SCANNER_TASK,
                EvidenceStore.ArtifactSource.SCANNER_TASK,
                new EvidenceStore.ScannerTaskLocator(taskId),
                weightBytes,
                artifactTtl,
                () -> {
                    synchronized (scannerTaskDocuments) {
                        scannerTaskDocuments.remove(taskId);
                    }
                    cleanup.run();
                });
        synchronized (scannerTaskDocuments) {
            scannerTaskDocuments.put(
                    taskId,
                    new ScannerTaskDocumentData(
                            artifact,
                            Map.of("task_id", taskId),
                            List.of(),
                            scopeAllowed));
        }
        return artifact;
    }

    void updateScannerTaskArtifact(
            String taskId,
            Map<String, Object> data,
            List<String> linkedResourceUris) {
        synchronized (scannerTaskDocuments) {
            ScannerTaskDocumentData current = scannerTaskDocuments.get(taskId);
            if (current == null) {
                return;
            }
            scannerTaskDocuments.put(
                    taskId,
                    new ScannerTaskDocumentData(
                            current.artifact(),
                            java.util.Collections.unmodifiableMap(new LinkedHashMap<>(data)),
                            List.copyOf(linkedResourceUris),
                            current.scopeAllowed()));
        }
    }

    EvidenceStore.Artifact registerScannerTaskIssue(
            String taskId,
            ScannerIssueData issue,
            Duration artifactTtl,
            BooleanSupplier scopeAllowed) {
        String key = scannerTaskIssueKey(taskId, issue.summary().fingerprint());
        synchronized (scannerTaskIssues) {
            ScannerTaskIssueData existing = scannerTaskIssues.get(key);
            if (existing != null) {
                return existing.artifact();
            }
        }
        long weightBytes = scannerIssueWeight(issue);
        EvidenceStore.Artifact artifact = store.createOwned(
                principalId,
                EvidenceStore.ArtifactType.SCANNER_TASK_ISSUE,
                EvidenceStore.ArtifactSource.SCANNER_TASK,
                new EvidenceStore.ScannerTaskIssueLocator(taskId, issue.summary().fingerprint()),
                weightBytes,
                artifactTtl,
                () -> {
                    synchronized (scannerTaskIssues) {
                        scannerTaskIssues.remove(key);
                    }
                });
        synchronized (scannerTaskIssues) {
            scannerTaskIssues.put(
                    key,
                    new ScannerTaskIssueData(artifact, issue, scopeAllowed));
        }
        return artifact;
    }

    void removeArtifact(String artifactId) {
        store.remove(principalId, artifactId);
    }

    private HttpExchangeData resolveExchange(EvidenceStore.Artifact artifact) {
        HttpExchangeData exchange;
        if (artifact.locator() instanceof EvidenceStore.ProxyHistoryLocator locator) {
            exchange = gateway.findByHistoryId(locator.historyId())
                    .orElseThrow(() -> new EvidenceAccessException(
                            "ARTIFACT_SOURCE_MISSING",
                            "The Proxy history item is no longer available"));
        }
        else if (artifact.locator() instanceof EvidenceStore.ActiveHttpExchangeLocator locator) {
            if (httpGateway == null) {
                throw new EvidenceAccessException("ARTIFACT_SOURCE_MISSING", "Active HTTP storage is unavailable");
            }
            exchange = httpGateway.findByHandle(locator.handle())
                    .orElseThrow(() -> new EvidenceAccessException(
                            "ARTIFACT_SOURCE_MISSING",
                            "The active HTTP exchange is no longer available"));
        }
        else if (artifact.locator() instanceof EvidenceStore.ActiveWebSocketHandshakeLocator locator) {
            if (activeWebSocketGateway == null) {
                throw new EvidenceAccessException(
                        "ARTIFACT_SOURCE_MISSING",
                        "Active WebSocket storage is unavailable");
            }
            if (!activeWebSocketGateway.isSessionInScope(locator.sessionId())) {
                throw new EvidenceAccessException(
                        "SCOPE_POLICY_DENIED",
                        "Active WebSocket handshake is outside the current Burp suite scope");
            }
            exchange = activeWebSocketGateway.findHandshake(locator.sessionId())
                    .orElseThrow(() -> new EvidenceAccessException(
                            "ARTIFACT_SOURCE_MISSING",
                            "The active WebSocket handshake is no longer available"));
        }
        else if (artifact.locator() instanceof EvidenceStore.ScannerHttpExchangeLocator locator) {
            ScannerIssueData issue = findScannerIssue(locator.issueFingerprint());
            if (locator.evidenceIndex() >= issue.httpEvidence().size()) {
                throw new EvidenceAccessException(
                        "ARTIFACT_SOURCE_MISSING",
                        "The Scanner HTTP evidence is no longer available");
            }
            exchange = issue.httpEvidence().get(locator.evidenceIndex()).exchange();
        }
        else if (artifact.locator() instanceof EvidenceStore.ScannerTaskHttpExchangeLocator locator) {
            ScannerIssueData issue = findScannerTaskIssue(locator.taskId(), locator.issueFingerprint());
            if (locator.evidenceIndex() >= issue.httpEvidence().size()) {
                throw new EvidenceAccessException(
                        "ARTIFACT_SOURCE_MISSING",
                        "The Scanner task HTTP evidence is no longer available");
            }
            exchange = issue.httpEvidence().get(locator.evidenceIndex()).exchange();
        }
        else if (artifact.locator() instanceof EvidenceStore.SiteMapHttpExchangeLocator locator) {
            if (siteMapGateway == null) {
                throw new EvidenceAccessException("ARTIFACT_SOURCE_MISSING", "Site map storage is unavailable");
            }
            exchange = siteMapGateway.find(locator.fingerprint())
                    .orElseThrow(() -> new EvidenceAccessException(
                            "ARTIFACT_SOURCE_MISSING",
                            "The Site map entry is no longer available"));
        }
        else if (artifact.locator() instanceof EvidenceStore.SelectedHttpExchangeLocator locator) {
            if (selectionStore == null) {
                throw new EvidenceAccessException(
                        "ARTIFACT_SOURCE_MISSING",
                        "Operator selection storage is unavailable");
            }
            exchange = selectionStore.find(locator.selectionId(), locator.index())
                    .orElseThrow(() -> new EvidenceAccessException(
                            "ARTIFACT_SOURCE_MISSING",
                            "The operator-selected HTTP message is no longer available"));
        }
        else {
            throw new EvidenceAccessException("UNSUPPORTED_ARTIFACT", "Artifact type is not supported");
        }
        if (!policy.permits(exchange.inScope())) {
            throw new EvidenceAccessException(
                    "SCOPE_POLICY_DENIED",
                    "Artifact is outside the currently allowed Burp scope");
        }
        return exchange;
    }

    private OastInteractionData resolveCollaboratorInteraction(EvidenceStore.Artifact artifact) {
        if (artifact.locator() instanceof EvidenceStore.CollaboratorInteractionLocator locator) {
            requireOastEnabled();
            try {
                return collaboratorGateway.findInteraction(locator.clientHandle(), locator.interactionId())
                        .orElseThrow(() -> new EvidenceAccessException(
                                "ARTIFACT_SOURCE_MISSING",
                                "The Collaborator interaction is no longer available"));
            }
            catch (EvidenceAccessException exception) {
                throw exception;
            }
            catch (RuntimeException exception) {
                throw collaboratorFailure(exception);
            }
        }
        if (artifact.locator() instanceof EvidenceStore.ScannerInteractionLocator locator) {
            ScannerIssueData issue = findScannerIssue(locator.issueFingerprint());
            if (locator.interactionIndex() >= issue.collaboratorInteractions().size()) {
                throw new EvidenceAccessException(
                        "ARTIFACT_SOURCE_MISSING",
                        "The Scanner Collaborator interaction is no longer available");
            }
            return issue.collaboratorInteractions().get(locator.interactionIndex());
        }
        if (artifact.locator() instanceof EvidenceStore.ScannerTaskInteractionLocator locator) {
            ScannerIssueData issue = findScannerTaskIssue(locator.taskId(), locator.issueFingerprint());
            if (locator.interactionIndex() >= issue.collaboratorInteractions().size()) {
                throw new EvidenceAccessException(
                        "ARTIFACT_SOURCE_MISSING",
                        "The Scanner task Collaborator interaction is no longer available");
            }
            return issue.collaboratorInteractions().get(locator.interactionIndex());
        }
        throw new EvidenceAccessException("UNSUPPORTED_ARTIFACT", "Artifact is not a Collaborator interaction");
    }

    private WebSocketMessageData resolveWebSocketMessage(EvidenceStore.Artifact artifact) {
        if (!(artifact.locator() instanceof EvidenceStore.WebSocketMessageLocator locator)
                || webSocketGateway == null) {
            throw new EvidenceAccessException("UNSUPPORTED_ARTIFACT", "Artifact is not a WebSocket message");
        }
        WebSocketMessageData message = webSocketGateway.find(locator.webSocketId(), locator.messageId())
                .orElseThrow(() -> new EvidenceAccessException(
                        "ARTIFACT_SOURCE_MISSING",
                        "The WebSocket history message is no longer available"));
        if (!policy.permits(message.inScope())) {
            throw new EvidenceAccessException(
                    "SCOPE_POLICY_DENIED",
                    "WebSocket message is outside the currently allowed Burp scope");
        }
        return message;
    }

    private ActiveWebSocketMessageData resolveActiveWebSocketMessage(EvidenceStore.Artifact artifact) {
        if (!(artifact.locator() instanceof EvidenceStore.ActiveWebSocketMessageLocator locator)
                || activeWebSocketGateway == null) {
            throw new EvidenceAccessException(
                    "UNSUPPORTED_ARTIFACT",
                    "Artifact is not an active WebSocket message");
        }
        if (!activeWebSocketGateway.isSessionInScope(locator.sessionId())) {
            throw new EvidenceAccessException(
                    "SCOPE_POLICY_DENIED",
                    "Active WebSocket message is outside the current Burp suite scope");
        }
        ActiveWebSocketMessageData message = activeWebSocketGateway
                .findMessage(locator.sessionId(), locator.sequence())
                .orElseThrow(() -> new EvidenceAccessException(
                        "ARTIFACT_SOURCE_MISSING",
                        "The active WebSocket message is no longer available"));
        if (!policy.permits(message.inScope())) {
            throw new EvidenceAccessException(
                    "SCOPE_POLICY_DENIED",
                    "Active WebSocket message is outside the currently allowed Burp scope");
        }
        return message;
    }

    private ScannerIssueData resolveScannerIssue(EvidenceStore.Artifact artifact) {
        if (artifact.locator() instanceof EvidenceStore.ScannerIssueLocator locator) {
            return findScannerIssue(locator.fingerprint());
        }
        if (artifact.locator() instanceof EvidenceStore.ScannerTaskIssueLocator locator) {
            return findScannerTaskIssue(locator.taskId(), locator.issueFingerprint());
        }
        throw new EvidenceAccessException("UNSUPPORTED_ARTIFACT", "Artifact is not a Scanner issue");
    }

    private ScannerIssueData findScannerIssue(String fingerprint) {
        if (scannerGateway == null) {
            throw new EvidenceAccessException("SCANNER_UNAVAILABLE", "Scanner issues are unavailable");
        }
        ScannerIssueData issue = scannerGateway.find(fingerprint)
                .orElseThrow(() -> new EvidenceAccessException(
                        "ARTIFACT_SOURCE_MISSING",
                        "The Scanner issue is no longer available"));
        if (!policy.permits(issue.summary().inScope())) {
            throw new EvidenceAccessException(
                    "SCOPE_POLICY_DENIED",
                    "Scanner issue is outside the currently allowed Burp scope");
        }
        return issue;
    }

    private ScannerIssueData findScannerTaskIssue(String taskId, String issueFingerprint) {
        ScannerTaskIssueData stored;
        synchronized (scannerTaskIssues) {
            stored = scannerTaskIssues.get(scannerTaskIssueKey(taskId, issueFingerprint));
        }
        if (stored == null) {
            throw new EvidenceAccessException(
                    "ARTIFACT_SOURCE_MISSING",
                    "The Scanner task issue is no longer available");
        }
        if (!stored.scopeAllowed().getAsBoolean()) {
            throw new EvidenceAccessException(
                    "SCOPE_POLICY_DENIED",
                    "Scanner task issue target is outside the current Burp suite scope");
        }
        return stored.issue();
    }

    private ArtifactDocument webSocketDocument(
            EvidenceStore.Artifact artifact,
            WebSocketMessageData message) {
        DataExposureProfile profile = policy.profile();
        Map<String, Object> document = new LinkedHashMap<>();
        document.put("schema_version", "1");
        document.put("artifact_id", artifact.artifactId());
        document.put("resource_uri", artifactUri(artifact.artifactId()));
        document.put("type", artifact.type().name());
        document.put("source", artifact.source().name());
        document.put("created_at", artifact.createdAt().toString());
        document.put("expires_at", artifact.expiresAt().toString());
        document.put("observed_at", message.observedAt() == null ? null : message.observedAt().toString());
        document.put("in_scope", message.inScope());
        document.put("data_profile", profile.name());
        document.put("message_id", message.messageId());
        document.put("websocket_id", message.webSocketId());
        document.put("direction", message.direction());
        document.put("listener_port", message.listenerPort());
        document.put("notes", message.notes());
        document.put("highlight", message.highlight());
        document.put("service", serviceMap(message.service()));

        List<String> links = new ArrayList<>();
        document.put("upgrade_request", requestMap(
                artifact.artifactId(), message.upgradeRequest(), profile, links));
        document.put("payload", webSocketPayloadMap(
                artifact.artifactId(), "payload", message.payload(), profile, links));
        document.put("edited", message.editedPayload() != null);
        document.put("edited_payload", message.editedPayload() == null
                ? null
                : webSocketPayloadMap(
                artifact.artifactId(), "edited_payload", message.editedPayload(), profile, links));
        document.put("effective_payload_side", message.editedPayload() == null ? "payload" : "edited_payload");
        document.put("timing", Map.of(
                "available", false,
                "unavailable_reason", "Burp WebSocket history does not expose per-message RTT"));
        return new ArtifactDocument(document, List.copyOf(links));
    }

    private ArtifactDocument activeWebSocketDocument(
            EvidenceStore.Artifact artifact,
            ActiveWebSocketMessageData message) {
        DataExposureProfile profile = policy.profile();
        Map<String, Object> document = new LinkedHashMap<>();
        document.put("schema_version", "1");
        document.put("artifact_id", artifact.artifactId());
        document.put("resource_uri", artifactUri(artifact.artifactId()));
        document.put("type", artifact.type().name());
        document.put("source", artifact.source().name());
        document.put("created_at", artifact.createdAt().toString());
        document.put("expires_at", artifact.expiresAt().toString());
        document.put("observed_at", message.observedAt().toString());
        document.put("in_scope", message.inScope());
        document.put("data_profile", profile.name());
        document.put("session_id", message.sessionId());
        document.put("sequence", message.sequence());
        document.put("direction", message.direction());
        document.put("message_type", message.messageType().name());
        document.put("service", serviceMap(message.service()));
        List<String> links = new ArrayList<>();
        document.put("payload", webSocketPayloadMap(
                artifact.artifactId(), "payload", message.payload(), profile, links));
        document.put("timing", Map.of(
                "available", false,
                "unavailable_reason", "WebSocket messages do not expose request/response RTT"));
        return new ArtifactDocument(document, List.copyOf(links));
    }

    private ArtifactDocument scannerIssueDocument(
            EvidenceStore.Artifact artifact,
            ScannerIssueData issue) {
        DataExposureProfile profile = policy.profile();
        String scannerTaskId = artifact.locator() instanceof EvidenceStore.ScannerTaskIssueLocator locator
                ? locator.taskId()
                : null;
        Map<String, Object> document = new LinkedHashMap<>();
        document.put("schema_version", "1");
        document.put("artifact_id", artifact.artifactId());
        document.put("resource_uri", artifactUri(artifact.artifactId()));
        document.put("type", artifact.type().name());
        document.put("source", artifact.source().name());
        document.put("created_at", artifact.createdAt().toString());
        document.put("expires_at", artifact.expiresAt().toString());
        document.put("data_profile", profile.name());
        document.putAll(scannerSummaryMap(issue.summary()));
        document.put("service", issue.service() == null ? null : serviceMap(issue.service()));
        List<String> links = new ArrayList<>();
        document.put("detail", scannerTextMap(
                artifact.artifactId(), "issue_detail", issue.detail(), profile, links));
        document.put("remediation", scannerTextMap(
                artifact.artifactId(), "issue_remediation", issue.remediation(), profile, links));

        Map<String, Object> definition = new LinkedHashMap<>();
        definition.put("name", issue.definitionName());
        definition.put("background", scannerTextMap(
                artifact.artifactId(),
                "definition_background",
                issue.definitionBackground(),
                profile,
                links));
        definition.put("remediation", scannerTextMap(
                artifact.artifactId(),
                "definition_remediation",
                issue.definitionRemediation(),
                profile,
                links));
        definition.put("typical_severity", issue.typicalSeverity());
        definition.put("type_index", issue.summary().definitionTypeIndex());
        document.put("definition", definition);

        List<Map<String, Object>> httpEvidence = new ArrayList<>();
        int httpLimit = Math.min(issue.httpEvidence().size(), MAXIMUM_SCANNER_EVIDENCE_LINKS);
        for (int index = 0; index < httpLimit; index++) {
            ScannerIssueData.ScannerHttpEvidence evidence = issue.httpEvidence().get(index);
            EvidenceStore.Artifact evidenceArtifact = store.getOrCreate(
                    principalId,
                    EvidenceStore.ArtifactType.HTTP_EXCHANGE,
                    scannerTaskId == null
                            ? EvidenceStore.ArtifactSource.SCANNER
                            : EvidenceStore.ArtifactSource.SCANNER_TASK,
                    scannerTaskId == null
                            ? new EvidenceStore.ScannerHttpExchangeLocator(
                                    issue.summary().fingerprint(), index)
                            : new EvidenceStore.ScannerTaskHttpExchangeLocator(
                                    scannerTaskId, issue.summary().fingerprint(), index));
            String resourceUri = artifactUri(evidenceArtifact.artifactId());
            Map<String, Object> evidenceMap = new LinkedHashMap<>();
            evidenceMap.put("index", index);
            evidenceMap.put("artifact_id", evidenceArtifact.artifactId());
            evidenceMap.put("resource_uri", resourceUri);
            evidenceMap.put("url", evidence.exchange().request().url());
            evidenceMap.put("status_code", evidence.exchange().response() == null
                    ? null
                    : evidence.exchange().response().statusCode());
            evidenceMap.put("request_marker_count", evidence.requestMarkers().size());
            evidenceMap.put("response_marker_count", evidence.responseMarkers().size());
            evidenceMap.put("request_markers", markerRangeMaps(evidence.requestMarkers()));
            evidenceMap.put("response_markers", markerRangeMaps(evidence.responseMarkers()));
            evidenceMap.put("markers_truncated",
                    evidence.requestMarkers().size() > 100 || evidence.responseMarkers().size() > 100);
            httpEvidence.add(evidenceMap);
            links.add(resourceUri);
        }
        document.put("http_evidence", httpEvidence);
        document.put("http_evidence_total", issue.httpEvidence().size());
        document.put("http_evidence_truncated", httpLimit < issue.httpEvidence().size());

        List<Map<String, Object>> interactions = new ArrayList<>();
        int interactionLimit = Math.min(
                issue.collaboratorInteractions().size(),
                MAXIMUM_SCANNER_EVIDENCE_LINKS);
        for (int index = 0; index < interactionLimit; index++) {
            OastInteractionData interaction = issue.collaboratorInteractions().get(index);
            EvidenceStore.Artifact interactionArtifact = store.getOrCreate(
                    principalId,
                    EvidenceStore.ArtifactType.COLLABORATOR_INTERACTION,
                    scannerTaskId == null
                            ? EvidenceStore.ArtifactSource.SCANNER
                            : EvidenceStore.ArtifactSource.SCANNER_TASK,
                    scannerTaskId == null
                            ? new EvidenceStore.ScannerInteractionLocator(
                                    issue.summary().fingerprint(), index)
                            : new EvidenceStore.ScannerTaskInteractionLocator(
                                    scannerTaskId, issue.summary().fingerprint(), index));
            String resourceUri = artifactUri(interactionArtifact.artifactId());
            Map<String, Object> interactionMap = interactionSummaryMap(interaction);
            interactionMap.put("index", index);
            interactionMap.put("artifact_id", interactionArtifact.artifactId());
            interactionMap.put("resource_uri", resourceUri);
            interactions.add(interactionMap);
            links.add(resourceUri);
        }
        document.put("collaborator_interactions", interactions);
        document.put("collaborator_interactions_total", issue.collaboratorInteractions().size());
        document.put("collaborator_interactions_truncated",
                interactionLimit < issue.collaboratorInteractions().size());
        return new ArtifactDocument(document, List.copyOf(links));
    }

    private ArtifactDocument collaboratorDocument(
            EvidenceStore.Artifact artifact,
            OastInteractionData interaction) {
        DataExposureProfile profile = policy.profile();
        Map<String, Object> document = new LinkedHashMap<>();
        document.put("schema_version", "1");
        document.put("artifact_id", artifact.artifactId());
        document.put("resource_uri", artifactUri(artifact.artifactId()));
        document.put("type", artifact.type().name());
        document.put("source", artifact.source().name());
        document.put("created_at", artifact.createdAt().toString());
        document.put("expires_at", artifact.expiresAt().toString());
        document.put("data_profile", profile.name());
        document.putAll(interactionSummaryMap(interaction));

        List<String> links = new ArrayList<>();
        if (interaction.dns() != null) {
            byte[] query = interaction.dns().rawQuery();
            Map<String, Object> dns = new LinkedHashMap<>();
            dns.put("query_type", interaction.dns().queryType());
            dns.put("raw_query_length", query.length);
            dns.put("sha256", sha256(query));
            if (profile == DataExposureProfile.FULL_FIDELITY) {
                dns.put("raw_query_base64", Base64.getEncoder().encodeToString(query));
                dns.put("raw_query_hex", HexFormat.of().formatHex(query));
                String rawUri = rawUri(artifact.artifactId(), "dns", 0, DEFAULT_RAW_CHUNK_BYTES);
                dns.put("resource_uri", rawUri);
                links.add(rawUri);
            }
            else if (profile == DataExposureProfile.REDACTED) {
                dns.put("raw_query_omitted", "Full fidelity profile is required");
            }
            document.put("dns", dns);
        }
        else {
            document.put("dns", null);
        }

        if (interaction.http() != null) {
            HttpExchangeData http = interaction.http();
            Map<String, Object> httpMap = new LinkedHashMap<>();
            httpMap.put("service", serviceMap(http.service()));
            httpMap.put("request", requestMap(artifact.artifactId(), http.request(), profile, links));
            httpMap.put("has_response", http.response() != null);
            httpMap.put("response", http.response() == null
                    ? null
                    : responseMap(artifact.artifactId(), http.response(), profile, links));
            httpMap.put("timing", timingMap(http.timing()));
            document.put("http", httpMap);
        }
        else {
            document.put("http", null);
        }

        if (interaction.smtp() != null) {
            byte[] conversation = interaction.smtp().conversation().getBytes(StandardCharsets.UTF_8);
            Map<String, Object> smtp = new LinkedHashMap<>();
            smtp.put("protocol", interaction.smtp().protocol());
            smtp.put("conversation", payloadMap(conversation, "PLAIN_TEXT", profile));
            if (profile == DataExposureProfile.FULL_FIDELITY) {
                String rawUri = rawUri(artifact.artifactId(), "smtp", 0, DEFAULT_RAW_CHUNK_BYTES);
                smtp.put("resource_uri", rawUri);
                links.add(rawUri);
            }
            document.put("smtp", smtp);
        }
        else {
            document.put("smtp", null);
        }
        return new ArtifactDocument(document, List.copyOf(links));
    }

    private static Map<String, Object> interactionSummaryMap(OastInteractionData interaction) {
        Map<String, Object> value = new LinkedHashMap<>();
        value.put("interaction_id", interaction.interactionId());
        value.put("interaction_type", interaction.type());
        value.put("timestamp", interaction.timestamp() == null ? null : interaction.timestamp().toString());
        value.put("client_ip", interaction.clientIp());
        value.put("client_port", interaction.clientPort());
        value.put("custom_data", interaction.customData());
        value.put("correlation_id", interaction.correlationId());
        return value;
    }

    private void requireOastEnabled() {
        if (collaboratorGateway == null) {
            throw new EvidenceAccessException(
                    "COLLABORATOR_UNAVAILABLE",
                    "Burp Collaborator is unavailable in this Burp edition");
        }
        if (!policy.oastEnabled()) {
            throw new EvidenceAccessException(
                    "OAST_DISABLED",
                    "Enable Collaborator/OAST access in the Burp MCP tab");
        }
    }

    private static EvidenceAccessException collaboratorFailure(RuntimeException exception) {
        String message = exception.getMessage();
        String normalized = message == null ? "" : message.toLowerCase(Locale.ROOT);
        String code = normalized.contains("expired")
                ? "COLLABORATOR_CLIENT_EXPIRED"
                : normalized.contains("not found")
                ? "COLLABORATOR_CLIENT_NOT_FOUND"
                : "COLLABORATOR_FAILED";
        return new EvidenceAccessException(
                code,
                message == null || message.isBlank() ? "Burp Collaborator operation failed" : message);
    }

    private static String encodeOastCursor(long sequence, String clientHandle) {
        String fingerprint = sha256(clientHandle.getBytes(StandardCharsets.UTF_8)).substring(0, 16);
        String value = "1|" + sequence + '|' + fingerprint;
        return Base64.getUrlEncoder().withoutPadding()
                .encodeToString(value.getBytes(StandardCharsets.UTF_8));
    }

    private static long decodeOastCursor(String cursor, String clientHandle) {
        if (cursor == null || cursor.isBlank()) {
            return 0;
        }
        try {
            String decoded = new String(Base64.getUrlDecoder().decode(cursor), StandardCharsets.UTF_8);
            String[] parts = decoded.split("\\|", -1);
            String fingerprint = sha256(clientHandle.getBytes(StandardCharsets.UTF_8)).substring(0, 16);
            if (parts.length != 3 || !parts[0].equals("1") || !parts[2].equals(fingerprint)) {
                throw new IllegalArgumentException("cursor does not match the Collaborator client");
            }
            long sequence = Long.parseLong(parts[1]);
            if (sequence < 0) {
                throw new IllegalArgumentException("cursor is invalid");
            }
            return sequence;
        }
        catch (IllegalArgumentException exception) {
            if (exception.getMessage() != null && exception.getMessage().startsWith("cursor ")) {
                throw exception;
            }
            throw new IllegalArgumentException("cursor is invalid", exception);
        }
    }

    private static byte[] httpRaw(HttpExchangeData exchange, String side) {
        return switch (side) {
            case "request" -> exchange.request().raw();
            case "request_body" -> exchange.request().body();
            case "response" -> {
                if (exchange.response() == null) {
                    throw new EvidenceAccessException("NO_RESPONSE", "This HTTP exchange has no response");
                }
                yield exchange.response().raw();
            }
            case "response_body" -> {
                if (exchange.response() == null) {
                    throw new EvidenceAccessException("NO_RESPONSE", "This HTTP exchange has no response");
                }
                yield exchange.response().body();
            }
            default -> throw new IllegalArgumentException(
                    "side must be request, response, request_body or response_body");
        };
    }

    private static byte[] interactionRaw(OastInteractionData interaction, String side) {
        return switch (side) {
            case "dns" -> {
                if (interaction.dns() == null) {
                    throw new EvidenceAccessException("NO_DNS_DATA", "This interaction has no DNS query");
                }
                yield interaction.dns().rawQuery();
            }
            case "request" -> {
                if (interaction.http() == null) {
                    throw new EvidenceAccessException("NO_HTTP_DATA", "This interaction has no HTTP request");
                }
                yield interaction.http().request().raw();
            }
            case "request_body" -> {
                if (interaction.http() == null) {
                    throw new EvidenceAccessException("NO_HTTP_DATA", "This interaction has no HTTP request");
                }
                yield interaction.http().request().body();
            }
            case "response" -> {
                if (interaction.http() == null || interaction.http().response() == null) {
                    throw new EvidenceAccessException("NO_RESPONSE", "This interaction has no HTTP response");
                }
                yield interaction.http().response().raw();
            }
            case "response_body" -> {
                if (interaction.http() == null || interaction.http().response() == null) {
                    throw new EvidenceAccessException("NO_RESPONSE", "This interaction has no HTTP response");
                }
                yield interaction.http().response().body();
            }
            case "smtp" -> {
                if (interaction.smtp() == null) {
                    throw new EvidenceAccessException("NO_SMTP_DATA", "This interaction has no SMTP conversation");
                }
                yield interaction.smtp().conversation().getBytes(StandardCharsets.UTF_8);
            }
            default -> throw new IllegalArgumentException(
                    "side must be request, response, request_body, response_body, dns or smtp");
        };
    }

    private static byte[] webSocketRaw(WebSocketMessageData message, String side) {
        return switch (side) {
            case "request" -> message.upgradeRequest().raw();
            case "request_body" -> message.upgradeRequest().body();
            case "payload" -> message.payload();
            case "edited_payload" -> {
                if (message.editedPayload() == null) {
                    throw new EvidenceAccessException(
                            "NO_EDITED_PAYLOAD",
                            "This WebSocket message has no edited payload");
                }
                yield message.editedPayload();
            }
            default -> throw new IllegalArgumentException(
                    "side must be request, request_body, payload or edited_payload");
        };
    }

    private static byte[] activeWebSocketRaw(ActiveWebSocketMessageData message, String side) {
        if (!side.equals("payload")) {
            throw new EvidenceAccessException(
                    "RAW_SIDE_NOT_AVAILABLE",
                    "Active WebSocket messages expose only the payload raw side");
        }
        return message.payload();
    }

    private static byte[] scannerIssueRaw(ScannerIssueData issue, String side) {
        String text = switch (side) {
            case "issue_detail" -> issue.detail();
            case "issue_remediation" -> issue.remediation();
            case "definition_background" -> issue.definitionBackground();
            case "definition_remediation" -> issue.definitionRemediation();
            default -> throw new IllegalArgumentException(
                    "side must be issue_detail, issue_remediation, definition_background or definition_remediation");
        };
        if (text == null) {
            throw new EvidenceAccessException("TEXT_NOT_AVAILABLE", "Scanner text field is unavailable");
        }
        return text.getBytes(StandardCharsets.UTF_8);
    }

    private Map<String, Object> webSocketPayloadMap(
            String artifactId,
            String side,
            byte[] payload,
            DataExposureProfile profile,
            List<String> links) {
        Map<String, Object> value = new LinkedHashMap<>(payloadMap(payload, null, profile));
        value.put("raw", rawMetadata(artifactId, side, payload, profile, links));
        return value;
    }

    private Map<String, Object> scannerTextMap(
            String artifactId,
            String side,
            String text,
            DataExposureProfile profile,
            List<String> links) {
        Map<String, Object> value = new LinkedHashMap<>();
        if (text == null) {
            value.put("available", false);
            return value;
        }
        value.put("available", true);
        value.put("length_chars", text.length());
        int end = Math.min(text.length(), SCANNER_TEXT_PREVIEW_CHARS);
        value.put("truncated", end < text.length());
        if (profile != DataExposureProfile.METADATA_ONLY) {
            String preview = text.substring(0, end);
            value.put("preview", profile == DataExposureProfile.REDACTED
                    ? redactText(preview)
                    : preview);
        }
        if (profile == DataExposureProfile.FULL_FIDELITY) {
            byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
            String resourceUri = rawUri(artifactId, side, 0, DEFAULT_RAW_CHUNK_BYTES);
            value.put("raw", rawMetadata(artifactId, side, bytes, profile, links));
            value.put("resource_uri", resourceUri);
        }
        return value;
    }

    private static List<Map<String, Object>> markerRangeMaps(
            List<ScannerIssueData.MarkerRange> markers) {
        return markers.stream()
                .limit(100)
                .map(marker -> Map.<String, Object>of(
                        "start_inclusive", marker.startInclusive(),
                        "end_exclusive", marker.endExclusive()))
                .toList();
    }

    private static Map<String, Object> webSocketSummaryMap(WebSocketMessageSummary summary) {
        Map<String, Object> value = new LinkedHashMap<>();
        value.put("message_id", summary.messageId());
        value.put("websocket_id", summary.webSocketId());
        value.put("observed_at", summary.observedAt() == null ? null : summary.observedAt().toString());
        value.put("direction", summary.direction());
        value.put("host", summary.host());
        value.put("url", summary.url());
        value.put("listener_port", summary.listenerPort());
        value.put("in_scope", summary.inScope());
        value.put("payload_bytes", summary.payloadBytes());
        value.put("edited_payload_bytes", summary.editedPayloadBytes());
        value.put("edited", summary.editedPayloadBytes() != null);
        value.put("notes", summary.notes());
        value.put("highlight", summary.highlight());
        return value;
    }

    private static Map<String, Object> scannerSummaryMap(ScannerIssueSummary summary) {
        Map<String, Object> value = new LinkedHashMap<>();
        value.put("issue_fingerprint", summary.fingerprint());
        value.put("name", summary.name());
        value.put("base_url", summary.baseUrl());
        value.put("host", summary.host());
        value.put("severity", summary.severity());
        value.put("confidence", summary.confidence());
        value.put("in_scope", summary.inScope());
        value.put("http_evidence_count", summary.httpEvidenceCount());
        value.put("collaborator_interaction_count", summary.collaboratorInteractionCount());
        value.put("definition_type_index", summary.definitionTypeIndex());
        return value;
    }

    private static Map<String, Object> siteMapSummaryMap(SiteMapSummary summary) {
        Map<String, Object> value = new LinkedHashMap<>();
        value.put("entry_fingerprint", summary.fingerprint());
        value.put("method", summary.method());
        value.put("url", summary.url());
        value.put("host", summary.host());
        value.put("has_response", summary.hasResponse());
        value.put("status_code", summary.statusCode());
        value.put("mime_type", summary.mimeType());
        value.put("request_bytes", summary.requestBytes());
        value.put("response_bytes", summary.responseBytes());
        value.put("in_scope", summary.inScope());
        value.put("time_to_first_byte_ms", summary.timeToFirstByteMs());
        value.put("time_to_first_byte_seconds", seconds(summary.timeToFirstByteMs()));
        value.put("time_to_complete_ms", summary.timeToCompleteMs());
        value.put("time_to_complete_seconds", seconds(summary.timeToCompleteMs()));
        return value;
    }

    private void requirePermittedScopeFilter(Boolean requestedInScope, String dataSource) {
        if (requestedInScope != null && !requestedInScope
                && policy.scopeMode() == ScopeMode.SUITE_SCOPE_ONLY) {
            throw new EvidenceAccessException(
                    "SCOPE_POLICY_DENIED",
                    "Out-of-scope " + dataSource + " is disabled in the Burp MCP tab");
        }
    }

    private String webSocketQueryFingerprint(WebSocketHistoryRequest request) {
        String canonical = String.join("|",
                normalized(request.host()),
                normalized(request.direction()),
                request.inScope() == null ? "" : request.inScope().toString(),
                normalized(request.searchText()),
                policy.scopeMode().name());
        return sha256(canonical.getBytes(StandardCharsets.UTF_8)).substring(0, 16);
    }

    private static String encodeWebSocketCursor(int maximumMessageIdExclusive, String fingerprint) {
        String value = "1|" + maximumMessageIdExclusive + '|' + fingerprint;
        return Base64.getUrlEncoder().withoutPadding()
                .encodeToString(value.getBytes(StandardCharsets.UTF_8));
    }

    private static Integer decodeWebSocketCursor(String cursor, String fingerprint) {
        if (cursor == null || cursor.isBlank()) {
            return null;
        }
        try {
            String decoded = new String(Base64.getUrlDecoder().decode(cursor), StandardCharsets.UTF_8);
            String[] parts = decoded.split("\\|", -1);
            if (parts.length != 3 || !parts[0].equals("1") || !parts[2].equals(fingerprint)) {
                throw new IllegalArgumentException("cursor does not match the current WebSocket filters");
            }
            int messageId = Integer.parseInt(parts[1]);
            if (messageId < 0) {
                throw new IllegalArgumentException("cursor is invalid");
            }
            return messageId;
        }
        catch (IllegalArgumentException exception) {
            if (exception.getMessage() != null && exception.getMessage().startsWith("cursor ")) {
                throw exception;
            }
            throw new IllegalArgumentException("cursor is invalid", exception);
        }
    }

    private String scannerQueryFingerprint(ScannerIssueRequest request) {
        String canonical = String.join("|",
                normalized(request.host()),
                normalized(request.severity()),
                normalized(request.confidence()),
                request.inScope() == null ? "" : request.inScope().toString(),
                normalized(request.searchText()),
                policy.scopeMode().name());
        return sha256(canonical.getBytes(StandardCharsets.UTF_8)).substring(0, 16);
    }

    private static String encodeScannerCursor(String issueFingerprint, String filterFingerprint) {
        String value = "1|" + issueFingerprint + '|' + filterFingerprint;
        return Base64.getUrlEncoder().withoutPadding()
                .encodeToString(value.getBytes(StandardCharsets.UTF_8));
    }

    private static String decodeScannerCursor(String cursor, String filterFingerprint) {
        if (cursor == null || cursor.isBlank()) {
            return null;
        }
        try {
            String decoded = new String(Base64.getUrlDecoder().decode(cursor), StandardCharsets.UTF_8);
            String[] parts = decoded.split("\\|", -1);
            if (parts.length != 3 || !parts[0].equals("1") || !parts[2].equals(filterFingerprint)
                    || !parts[1].matches("[0-9a-f]{64}")) {
                throw new IllegalArgumentException("cursor does not match the current Scanner filters");
            }
            return parts[1];
        }
        catch (IllegalArgumentException exception) {
            if (exception.getMessage() != null && exception.getMessage().startsWith("cursor ")) {
                throw exception;
            }
            throw new IllegalArgumentException("cursor is invalid", exception);
        }
    }

    private String siteMapQueryFingerprint(SiteMapRequest request) {
        String canonical = String.join("|",
                normalized(request.host()),
                normalized(request.method()),
                request.statusCode() == null ? "" : request.statusCode().toString(),
                normalized(request.mimeType()),
                request.inScope() == null ? "" : request.inScope().toString(),
                normalized(request.searchText()),
                policy.scopeMode().name());
        return sha256(canonical.getBytes(StandardCharsets.UTF_8)).substring(0, 16);
    }

    private static String encodeSiteMapCursor(String entryFingerprint, String filterFingerprint) {
        String value = "1|" + entryFingerprint + '|' + filterFingerprint;
        return Base64.getUrlEncoder().withoutPadding()
                .encodeToString(value.getBytes(StandardCharsets.UTF_8));
    }

    private static String decodeSiteMapCursor(String cursor, String filterFingerprint) {
        if (cursor == null || cursor.isBlank()) {
            return null;
        }
        try {
            String decoded = new String(Base64.getUrlDecoder().decode(cursor), StandardCharsets.UTF_8);
            String[] parts = decoded.split("\\|", -1);
            if (parts.length != 3 || !parts[0].equals("1") || !parts[2].equals(filterFingerprint)
                    || !parts[1].matches("[0-9a-f]{64}")) {
                throw new IllegalArgumentException("cursor does not match the current Site map filters");
            }
            return parts[1];
        }
        catch (IllegalArgumentException exception) {
            if (exception.getMessage() != null && exception.getMessage().startsWith("cursor ")) {
                throw exception;
            }
            throw new IllegalArgumentException("cursor is invalid", exception);
        }
    }

    private Map<String, Object> requestMap(
            String artifactId,
            HttpExchangeData.Request request,
            DataExposureProfile profile,
            List<String> links) {
        Map<String, Object> value = new LinkedHashMap<>();
        value.put("method", request.method());
        value.put("url", request.url());
        value.put("path", request.path());
        value.put("query", request.query());
        value.put("http_version", request.httpVersion());
        value.put("content_type", request.contentType());
        addHeaders(value, request.headers(), profile);
        Map<String, Object> body = payloadMap(request.body(), request.contentType(), profile);
        addBodyResource(body, artifactId, "request", profile, links);
        value.put("body", body);
        value.put("raw", rawMetadata(artifactId, "request", request.raw(), profile, links));
        return value;
    }

    private Map<String, Object> responseMap(
            String artifactId,
            HttpExchangeData.Response response,
            DataExposureProfile profile,
            List<String> links) {
        Map<String, Object> value = new LinkedHashMap<>();
        value.put("status_code", response.statusCode());
        value.put("reason_phrase", response.reasonPhrase());
        value.put("http_version", response.httpVersion());
        value.put("mime_type", response.mimeType());
        value.put("stated_mime_type", response.statedMimeType());
        value.put("inferred_mime_type", response.inferredMimeType());
        addHeaders(value, response.headers(), profile);
        Map<String, Object> body = payloadMap(response.body(), response.mimeType(), profile);
        addBodyResource(body, artifactId, "response", profile, links);
        value.put("body", body);
        value.put("raw", rawMetadata(artifactId, "response", response.raw(), profile, links));
        return value;
    }

    private void addBodyResource(
            Map<String, Object> body,
            String artifactId,
            String side,
            DataExposureProfile profile,
            List<String> links) {
        body.put("readable", profile == DataExposureProfile.FULL_FIDELITY);
        if (profile == DataExposureProfile.FULL_FIDELITY) {
            String uri = bodyUri(artifactId, side, 0, DEFAULT_RAW_CHUNK_BYTES);
            body.put("resource_uri", uri);
            links.add(uri);
        }
    }

    private SearchView searchView(HttpExchangeData exchange, String side) {
        DataExposureProfile profile = policy.profile();
        if (side.equals("request")) {
            HttpExchangeData.Request request = exchange.request();
            if (profile == DataExposureProfile.FULL_FIDELITY) {
                return new SearchView(
                        side,
                        new String(request.raw(), StandardCharsets.ISO_8859_1),
                        "BYTE");
            }
            StringBuilder value = new StringBuilder()
                    .append(request.method()).append(' ')
                    .append(request.url()).append('\n')
                    .append("content-type: ").append(request.contentType()).append('\n');
            if (profile == DataExposureProfile.REDACTED) {
                request.headers().forEach(header -> value
                        .append(header.name()).append(": ")
                        .append(redactHeader(header.name(), header.value())).append('\n'));
                if (isProbablyText(request.body(), request.contentType())) {
                    value.append(redactText(new String(request.body(), StandardCharsets.UTF_8)));
                }
            }
            return new SearchView(side, value.toString(), "CHAR");
        }

        HttpExchangeData.Response response = exchange.response();
        if (profile == DataExposureProfile.FULL_FIDELITY) {
            return new SearchView(
                    side,
                    new String(response.raw(), StandardCharsets.ISO_8859_1),
                    "BYTE");
        }
        StringBuilder value = new StringBuilder()
                .append(response.statusCode()).append(' ')
                .append(response.reasonPhrase()).append('\n')
                .append("mime-type: ").append(response.mimeType()).append('\n');
        if (profile == DataExposureProfile.REDACTED) {
            response.headers().forEach(header -> value
                    .append(header.name()).append(": ")
                    .append(redactHeader(header.name(), header.value())).append('\n'));
            if (isProbablyText(response.body(), response.mimeType())) {
                value.append(redactText(new String(response.body(), StandardCharsets.UTF_8)));
            }
        }
        return new SearchView(side, value.toString(), "CHAR");
    }

    private static boolean appendSearchMatches(
            List<Map<String, Object>> destination,
            SearchView view,
            String query,
            boolean caseSensitive,
            int maximumMatches) {
        String searchable = caseSensitive ? view.content() : view.content().toLowerCase(Locale.ROOT);
        String expected = caseSensitive ? query : query.toLowerCase(Locale.ROOT);
        int fromIndex = 0;
        while (fromIndex <= searchable.length()) {
            int index = searchable.indexOf(expected, fromIndex);
            if (index < 0) {
                return false;
            }
            if (destination.size() >= maximumMatches) {
                return true;
            }
            int previewStart = Math.max(0, index - 80);
            int previewEnd = Math.min(view.content().length(), index + query.length() + 80);
            Map<String, Object> match = new LinkedHashMap<>();
            match.put("side", view.side());
            match.put("offset", index);
            match.put("offset_unit", view.offsetUnit());
            match.put("match_length", query.length());
            match.put("preview", view.content().substring(previewStart, previewEnd));
            destination.add(match);
            fromIndex = index + Math.max(1, expected.length());
        }
        return false;
    }

    private void addHeaders(
            Map<String, Object> destination,
            List<HttpExchangeData.Header> headers,
            DataExposureProfile profile) {
        destination.put("header_count", headers.size());
        if (profile == DataExposureProfile.METADATA_ONLY) {
            return;
        }
        destination.put("headers", headers.stream().map(header -> {
            Map<String, Object> value = new LinkedHashMap<>();
            value.put("name", header.name());
            value.put("value", profile == DataExposureProfile.REDACTED
                    ? redactHeader(header.name(), header.value())
                    : header.value());
            return value;
        }).toList());
    }

    private Map<String, Object> payloadMap(byte[] bytes, String mimeType, DataExposureProfile profile) {
        Map<String, Object> value = new LinkedHashMap<>();
        value.put("length", bytes.length);
        value.put("sha256", sha256(bytes));
        if (profile == DataExposureProfile.METADATA_ONLY || bytes.length == 0) {
            return value;
        }

        byte[] previewBytes = java.util.Arrays.copyOf(bytes, Math.min(bytes.length, PREVIEW_BYTES));
        value.put("preview_truncated", previewBytes.length < bytes.length);
        if (isProbablyText(previewBytes, mimeType)) {
            String preview = new String(previewBytes, StandardCharsets.UTF_8);
            value.put("preview_encoding", "utf-8");
            value.put("preview", profile == DataExposureProfile.REDACTED ? redactText(preview) : preview);
        }
        else if (profile == DataExposureProfile.FULL_FIDELITY) {
            value.put("preview_encoding", "base64");
            value.put("preview", Base64.getEncoder().encodeToString(previewBytes));
        }
        else {
            value.put("preview_omitted", "binary content is omitted in REDACTED profile");
        }
        return value;
    }

    private Map<String, Object> rawMetadata(
            String artifactId,
            String side,
            byte[] raw,
            DataExposureProfile profile,
            List<String> links) {
        Map<String, Object> value = new LinkedHashMap<>();
        value.put("length", raw.length);
        value.put("sha256", sha256(raw));
        value.put("readable", profile == DataExposureProfile.FULL_FIDELITY);
        if (profile == DataExposureProfile.FULL_FIDELITY) {
            String uri = rawUri(artifactId, side, 0, DEFAULT_RAW_CHUNK_BYTES);
            value.put("resource_uri", uri);
            links.add(uri);
        }
        return value;
    }

    private static Map<String, Object> proxyMap(HttpExchangeData.ProxyMetadata proxy) {
        Map<String, Object> value = new LinkedHashMap<>();
        value.put("history_id", proxy.historyId());
        value.put("listener_port", proxy.listenerPort());
        value.put("edited", proxy.edited());
        value.put("notes", proxy.notes());
        value.put("highlight", proxy.highlight());
        return value;
    }

    private static Map<String, Object> serviceMap(HttpExchangeData.Service service) {
        Map<String, Object> value = new LinkedHashMap<>();
        value.put("host", service.host());
        value.put("port", service.port());
        value.put("secure", service.secure());
        value.put("ip_address", service.ipAddress());
        return value;
    }

    private static Map<String, Object> timingMap(HttpExchangeData.Timing timing) {
        Map<String, Object> value = new LinkedHashMap<>();
        if (timing == null) {
            value.put("available", false);
            value.put("unavailable_reason", "Burp did not provide timing data");
            return value;
        }
        value.put("available", true);
        value.put("request_sent_at", timing.requestSentAt() == null ? null : timing.requestSentAt().toString());
        value.put("time_to_first_byte_ms", timing.timeToFirstByteMs());
        value.put("time_to_first_byte_seconds", seconds(timing.timeToFirstByteMs()));
        value.put("time_to_complete_ms", timing.timeToCompleteMs());
        value.put("time_to_complete_seconds", seconds(timing.timeToCompleteMs()));
        value.put("extension_elapsed_ms", timing.extensionElapsedMs());
        value.put("extension_elapsed_seconds", seconds(timing.extensionElapsedMs()));
        return value;
    }

    private HttpGateway.SendOutcome sendActive(HttpSendRequest request) {
        validateActiveRequest(request);
        HttpSendCommand command = toCommand(request);
        try {
            return httpGateway.send(command);
        }
        catch (EvidenceAccessException exception) {
            throw exception;
        }
        catch (RuntimeException exception) {
            String message = exception.getMessage();
            throw new EvidenceAccessException(
                    "HTTP_SEND_FAILED",
                    message == null || message.isBlank() ? "Burp failed to send the HTTP request" : message);
        }
    }

    private HttpSendRequest resolveTimingInput(HttpTimingInput input) {
        Objects.requireNonNull(input);
        if (input.request() != null) {
            return input.request();
        }
        EvidenceStore.Artifact artifact = store.resolve(principalId, input.artifactId());
        if (artifact.type() != EvidenceStore.ArtifactType.HTTP_EXCHANGE) {
            throw new EvidenceAccessException(
                    "NOT_HTTP_EXCHANGE",
                    "Timing input artifact is not an HTTP exchange");
        }
        HttpExchangeData exchange = resolveExchange(artifact);
        return new HttpSendRequest(
                exchange.service().host(),
                exchange.service().port(),
                exchange.service().secure(),
                exchange.request().raw(),
                DEFAULT_SEND_TIMEOUT_MS,
                HttpSendCommand.ProtocolMode.AUTO.name(),
                true);
    }

    private TimingCompareResult registerTimingExperiment(
            Map<String, Object> resultData,
            List<String> sampleResourceUris) {
        String handle = UUID.randomUUID().toString();
        long weightBytes = resultData.toString().getBytes(StandardCharsets.UTF_8).length;
        EvidenceStore.Artifact artifact = store.createOwned(
                principalId,
                EvidenceStore.ArtifactType.TIMING_EXPERIMENT,
                EvidenceStore.ArtifactSource.TIMING_EXPERIMENT,
                new EvidenceStore.TimingExperimentLocator(handle),
                weightBytes,
                () -> {
                    synchronized (timingExperiments) {
                        timingExperiments.remove(handle);
                    }
                });

        Map<String, Object> document = new LinkedHashMap<>();
        document.put("schema_version", "1");
        document.put("artifact_id", artifact.artifactId());
        document.put("resource_uri", artifactUri(artifact.artifactId()));
        document.put("type", artifact.type().name());
        document.put("source", artifact.source().name());
        document.put("created_at", artifact.createdAt().toString());
        document.put("expires_at", artifact.expiresAt().toString());
        document.putAll(resultData);
        document.put("scope_mode", policy.scopeMode().name());

        TimingExperimentData experiment = new TimingExperimentData(
                java.util.Collections.unmodifiableMap(new LinkedHashMap<>(document)),
                List.copyOf(sampleResourceUris));
        synchronized (timingExperiments) {
            timingExperiments.put(handle, experiment);
        }

        List<String> allResources = new ArrayList<>(sampleResourceUris.size() + 1);
        allResources.add(artifactUri(artifact.artifactId()));
        allResources.addAll(sampleResourceUris);
        return new TimingCompareResult(document, List.copyOf(allResources));
    }

    private void validateActiveRequest(HttpSendRequest request) {
        Objects.requireNonNull(request);
        if (httpGateway == null) {
            throw new EvidenceAccessException("ACTIVE_HTTP_UNAVAILABLE", "Active HTTP is unavailable");
        }
        if (!policy.activeRequestsEnabled()) {
            throw new EvidenceAccessException(
                    "ACTIVE_REQUESTS_DISABLED",
                    "Enable AI-initiated HTTP requests in the Burp MCP tab");
        }
        if (request.host().isBlank() || request.host().length() > 253
                || request.host().chars().anyMatch(Character::isWhitespace)
                || request.host().chars().anyMatch(character ->
                character == '/' || character == '\\' || character == '?' || character == '#'
                        || character == '@')) {
            throw new IllegalArgumentException("host is invalid");
        }
        if (request.port() < 1 || request.port() > 65535) {
            throw new IllegalArgumentException("port must be between 1 and 65535");
        }
        if (request.requestBytes().length < 1 || request.requestBytes().length > MAXIMUM_ACTIVE_REQUEST_BYTES) {
            throw new IllegalArgumentException(
                    "request bytes must be between 1 and " + MAXIMUM_ACTIVE_REQUEST_BYTES);
        }
        if (request.timeoutMs() < 1 || request.timeoutMs() > MAXIMUM_SEND_TIMEOUT_MS) {
            throw new IllegalArgumentException("timeout_ms must be between 1 and " + MAXIMUM_SEND_TIMEOUT_MS);
        }
        try {
            HttpSendCommand.ProtocolMode.valueOf(request.protocolMode());
        }
        catch (IllegalArgumentException exception) {
            throw new IllegalArgumentException("protocol_mode is invalid", exception);
        }
        if (blockedHost != null && request.port() == blockedPort && hostsEqual(request.host(), blockedHost)) {
            throw new EvidenceAccessException(
                    "MCP_ENDPOINT_BLOCKED",
                    "The BurpSuiteMcp endpoint cannot be used as an active HTTP target");
        }

        HttpSendCommand command = toCommand(request);
        boolean inScope;
        try {
            inScope = httpGateway.isInScope(command);
        }
        catch (RuntimeException exception) {
            throw new IllegalArgumentException("raw HTTP request could not be parsed by Burp", exception);
        }
        if (!inScope) {
            throw new EvidenceAccessException(
                    "TARGET_OUT_OF_SCOPE",
                    "AI-initiated HTTP requests are restricted to targets in Burp suite scope");
        }
    }

    private static HttpSendCommand toCommand(HttpSendRequest request) {
        return new HttpSendCommand(
                request.host(),
                request.port(),
                request.secure(),
                request.requestBytes(),
                request.timeoutMs(),
                HttpSendCommand.ProtocolMode.valueOf(request.protocolMode()),
                request.verifyTls());
    }

    private EvidenceStore.Artifact registerActiveExchange(String handle, HttpExchangeData exchange) {
        long weight = exchange.request().raw().length;
        if (exchange.response() != null) {
            weight += exchange.response().raw().length;
        }
        try {
            return store.createOwned(
                    principalId,
                    EvidenceStore.ArtifactType.HTTP_EXCHANGE,
                    EvidenceStore.ArtifactSource.ACTIVE_SEND,
                    new EvidenceStore.ActiveHttpExchangeLocator(handle),
                    weight,
                    () -> httpGateway.release(handle));
        }
        catch (RuntimeException exception) {
            httpGateway.release(handle);
            throw exception;
        }
    }

    private int runWarmup(HttpSendRequest request) {
        try {
            HttpGateway.SendOutcome outcome = sendActive(request);
            httpGateway.release(outcome.handle());
            return 0;
        }
        catch (RuntimeException exception) {
            return 1;
        }
    }

    private TimingSample runTimingSample(
            String variant,
            int sequence,
            HttpSendRequest request,
            TimingMetric metric) {
        try {
            HttpGateway.SendOutcome outcome = sendActive(request);
            EvidenceStore.Artifact artifact = registerActiveExchange(outcome.handle(), outcome.exchange());
            HttpExchangeData exchange = outcome.exchange();
            HttpExchangeData.Timing timing = exchange.timing();
            Long metricMs = timing == null ? null : switch (metric) {
                case TTFB -> timing.timeToFirstByteMs();
                case COMPLETE -> timing.timeToCompleteMs();
            };
            String status;
            if (exchange.response() == null) {
                status = "NO_RESPONSE";
            }
            else if (metricMs == null) {
                status = "MISSING_TIMING";
            }
            else {
                status = "OK";
            }
            return new TimingSample(
                    variant,
                    sequence,
                    status,
                    metricMs,
                    timing == null ? null : timing.timeToFirstByteMs(),
                    timing == null ? null : timing.timeToCompleteMs(),
                    timing == null ? null : timing.extensionElapsedMs(),
                    artifact.artifactId(),
                    artifactUri(artifact.artifactId()),
                    null);
        }
        catch (RuntimeException exception) {
            String error = exception.getMessage() == null ? "HTTP request failed" : exception.getMessage();
            String status = error.toLowerCase(Locale.ROOT).contains("timeout")
                    || error.toLowerCase(Locale.ROOT).contains("timed out")
                    || error.toLowerCase(Locale.ROOT).contains("time out")
                    ? "TIMEOUT"
                    : "FAILED";
            return new TimingSample(
                    variant,
                    sequence,
                    status,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    error);
        }
    }

    private static List<Long> successfulValues(List<TimingSample> samples) {
        return samples.stream()
                .filter(sample -> sample.status().equals("OK"))
                .map(TimingSample::metricMs)
                .toList();
    }

    private static Map<String, Object> sampleGroupMap(
            List<TimingSample> samples,
            List<Long> values,
            Statistics statistics) {
        Map<String, Object> value = new LinkedHashMap<>();
        value.put("samples_ms", values);
        value.put("samples", samples.stream().map(TimingSample::toMap).toList());
        value.put("completed_samples", values.size());
        value.put("statistics", statistics.toMap());
        return value;
    }

    private static long countStatuses(List<TimingSample> samples, String status) {
        return samples.stream().filter(sample -> sample.status().equals(status)).count();
    }

    private static long countFailures(List<TimingSample> samples) {
        return samples.stream().filter(sample -> !sample.status().equals("OK")).count();
    }

    private static boolean hostsEqual(String left, String right) {
        String normalizedLeft = normalizeHost(left);
        String normalizedRight = normalizeHost(right);
        return normalizedLeft.equalsIgnoreCase(normalizedRight);
    }

    private static String normalizeHost(String host) {
        String normalized = host.endsWith(".") ? host.substring(0, host.length() - 1) : host;
        return switch (normalized.toLowerCase(Locale.ROOT)) {
            case "localhost", "::1", "[::1]", "0:0:0:0:0:0:0:1", "[0:0:0:0:0:0:0:1]" -> "127.0.0.1";
            default -> normalized;
        };
    }

    private String queryFingerprint(ProxyHistoryRequest request) {
        String canonical = String.join("|",
                normalized(request.host()),
                normalized(request.method()),
                request.statusCode() == null ? "" : request.statusCode().toString(),
                normalized(request.mimeType()),
                request.inScope() == null ? "" : request.inScope().toString(),
                normalized(request.searchText()),
                policy.scopeMode().name());
        return sha256(canonical.getBytes(StandardCharsets.UTF_8)).substring(0, 16);
    }

    private static String encodeCursor(int maximumHistoryIdExclusive, String fingerprint) {
        String value = "1|" + maximumHistoryIdExclusive + '|' + fingerprint;
        return Base64.getUrlEncoder().withoutPadding()
                .encodeToString(value.getBytes(StandardCharsets.UTF_8));
    }

    private static Integer decodeCursor(String cursor, String fingerprint) {
        if (cursor == null || cursor.isBlank()) {
            return null;
        }
        try {
            String decoded = new String(Base64.getUrlDecoder().decode(cursor), StandardCharsets.UTF_8);
            String[] parts = decoded.split("\\|", -1);
            if (parts.length != 3 || !parts[0].equals("1") || !parts[2].equals(fingerprint)) {
                throw new IllegalArgumentException("cursor does not match the current filters or scope mode");
            }
            int maximumHistoryId = Integer.parseInt(parts[1]);
            if (maximumHistoryId < 0) {
                throw new IllegalArgumentException("cursor is invalid");
            }
            return maximumHistoryId;
        }
        catch (IllegalArgumentException exception) {
            if (exception.getMessage() != null && exception.getMessage().startsWith("cursor ")) {
                throw exception;
            }
            throw new IllegalArgumentException("cursor is invalid", exception);
        }
    }

    private static String redactHeader(String name, String value) {
        if (name != null && switch (name.toLowerCase(Locale.ROOT)) {
            case "authorization", "proxy-authorization", "cookie", "set-cookie",
                    "x-api-key", "x-auth-token", "x-csrf-token" -> true;
            default -> false;
        }) {
            return "[REDACTED]";
        }
        return redactText(value);
    }

    private static String redactText(String value) {
        if (value == null || value.isEmpty()) {
            return value;
        }
        Matcher assignment = SENSITIVE_ASSIGNMENT.matcher(value);
        String redacted = assignment.replaceAll("$1[REDACTED]");
        return BEARER_VALUE.matcher(redacted).replaceAll("$1[REDACTED]");
    }

    private static boolean isProbablyText(byte[] bytes, String mimeType) {
        if (mimeType != null) {
            String normalized = mimeType.toUpperCase(Locale.ROOT);
            if (normalized.contains("JSON") || normalized.contains("XML") || normalized.contains("TEXT")
                    || normalized.contains("HTML") || normalized.contains("SCRIPT")
                    || normalized.contains("YAML") || normalized.contains("CSS")
                    || normalized.contains("URL_ENCODED")) {
                return true;
            }
            if (normalized.contains("IMAGE") || normalized.contains("VIDEO")
                    || normalized.contains("SOUND") || normalized.contains("FONT")) {
                return false;
            }
        }
        if (bytes.length == 0) {
            return true;
        }
        int printable = 0;
        for (byte value : bytes) {
            int unsigned = value & 0xff;
            if (unsigned == 0) {
                return false;
            }
            if (unsigned == '\n' || unsigned == '\r' || unsigned == '\t'
                    || (unsigned >= 0x20 && unsigned < 0x7f) || unsigned >= 0xc2) {
                printable++;
            }
        }
        return printable >= (bytes.length * 9 / 10);
    }

    private static String artifactUri(String artifactId) {
        return ARTIFACT_URI_PREFIX + artifactId;
    }

    public static String rawUri(String artifactId, String side, int offset, int length) {
        return artifactUri(artifactId) + '/' + side + "/raw/" + offset + '/' + length;
    }

    public static String bodyUri(String artifactId, String side, int offset, int length) {
        return artifactUri(artifactId) + "/body/" + side + '/' + offset + '/' + length;
    }

    private static String sha256(byte[] bytes) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
        }
        catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException("SHA-256 is unavailable", exception);
        }
    }

    private static String blankToNull(String value) {
        return value == null || value.isBlank() ? null : value.trim();
    }

    private static boolean hasText(String value) {
        return value != null && !value.isBlank();
    }

    private static String normalized(String value) {
        String nonBlank = blankToNull(value);
        return nonBlank == null ? "" : nonBlank.toLowerCase(Locale.ROOT);
    }

    private static Double seconds(Long milliseconds) {
        return milliseconds == null ? null : milliseconds / 1000.0;
    }

    private static String scannerTaskIssueKey(String taskId, String issueFingerprint) {
        return taskId + '|' + issueFingerprint;
    }

    private static long scannerIssueWeight(ScannerIssueData issue) {
        long total = textBytes(issue.detail())
                + textBytes(issue.remediation())
                + textBytes(issue.definitionName())
                + textBytes(issue.definitionBackground())
                + textBytes(issue.definitionRemediation());
        for (ScannerIssueData.ScannerHttpEvidence evidence : issue.httpEvidence()) {
            total += evidence.exchange().request().raw().length;
            if (evidence.exchange().response() != null) {
                total += evidence.exchange().response().raw().length;
            }
        }
        for (OastInteractionData interaction : issue.collaboratorInteractions()) {
            if (interaction.dns() != null) {
                total += interaction.dns().rawQuery().length;
            }
            if (interaction.http() != null) {
                total += interaction.http().request().raw().length;
                if (interaction.http().response() != null) {
                    total += interaction.http().response().raw().length;
                }
            }
            if (interaction.smtp() != null) {
                total += textBytes(interaction.smtp().conversation());
            }
        }
        return total;
    }

    private static long textBytes(String value) {
        return value == null ? 0 : value.getBytes(StandardCharsets.UTF_8).length;
    }

    private record TimingSample(
            String variant,
            int sequence,
            String status,
            Long metricMs,
            Long timeToFirstByteMs,
            Long timeToCompleteMs,
            Long extensionElapsedMs,
            String artifactId,
            String resourceUri,
            String error) {

        private Map<String, Object> toMap() {
            Map<String, Object> value = new LinkedHashMap<>();
            value.put("variant", variant);
            value.put("sequence", sequence);
            value.put("status", status);
            value.put("metric_ms", metricMs);
            value.put("time_to_first_byte_ms", timeToFirstByteMs);
            value.put("time_to_complete_ms", timeToCompleteMs);
            value.put("extension_elapsed_ms", extensionElapsedMs);
            value.put("artifact_id", artifactId);
            value.put("resource_uri", resourceUri);
            value.put("error", error);
            return value;
        }
    }

    private record TimingExperimentData(
            Map<String, Object> data,
            List<String> linkedResourceUris) {
    }

    private record ScannerTaskDocumentData(
            EvidenceStore.Artifact artifact,
            Map<String, Object> data,
            List<String> linkedResourceUris,
            BooleanSupplier scopeAllowed) {
    }

    private record ScannerTaskIssueData(
            EvidenceStore.Artifact artifact,
            ScannerIssueData issue,
            BooleanSupplier scopeAllowed) {
    }

    private record SearchView(String side, String content, String offsetUnit) {
    }

    private record Statistics(Long minimumMs, Double medianMs, Double meanMs, Long p95Ms) {

        private static Statistics from(List<Long> values) {
            if (values.isEmpty()) {
                return new Statistics(null, null, null, null);
            }
            List<Long> sorted = values.stream().sorted(Comparator.naturalOrder()).toList();
            int size = sorted.size();
            double median = size % 2 == 1
                    ? sorted.get(size / 2)
                    : (sorted.get((size / 2) - 1) + sorted.get(size / 2)) / 2.0;
            double mean = sorted.stream().mapToLong(Long::longValue).average().orElseThrow();
            int p95Index = Math.max(0, (int) Math.ceil(size * 0.95) - 1);
            return new Statistics(sorted.get(0), median, mean, sorted.get(p95Index));
        }

        private Map<String, Object> toMap() {
            Map<String, Object> value = new LinkedHashMap<>();
            value.put("min_ms", minimumMs);
            value.put("median_ms", medianMs);
            value.put("mean_ms", meanMs);
            value.put("p95_ms", p95Ms);
            return value;
        }
    }
}
