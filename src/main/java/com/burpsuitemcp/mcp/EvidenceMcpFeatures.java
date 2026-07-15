package com.burpsuitemcp.mcp;

import com.burpsuitemcp.application.ArtifactChunk;
import com.burpsuitemcp.application.ArtifactDocument;
import com.burpsuitemcp.application.HttpEvidenceService;
import com.burpsuitemcp.application.HttpSendRequest;
import com.burpsuitemcp.application.HttpTimingCompareRequest;
import com.burpsuitemcp.application.HttpTimingInput;
import com.burpsuitemcp.application.OastPollResult;
import com.burpsuitemcp.application.ProxyHistoryPage;
import com.burpsuitemcp.application.ProxyHistoryRequest;
import com.burpsuitemcp.application.TimingCompareResult;
import com.burpsuitemcp.application.TimingMetric;
import com.burpsuitemcp.application.ScannerIssuePage;
import com.burpsuitemcp.application.ScannerIssueRequest;
import com.burpsuitemcp.application.WebSocketHistoryPage;
import com.burpsuitemcp.application.WebSocketHistoryRequest;
import com.burpsuitemcp.application.SiteMapPage;
import com.burpsuitemcp.application.SiteMapRequest;
import com.burpsuitemcp.application.OperatorSelectionResult;
import com.burpsuitemcp.evidence.EvidenceAccessException;
import com.burpsuitemcp.server.BoundedVirtualThreadExecutor;
import io.modelcontextprotocol.server.McpServerFeatures;
import io.modelcontextprotocol.spec.McpSchema;
import reactor.core.publisher.Mono;
import tools.jackson.databind.json.JsonMapper;

import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.Callable;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public final class EvidenceMcpFeatures {

    public static final String ARTIFACT_RESOURCE_TEMPLATE = "burp://artifact/{artifactId}";
    public static final String ARTIFACT_RAW_RESOURCE_TEMPLATE =
            "burp://artifact/{artifactId}/{side}/raw/{offset}/{length}";
    public static final String ARTIFACT_BODY_RESOURCE_TEMPLATE =
            "burp://artifact/{artifactId}/body/{side}/{offset}/{length}";

    private static final Pattern ARTIFACT_URI = Pattern.compile(
            "^burp://artifact/([A-Za-z0-9_-]{22,128})$");
    private static final Pattern RAW_URI = Pattern.compile(
            "^burp://artifact/([A-Za-z0-9_-]{22,128})/"
                    + "(request|response|dns|smtp|payload|edited_payload|issue_detail|issue_remediation|"
                    + "definition_background|definition_remediation)/raw/(\\d+)/(\\d+)$");
    private static final Pattern BODY_URI = Pattern.compile(
            "^burp://artifact/([A-Za-z0-9_-]{22,128})/body/"
                    + "(request|response)/(\\d+)/(\\d+)$");
    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final Map<String, Object> OBJECT_OUTPUT_SCHEMA = Map.of("type", "object");

    private EvidenceMcpFeatures() {
    }

    public static List<McpServerFeatures.AsyncToolSpecification> tools(
            HttpEvidenceService service,
            BoundedVirtualThreadExecutor executor) {
        Objects.requireNonNull(service);
        Objects.requireNonNull(executor);
        List<McpServerFeatures.AsyncToolSpecification> tools = new java.util.ArrayList<>();
        tools.add(proxyHistoryListTool(service, executor));
        tools.add(httpExchangeGetTool(service, executor));
        tools.add(httpExchangeSearchTool(service, executor));
        tools.add(artifactReadTool(service, executor));
        if (service.activeHttpAvailable()) {
            tools.add(httpSendTool(service, executor));
            tools.add(httpTimingCompareTool(service, executor));
        }
        if (service.oastAvailable()) {
            tools.add(collaboratorCreateTool(service, executor));
            tools.add(collaboratorGeneratePayloadTool(service, executor));
            tools.add(collaboratorPollTool(service, executor));
            tools.add(collaboratorWaitTool(service, executor));
        }
        if (service.webSocketAvailable()) {
            tools.add(webSocketHistoryListTool(service, executor));
            tools.add(webSocketMessageGetTool(service, executor));
        }
        if (service.scannerAvailable()) {
            tools.add(scannerIssueListTool(service, executor));
            tools.add(scannerIssueGetTool(service, executor));
        }
        if (service.siteMapAvailable()) {
            tools.add(siteMapListTool(service, executor));
            tools.add(siteMapGetTool(service, executor));
        }
        if (service.operatorSelectionAvailable()) {
            tools.add(operatorSelectionListTool(service, executor));
            tools.add(operatorSelectionGetTool(service, executor));
        }
        return List.copyOf(tools);
    }

    public static List<McpServerFeatures.AsyncResourceTemplateSpecification> resourceTemplates(
            HttpEvidenceService service,
            BoundedVirtualThreadExecutor executor) {
        Objects.requireNonNull(service);
        Objects.requireNonNull(executor);
        return List.of(
                artifactDocumentResource(service, executor),
                artifactRawResource(service, executor),
                artifactBodyResource(service, executor));
    }

    private static McpServerFeatures.AsyncToolSpecification proxyHistoryListTool(
            HttpEvidenceService service,
            BoundedVirtualThreadExecutor executor) {
        Map<String, Object> properties = new LinkedHashMap<>();
        properties.put("cursor", Map.of("type", "string", "description", "Opaque cursor returned by the previous call."));
        properties.put("page_size", Map.of(
                "type", "integer",
                "minimum", 1,
                "maximum", HttpEvidenceService.MAXIMUM_PAGE_SIZE,
                "default", HttpEvidenceService.DEFAULT_PAGE_SIZE));
        properties.put("host", Map.of("type", "string", "description", "Case-insensitive host substring."));
        properties.put("method", Map.of("type", "string"));
        properties.put("status_code", Map.of("type", "integer", "minimum", 100, "maximum", 999));
        properties.put("mime_type", Map.of("type", "string", "description", "Burp MIME enum name, for example JSON or HTML."));
        properties.put("in_scope", Map.of("type", "boolean"));
        properties.put("search", Map.of("type", "string", "description", "Search request/response content using Burp's history matcher."));

        McpSchema.Tool tool = McpSchema.Tool.builder("proxy_history_list", objectSchema(properties, List.of()))
                .description("Lists bounded Proxy HTTP history summaries. Returns artifact links for detailed evidence.")
                .outputSchema(OBJECT_OUTPUT_SCHEMA)
                .build();

        return McpServerFeatures.AsyncToolSpecification.builder()
                .tool(tool)
                .callHandler((exchange, request) -> executeTool(executor, () -> {
                    Map<String, Object> arguments = arguments(request);
                    ProxyHistoryPage page = service.listProxyHistory(new ProxyHistoryRequest(
                            stringArgument(arguments, "cursor"),
                            integerArgument(arguments, "page_size"),
                            stringArgument(arguments, "host"),
                            stringArgument(arguments, "method"),
                            integerArgument(arguments, "status_code"),
                            stringArgument(arguments, "mime_type"),
                            booleanArgument(arguments, "in_scope"),
                            stringArgument(arguments, "search")));
                    Map<String, Object> structured = page.toMap();
                    McpSchema.CallToolResult.Builder result = McpSchema.CallToolResult.builder()
                            .addTextContent(toJson(structured))
                            .structuredContent(structured)
                            .isError(false);
                    page.entries().forEach(entry -> result.addContent(resourceLink(
                            "Proxy HTTP " + entry.summary().historyId(),
                            entry.resourceUri(),
                            "HTTP exchange " + entry.summary().method() + " " + entry.summary().url())));
                    return result.build();
                }))
                .build();
    }

    private static McpServerFeatures.AsyncToolSpecification httpExchangeGetTool(
            HttpEvidenceService service,
            BoundedVirtualThreadExecutor executor) {
        McpSchema.Tool tool = McpSchema.Tool.builder("http_exchange_get", objectSchema(
                        Map.of("artifact_id", artifactIdSchema()),
                        List.of("artifact_id")))
                .description("Returns structured HTTP request, response, timing, headers, previews and raw resource links allowed by the Burp UI policy.")
                .outputSchema(OBJECT_OUTPUT_SCHEMA)
                .build();

        return McpServerFeatures.AsyncToolSpecification.builder()
                .tool(tool)
                .callHandler((exchange, request) -> executeTool(executor, () -> {
                    String artifactId = requiredString(arguments(request), "artifact_id");
                    ArtifactDocument document = service.getHttpExchange(artifactId);
                    McpSchema.CallToolResult.Builder result = McpSchema.CallToolResult.builder()
                            .addTextContent(toJson(document.data()))
                            .structuredContent(document.data())
                            .isError(false);
                    result.addContent(resourceLink(
                            "HTTP exchange " + artifactId,
                            HttpEvidenceService.ARTIFACT_URI_PREFIX + artifactId,
                            "Structured HTTP exchange evidence"));
                    document.linkedResourceUris().forEach(uri -> result.addContent(resourceLink(
                            uri.contains("/request/") ? "Raw HTTP request" : "Raw HTTP response",
                            uri,
                            "Bounded raw HTTP message chunk")));
                    return result.build();
                }))
                .build();
    }

    private static McpServerFeatures.AsyncToolSpecification httpExchangeSearchTool(
            HttpEvidenceService service,
            BoundedVirtualThreadExecutor executor) {
        Map<String, Object> properties = new LinkedHashMap<>();
        properties.put("artifact_id", artifactIdSchema());
        properties.put("query", Map.of("type", "string", "minLength", 1, "maxLength", 512));
        properties.put("side", Map.of(
                "type", "string",
                "enum", List.of("request", "response", "both"),
                "default", "both"));
        properties.put("case_sensitive", Map.of("type", "boolean", "default", false));
        properties.put("max_matches", Map.of(
                "type", "integer",
                "minimum", 1,
                "maximum", HttpEvidenceService.MAXIMUM_SEARCH_MATCHES,
                "default", HttpEvidenceService.DEFAULT_SEARCH_MATCHES));
        McpSchema.Tool tool = McpSchema.Tool.builder(
                        "http_exchange_search",
                        objectSchema(properties, List.of("artifact_id", "query")))
                .description("Searches a single HTTP artifact using the currently allowed metadata, redacted or full-fidelity view and returns bounded match offsets and previews.")
                .outputSchema(OBJECT_OUTPUT_SCHEMA)
                .build();
        return McpServerFeatures.AsyncToolSpecification.builder()
                .tool(tool)
                .callHandler((exchange, request) -> executeTool(executor, () -> {
                    Map<String, Object> arguments = arguments(request);
                    Boolean caseSensitive = booleanArgument(arguments, "case_sensitive");
                    Map<String, Object> result = service.searchHttpExchange(
                            requiredString(arguments, "artifact_id"),
                            requiredString(arguments, "query"),
                            stringArgument(arguments, "side"),
                            Boolean.TRUE.equals(caseSensitive),
                            integerArgument(arguments, "max_matches"));
                    return artifactListResult(
                            result,
                            List.of((String) result.get("resource_uri")),
                            "Searched HTTP exchange");
                }))
                .build();
    }

    private static McpServerFeatures.AsyncToolSpecification artifactReadTool(
            HttpEvidenceService service,
            BoundedVirtualThreadExecutor executor) {
        Map<String, Object> properties = new LinkedHashMap<>();
        properties.put("artifact_id", artifactIdSchema());
        properties.put("view", Map.of(
                "type", "string",
                "enum", List.of("document", "raw"),
                "default", "document"));
        properties.put("side", Map.of(
                "type", "string",
                "enum", List.of(
                        "request", "response", "dns", "smtp", "payload", "edited_payload",
                        "request_body", "response_body",
                        "issue_detail", "issue_remediation", "definition_background",
                        "definition_remediation")));
        properties.put("offset", Map.of("type", "integer", "minimum", 0, "default", 0));
        properties.put("length", Map.of(
                "type", "integer",
                "minimum", 1,
                "maximum", HttpEvidenceService.MAXIMUM_RAW_CHUNK_BYTES,
                "default", HttpEvidenceService.DEFAULT_RAW_CHUNK_BYTES));

        McpSchema.Tool tool = McpSchema.Tool.builder("artifact_read", objectSchema(properties, List.of("artifact_id")))
                .description("Resource-compatible fallback. Reads an artifact document or a bounded base64 raw HTTP/DNS/SMTP chunk.")
                .outputSchema(OBJECT_OUTPUT_SCHEMA)
                .build();

        return McpServerFeatures.AsyncToolSpecification.builder()
                .tool(tool)
                .callHandler((exchange, request) -> executeTool(executor, () -> {
                    Map<String, Object> arguments = arguments(request);
                    String artifactId = requiredString(arguments, "artifact_id");
                    String view = stringArgument(arguments, "view");
                    if (view == null || view.equals("document")) {
                        ArtifactDocument document = service.getArtifact(artifactId);
                        return successResult(document.data());
                    }
                    if (!view.equals("raw")) {
                        throw new IllegalArgumentException("view must be document or raw");
                    }
                    ArtifactChunk chunk = service.readRaw(
                            artifactId,
                            requiredString(arguments, "side"),
                            integerArgument(arguments, "offset"),
                            integerArgument(arguments, "length"));
                    return successResult(chunk.toToolMap());
                }))
                .build();
    }

    private static McpServerFeatures.AsyncToolSpecification collaboratorCreateTool(
            HttpEvidenceService service,
            BoundedVirtualThreadExecutor executor) {
        McpSchema.Tool tool = McpSchema.Tool.builder("collaborator_create", objectSchema(Map.of(), List.of()))
                .description("Creates a bounded Burp Collaborator client handle. The secret key is never returned.")
                .outputSchema(OBJECT_OUTPUT_SCHEMA)
                .build();
        return McpServerFeatures.AsyncToolSpecification.builder()
                .tool(tool)
                .callHandler((exchange, request) -> executeTool(
                        executor,
                        () -> successResult(service.createCollaboratorClient())))
                .build();
    }

    private static McpServerFeatures.AsyncToolSpecification collaboratorGeneratePayloadTool(
            HttpEvidenceService service,
            BoundedVirtualThreadExecutor executor) {
        Map<String, Object> properties = new LinkedHashMap<>();
        properties.put("client_handle", clientHandleSchema());
        properties.put("custom_data", Map.of("type", "string", "maxLength", 256));
        properties.put("include_server_location", Map.of("type", "boolean", "default", true));
        McpSchema.Tool tool = McpSchema.Tool.builder("collaborator_generate_payload", objectSchema(
                        properties,
                        List.of("client_handle")))
                .description("Generates a correlated Burp Collaborator payload without exposing the client secret key.")
                .outputSchema(OBJECT_OUTPUT_SCHEMA)
                .build();
        return McpServerFeatures.AsyncToolSpecification.builder()
                .tool(tool)
                .callHandler((exchange, request) -> executeTool(executor, () -> {
                    Map<String, Object> arguments = arguments(request);
                    Boolean includeLocation = booleanArgument(arguments, "include_server_location");
                    return successResult(service.generateCollaboratorPayload(
                            requiredString(arguments, "client_handle"),
                            stringArgument(arguments, "custom_data"),
                            includeLocation == null || includeLocation));
                }))
                .build();
    }

    private static McpServerFeatures.AsyncToolSpecification collaboratorPollTool(
            HttpEvidenceService service,
            BoundedVirtualThreadExecutor executor) {
        McpSchema.Tool tool = McpSchema.Tool.builder("collaborator_poll", collaboratorPollSchema(false))
                .description("Polls new DNS, HTTP and SMTP Collaborator interactions using an opaque cursor and returns detailed artifact links.")
                .outputSchema(OBJECT_OUTPUT_SCHEMA)
                .build();
        return McpServerFeatures.AsyncToolSpecification.builder()
                .tool(tool)
                .callHandler((exchange, request) -> executeTool(executor, () -> {
                    Map<String, Object> arguments = arguments(request);
                    OastPollResult result = service.pollCollaborator(
                            requiredString(arguments, "client_handle"),
                            stringArgument(arguments, "cursor"),
                            integerArgument(arguments, "page_size"));
                    return oastPollToolResult(result);
                }))
                .build();
    }

    private static McpServerFeatures.AsyncToolSpecification collaboratorWaitTool(
            HttpEvidenceService service,
            BoundedVirtualThreadExecutor executor) {
        McpSchema.Tool tool = McpSchema.Tool.builder("collaborator_wait", collaboratorPollSchema(true))
                .description("Waits up to 30 seconds for new Collaborator interactions and returns an empty successful result on timeout.")
                .outputSchema(OBJECT_OUTPUT_SCHEMA)
                .build();
        return McpServerFeatures.AsyncToolSpecification.builder()
                .tool(tool)
                .callHandler((exchange, request) -> executeTool(executor, () -> {
                    Map<String, Object> arguments = arguments(request);
                    Integer timeout = integerArgument(arguments, "timeout_ms");
                    OastPollResult result = service.waitForCollaborator(
                            requiredString(arguments, "client_handle"),
                            stringArgument(arguments, "cursor"),
                            integerArgument(arguments, "page_size"),
                            timeout == null ? HttpEvidenceService.MAXIMUM_OAST_WAIT_MS : timeout);
                    return oastPollToolResult(result);
                }))
                .build();
    }

    private static McpServerFeatures.AsyncToolSpecification httpSendTool(
            HttpEvidenceService service,
            BoundedVirtualThreadExecutor executor) {
        McpSchema.Tool tool = McpSchema.Tool.builder("http_send", httpRequestSchema())
                .description("Sends one raw HTTP request through Burp and returns request, response, exact timing and an evidence artifact. Requires operator-enabled active HTTP and a target in Burp suite scope.")
                .outputSchema(OBJECT_OUTPUT_SCHEMA)
                .build();

        return McpServerFeatures.AsyncToolSpecification.builder()
                .tool(tool)
                .callHandler((exchange, request) -> executeTool(executor, () -> {
                    ArtifactDocument document = service.sendHttp(parseHttpSendRequest(arguments(request)));
                    McpSchema.CallToolResult.Builder result = McpSchema.CallToolResult.builder()
                            .addTextContent(toJson(document.data()))
                            .structuredContent(document.data())
                            .isError(false);
                    String resourceUri = (String) document.data().get("resource_uri");
                    result.addContent(resourceLink("Active HTTP exchange", resourceUri, "HTTP send evidence"));
                    document.linkedResourceUris().forEach(uri -> result.addContent(resourceLink(
                            uri.contains("/request/") ? "Raw HTTP request" : "Raw HTTP response",
                            uri,
                            "Bounded raw HTTP message chunk")));
                    return result.build();
                }))
                .build();
    }

    private static McpServerFeatures.AsyncToolSpecification httpTimingCompareTool(
            HttpEvidenceService service,
            BoundedVirtualThreadExecutor executor) {
        Map<String, Object> properties = new LinkedHashMap<>();
        properties.put("baseline", timingInputSchema());
        properties.put("probe", timingInputSchema());
        properties.put("warmup_count", Map.of(
                "type", "integer",
                "minimum", 0,
                "maximum", HttpEvidenceService.MAXIMUM_TIMING_WARMUP_COUNT,
                "default", HttpEvidenceService.DEFAULT_TIMING_WARMUP_COUNT));
        properties.put("sample_count", Map.of(
                "type", "integer",
                "minimum", 1,
                "maximum", HttpEvidenceService.MAXIMUM_TIMING_SAMPLE_COUNT,
                "default", HttpEvidenceService.DEFAULT_TIMING_SAMPLE_COUNT));
        properties.put("metric", Map.of(
                "type", "string",
                "enum", List.of("TTFB", "COMPLETE"),
                "default", "TTFB"));
        properties.put("expected_delay_ms", Map.of("type", "integer", "minimum", 0));

        McpSchema.Tool tool = McpSchema.Tool.builder("http_timing_compare", objectSchema(
                        properties,
                        List.of("baseline", "probe")))
                .description("Runs interleaved baseline/probe HTTP samples and returns per-sample artifacts, failures, min/median/mean/p95, median delta and observed delay in seconds.")
                .outputSchema(OBJECT_OUTPUT_SCHEMA)
                .build();

        return McpServerFeatures.AsyncToolSpecification.builder()
                .tool(tool)
                .callHandler((exchange, request) -> executeTool(executor, () -> {
                    Map<String, Object> arguments = arguments(request);
                    int warmupCount = integerArgument(arguments, "warmup_count") == null
                            ? HttpEvidenceService.DEFAULT_TIMING_WARMUP_COUNT
                            : integerArgument(arguments, "warmup_count");
                    int sampleCount = integerArgument(arguments, "sample_count") == null
                            ? HttpEvidenceService.DEFAULT_TIMING_SAMPLE_COUNT
                            : integerArgument(arguments, "sample_count");
                    String metricName = stringArgument(arguments, "metric");
                    TimingMetric metric = TimingMetric.valueOf(metricName == null ? "TTFB" : metricName);
                    Integer expectedDelay = integerArgument(arguments, "expected_delay_ms");
                    TimingCompareResult comparison = service.compareTiming(new HttpTimingCompareRequest(
                            parseTimingInput(requiredObject(arguments, "baseline")),
                            parseTimingInput(requiredObject(arguments, "probe")),
                            warmupCount,
                            sampleCount,
                            metric,
                            expectedDelay == null ? null : expectedDelay.longValue()));

                    McpSchema.CallToolResult.Builder result = McpSchema.CallToolResult.builder()
                            .addTextContent(toJson(comparison.data()))
                            .structuredContent(comparison.data())
                            .isError(false);
                    String experimentUri = (String) comparison.data().get("resource_uri");
                    result.addContent(resourceLink(
                            "Timing experiment",
                            experimentUri,
                            "Structured timing experiment with linked HTTP samples"));
                    comparison.artifactResourceUris().stream()
                            .filter(uri -> !uri.equals(experimentUri))
                            .forEach(uri -> result.addContent(resourceLink(
                            "Timing sample HTTP exchange",
                            uri,
                            "HTTP exchange captured during timing comparison")));
                    return result.build();
                }))
                .build();
    }

    private static McpServerFeatures.AsyncToolSpecification webSocketHistoryListTool(
            HttpEvidenceService service,
            BoundedVirtualThreadExecutor executor) {
        Map<String, Object> properties = new LinkedHashMap<>();
        properties.put("cursor", Map.of("type", "string"));
        properties.put("page_size", Map.of(
                "type", "integer", "minimum", 1,
                "maximum", HttpEvidenceService.MAXIMUM_WEBSOCKET_PAGE_SIZE,
                "default", HttpEvidenceService.DEFAULT_WEBSOCKET_PAGE_SIZE));
        properties.put("host", Map.of("type", "string"));
        properties.put("direction", Map.of(
                "type", "string",
                "enum", List.of("CLIENT_TO_SERVER", "SERVER_TO_CLIENT")));
        properties.put("in_scope", Map.of("type", "boolean"));
        properties.put("search", Map.of("type", "string"));
        McpSchema.Tool tool = McpSchema.Tool.builder("websocket_history_list", objectSchema(
                        properties,
                        List.of()))
                .description("Lists bounded Proxy WebSocket history summaries with direction, timestamp, payload size and artifact links.")
                .outputSchema(OBJECT_OUTPUT_SCHEMA)
                .build();
        return McpServerFeatures.AsyncToolSpecification.builder()
                .tool(tool)
                .callHandler((exchange, request) -> executeTool(executor, () -> {
                    Map<String, Object> arguments = arguments(request);
                    WebSocketHistoryPage page = service.listWebSocketHistory(new WebSocketHistoryRequest(
                            stringArgument(arguments, "cursor"),
                            integerArgument(arguments, "page_size"),
                            stringArgument(arguments, "host"),
                            stringArgument(arguments, "direction"),
                            booleanArgument(arguments, "in_scope"),
                            stringArgument(arguments, "search")));
                    Map<String, Object> data = new LinkedHashMap<>();
                    data.put("items", page.items());
                    data.put("returned", page.items().size());
                    data.put("page_size", page.pageSize());
                    data.put("next_cursor", page.nextCursor());
                    data.put("data_profile", page.profile().name());
                    data.put("scope_mode", page.scopeMode().name());
                    return artifactListResult(data, page.artifactResourceUris(), "WebSocket message");
                }))
                .build();
    }

    private static McpServerFeatures.AsyncToolSpecification webSocketMessageGetTool(
            HttpEvidenceService service,
            BoundedVirtualThreadExecutor executor) {
        McpSchema.Tool tool = McpSchema.Tool.builder("websocket_message_get", objectSchema(
                        Map.of("artifact_id", artifactIdSchema()),
                        List.of("artifact_id")))
                .description("Returns a WebSocket message, upgrade request, original/edited payload previews and raw resource links.")
                .outputSchema(OBJECT_OUTPUT_SCHEMA)
                .build();
        return McpServerFeatures.AsyncToolSpecification.builder()
                .tool(tool)
                .callHandler((exchange, request) -> executeTool(executor, () -> {
                    ArtifactDocument document = service.getArtifact(requiredString(
                            arguments(request), "artifact_id"));
                    if (!"WEBSOCKET_MESSAGE".equals(document.data().get("type"))) {
                        throw new IllegalArgumentException("artifact_id is not a WebSocket message");
                    }
                    return artifactDocumentResult(document, "WebSocket message");
                }))
                .build();
    }

    private static McpServerFeatures.AsyncToolSpecification scannerIssueListTool(
            HttpEvidenceService service,
            BoundedVirtualThreadExecutor executor) {
        Map<String, Object> properties = new LinkedHashMap<>();
        properties.put("cursor", Map.of("type", "string"));
        properties.put("page_size", Map.of(
                "type", "integer", "minimum", 1,
                "maximum", HttpEvidenceService.MAXIMUM_SCANNER_PAGE_SIZE,
                "default", HttpEvidenceService.DEFAULT_SCANNER_PAGE_SIZE));
        properties.put("host", Map.of("type", "string"));
        properties.put("severity", Map.of(
                "type", "string",
                "enum", List.of("HIGH", "MEDIUM", "LOW", "INFORMATION", "FALSE_POSITIVE")));
        properties.put("confidence", Map.of(
                "type", "string",
                "enum", List.of("CERTAIN", "FIRM", "TENTATIVE")));
        properties.put("in_scope", Map.of("type", "boolean"));
        properties.put("search", Map.of("type", "string"));
        McpSchema.Tool tool = McpSchema.Tool.builder("scanner_issue_list", objectSchema(
                        properties,
                        List.of()))
                .description("Lists Burp Scanner issue summaries with severity, confidence and linked evidence counts.")
                .outputSchema(OBJECT_OUTPUT_SCHEMA)
                .build();
        return McpServerFeatures.AsyncToolSpecification.builder()
                .tool(tool)
                .callHandler((exchange, request) -> executeTool(executor, () -> {
                    Map<String, Object> arguments = arguments(request);
                    ScannerIssuePage page = service.listScannerIssues(new ScannerIssueRequest(
                            stringArgument(arguments, "cursor"),
                            integerArgument(arguments, "page_size"),
                            stringArgument(arguments, "host"),
                            stringArgument(arguments, "severity"),
                            stringArgument(arguments, "confidence"),
                            booleanArgument(arguments, "in_scope"),
                            stringArgument(arguments, "search")));
                    Map<String, Object> data = new LinkedHashMap<>();
                    data.put("items", page.items());
                    data.put("returned", page.items().size());
                    data.put("page_size", page.pageSize());
                    data.put("next_cursor", page.nextCursor());
                    data.put("data_profile", page.profile().name());
                    data.put("scope_mode", page.scopeMode().name());
                    return artifactListResult(data, page.artifactResourceUris(), "Scanner issue");
                }))
                .build();
    }

    private static McpServerFeatures.AsyncToolSpecification scannerIssueGetTool(
            HttpEvidenceService service,
            BoundedVirtualThreadExecutor executor) {
        McpSchema.Tool tool = McpSchema.Tool.builder("scanner_issue_get", objectSchema(
                        Map.of("artifact_id", artifactIdSchema()),
                        List.of("artifact_id")))
                .description("Returns Scanner detail, remediation, definition, markers, HTTP evidence and Collaborator interaction links.")
                .outputSchema(OBJECT_OUTPUT_SCHEMA)
                .build();
        return McpServerFeatures.AsyncToolSpecification.builder()
                .tool(tool)
                .callHandler((exchange, request) -> executeTool(executor, () -> {
                    ArtifactDocument document = service.getArtifact(requiredString(
                            arguments(request), "artifact_id"));
                    if (!"SCANNER_ISSUE".equals(document.data().get("type"))) {
                        throw new IllegalArgumentException("artifact_id is not a Scanner issue");
                    }
                    return artifactDocumentResult(document, "Scanner issue");
                }))
                .build();
    }

    private static McpServerFeatures.AsyncToolSpecification siteMapListTool(
            HttpEvidenceService service,
            BoundedVirtualThreadExecutor executor) {
        Map<String, Object> properties = new LinkedHashMap<>();
        properties.put("cursor", Map.of("type", "string"));
        properties.put("page_size", Map.of(
                "type", "integer", "minimum", 1,
                "maximum", HttpEvidenceService.MAXIMUM_SITE_MAP_PAGE_SIZE,
                "default", HttpEvidenceService.DEFAULT_SITE_MAP_PAGE_SIZE));
        properties.put("host", Map.of("type", "string"));
        properties.put("method", Map.of("type", "string"));
        properties.put("status_code", Map.of("type", "integer", "minimum", 100, "maximum", 999));
        properties.put("mime_type", Map.of("type", "string"));
        properties.put("in_scope", Map.of("type", "boolean"));
        properties.put("search", Map.of("type", "string"));
        McpSchema.Tool tool = McpSchema.Tool.builder("site_map_list", objectSchema(properties, List.of()))
                .description("Searches Burp Site map HTTP entries independently from Proxy history and returns bounded artifact links.")
                .outputSchema(OBJECT_OUTPUT_SCHEMA)
                .build();
        return McpServerFeatures.AsyncToolSpecification.builder()
                .tool(tool)
                .callHandler((exchange, request) -> executeTool(executor, () -> {
                    Map<String, Object> arguments = arguments(request);
                    SiteMapPage page = service.listSiteMap(new SiteMapRequest(
                            stringArgument(arguments, "cursor"),
                            integerArgument(arguments, "page_size"),
                            stringArgument(arguments, "host"),
                            stringArgument(arguments, "method"),
                            integerArgument(arguments, "status_code"),
                            stringArgument(arguments, "mime_type"),
                            booleanArgument(arguments, "in_scope"),
                            stringArgument(arguments, "search")));
                    Map<String, Object> data = new LinkedHashMap<>();
                    data.put("items", page.items());
                    data.put("returned", page.items().size());
                    data.put("page_size", page.pageSize());
                    data.put("next_cursor", page.nextCursor());
                    data.put("data_profile", page.profile().name());
                    data.put("scope_mode", page.scopeMode().name());
                    return artifactListResult(data, page.artifactResourceUris(), "Site map HTTP exchange");
                }))
                .build();
    }

    private static McpServerFeatures.AsyncToolSpecification siteMapGetTool(
            HttpEvidenceService service,
            BoundedVirtualThreadExecutor executor) {
        McpSchema.Tool tool = McpSchema.Tool.builder("site_map_get", objectSchema(
                        Map.of("artifact_id", artifactIdSchema()),
                        List.of("artifact_id")))
                .description("Returns a Site map HTTP exchange artifact with headers, body preview, timing and raw links.")
                .outputSchema(OBJECT_OUTPUT_SCHEMA)
                .build();
        return McpServerFeatures.AsyncToolSpecification.builder()
                .tool(tool)
                .callHandler((exchange, request) -> executeTool(executor, () -> {
                    ArtifactDocument document = service.getHttpExchange(requiredString(
                            arguments(request), "artifact_id"));
                    if (!"SITE_MAP".equals(document.data().get("source"))) {
                        throw new IllegalArgumentException("artifact_id is not a Site map exchange");
                    }
                    return artifactDocumentResult(document, "Site map HTTP exchange");
                }))
                .build();
    }

    private static McpServerFeatures.AsyncToolSpecification operatorSelectionListTool(
            HttpEvidenceService service,
            BoundedVirtualThreadExecutor executor) {
        McpSchema.Tool tool = McpSchema.Tool.builder(
                        "operator_selection_list",
                        objectSchema(Map.of(), List.of()))
                .description("Lists HTTP selections explicitly exposed through the Burp context menu. Repeater has no direct read API.")
                .outputSchema(OBJECT_OUTPUT_SCHEMA)
                .build();
        return McpServerFeatures.AsyncToolSpecification.builder()
                .tool(tool)
                .callHandler((exchange, request) -> executeTool(
                        executor,
                        () -> successResult(service.listOperatorSelections())))
                .build();
    }

    private static McpServerFeatures.AsyncToolSpecification operatorSelectionGetTool(
            HttpEvidenceService service,
            BoundedVirtualThreadExecutor executor) {
        McpSchema.Tool tool = McpSchema.Tool.builder("operator_selection_get", objectSchema(
                        Map.of("selection_id", Map.of(
                                "type", "string",
                                "pattern", "^[A-Za-z0-9_-]{22,128}$")),
                        List.of()))
                .description("Returns the latest or specified operator-exposed Burp HTTP selection as evidence artifact links.")
                .outputSchema(OBJECT_OUTPUT_SCHEMA)
                .build();
        return McpServerFeatures.AsyncToolSpecification.builder()
                .tool(tool)
                .callHandler((exchange, request) -> executeTool(executor, () -> {
                    OperatorSelectionResult selection = service.getOperatorSelection(stringArgument(
                            arguments(request), "selection_id"));
                    return artifactListResult(
                            selection.data(),
                            selection.artifactResourceUris(),
                            "Operator-selected HTTP exchange");
                }))
                .build();
    }

    private static McpServerFeatures.AsyncResourceTemplateSpecification artifactDocumentResource(
            HttpEvidenceService service,
            BoundedVirtualThreadExecutor executor) {
        McpSchema.ResourceTemplate template = McpSchema.ResourceTemplate
                .builder(ARTIFACT_RESOURCE_TEMPLATE, "Burp evidence artifact")
                .description("Reads a structured Burp evidence artifact.")
                .mimeType("application/json")
                .build();

        return new McpServerFeatures.AsyncResourceTemplateSpecification(template, (exchange, request) ->
                Mono.fromFuture(executor.submit(() -> {
                    Matcher matcher = ARTIFACT_URI.matcher(request.uri());
                    if (!matcher.matches()) {
                        throw new IllegalArgumentException("Invalid artifact URI: " + request.uri());
                    }
                    ArtifactDocument document = service.getArtifact(matcher.group(1));
                    McpSchema.TextResourceContents contents = McpSchema.TextResourceContents
                            .builder(request.uri(), toJson(document.data()))
                            .mimeType("application/json")
                            .build();
                    return McpSchema.ReadResourceResult.builder(List.of(contents)).build();
                })));
    }

    private static McpServerFeatures.AsyncResourceTemplateSpecification artifactBodyResource(
            HttpEvidenceService service,
            BoundedVirtualThreadExecutor executor) {
        McpSchema.ResourceTemplate template = McpSchema.ResourceTemplate
                .builder(ARTIFACT_BODY_RESOURCE_TEMPLATE, "HTTP body chunk")
                .description("Reads a bounded exact HTTP request or response body chunk. Requires Full fidelity mode.")
                .mimeType("application/octet-stream")
                .build();

        return new McpServerFeatures.AsyncResourceTemplateSpecification(template, (exchange, request) ->
                Mono.fromFuture(executor.submit(() -> {
                    Matcher matcher = BODY_URI.matcher(request.uri());
                    if (!matcher.matches()) {
                        throw new IllegalArgumentException("Invalid body artifact URI: " + request.uri());
                    }
                    ArtifactChunk chunk = service.readBody(
                            matcher.group(1),
                            matcher.group(2),
                            parseUriInteger(matcher.group(3), "offset"),
                            parseUriInteger(matcher.group(4), "length"));
                    McpSchema.BlobResourceContents contents = McpSchema.BlobResourceContents
                            .builder(request.uri(), Base64.getEncoder().encodeToString(chunk.bytes()))
                            .mimeType("application/octet-stream")
                            .meta(chunk.metadata())
                            .build();
                    return McpSchema.ReadResourceResult.builder(List.of(contents)).build();
                })));
    }

    private static McpServerFeatures.AsyncResourceTemplateSpecification artifactRawResource(
            HttpEvidenceService service,
            BoundedVirtualThreadExecutor executor) {
        McpSchema.ResourceTemplate template = McpSchema.ResourceTemplate
                .builder(ARTIFACT_RAW_RESOURCE_TEMPLATE, "Raw evidence chunk")
                .description("Reads a bounded exact raw HTTP request/response, DNS query or SMTP conversation chunk. Requires Full fidelity mode.")
                .mimeType("application/octet-stream")
                .build();

        return new McpServerFeatures.AsyncResourceTemplateSpecification(template, (exchange, request) ->
                Mono.fromFuture(executor.submit(() -> {
                    Matcher matcher = RAW_URI.matcher(request.uri());
                    if (!matcher.matches()) {
                        throw new IllegalArgumentException("Invalid raw artifact URI: " + request.uri());
                    }
                    ArtifactChunk chunk = service.readRaw(
                            matcher.group(1),
                            matcher.group(2),
                            parseUriInteger(matcher.group(3), "offset"),
                            parseUriInteger(matcher.group(4), "length"));
                    McpSchema.BlobResourceContents contents = McpSchema.BlobResourceContents
                            .builder(request.uri(), Base64.getEncoder().encodeToString(chunk.bytes()))
                            .mimeType("application/octet-stream")
                            .meta(chunk.metadata())
                            .build();
                    return McpSchema.ReadResourceResult.builder(List.of(contents)).build();
                })));
    }

    private static Mono<McpSchema.CallToolResult> executeTool(
            BoundedVirtualThreadExecutor executor,
            Callable<McpSchema.CallToolResult> action) {
        return Mono.fromFuture(executor.submit(() -> {
            try {
                return action.call();
            }
            catch (EvidenceAccessException exception) {
                return errorResult(exception.code(), exception.getMessage());
            }
            catch (IllegalArgumentException | NullPointerException exception) {
                return errorResult("INVALID_ARGUMENT", exception.getMessage());
            }
            catch (Exception exception) {
                throw new IllegalStateException("Evidence tool failed", exception);
            }
        }));
    }

    private static McpSchema.CallToolResult successResult(Map<String, Object> value) {
        return McpSchema.CallToolResult.builder()
                .addTextContent(toJson(value))
                .structuredContent(value)
                .isError(false)
                .build();
    }

    private static McpSchema.CallToolResult artifactListResult(
            Map<String, Object> data,
            List<String> resourceUris,
            String resourceName) {
        McpSchema.CallToolResult.Builder result = McpSchema.CallToolResult.builder()
                .addTextContent(toJson(data))
                .structuredContent(data)
                .isError(false);
        resourceUris.forEach(uri -> result.addContent(resourceLink(
                resourceName,
                uri,
                "Detailed Burp evidence artifact")));
        return result.build();
    }

    private static McpSchema.CallToolResult artifactDocumentResult(
            ArtifactDocument document,
            String resourceName) {
        McpSchema.CallToolResult.Builder result = McpSchema.CallToolResult.builder()
                .addTextContent(toJson(document.data()))
                .structuredContent(document.data())
                .isError(false);
        String resourceUri = (String) document.data().get("resource_uri");
        result.addContent(resourceLink(resourceName, resourceUri, "Structured Burp evidence"));
        document.linkedResourceUris().forEach(uri -> result.addContent(resourceLink(
                "Linked evidence",
                uri,
                "Raw data or related evidence artifact")));
        return result.build();
    }

    private static McpSchema.CallToolResult oastPollToolResult(OastPollResult result) {
        McpSchema.CallToolResult.Builder toolResult = McpSchema.CallToolResult.builder()
                .addTextContent(toJson(result.data()))
                .structuredContent(result.data())
                .isError(false);
        result.artifactResourceUris().forEach(uri -> toolResult.addContent(resourceLink(
                "Collaborator interaction",
                uri,
                "Detailed DNS, HTTP or SMTP Collaborator evidence")));
        return toolResult.build();
    }

    private static McpSchema.CallToolResult errorResult(String code, String message) {
        Map<String, Object> error = new LinkedHashMap<>();
        error.put("error", code);
        error.put("message", message == null ? code : message);
        return McpSchema.CallToolResult.builder()
                .addTextContent(toJson(error))
                .structuredContent(error)
                .isError(true)
                .build();
    }

    private static McpSchema.ResourceLink resourceLink(String name, String uri, String description) {
        return McpSchema.ResourceLink.builder()
                .name(name)
                .uri(uri)
                .description(description)
                .mimeType(uri.contains("/raw/") || uri.contains("/body/")
                        ? "application/octet-stream"
                        : "application/json")
                .build();
    }

    private static Map<String, Object> objectSchema(
            Map<String, Object> properties,
            List<String> required) {
        Map<String, Object> schema = new LinkedHashMap<>();
        schema.put("type", "object");
        schema.put("properties", properties);
        if (!required.isEmpty()) {
            schema.put("required", required);
        }
        schema.put("additionalProperties", false);
        return schema;
    }

    private static Map<String, Object> artifactIdSchema() {
        return Map.of(
                "type", "string",
                "pattern", "^[A-Za-z0-9_-]{22,128}$",
                "description", "Opaque artifact ID returned by a Burp MCP tool.");
    }

    private static Map<String, Object> clientHandleSchema() {
        return Map.of(
                "type", "string",
                "pattern", "^[A-Za-z0-9_-]{22,128}$",
                "description", "Opaque client handle returned by collaborator_create.");
    }

    private static Map<String, Object> collaboratorPollSchema(boolean includeTimeout) {
        Map<String, Object> properties = new LinkedHashMap<>();
        properties.put("client_handle", clientHandleSchema());
        properties.put("cursor", Map.of("type", "string"));
        properties.put("page_size", Map.of(
                "type", "integer",
                "minimum", 1,
                "maximum", HttpEvidenceService.MAXIMUM_OAST_PAGE_SIZE,
                "default", HttpEvidenceService.DEFAULT_OAST_PAGE_SIZE));
        if (includeTimeout) {
            properties.put("timeout_ms", Map.of(
                    "type", "integer",
                    "minimum", 0,
                    "maximum", HttpEvidenceService.MAXIMUM_OAST_WAIT_MS,
                    "default", HttpEvidenceService.MAXIMUM_OAST_WAIT_MS));
        }
        return objectSchema(properties, List.of("client_handle"));
    }

    private static Map<String, Object> httpRequestSchema() {
        Map<String, Object> properties = new LinkedHashMap<>();
        properties.put("host", Map.of("type", "string", "minLength", 1, "maxLength", 253));
        properties.put("port", Map.of("type", "integer", "minimum", 1, "maximum", 65535));
        properties.put("secure", Map.of("type", "boolean", "default", true));
        properties.put("raw_request", Map.of(
                "type", "string",
                "description", "Raw HTTP message encoded as UTF-8. Use raw_request_base64 for exact non-text bytes."));
        properties.put("raw_request_base64", Map.of(
                "type", "string",
                "description", "Exact raw HTTP message bytes encoded as base64."));
        properties.put("timeout_ms", Map.of(
                "type", "integer",
                "minimum", 1,
                "maximum", HttpEvidenceService.MAXIMUM_SEND_TIMEOUT_MS,
                "default", HttpEvidenceService.DEFAULT_SEND_TIMEOUT_MS));
        properties.put("protocol_mode", Map.of(
                "type", "string",
                "enum", List.of("AUTO", "HTTP_1", "HTTP_2", "HTTP_2_IGNORE_ALPN"),
                "default", "AUTO"));
        properties.put("verify_tls", Map.of("type", "boolean", "default", true));

        Map<String, Object> schema = new LinkedHashMap<>(objectSchema(properties, List.of("host")));
        schema.put("oneOf", List.of(
                Map.of("required", List.of("raw_request")),
                Map.of("required", List.of("raw_request_base64"))));
        return schema;
    }

    private static Map<String, Object> timingInputSchema() {
        Map<String, Object> artifactInput = objectSchema(
                Map.of("artifact_id", artifactIdSchema()),
                List.of("artifact_id"));
        return Map.of(
                "oneOf", List.of(httpRequestSchema(), artifactInput),
                "description", "Either a raw active HTTP request or an existing HTTP artifact.");
    }

    private static HttpSendRequest parseHttpSendRequest(Map<String, Object> arguments) {
        String host = requiredString(arguments, "host");
        Boolean secureArgument = booleanArgument(arguments, "secure");
        boolean secure = secureArgument == null || secureArgument;
        Integer portArgument = integerArgument(arguments, "port");
        int port = portArgument == null ? (secure ? 443 : 80) : portArgument;
        String rawText = stringArgument(arguments, "raw_request");
        String rawBase64 = stringArgument(arguments, "raw_request_base64");
        if ((rawText == null) == (rawBase64 == null)) {
            throw new IllegalArgumentException("exactly one of raw_request or raw_request_base64 is required");
        }
        byte[] requestBytes = rawText != null
                ? rawText.getBytes(StandardCharsets.UTF_8)
                : Base64.getDecoder().decode(rawBase64);
        Integer timeoutArgument = integerArgument(arguments, "timeout_ms");
        int timeout = timeoutArgument == null ? HttpEvidenceService.DEFAULT_SEND_TIMEOUT_MS : timeoutArgument;
        String protocolMode = stringArgument(arguments, "protocol_mode");
        Boolean verifyTlsArgument = booleanArgument(arguments, "verify_tls");
        return new HttpSendRequest(
                host,
                port,
                secure,
                requestBytes,
                timeout,
                protocolMode == null ? "AUTO" : protocolMode,
                verifyTlsArgument == null || verifyTlsArgument);
    }

    private static HttpTimingInput parseTimingInput(Map<String, Object> arguments) {
        String artifactId = stringArgument(arguments, "artifact_id");
        if (artifactId != null) {
            if (arguments.size() != 1) {
                throw new IllegalArgumentException(
                        "artifact timing input cannot include raw request fields");
            }
            return HttpTimingInput.artifact(artifactId);
        }
        return HttpTimingInput.request(parseHttpSendRequest(arguments));
    }

    private static Map<String, Object> arguments(McpSchema.CallToolRequest request) {
        return request.arguments() == null ? Map.of() : request.arguments();
    }

    private static String requiredString(Map<String, Object> arguments, String name) {
        String value = stringArgument(arguments, name);
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException(name + " is required");
        }
        return value;
    }

    private static String stringArgument(Map<String, Object> arguments, String name) {
        Object value = arguments.get(name);
        if (value == null) {
            return null;
        }
        if (value instanceof String string) {
            return string;
        }
        throw new IllegalArgumentException(name + " must be a string");
    }

    private static Integer integerArgument(Map<String, Object> arguments, String name) {
        Object value = arguments.get(name);
        if (value == null) {
            return null;
        }
        if (value instanceof Number number) {
            long longValue = number.longValue();
            if (longValue < Integer.MIN_VALUE || longValue > Integer.MAX_VALUE
                    || number.doubleValue() != longValue) {
                throw new IllegalArgumentException(name + " must be a 32-bit integer");
            }
            return (int) longValue;
        }
        throw new IllegalArgumentException(name + " must be an integer");
    }

    private static Boolean booleanArgument(Map<String, Object> arguments, String name) {
        Object value = arguments.get(name);
        if (value == null) {
            return null;
        }
        if (value instanceof Boolean booleanValue) {
            return booleanValue;
        }
        throw new IllegalArgumentException(name + " must be a boolean");
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> requiredObject(Map<String, Object> arguments, String name) {
        Object value = arguments.get(name);
        if (!(value instanceof Map<?, ?> map)) {
            throw new IllegalArgumentException(name + " must be an object");
        }
        for (Object key : map.keySet()) {
            if (!(key instanceof String)) {
                throw new IllegalArgumentException(name + " contains a non-string key");
            }
        }
        return (Map<String, Object>) map;
    }

    private static int parseUriInteger(String value, String field) {
        try {
            return Integer.parseInt(value);
        }
        catch (NumberFormatException exception) {
            throw new IllegalArgumentException(field + " is outside the supported range", exception);
        }
    }

    private static String toJson(Object value) {
        try {
            return JSON.writeValueAsString(value);
        }
        catch (Exception exception) {
            throw new IllegalStateException("Failed to serialize MCP result", exception);
        }
    }
}
