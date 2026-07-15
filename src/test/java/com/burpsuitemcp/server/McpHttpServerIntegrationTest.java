package com.burpsuitemcp.server;

import com.burpsuitemcp.application.DataAccessPolicy;
import com.burpsuitemcp.application.DataExposureProfile;
import com.burpsuitemcp.application.HttpEvidenceService;
import com.burpsuitemcp.application.ScopeMode;
import com.burpsuitemcp.application.OperatorSelectionStore;
import com.burpsuitemcp.application.ScannerAuditService;
import com.burpsuitemcp.application.ActiveWebSocketService;
import com.burpsuitemcp.evidence.EvidenceStore;
import com.burpsuitemcp.audit.McpAuditStore;
import com.burpsuitemcp.mcp.CoreMcpFeatures;
import com.burpsuitemcp.mcp.EvidenceMcpFeatures;
import com.burpsuitemcp.support.RuntimeLog;
import com.burpsuitemcp.support.FakeProxyHistoryGateway;
import com.burpsuitemcp.support.HttpEvidenceFixtures;
import com.burpsuitemcp.support.ScriptedHttpGateway;
import com.burpsuitemcp.support.FakeCollaboratorGateway;
import com.burpsuitemcp.support.OastEvidenceFixtures;
import com.burpsuitemcp.support.FakeScannerIssueGateway;
import com.burpsuitemcp.support.FakeScannerAuditGateway;
import com.burpsuitemcp.support.FakeWebSocketHistoryGateway;
import com.burpsuitemcp.support.ScannerEvidenceFixtures;
import com.burpsuitemcp.support.WebSocketEvidenceFixtures;
import com.burpsuitemcp.support.FakeSiteMapGateway;
import com.burpsuitemcp.support.FakeActiveWebSocketGateway;
import com.burpsuitemcp.support.SiteMapEvidenceFixtures;
import io.modelcontextprotocol.client.McpClient;
import io.modelcontextprotocol.client.McpSyncClient;
import io.modelcontextprotocol.client.transport.HttpClientStreamableHttpTransport;
import io.modelcontextprotocol.spec.McpSchema;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.ByteArrayInputStream;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Base64;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class McpHttpServerIntegrationTest {

    private static final String TOKEN = "integration-test-token";

    private McpHttpServer server;

    @AfterEach
    void tearDown() {
        if (server != null) {
            server.close();
        }
    }

    @Test
    void authenticatesAndServesToolAndResourceOverStreamableHttp() throws Exception {
        int port = availablePort();
        ClassLoader originalContextClassLoader = Thread.currentThread().getContextClassLoader();
        try {
            Thread.currentThread().setContextClassLoader(new ClassLoader(null) {
            });
            server = new McpHttpServer(
                    McpServerConfiguration.localhost(port, TOKEN, "test-version"),
                    RuntimeLog.noop());
            server.start();
        }
        finally {
            Thread.currentThread().setContextClassLoader(originalContextClassLoader);
        }

        HttpClient httpClient = HttpClient.newHttpClient();
        HttpRequest unauthenticated = HttpRequest.newBuilder(URI.create(server.endpoint())).GET().build();
        HttpResponse<String> unauthenticatedResponse = httpClient.send(
                unauthenticated,
                HttpResponse.BodyHandlers.ofString());
        assertEquals(401, unauthenticatedResponse.statusCode());

        HttpClientStreamableHttpTransport transport = HttpClientStreamableHttpTransport
                .builder("http://127.0.0.1:" + port)
                .endpoint("/mcp")
                .httpRequestCustomizer((builder, method, uri, body, context) ->
                        builder.header("Authorization", "Bearer " + TOKEN))
                .build();

        try (McpSyncClient client = McpClient.sync(transport)
                .requestTimeout(Duration.ofSeconds(10))
                .build()) {
            McpSchema.InitializeResult initializeResult = client.initialize();
            assertNotNull(initializeResult);

            McpSchema.ListToolsResult tools = client.listTools();
            assertTrue(tools.tools().stream().anyMatch(tool -> tool.name().equals("server_status")));

            McpSchema.CallToolResult status = client.callTool(McpSchema.CallToolRequest
                    .builder("server_status")
                    .arguments(Map.of())
                    .build());
            assertFalse(Boolean.TRUE.equals(status.isError()));
            assertTrue(status.structuredContent() instanceof Map<?, ?>);
            assertEquals("RUNNING", ((Map<?, ?>) status.structuredContent()).get("state"));

            McpSchema.ListResourceTemplatesResult templates = client.listResourceTemplates();
            assertTrue(templates.resourceTemplates().stream()
                    .anyMatch(template -> template.uriTemplate().equals(CoreMcpFeatures.SERVER_RESOURCE_TEMPLATE)));

            McpSchema.ReadResourceResult resource = client.readResource(
                    McpSchema.ReadResourceRequest.builder(CoreMcpFeatures.SERVER_INFO_URI).build());
            assertEquals(1, resource.contents().size());
            assertTrue(resource.contents().get(0) instanceof McpSchema.TextResourceContents);
            McpSchema.TextResourceContents contents = (McpSchema.TextResourceContents) resource.contents().get(0);
            assertTrue(contents.text().contains("\"state\":\"RUNNING\""));
        }
    }

    @Test
    void servesProxyHistoryAndExactRawEvidenceOverMcp() throws Exception {
        int port = availablePort();
        DataAccessPolicy policy = new DataAccessPolicy(
                DataExposureProfile.FULL_FIDELITY,
                ScopeMode.SUITE_SCOPE_ONLY,
                true,
                true,
                true,
                true);
        ScriptedHttpGateway activeGateway = new ScriptedHttpGateway(true, Map.of(
                "baseline", List.of(ScriptedHttpGateway.Outcome.success(100, 150)),
                "probe", List.of(ScriptedHttpGateway.Outcome.success(2_100, 2_150))));
        FakeCollaboratorGateway collaboratorGateway = new FakeCollaboratorGateway(
                List.of(OastEvidenceFixtures.dns()));
        FakeWebSocketHistoryGateway webSocketGateway = new FakeWebSocketHistoryGateway(
                List.of(WebSocketEvidenceFixtures.summary(7, true)),
                List.of(WebSocketEvidenceFixtures.message(7, true)));
        FakeScannerIssueGateway scannerGateway = new FakeScannerIssueGateway(
                List.of(ScannerEvidenceFixtures.issue('a', true)));
        var siteMapSummary = SiteMapEvidenceFixtures.summary('c', 63, true);
        FakeSiteMapGateway siteMapGateway = new FakeSiteMapGateway(
                List.of(siteMapSummary),
                Map.of(siteMapSummary.fingerprint(), SiteMapEvidenceFixtures.exchange(63, true)));
        OperatorSelectionStore selectionStore = new OperatorSelectionStore(
                Duration.ofMinutes(30), 20, 100);
        EvidenceStore evidenceStore = new EvidenceStore(Duration.ofMinutes(30), 500);
        FakeActiveWebSocketGateway activeWebSocketGateway = new FakeActiveWebSocketGateway(true);
        ActiveWebSocketService activeWebSocketService = new ActiveWebSocketService(
                activeWebSocketGateway,
                evidenceStore,
                policy,
                "integration-principal",
                "127.0.0.1",
                port,
                Duration.ofMinutes(30),
                20,
                100);
        OperatorSelectionStore.Selection operatorSelection = selectionStore.capture(
                "REPEATER:MESSAGE_EDITOR_REQUEST",
                List.of(HttpEvidenceFixtures.exchange(64, true)));
        HttpEvidenceService evidenceService = new HttpEvidenceService(
                new FakeProxyHistoryGateway(
                        List.of(HttpEvidenceFixtures.summary(42, true)),
                        List.of(HttpEvidenceFixtures.exchange(42, true))),
                evidenceStore,
                policy,
                "integration-principal",
                activeGateway,
                "127.0.0.1",
                port,
                collaboratorGateway,
                webSocketGateway,
                scannerGateway,
                siteMapGateway,
                selectionStore,
                activeWebSocketService);
        ScannerAuditService scannerAuditService = new ScannerAuditService(
                evidenceService,
                new FakeScannerAuditGateway(true),
                policy,
                "127.0.0.1",
                port,
                Duration.ofHours(2),
                100);
        server = new McpHttpServer(
                McpServerConfiguration.localhost(port, TOKEN, "test-version"),
                RuntimeLog.noop(),
                evidenceService,
                scannerAuditService,
                activeWebSocketService);
        server.start();

        HttpClientStreamableHttpTransport transport = HttpClientStreamableHttpTransport
                .builder("http://127.0.0.1:" + port)
                .endpoint("/mcp")
                .httpRequestCustomizer((builder, method, uri, body, context) ->
                        builder.header("Authorization", "Bearer " + TOKEN))
                .build();

        try (McpSyncClient client = McpClient.sync(transport)
                .requestTimeout(Duration.ofSeconds(10))
                .build()) {
            client.initialize();
            McpSchema.ListToolsResult tools = client.listTools();
            assertTrue(tools.tools().stream().anyMatch(tool -> tool.name().equals("proxy_history_list")));
            assertTrue(tools.tools().stream().anyMatch(tool -> tool.name().equals("http_exchange_get")));
            assertTrue(tools.tools().stream().anyMatch(tool -> tool.name().equals("http_exchange_search")));
            assertTrue(tools.tools().stream().anyMatch(tool -> tool.name().equals("artifact_read")));
            assertTrue(tools.tools().stream().anyMatch(tool -> tool.name().equals("http_send")));
            assertTrue(tools.tools().stream().anyMatch(tool -> tool.name().equals("http_timing_compare")));
            assertTrue(tools.tools().stream().anyMatch(tool -> tool.name().equals("collaborator_create")));
            assertTrue(tools.tools().stream().anyMatch(tool -> tool.name().equals("collaborator_poll")));
            assertTrue(tools.tools().stream().anyMatch(tool -> tool.name().equals("websocket_history_list")));
            assertTrue(tools.tools().stream().anyMatch(tool -> tool.name().equals("scanner_issue_list")));
            assertTrue(tools.tools().stream().anyMatch(tool -> tool.name().equals("scanner_audit_start")));
            assertTrue(tools.tools().stream().anyMatch(tool -> tool.name().equals("scanner_audit_list")));
            assertTrue(tools.tools().stream().anyMatch(tool -> tool.name().equals("scanner_audit_status")));
            assertTrue(tools.tools().stream().anyMatch(tool -> tool.name().equals("scanner_audit_cancel")));
            assertTrue(tools.tools().stream().anyMatch(tool -> tool.name().equals("site_map_list")));
            assertTrue(tools.tools().stream().anyMatch(tool -> tool.name().equals("operator_selection_get")));
            assertTrue(tools.tools().stream().anyMatch(tool -> tool.name().equals("websocket_connect")));
            assertTrue(tools.tools().stream().anyMatch(tool -> tool.name().equals("websocket_send")));
            assertTrue(tools.tools().stream().anyMatch(tool -> tool.name().equals("websocket_receive")));
            assertTrue(tools.tools().stream().anyMatch(tool -> tool.name().equals("websocket_session_status")));
            assertTrue(tools.tools().stream().anyMatch(tool -> tool.name().equals("websocket_close")));

            McpSchema.CallToolResult history = client.callTool(McpSchema.CallToolRequest
                    .builder("proxy_history_list")
                    .arguments(Map.of("page_size", 1))
                    .build());
            assertFalse(Boolean.TRUE.equals(history.isError()));
            Map<?, ?> historyData = (Map<?, ?>) history.structuredContent();
            List<?> items = (List<?>) historyData.get("items");
            Map<?, ?> first = (Map<?, ?>) items.get(0);
            String artifactId = (String) first.get("artifact_id");

            McpSchema.CallToolResult exchange = client.callTool(McpSchema.CallToolRequest
                    .builder("http_exchange_get")
                    .arguments(Map.of("artifact_id", artifactId))
                    .build());
            assertFalse(Boolean.TRUE.equals(exchange.isError()));
            Map<?, ?> exchangeData = (Map<?, ?>) exchange.structuredContent();
            Map<?, ?> timing = (Map<?, ?>) exchangeData.get("timing");
            assertEquals(2.15, timing.get("time_to_first_byte_seconds"));

            McpSchema.CallToolResult auditStarted = client.callTool(McpSchema.CallToolRequest
                    .builder("scanner_audit_start")
                    .arguments(Map.of("artifact_id", artifactId))
                    .build());
            assertFalse(Boolean.TRUE.equals(auditStarted.isError()));
            Map<?, ?> auditStartedData = (Map<?, ?>) auditStarted.structuredContent();
            String auditTaskId = (String) auditStartedData.get("task_id");
            McpSchema.ReadResourceResult taskResource = client.readResource(
                    McpSchema.ReadResourceRequest.builder((String) auditStartedData.get("resource_uri")).build());
            assertTrue(((McpSchema.TextResourceContents) taskResource.contents().get(0)).text()
                    .contains("\"type\":\"SCANNER_TASK\""));
            Map<?, ?> activeIssue = (Map<?, ?>) ((List<?>) auditStartedData.get("issues")).get(0);
            McpSchema.ReadResourceResult activeIssueResource = client.readResource(
                    McpSchema.ReadResourceRequest.builder((String) activeIssue.get("resource_uri")).build());
            assertTrue(((McpSchema.TextResourceContents) activeIssueResource.contents().get(0)).text()
                    .contains("\"type\":\"SCANNER_TASK_ISSUE\""));
            McpSchema.CallToolResult auditList = client.callTool(McpSchema.CallToolRequest
                    .builder("scanner_audit_list")
                    .arguments(Map.of())
                    .build());
            assertEquals(1, ((Map<?, ?>) auditList.structuredContent()).get("returned"));
            McpSchema.CallToolResult auditStatus = client.callTool(McpSchema.CallToolRequest
                    .builder("scanner_audit_status")
                    .arguments(Map.of("task_id", auditTaskId, "issue_limit", 1))
                    .build());
            assertEquals(1, ((Map<?, ?>) auditStatus.structuredContent()).get("returned_issues"));
            McpSchema.CallToolResult auditCancelled = client.callTool(McpSchema.CallToolRequest
                    .builder("scanner_audit_cancel")
                    .arguments(Map.of("task_id", auditTaskId))
                    .build());
            assertTrue((Boolean) ((Map<?, ?>) auditCancelled.structuredContent()).get("cancelled"));

            McpSchema.ListResourceTemplatesResult templates = client.listResourceTemplates();
            assertTrue(templates.resourceTemplates().stream().anyMatch(template ->
                    template.uriTemplate().equals(EvidenceMcpFeatures.ARTIFACT_RESOURCE_TEMPLATE)));
            assertTrue(templates.resourceTemplates().stream().anyMatch(template ->
                    template.uriTemplate().equals(EvidenceMcpFeatures.ARTIFACT_RAW_RESOURCE_TEMPLATE)));
            assertTrue(templates.resourceTemplates().stream().anyMatch(template ->
                    template.uriTemplate().equals(EvidenceMcpFeatures.ARTIFACT_BODY_RESOURCE_TEMPLATE)));

            String rawUri = HttpEvidenceService.rawUri(
                    artifactId,
                    "request",
                    0,
                    HttpEvidenceService.DEFAULT_RAW_CHUNK_BYTES);
            McpSchema.ReadResourceResult rawResource = client.readResource(
                    McpSchema.ReadResourceRequest.builder(rawUri).build());
            assertEquals(1, rawResource.contents().size());
            assertTrue(rawResource.contents().get(0) instanceof McpSchema.BlobResourceContents);
            McpSchema.BlobResourceContents blob =
                    (McpSchema.BlobResourceContents) rawResource.contents().get(0);
            assertEquals("application/octet-stream", blob.mimeType());
            assertTrue(Boolean.TRUE.equals(blob.meta().get("eof")));
            assertTrue(java.util.Arrays.equals(
                    HttpEvidenceFixtures.exchange(42, true).request().raw(),
                    Base64.getDecoder().decode(blob.blob())));

            McpSchema.ReadResourceResult bodyResource = client.readResource(
                    McpSchema.ReadResourceRequest.builder(HttpEvidenceService.bodyUri(
                            artifactId,
                            "request",
                            0,
                            HttpEvidenceService.DEFAULT_RAW_CHUNK_BYTES)).build());
            assertTrue(java.util.Arrays.equals(
                    HttpEvidenceFixtures.exchange(42, true).request().body(),
                    Base64.getDecoder().decode(((McpSchema.BlobResourceContents)
                            bodyResource.contents().get(0)).blob())));

            McpSchema.CallToolResult search = client.callTool(McpSchema.CallToolRequest
                    .builder("http_exchange_search")
                    .arguments(Map.of(
                            "artifact_id", artifactId,
                            "query", "hunter2",
                            "side", "request"))
                    .build());
            assertEquals(1, ((Map<?, ?>) search.structuredContent()).get("returned"));

            Map<String, Object> baselineRequest = Map.of(
                    "host", "example.test",
                    "port", 443,
                    "secure", true,
                    "raw_request", "GET /baseline HTTP/1.1\r\nHost: example.test\r\n\r\n");
            Map<String, Object> probeRequest = Map.of(
                    "host", "example.test",
                    "port", 443,
                    "secure", true,
                    "raw_request", "GET /probe HTTP/1.1\r\nHost: example.test\r\n\r\n");
            McpSchema.CallToolResult sent = client.callTool(McpSchema.CallToolRequest
                    .builder("http_send")
                    .arguments(baselineRequest)
                    .build());
            assertFalse(Boolean.TRUE.equals(sent.isError()));
            assertEquals("ACTIVE_SEND", ((Map<?, ?>) sent.structuredContent()).get("source"));
            String sentArtifactId = (String) ((Map<?, ?>) sent.structuredContent()).get("artifact_id");

            McpSchema.CallToolResult comparison = client.callTool(McpSchema.CallToolRequest
                    .builder("http_timing_compare")
                    .arguments(Map.of(
                            "baseline", Map.of("artifact_id", sentArtifactId),
                            "probe", probeRequest,
                            "warmup_count", 0,
                            "sample_count", 1,
                            "metric", "TTFB"))
                    .build());
            assertFalse(Boolean.TRUE.equals(comparison.isError()));
            assertEquals(2.0, ((Map<?, ?>) comparison.structuredContent()).get("observed_delay_seconds"));
            assertEquals("TIMING_EXPERIMENT", ((Map<?, ?>) comparison.structuredContent()).get("type"));

            McpSchema.CallToolResult collaboratorClient = client.callTool(McpSchema.CallToolRequest
                    .builder("collaborator_create")
                    .arguments(Map.of())
                    .build());
            assertFalse(Boolean.TRUE.equals(collaboratorClient.isError()));
            String clientHandle = (String) ((Map<?, ?>) collaboratorClient.structuredContent())
                    .get("client_handle");
            assertEquals(FakeCollaboratorGateway.CLIENT_HANDLE, clientHandle);

            McpSchema.CallToolResult collaboratorPayload = client.callTool(McpSchema.CallToolRequest
                    .builder("collaborator_generate_payload")
                    .arguments(Map.of("client_handle", clientHandle, "custom_data", "integration-oast"))
                    .build());
            assertFalse(Boolean.TRUE.equals(collaboratorPayload.isError()));
            assertNotNull(((Map<?, ?>) collaboratorPayload.structuredContent()).get("correlation_id"));

            McpSchema.CallToolResult interactions = client.callTool(McpSchema.CallToolRequest
                    .builder("collaborator_poll")
                    .arguments(Map.of("client_handle", clientHandle))
                    .build());
            assertFalse(Boolean.TRUE.equals(interactions.isError()));
            Map<?, ?> interactionData = (Map<?, ?>) interactions.structuredContent();
            assertEquals(1, interactionData.get("returned"));
            Map<?, ?> interaction = (Map<?, ?>) ((List<?>) interactionData.get("items")).get(0);
            McpSchema.ReadResourceResult oastResource = client.readResource(McpSchema.ReadResourceRequest
                    .builder((String) interaction.get("resource_uri"))
                    .build());
            assertTrue(((McpSchema.TextResourceContents) oastResource.contents().get(0)).text()
                    .contains("\"interaction_type\":\"DNS\""));

            McpSchema.CallToolResult webSockets = client.callTool(McpSchema.CallToolRequest
                    .builder("websocket_history_list")
                    .arguments(Map.of("page_size", 1))
                    .build());
            assertFalse(Boolean.TRUE.equals(webSockets.isError()));
            Map<?, ?> webSocketItem = (Map<?, ?>) ((List<?>) ((Map<?, ?>) webSockets.structuredContent())
                    .get("items")).get(0);
            McpSchema.CallToolResult webSocketDetail = client.callTool(McpSchema.CallToolRequest
                    .builder("websocket_message_get")
                    .arguments(Map.of("artifact_id", webSocketItem.get("artifact_id")))
                    .build());
            assertEquals("WEBSOCKET_MESSAGE", ((Map<?, ?>) webSocketDetail.structuredContent()).get("type"));

            String upgradeRequest = "GET /socket HTTP/1.1\r\n"
                    + "Host: example.test\r\n"
                    + "Connection: Upgrade\r\n"
                    + "Upgrade: websocket\r\n"
                    + "Sec-WebSocket-Version: 13\r\n"
                    + "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
            McpSchema.CallToolResult connected = client.callTool(McpSchema.CallToolRequest
                    .builder("websocket_connect")
                    .arguments(Map.of(
                            "host", "example.test",
                            "port", 443,
                            "secure", true,
                            "upgrade_request", upgradeRequest))
                    .build());
            assertFalse(Boolean.TRUE.equals(connected.isError()));
            String activeSessionId = (String) ((Map<?, ?>) connected.structuredContent()).get("session_id");
            String handshakeResourceUri = (String) ((Map<?, ?>) connected.structuredContent())
                    .get("handshake_resource_uri");
            McpSchema.ReadResourceResult handshakeResource = client.readResource(
                    McpSchema.ReadResourceRequest.builder(handshakeResourceUri).build());
            assertTrue(((McpSchema.TextResourceContents) handshakeResource.contents().get(0)).text()
                    .contains("\"source\":\"ACTIVE_WEBSOCKET\""));

            McpSchema.CallToolResult activeSent = client.callTool(McpSchema.CallToolRequest
                    .builder("websocket_send")
                    .arguments(Map.of(
                            "session_id", activeSessionId,
                            "message_type", "TEXT",
                            "payload", "client integration"))
                    .build());
            assertFalse(Boolean.TRUE.equals(activeSent.isError()));
            activeWebSocketGateway.emitBinary(new byte[] {4, 5, 6});
            McpSchema.CallToolResult activeReceived = client.callTool(McpSchema.CallToolRequest
                    .builder("websocket_receive")
                    .arguments(Map.of("session_id", activeSessionId, "cursor", 1, "limit", 10))
                    .build());
            assertEquals(1, ((Map<?, ?>) activeReceived.structuredContent()).get("returned"));
            Map<?, ?> receivedMessage = (Map<?, ?>) ((List<?>) ((Map<?, ?>) activeReceived.structuredContent())
                    .get("messages")).get(0);
            String activeMessageArtifactId = (String) receivedMessage.get("artifact_id");
            McpSchema.ReadResourceResult activeRaw = client.readResource(
                    McpSchema.ReadResourceRequest.builder(HttpEvidenceService.rawUri(
                            activeMessageArtifactId,
                            "payload",
                            0,
                            1024)).build());
            assertTrue(java.util.Arrays.equals(
                    new byte[] {4, 5, 6},
                    Base64.getDecoder().decode(((McpSchema.BlobResourceContents)
                            activeRaw.contents().get(0)).blob())));
            McpSchema.CallToolResult activeStatus = client.callTool(McpSchema.CallToolRequest
                    .builder("websocket_session_status")
                    .arguments(Map.of("session_id", activeSessionId))
                    .build());
            assertEquals("OPEN", ((Map<?, ?>) activeStatus.structuredContent()).get("state"));
            McpSchema.CallToolResult activeClosed = client.callTool(McpSchema.CallToolRequest
                    .builder("websocket_close")
                    .arguments(Map.of("session_id", activeSessionId))
                    .build());
            assertEquals("CLOSED", ((Map<?, ?>) activeClosed.structuredContent()).get("state"));

            McpSchema.CallToolResult scannerIssues = client.callTool(McpSchema.CallToolRequest
                    .builder("scanner_issue_list")
                    .arguments(Map.of("page_size", 1, "severity", "HIGH"))
                    .build());
            assertFalse(Boolean.TRUE.equals(scannerIssues.isError()));
            Map<?, ?> scannerItem = (Map<?, ?>) ((List<?>) ((Map<?, ?>) scannerIssues.structuredContent())
                    .get("items")).get(0);
            McpSchema.CallToolResult scannerDetail = client.callTool(McpSchema.CallToolRequest
                    .builder("scanner_issue_get")
                    .arguments(Map.of("artifact_id", scannerItem.get("artifact_id")))
                    .build());
            assertFalse(Boolean.TRUE.equals(scannerDetail.isError()));
            assertEquals(1, ((Map<?, ?>) scannerDetail.structuredContent()).get("http_evidence_total"));

            McpSchema.CallToolResult siteMap = client.callTool(McpSchema.CallToolRequest
                    .builder("site_map_list")
                    .arguments(Map.of("page_size", 1))
                    .build());
            assertFalse(Boolean.TRUE.equals(siteMap.isError()));
            assertEquals(1, ((Map<?, ?>) siteMap.structuredContent()).get("returned"));

            McpSchema.CallToolResult selection = client.callTool(McpSchema.CallToolRequest
                    .builder("operator_selection_get")
                    .arguments(Map.of("selection_id", operatorSelection.selectionId()))
                    .build());
            assertFalse(Boolean.TRUE.equals(selection.isError()));
            assertEquals(1, ((Map<?, ?>) selection.structuredContent()).get("returned"));
        }
    }

    @Test
    void auditsToolCallsAndResourceReadsFromAnMcpClient() throws Exception {
        int port = availablePort();
        McpAuditStore auditStore = new McpAuditStore();
        server = new McpHttpServer(
                McpServerConfiguration.localhost(port, TOKEN, "test-version"),
                RuntimeLog.noop(),
                null,
                null,
                null,
                auditStore);
        server.start();

        HttpClientStreamableHttpTransport transport = HttpClientStreamableHttpTransport
                .builder("http://127.0.0.1:" + port)
                .endpoint("/mcp")
                .httpRequestCustomizer((builder, method, uri, body, context) ->
                        builder.header("Authorization", "Bearer " + TOKEN))
                .build();

        try (McpSyncClient client = McpClient.sync(transport)
                .requestTimeout(Duration.ofSeconds(10))
                .build()) {
            client.initialize();
            client.callTool(McpSchema.CallToolRequest.builder("server_status").arguments(Map.of()).build());
            client.readResource(McpSchema.ReadResourceRequest.builder(CoreMcpFeatures.SERVER_INFO_URI).build());
        }

        List<McpAuditStore.ToolCallEntry> calls = auditStore.snapshot().toolCalls();
        McpAuditStore.ToolCallEntry statusCall = calls.stream()
                .filter(entry -> entry.toolName().equals("server_status"))
                .findFirst()
                .orElseThrow();
        McpAuditStore.ToolCallEntry resourceRead = calls.stream()
                .filter(entry -> entry.toolName().equals("resource_read"))
                .findFirst()
                .orElseThrow();
        assertTrue(calls.stream().allMatch(entry -> !entry.error()));
        assertTrue(calls.stream().allMatch(entry -> entry.status() == McpAuditStore.OperationStatus.SUCCEEDED));
        assertTrue(statusCall.detail().fullResult().contains("structured_content"));
        assertTrue(statusCall.detail().fullResult().contains("RUNNING"));
        assertTrue(resourceRead.detail().fullArguments().contains(CoreMcpFeatures.SERVER_INFO_URI));
        assertTrue(resourceRead.detail().fullResult().contains("contents"));
        assertFalse(resourceRead.detail().evicted());
    }

    @Test
    void rejectsBrowserOriginEvenWithValidToken() throws Exception {
        int port = availablePort();
        server = new McpHttpServer(
                McpServerConfiguration.localhost(port, TOKEN, "test-version"),
                RuntimeLog.noop());
        server.start();

        HttpRequest request = HttpRequest.newBuilder(URI.create(server.endpoint()))
                .header("Authorization", "Bearer " + TOKEN)
                .header("Origin", "https://attacker.example")
                .GET()
                .build();
        HttpResponse<String> response = HttpClient.newHttpClient().send(request, HttpResponse.BodyHandlers.ofString());

        assertEquals(403, response.statusCode());
    }

    @Test
    void supportsRestartAndReleasesTheListeningPort() throws Exception {
        int port = availablePort();
        server = new McpHttpServer(
                McpServerConfiguration.localhost(port, TOKEN, "test-version"),
                RuntimeLog.noop());

        server.start();
        assertEquals(ServerState.RUNNING, server.state());
        server.stop();
        assertEquals(ServerState.STOPPED, server.state());

        server.start();
        assertEquals(ServerState.RUNNING, server.state());
        server.close();
        server = null;

        try (ServerSocket socket = new ServerSocket()) {
            socket.bind(new InetSocketAddress("127.0.0.1", port));
            assertTrue(socket.isBound());
        }
    }

    @Test
    void rejectsOversizedChunkedRequestBody() throws Exception {
        int port = availablePort();
        server = new McpHttpServer(
                McpServerConfiguration.localhost(port, TOKEN, "test-version"),
                RuntimeLog.noop());
        server.start();

        byte[] oversizedBody = new byte[(1024 * 1024) + 1];
        HttpRequest request = HttpRequest.newBuilder(URI.create(server.endpoint()))
                .header("Authorization", "Bearer " + TOKEN)
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofInputStream(() -> new ByteArrayInputStream(oversizedBody)))
                .build();
        HttpResponse<String> response = HttpClient.newHttpClient().send(request, HttpResponse.BodyHandlers.ofString());

        assertEquals(413, response.statusCode());
        assertTrue(response.body().contains("request_too_large"));
    }

    private static int availablePort() throws IOException {
        try (ServerSocket socket = new ServerSocket()) {
            socket.bind(new InetSocketAddress("127.0.0.1", 0));
            return socket.getLocalPort();
        }
    }
}
