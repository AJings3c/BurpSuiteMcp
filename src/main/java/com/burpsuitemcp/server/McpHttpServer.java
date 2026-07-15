package com.burpsuitemcp.server;

import com.burpsuitemcp.application.HttpEvidenceService;
import com.burpsuitemcp.application.ScannerAuditService;
import com.burpsuitemcp.application.ActiveWebSocketService;
import com.burpsuitemcp.audit.AuditOperationContext;
import com.burpsuitemcp.audit.McpAuditStore;
import com.burpsuitemcp.mcp.ActiveWebSocketMcpFeatures;
import com.burpsuitemcp.mcp.CoreMcpFeatures;
import com.burpsuitemcp.mcp.EvidenceMcpFeatures;
import com.burpsuitemcp.mcp.ScannerAuditMcpFeatures;
import com.burpsuitemcp.support.RuntimeLog;
import io.modelcontextprotocol.json.McpJsonMapper;
import io.modelcontextprotocol.json.jackson3.JacksonMcpJsonMapperSupplier;
import io.modelcontextprotocol.json.schema.JsonSchemaValidator;
import io.modelcontextprotocol.json.schema.jackson3.JacksonJsonSchemaValidatorSupplier;
import io.modelcontextprotocol.server.McpAsyncServer;
import io.modelcontextprotocol.server.McpServer;
import io.modelcontextprotocol.server.transport.DefaultServerTransportSecurityValidator;
import io.modelcontextprotocol.server.transport.HttpServletStreamableServerTransportProvider;
import io.modelcontextprotocol.spec.McpSchema;
import org.apache.catalina.Context;
import org.apache.catalina.Wrapper;
import org.apache.catalina.connector.Connector;
import org.apache.catalina.core.StandardContext;
import org.apache.catalina.startup.Tomcat;
import org.apache.tomcat.util.descriptor.web.FilterDef;
import org.apache.tomcat.util.descriptor.web.FilterMap;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.CancellationException;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Supplier;

public final class McpHttpServer implements AutoCloseable {

    private static final String SERVER_NAME = "burp-suite-mcp";

    private final McpServerConfiguration configuration;
    private final RuntimeLog log;
    private final HttpEvidenceService evidenceService;
    private final ScannerAuditService scannerAuditService;
    private final ActiveWebSocketService activeWebSocketService;
    private final BoundedVirtualThreadExecutor toolExecutor;
    private final McpAuditStore auditStore;
    private final McpJsonMapper jsonMapper;
    private final JsonSchemaValidator jsonSchemaValidator;
    private final AtomicReference<ServerState> state = new AtomicReference<>(ServerState.STOPPED);

    private volatile Instant startedAt;
    private volatile Tomcat tomcat;
    private volatile McpAsyncServer mcpServer;

    public McpHttpServer(McpServerConfiguration configuration, RuntimeLog log) {
        this(configuration, log, null, null, null, new McpAuditStore());
    }

    public McpHttpServer(
            McpServerConfiguration configuration,
            RuntimeLog log,
            HttpEvidenceService evidenceService) {
        this(configuration, log, evidenceService, null, null, new McpAuditStore());
    }

    public McpHttpServer(
            McpServerConfiguration configuration,
            RuntimeLog log,
            HttpEvidenceService evidenceService,
            ScannerAuditService scannerAuditService) {
        this(configuration, log, evidenceService, scannerAuditService, null, new McpAuditStore());
    }

    public McpHttpServer(
            McpServerConfiguration configuration,
            RuntimeLog log,
            HttpEvidenceService evidenceService,
            ScannerAuditService scannerAuditService,
            ActiveWebSocketService activeWebSocketService) {
        this(
                configuration,
                log,
                evidenceService,
                scannerAuditService,
                activeWebSocketService,
                new McpAuditStore());
    }

    public McpHttpServer(
            McpServerConfiguration configuration,
            RuntimeLog log,
            HttpEvidenceService evidenceService,
            ScannerAuditService scannerAuditService,
            ActiveWebSocketService activeWebSocketService,
            McpAuditStore auditStore) {
        this.configuration = Objects.requireNonNull(configuration);
        this.log = Objects.requireNonNull(log);
        this.evidenceService = evidenceService;
        this.scannerAuditService = scannerAuditService;
        this.activeWebSocketService = activeWebSocketService;
        this.auditStore = Objects.requireNonNull(auditStore);
        this.toolExecutor = new BoundedVirtualThreadExecutor(configuration.maxConcurrentToolCalls());
        this.jsonMapper = withExtensionClassLoader(() -> new JacksonMcpJsonMapperSupplier().get());
        this.jsonSchemaValidator = withExtensionClassLoader(() -> new JacksonJsonSchemaValidatorSupplier().get());
    }

    public synchronized void start() {
        ServerState current = state.get();
        if (current == ServerState.RUNNING || current == ServerState.STARTING) {
            return;
        }
        if (current == ServerState.STOPPING) {
            throw new IllegalStateException("Server is stopping");
        }

        state.set(ServerState.STARTING);
        try {
            HttpServletStreamableServerTransportProvider transportProvider = createTransportProvider();
            List<io.modelcontextprotocol.server.McpServerFeatures.AsyncToolSpecification> tools =
                    new ArrayList<>();
            tools.add(CoreMcpFeatures.serverStatusTool(this::status, toolExecutor));
            List<io.modelcontextprotocol.server.McpServerFeatures.AsyncResourceTemplateSpecification> resources =
                    new ArrayList<>();
            resources.add(CoreMcpFeatures.serverInfoResource(this::status, toolExecutor));
            if (evidenceService != null) {
                tools.addAll(EvidenceMcpFeatures.tools(evidenceService, toolExecutor));
                resources.addAll(EvidenceMcpFeatures.resourceTemplates(evidenceService, toolExecutor));
            }
            if (scannerAuditService != null) {
                tools.addAll(ScannerAuditMcpFeatures.tools(scannerAuditService, toolExecutor));
            }
            if (activeWebSocketService != null) {
                tools.addAll(ActiveWebSocketMcpFeatures.tools(activeWebSocketService, toolExecutor));
            }
            tools = tools.stream().map(this::withAudit).toList();
            resources = resources.stream().map(this::withAudit).toList();

            mcpServer = McpServer.async(transportProvider)
                    .jsonMapper(jsonMapper)
                    .jsonSchemaValidator(jsonSchemaValidator)
                    .serverInfo(SERVER_NAME, configuration.version())
                    .instructions("Use proxy_history_list to locate HTTP evidence, then read burp://artifact resources. "
                            + "Use http_send and http_timing_compare only after the operator enables active HTTP. "
                            + "Use scanner_audit_start only for an existing in-scope HTTP artifact after the operator enables Active Scanner. "
                            + "Use websocket_connect and websocket_send only after the operator enables Active WebSocket. "
                            + "Burp Professional exposes Collaborator tools only after the operator enables OAST. "
                            + "WebSocket and Scanner tools return bounded summaries with linked evidence artifacts. "
                            + "Raw bytes require Full fidelity mode in the Burp MCP tab.")
                    .requestTimeout(Duration.ofMinutes(10))
                    .capabilities(McpSchema.ServerCapabilities.builder()
                            .tools(false)
                            .resources(false, false)
                            .build())
                    .tools(tools)
                    .resourceTemplates(resources)
                    .build();

            tomcat = createTomcat(transportProvider);
            tomcat.start();
            startedAt = Instant.now();
            state.set(ServerState.RUNNING);
        }
        catch (Exception exception) {
            state.set(ServerState.FAILED);
            cleanupServerResources();
            throw new IllegalStateException("Failed to start MCP server on " + endpoint(), exception);
        }
    }

    public synchronized void stop() {
        ServerState current = state.get();
        if (current == ServerState.STOPPED || current == ServerState.STOPPING) {
            return;
        }

        state.set(ServerState.STOPPING);
        cleanupServerResources();
        startedAt = null;
        state.set(ServerState.STOPPED);
    }

    public ServerStatusSnapshot status() {
        Instant started = startedAt;
        long uptime = started == null ? 0 : Math.max(0, Duration.between(started, Instant.now()).toMillis());
        return new ServerStatusSnapshot(
                SERVER_NAME,
                configuration.version(),
                state.get(),
                endpoint(),
                started,
                uptime,
                toolExecutor.activeTasks(),
                configuration.maxConcurrentToolCalls());
    }

    public ServerState state() {
        return state.get();
    }

    public String endpoint() {
        return configuration.endpoint();
    }

    private static <T> T withExtensionClassLoader(Supplier<T> factory) {
        Thread thread = Thread.currentThread();
        ClassLoader original = thread.getContextClassLoader();
        ClassLoader extensionClassLoader = McpHttpServer.class.getClassLoader();
        try {
            thread.setContextClassLoader(extensionClassLoader);
            return factory.get();
        }
        finally {
            thread.setContextClassLoader(original);
        }
    }

    private io.modelcontextprotocol.server.McpServerFeatures.AsyncToolSpecification withAudit(
            io.modelcontextprotocol.server.McpServerFeatures.AsyncToolSpecification specification) {
        return new io.modelcontextprotocol.server.McpServerFeatures.AsyncToolSpecification(
                specification.tool(),
                (exchange, request) -> {
                    Instant startedAt = Instant.now();
                    long startedNanos = System.nanoTime();
                    String client = exchange.getClientInfo() == null
                            ? "未知"
                            : exchange.getClientInfo().name() + ' ' + exchange.getClientInfo().version();
                    Map<String, Object> arguments = request.arguments() == null
                            ? Map.of()
                            : request.arguments();
                    long operationId = auditStore.beginToolCall(
                            startedAt,
                            client,
                            exchange.sessionId(),
                            request.name(),
                            arguments);
                    try {
                        reactor.core.publisher.Mono<McpSchema.CallToolResult> execution;
                        try (AuditOperationContext.Scope ignored = AuditOperationContext.open(operationId)) {
                            execution = specification.callHandler().apply(exchange, request);
                        }
                        return execution
                                .doOnSuccess(result -> auditStore.completeToolCall(
                                        operationId,
                                        result,
                                        null,
                                        elapsedMillis(startedNanos)))
                                .doOnError(error -> auditStore.completeToolCall(
                                        operationId,
                                        null,
                                        error,
                                        elapsedMillis(startedNanos)))
                                .doOnCancel(() -> auditStore.completeToolCall(
                                        operationId,
                                        null,
                                        new CancellationException("MCP tool call cancelled"),
                                        elapsedMillis(startedNanos)));
                    }
                    catch (RuntimeException exception) {
                        auditStore.completeToolCall(
                                operationId,
                                null,
                                exception,
                                elapsedMillis(startedNanos));
                        throw exception;
                    }
                });
    }

    private io.modelcontextprotocol.server.McpServerFeatures.AsyncResourceTemplateSpecification withAudit(
            io.modelcontextprotocol.server.McpServerFeatures.AsyncResourceTemplateSpecification specification) {
        return new io.modelcontextprotocol.server.McpServerFeatures.AsyncResourceTemplateSpecification(
                specification.resourceTemplate(),
                (exchange, request) -> {
                    Instant startedAt = Instant.now();
                    long startedNanos = System.nanoTime();
                    String client = exchange.getClientInfo() == null
                            ? "未知"
                            : exchange.getClientInfo().name() + ' ' + exchange.getClientInfo().version();
                    Map<String, Object> arguments = Map.of("uri", request.uri());
                    long operationId = auditStore.beginToolCall(
                            startedAt,
                            client,
                            exchange.sessionId(),
                            "resource_read",
                            arguments);
                    try {
                        reactor.core.publisher.Mono<McpSchema.ReadResourceResult> execution;
                        try (AuditOperationContext.Scope ignored = AuditOperationContext.open(operationId)) {
                            execution = specification.readHandler().apply(exchange, request);
                        }
                        return execution
                                .doOnSuccess(result -> auditStore.completeToolCall(
                                        operationId,
                                        result,
                                        null,
                                        elapsedMillis(startedNanos)))
                                .doOnError(error -> auditStore.completeToolCall(
                                        operationId,
                                        null,
                                        error,
                                        elapsedMillis(startedNanos)))
                                .doOnCancel(() -> auditStore.completeToolCall(
                                        operationId,
                                        null,
                                        new CancellationException("MCP resource read cancelled"),
                                        elapsedMillis(startedNanos)));
                    }
                    catch (RuntimeException exception) {
                        auditStore.completeToolCall(
                                operationId,
                                null,
                                exception,
                                elapsedMillis(startedNanos));
                        throw exception;
                    }
                });
    }

    private static long elapsedMillis(long startedNanos) {
        return Duration.ofNanos(System.nanoTime() - startedNanos).toMillis();
    }

    private HttpServletStreamableServerTransportProvider createTransportProvider() {
        DefaultServerTransportSecurityValidator securityValidator = DefaultServerTransportSecurityValidator.builder()
                .allowedHost(configuration.host() + ":" + configuration.port())
                .allowedHost("localhost:" + configuration.port())
                .build();

        return HttpServletStreamableServerTransportProvider.builder()
                .jsonMapper(jsonMapper)
                .mcpEndpoint(configuration.endpointPath())
                .keepAliveInterval(Duration.ofSeconds(30))
                .securityValidator(securityValidator)
                .build();
    }

    private Tomcat createTomcat(HttpServletStreamableServerTransportProvider transportProvider) {
        Tomcat embedded = new Tomcat();
        embedded.setBaseDir(System.getProperty("java.io.tmpdir"));
        embedded.setHostname(configuration.host());
        embedded.setPort(configuration.port());

        Context context = embedded.addContext("", System.getProperty("java.io.tmpdir"));
        if (context instanceof StandardContext standardContext) {
            // The servlet instance is injected directly from the extension classloader;
            // this empty webapp does not load application classes that Tomcat must scan.
            standardContext.setClearReferencesThreadLocals(false);
            standardContext.setClearReferencesRmiTargets(false);
        }

        Wrapper wrapper = context.createWrapper();
        wrapper.setName("mcpServlet");
        wrapper.setServlet(transportProvider);
        wrapper.setLoadOnStartup(1);
        wrapper.setAsyncSupported(true);
        context.addChild(wrapper);
        context.addServletMappingDecoded("/*", "mcpServlet");

        FilterDef filterDefinition = new FilterDef();
        filterDefinition.setFilterName("mcpBearerTokenFilter");
        filterDefinition.setFilter(new BearerTokenFilter(
                configuration.bearerToken(),
                () -> state.get() == ServerState.RUNNING,
                configuration.maxRequestBytes()));
        filterDefinition.setAsyncSupported("true");
        context.addFilterDef(filterDefinition);

        FilterMap filterMapping = new FilterMap();
        filterMapping.setFilterName("mcpBearerTokenFilter");
        filterMapping.addURLPattern("/*");
        context.addFilterMapBefore(filterMapping);

        Connector connector = embedded.getConnector();
        connector.setPort(configuration.port());
        connector.setProperty("address", configuration.host());
        connector.setMaxPostSize(configuration.maxRequestBytes());
        connector.setAsyncTimeout(Duration.ofMinutes(10).toMillis());
        connector.setProperty("maxConnections", "32");
        connector.setProperty("maxHttpRequestHeaderSize", "16384");
        connector.setProperty("maxSwallowSize", Integer.toString(configuration.maxRequestBytes()));

        return embedded;
    }

    private void cleanupServerResources() {
        McpAsyncServer server = mcpServer;
        mcpServer = null;
        if (server != null) {
            try {
                server.closeGracefully().block(Duration.ofSeconds(5));
            }
            catch (RuntimeException exception) {
                log.error("MCP graceful shutdown failed", exception);
                server.close();
            }
        }

        Tomcat embedded = tomcat;
        tomcat = null;
        if (embedded != null) {
            try {
                embedded.stop();
            }
            catch (Exception exception) {
                log.error("Tomcat stop failed", exception);
            }
            try {
                embedded.destroy();
            }
            catch (Exception exception) {
                log.error("Tomcat destroy failed", exception);
            }
        }
    }

    @Override
    public synchronized void close() {
        stop();
        toolExecutor.close();
    }
}
