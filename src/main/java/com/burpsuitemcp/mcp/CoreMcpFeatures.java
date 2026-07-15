package com.burpsuitemcp.mcp;

import com.burpsuitemcp.server.BoundedVirtualThreadExecutor;
import com.burpsuitemcp.server.ServerStatusSnapshot;
import io.modelcontextprotocol.server.McpServerFeatures;
import io.modelcontextprotocol.spec.McpSchema;
import reactor.core.publisher.Mono;
import tools.jackson.databind.json.JsonMapper;

import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.function.Supplier;

public final class CoreMcpFeatures {

    public static final String SERVER_INFO_URI = "burp://server/info";
    public static final String SERVER_RESOURCE_TEMPLATE = "burp://server/{document}";

    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final Map<String, Object> EMPTY_OBJECT_SCHEMA = Map.of(
            "type", "object",
            "additionalProperties", false);

    private CoreMcpFeatures() {
    }

    public static McpServerFeatures.AsyncToolSpecification serverStatusTool(
            Supplier<ServerStatusSnapshot> statusSupplier,
            BoundedVirtualThreadExecutor executor) {
        Objects.requireNonNull(statusSupplier);
        Objects.requireNonNull(executor);

        McpSchema.Tool tool = McpSchema.Tool.builder("server_status", EMPTY_OBJECT_SCHEMA)
                .description("Returns the BurpSuiteMcp server state, endpoint, version and tool concurrency.")
                .outputSchema(Map.of("type", "object"))
                .build();

        return McpServerFeatures.AsyncToolSpecification.builder()
                .tool(tool)
                .callHandler((exchange, request) -> Mono.fromFuture(executor.submit(() -> {
                    Map<String, Object> status = statusSupplier.get().toMap();
                    return McpSchema.CallToolResult.builder()
                            .addTextContent(toJson(status))
                            .structuredContent(status)
                            .isError(false)
                            .build();
                })))
                .build();
    }

    public static McpServerFeatures.AsyncResourceTemplateSpecification serverInfoResource(
            Supplier<ServerStatusSnapshot> statusSupplier,
            BoundedVirtualThreadExecutor executor) {
        Objects.requireNonNull(statusSupplier);
        Objects.requireNonNull(executor);

        McpSchema.ResourceTemplate template = McpSchema.ResourceTemplate
                .builder(SERVER_RESOURCE_TEMPLATE, "BurpSuiteMcp server document")
                .description("Reads BurpSuiteMcp server documents. The initial document is burp://server/info.")
                .mimeType("application/json")
                .build();

        return new McpServerFeatures.AsyncResourceTemplateSpecification(template, (exchange, request) -> {
            if (!SERVER_INFO_URI.equals(request.uri())) {
                return Mono.error(new IllegalArgumentException("Unknown server resource: " + request.uri()));
            }

            return Mono.fromFuture(executor.submit(() -> {
                String json = toJson(statusSupplier.get().toMap());
                McpSchema.TextResourceContents contents = McpSchema.TextResourceContents
                        .builder(request.uri(), json)
                        .mimeType("application/json")
                        .build();
                return McpSchema.ReadResourceResult.builder(List.of(contents)).build();
            }));
        });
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
