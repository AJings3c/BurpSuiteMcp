package com.burpsuitemcp.mcp;

import com.burpsuitemcp.application.ScannerAuditService;
import com.burpsuitemcp.evidence.EvidenceAccessException;
import com.burpsuitemcp.server.BoundedVirtualThreadExecutor;
import io.modelcontextprotocol.server.McpServerFeatures;
import io.modelcontextprotocol.spec.McpSchema;
import reactor.core.publisher.Mono;
import tools.jackson.databind.json.JsonMapper;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.Callable;

public final class ScannerAuditMcpFeatures {

    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final Map<String, Object> OBJECT_OUTPUT_SCHEMA = Map.of("type", "object");

    private ScannerAuditMcpFeatures() {
    }

    public static List<McpServerFeatures.AsyncToolSpecification> tools(
            ScannerAuditService service,
            BoundedVirtualThreadExecutor executor) {
        Objects.requireNonNull(service);
        Objects.requireNonNull(executor);
        return List.of(
                listTool(service, executor),
                startTool(service, executor),
                statusTool(service, executor),
                cancelTool(service, executor));
    }

    private static McpServerFeatures.AsyncToolSpecification listTool(
            ScannerAuditService service,
            BoundedVirtualThreadExecutor executor) {
        McpSchema.Tool tool = McpSchema.Tool.builder(
                        "scanner_audit_list",
                        objectSchema(Map.of(), List.of()))
                .description("Lists live in-scope Scanner audit tasks and their task artifact links.")
                .outputSchema(OBJECT_OUTPUT_SCHEMA)
                .build();
        return McpServerFeatures.AsyncToolSpecification.builder()
                .tool(tool)
                .callHandler((exchange, request) -> execute(executor, () -> success(service.list())))
                .build();
    }

    private static McpServerFeatures.AsyncToolSpecification startTool(
            ScannerAuditService service,
            BoundedVirtualThreadExecutor executor) {
        McpSchema.Tool tool = McpSchema.Tool.builder("scanner_audit_start", objectSchema(
                        Map.of("artifact_id", artifactIdSchema()),
                        List.of("artifact_id")))
                .description("Starts a Burp active audit for an existing HTTP artifact. Requires the local Active Scanner switch and current Burp suite scope.")
                .outputSchema(OBJECT_OUTPUT_SCHEMA)
                .build();
        return McpServerFeatures.AsyncToolSpecification.builder()
                .tool(tool)
                .callHandler((exchange, request) -> execute(executor, () -> success(
                        service.start(requiredString(arguments(request), "artifact_id")))))
                .build();
    }

    private static McpServerFeatures.AsyncToolSpecification statusTool(
            ScannerAuditService service,
            BoundedVirtualThreadExecutor executor) {
        Map<String, Object> properties = new LinkedHashMap<>();
        properties.put("task_id", taskIdSchema());
        properties.put("issue_limit", Map.of(
                "type", "integer",
                "minimum", 1,
                "maximum", ScannerAuditService.MAXIMUM_ISSUE_LIMIT,
                "default", ScannerAuditService.DEFAULT_ISSUE_LIMIT));
        McpSchema.Tool tool = McpSchema.Tool.builder(
                        "scanner_audit_status",
                        objectSchema(properties, List.of("task_id")))
                .description("Returns live Burp Scanner progress, request/error counts and bounded issue previews for an audit task.")
                .outputSchema(OBJECT_OUTPUT_SCHEMA)
                .build();
        return McpServerFeatures.AsyncToolSpecification.builder()
                .tool(tool)
                .callHandler((exchange, request) -> execute(executor, () -> {
                    Map<String, Object> arguments = arguments(request);
                    return success(service.status(
                            requiredString(arguments, "task_id"),
                            integerArgument(arguments, "issue_limit")));
                }))
                .build();
    }

    private static McpServerFeatures.AsyncToolSpecification cancelTool(
            ScannerAuditService service,
            BoundedVirtualThreadExecutor executor) {
        McpSchema.Tool tool = McpSchema.Tool.builder("scanner_audit_cancel", objectSchema(
                        Map.of("task_id", taskIdSchema()),
                        List.of("task_id")))
                .description("Cancels and deletes a Burp Scanner audit task. Cancellation remains available if the Active Scanner switch is later disabled.")
                .outputSchema(OBJECT_OUTPUT_SCHEMA)
                .build();
        return McpServerFeatures.AsyncToolSpecification.builder()
                .tool(tool)
                .callHandler((exchange, request) -> execute(executor, () -> success(
                        service.cancel(requiredString(arguments(request), "task_id")))))
                .build();
    }

    private static Mono<McpSchema.CallToolResult> execute(
            BoundedVirtualThreadExecutor executor,
            Callable<McpSchema.CallToolResult> action) {
        return Mono.fromFuture(executor.submit(() -> {
            try {
                return action.call();
            }
            catch (EvidenceAccessException exception) {
                return error(exception.code(), exception.getMessage());
            }
            catch (IllegalArgumentException | NullPointerException exception) {
                return error("INVALID_ARGUMENT", exception.getMessage());
            }
            catch (Exception exception) {
                throw new IllegalStateException("Scanner audit tool failed", exception);
            }
        }));
    }

    private static McpSchema.CallToolResult success(Map<String, Object> value) {
        McpSchema.CallToolResult.Builder result = McpSchema.CallToolResult.builder()
                .addTextContent(toJson(value))
                .structuredContent(value)
                .isError(false);
        Object taskUri = value.get("resource_uri");
        if (taskUri instanceof String uri) {
            result.addContent(McpSchema.ResourceLink.builder()
                    .name("Scanner audit task")
                    .uri(uri)
                    .description("Live Scanner audit task artifact")
                    .mimeType("application/json")
                    .build());
        }
        Object targetUri = value.get("target_resource_uri");
        if (targetUri instanceof String uri) {
            result.addContent(McpSchema.ResourceLink.builder()
                    .name("Scanner audit target")
                    .uri(uri)
                    .description("HTTP artifact used as the active Scanner target")
                    .mimeType("application/json")
                    .build());
        }
        Object issuesValue = value.get("issues");
        if (issuesValue instanceof List<?> issues) {
            for (Object item : issues) {
                if (item instanceof Map<?, ?> issue && issue.get("resource_uri") instanceof String uri) {
                    result.addContent(McpSchema.ResourceLink.builder()
                            .name("Scanner audit issue")
                            .uri(uri)
                            .description("Full Scanner issue with HTTP and OAST evidence")
                            .mimeType("application/json")
                            .build());
                }
            }
        }
        return result.build();
    }

    private static McpSchema.CallToolResult error(String code, String message) {
        Map<String, Object> value = new LinkedHashMap<>();
        value.put("error", code);
        value.put("message", message == null ? code : message);
        return McpSchema.CallToolResult.builder()
                .addTextContent(toJson(value))
                .structuredContent(value)
                .isError(true)
                .build();
    }

    private static Map<String, Object> objectSchema(
            Map<String, Object> properties,
            List<String> required) {
        Map<String, Object> schema = new LinkedHashMap<>();
        schema.put("type", "object");
        schema.put("properties", properties);
        schema.put("required", required);
        schema.put("additionalProperties", false);
        return schema;
    }

    private static Map<String, Object> artifactIdSchema() {
        return Map.of(
                "type", "string",
                "pattern", "^[A-Za-z0-9_-]{22,128}$",
                "description", "Opaque HTTP artifact ID returned by a Burp MCP evidence tool.");
    }

    private static Map<String, Object> taskIdSchema() {
        return Map.of(
                "type", "string",
                "pattern", "^[A-Za-z0-9_-]{22,128}$",
                "description", "Opaque task ID returned by scanner_audit_start.");
    }

    private static Map<String, Object> arguments(McpSchema.CallToolRequest request) {
        return request.arguments() == null ? Map.of() : request.arguments();
    }

    private static String requiredString(Map<String, Object> arguments, String name) {
        Object value = arguments.get(name);
        if (!(value instanceof String string) || string.isBlank()) {
            throw new IllegalArgumentException(name + " is required");
        }
        return string;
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

    private static String toJson(Object value) {
        try {
            return JSON.writeValueAsString(value);
        }
        catch (Exception exception) {
            throw new IllegalStateException("Failed to serialize Scanner audit result", exception);
        }
    }
}
