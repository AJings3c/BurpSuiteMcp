package com.burpsuitemcp.mcp;

import com.burpsuitemcp.application.ActiveWebSocketConnectRequest;
import com.burpsuitemcp.application.ActiveWebSocketService;
import com.burpsuitemcp.evidence.EvidenceAccessException;
import com.burpsuitemcp.port.ActiveWebSocketGateway;
import com.burpsuitemcp.server.BoundedVirtualThreadExecutor;
import io.modelcontextprotocol.server.McpServerFeatures;
import io.modelcontextprotocol.spec.McpSchema;
import reactor.core.publisher.Mono;
import tools.jackson.databind.json.JsonMapper;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.Callable;

public final class ActiveWebSocketMcpFeatures {

    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final Map<String, Object> OBJECT_OUTPUT_SCHEMA = Map.of("type", "object");

    private ActiveWebSocketMcpFeatures() {
    }

    public static List<McpServerFeatures.AsyncToolSpecification> tools(
            ActiveWebSocketService service,
            BoundedVirtualThreadExecutor executor) {
        Objects.requireNonNull(service);
        Objects.requireNonNull(executor);
        return List.of(
                connectTool(service, executor),
                sendTool(service, executor),
                receiveTool(service, executor),
                statusTool(service, executor),
                closeTool(service, executor));
    }

    private static McpServerFeatures.AsyncToolSpecification connectTool(
            ActiveWebSocketService service,
            BoundedVirtualThreadExecutor executor) {
        Map<String, Object> properties = new LinkedHashMap<>();
        properties.put("host", Map.of("type", "string"));
        properties.put("port", Map.of("type", "integer", "minimum", 1, "maximum", 65535));
        properties.put("secure", Map.of("type", "boolean", "default", true));
        properties.put("upgrade_request", Map.of(
                "type", "string",
                "description", "Complete WebSocket HTTP upgrade request encoded as UTF-8 text."));
        properties.put("upgrade_request_base64", Map.of(
                "type", "string",
                "description", "Complete WebSocket HTTP upgrade request as exact base64 bytes."));
        McpSchema.Tool tool = McpSchema.Tool.builder(
                        "websocket_connect",
                        objectSchema(properties, List.of("host")))
                .description("Creates an active WebSocket through Burp from a complete upgrade request. Requires the local Active WebSocket switch and current Burp suite scope.")
                .outputSchema(OBJECT_OUTPUT_SCHEMA)
                .build();
        return McpServerFeatures.AsyncToolSpecification.builder()
                .tool(tool)
                .callHandler((exchange, request) -> execute(executor, () -> success(
                        service.connect(parseConnectRequest(arguments(request))))))
                .build();
    }

    private static McpServerFeatures.AsyncToolSpecification sendTool(
            ActiveWebSocketService service,
            BoundedVirtualThreadExecutor executor) {
        Map<String, Object> properties = new LinkedHashMap<>();
        properties.put("session_id", sessionIdSchema());
        properties.put("message_type", Map.of(
                "type", "string",
                "enum", List.of("TEXT", "BINARY")));
        properties.put("payload", Map.of(
                "type", "string",
                "description", "UTF-8 text payload. Required for TEXT messages."));
        properties.put("payload_base64", Map.of(
                "type", "string",
                "description", "Exact base64 payload bytes. Required for BINARY messages."));
        McpSchema.Tool tool = McpSchema.Tool.builder(
                        "websocket_send",
                        objectSchema(properties, List.of("session_id", "message_type")))
                .description("Sends one text or binary message on an open active WebSocket session. Requires the local Active WebSocket switch and current Burp suite scope.")
                .outputSchema(OBJECT_OUTPUT_SCHEMA)
                .build();
        return McpServerFeatures.AsyncToolSpecification.builder()
                .tool(tool)
                .callHandler((exchange, request) -> execute(executor, () -> {
                    Map<String, Object> arguments = arguments(request);
                    ActiveWebSocketGateway.MessageType type = messageType(arguments);
                    return success(service.send(
                            requiredString(arguments, "session_id"),
                            type,
                            payload(arguments, type)));
                }))
                .build();
    }

    private static McpServerFeatures.AsyncToolSpecification receiveTool(
            ActiveWebSocketService service,
            BoundedVirtualThreadExecutor executor) {
        Map<String, Object> properties = new LinkedHashMap<>();
        properties.put("session_id", sessionIdSchema());
        properties.put("cursor", Map.of(
                "type", "integer",
                "minimum", 0,
                "description", "Last sequence returned by the previous receive call."));
        properties.put("limit", Map.of(
                "type", "integer",
                "minimum", 1,
                "maximum", ActiveWebSocketService.MAXIMUM_RECEIVE_LIMIT,
                "default", ActiveWebSocketService.DEFAULT_RECEIVE_LIMIT));
        McpSchema.Tool tool = McpSchema.Tool.builder(
                        "websocket_receive",
                        objectSchema(properties, List.of("session_id")))
                .description("Returns bounded active WebSocket messages after a sequence cursor, including direction, type, preview and evidence links.")
                .outputSchema(OBJECT_OUTPUT_SCHEMA)
                .build();
        return McpServerFeatures.AsyncToolSpecification.builder()
                .tool(tool)
                .callHandler((exchange, request) -> execute(executor, () -> {
                    Map<String, Object> arguments = arguments(request);
                    return success(service.receive(
                            requiredString(arguments, "session_id"),
                            longArgument(arguments, "cursor"),
                            integerArgument(arguments, "limit")));
                }))
                .build();
    }

    private static McpServerFeatures.AsyncToolSpecification statusTool(
            ActiveWebSocketService service,
            BoundedVirtualThreadExecutor executor) {
        McpSchema.Tool tool = McpSchema.Tool.builder(
                        "websocket_session_status",
                        objectSchema(Map.of("session_id", sessionIdSchema()), List.of("session_id")))
                .description("Returns active WebSocket session state, expiry, target and message cursor information.")
                .outputSchema(OBJECT_OUTPUT_SCHEMA)
                .build();
        return McpServerFeatures.AsyncToolSpecification.builder()
                .tool(tool)
                .callHandler((exchange, request) -> execute(executor, () -> success(
                        service.status(requiredString(arguments(request), "session_id")))))
                .build();
    }

    private static McpServerFeatures.AsyncToolSpecification closeTool(
            ActiveWebSocketService service,
            BoundedVirtualThreadExecutor executor) {
        McpSchema.Tool tool = McpSchema.Tool.builder(
                        "websocket_close",
                        objectSchema(Map.of("session_id", sessionIdSchema()), List.of("session_id")))
                .description("Closes an active WebSocket session. Closing remains available if the Active WebSocket switch is later disabled.")
                .outputSchema(OBJECT_OUTPUT_SCHEMA)
                .build();
        return McpServerFeatures.AsyncToolSpecification.builder()
                .tool(tool)
                .callHandler((exchange, request) -> execute(executor, () -> success(
                        service.closeSession(requiredString(arguments(request), "session_id")))))
                .build();
    }

    private static ActiveWebSocketConnectRequest parseConnectRequest(Map<String, Object> arguments) {
        String host = requiredString(arguments, "host");
        Boolean secureArgument = booleanArgument(arguments, "secure");
        boolean secure = secureArgument == null || secureArgument;
        Integer portArgument = integerArgument(arguments, "port");
        int port = portArgument == null ? (secure ? 443 : 80) : portArgument;
        String rawText = stringArgument(arguments, "upgrade_request");
        String rawBase64 = stringArgument(arguments, "upgrade_request_base64");
        if ((rawText == null) == (rawBase64 == null)) {
            throw new IllegalArgumentException(
                    "exactly one of upgrade_request or upgrade_request_base64 is required");
        }
        byte[] requestBytes = rawText != null
                ? rawText.getBytes(StandardCharsets.UTF_8)
                : decodeBase64(rawBase64, "upgrade_request_base64");
        return new ActiveWebSocketConnectRequest(host, port, secure, requestBytes);
    }

    private static ActiveWebSocketGateway.MessageType messageType(Map<String, Object> arguments) {
        try {
            return ActiveWebSocketGateway.MessageType.valueOf(
                    requiredString(arguments, "message_type").toUpperCase(java.util.Locale.ROOT));
        }
        catch (IllegalArgumentException exception) {
            throw new IllegalArgumentException("message_type must be TEXT or BINARY", exception);
        }
    }

    private static byte[] payload(
            Map<String, Object> arguments,
            ActiveWebSocketGateway.MessageType type) {
        String text = stringArgument(arguments, "payload");
        String base64 = stringArgument(arguments, "payload_base64");
        if (type == ActiveWebSocketGateway.MessageType.TEXT) {
            if (text == null || base64 != null) {
                throw new IllegalArgumentException(
                        "TEXT messages require payload and must not include payload_base64");
            }
            return text.getBytes(StandardCharsets.UTF_8);
        }
        if (base64 == null || text != null) {
            throw new IllegalArgumentException(
                    "BINARY messages require payload_base64 and must not include payload");
        }
        return decodeBase64(base64, "payload_base64");
    }

    private static byte[] decodeBase64(String value, String name) {
        try {
            return Base64.getDecoder().decode(value);
        }
        catch (IllegalArgumentException exception) {
            throw new IllegalArgumentException(name + " must be valid base64", exception);
        }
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
                throw new IllegalStateException("Active WebSocket tool failed", exception);
            }
        }));
    }

    private static McpSchema.CallToolResult success(Map<String, Object> value) {
        McpSchema.CallToolResult.Builder result = McpSchema.CallToolResult.builder()
                .addTextContent(toJson(value))
                .structuredContent(value)
                .isError(false);
        addResourceLink(result, value.get("handshake_resource_uri"), "WebSocket handshake");
        Object messageValue = value.get("message");
        if (messageValue instanceof Map<?, ?> message) {
            addResourceLink(result, message.get("resource_uri"), "WebSocket message");
        }
        Object messagesValue = value.get("messages");
        if (messagesValue instanceof List<?> messages) {
            for (Object item : messages) {
                if (item instanceof Map<?, ?> message) {
                    addResourceLink(result, message.get("resource_uri"), "WebSocket message");
                }
            }
        }
        return result.build();
    }

    private static void addResourceLink(
            McpSchema.CallToolResult.Builder result,
            Object uriValue,
            String name) {
        if (uriValue instanceof String uri) {
            result.addContent(McpSchema.ResourceLink.builder()
                    .name(name)
                    .uri(uri)
                    .description("Structured Burp evidence artifact")
                    .mimeType("application/json")
                    .build());
        }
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

    private static Map<String, Object> sessionIdSchema() {
        return Map.of(
                "type", "string",
                "pattern", "^[A-Za-z0-9_-]{22,128}$",
                "description", "Opaque session ID returned by websocket_connect.");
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
        Long value = longArgument(arguments, name);
        if (value == null) {
            return null;
        }
        if (value < Integer.MIN_VALUE || value > Integer.MAX_VALUE) {
            throw new IllegalArgumentException(name + " must be a 32-bit integer");
        }
        return value.intValue();
    }

    private static Long longArgument(Map<String, Object> arguments, String name) {
        Object value = arguments.get(name);
        if (value == null) {
            return null;
        }
        if (value instanceof Number number) {
            long longValue = number.longValue();
            if (number.doubleValue() != longValue) {
                throw new IllegalArgumentException(name + " must be an integer");
            }
            return longValue;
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

    private static String toJson(Object value) {
        try {
            return JSON.writeValueAsString(value);
        }
        catch (Exception exception) {
            throw new IllegalStateException("Failed to serialize active WebSocket result", exception);
        }
    }
}
