package com.burpsuitemcp.server;

import java.util.Objects;

public record McpServerConfiguration(
        String host,
        int port,
        String endpointPath,
        String bearerToken,
        String version,
        int maxRequestBytes,
        int maxConcurrentToolCalls) {

    public McpServerConfiguration {
        Objects.requireNonNull(host);
        Objects.requireNonNull(endpointPath);
        Objects.requireNonNull(bearerToken);
        Objects.requireNonNull(version);

        if (host.isBlank()) {
            throw new IllegalArgumentException("host must not be blank");
        }
        if (port < 1 || port > 65535) {
            throw new IllegalArgumentException("port must be between 1 and 65535");
        }
        if (!endpointPath.startsWith("/")) {
            throw new IllegalArgumentException("endpointPath must start with '/'");
        }
        if (bearerToken.isBlank()) {
            throw new IllegalArgumentException("bearerToken must not be blank");
        }
        if (maxRequestBytes < 1024) {
            throw new IllegalArgumentException("maxRequestBytes is too small");
        }
        if (maxConcurrentToolCalls < 1) {
            throw new IllegalArgumentException("maxConcurrentToolCalls must be positive");
        }
    }

    public static McpServerConfiguration localhost(int port, String bearerToken, String version) {
        return new McpServerConfiguration(
                "127.0.0.1",
                port,
                "/mcp",
                bearerToken,
                version,
                1024 * 1024,
                8);
    }

    public String endpoint() {
        return "http://" + host + ":" + port + endpointPath;
    }
}
