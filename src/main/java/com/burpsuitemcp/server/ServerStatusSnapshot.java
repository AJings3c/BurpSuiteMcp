package com.burpsuitemcp.server;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;

public record ServerStatusSnapshot(
        String name,
        String version,
        ServerState state,
        String endpoint,
        Instant startedAt,
        long uptimeMillis,
        int activeToolCalls,
        int maxConcurrentToolCalls) {

    public Map<String, Object> toMap() {
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("name", name);
        result.put("version", version);
        result.put("state", state.name());
        result.put("endpoint", endpoint);
        result.put("started_at", startedAt == null ? null : startedAt.toString());
        result.put("uptime_ms", uptimeMillis);
        result.put("active_tool_calls", activeToolCalls);
        result.put("max_concurrent_tool_calls", maxConcurrentToolCalls);
        result.put("transport", "streamable-http");
        result.put("stateful", true);
        return result;
    }
}
