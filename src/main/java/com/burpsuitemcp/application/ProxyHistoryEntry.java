package com.burpsuitemcp.application;

import com.burpsuitemcp.port.ProxyHttpExchangeSummary;

import java.util.LinkedHashMap;
import java.util.Map;

public record ProxyHistoryEntry(
        String artifactId,
        String resourceUri,
        ProxyHttpExchangeSummary summary) {

    public Map<String, Object> toMap() {
        Map<String, Object> value = new LinkedHashMap<>();
        value.put("artifact_id", artifactId);
        value.put("resource_uri", resourceUri);
        value.put("proxy_history_id", summary.historyId());
        value.put("observed_at", summary.observedAt() == null ? null : summary.observedAt().toString());
        value.put("listener_port", summary.listenerPort());
        value.put("edited", summary.edited());
        value.put("method", summary.method());
        value.put("url", summary.url());
        value.put("host", summary.host());
        value.put("has_response", summary.hasResponse());
        value.put("status_code", summary.statusCode());
        value.put("mime_type", summary.mimeType());
        value.put("request_bytes", summary.requestBytes());
        value.put("response_bytes", summary.responseBytes());
        value.put("in_scope", summary.inScope());
        value.put("notes", summary.notes());
        value.put("highlight", summary.highlight());
        value.put("time_to_first_byte_ms", summary.timeToFirstByteMs());
        value.put("time_to_first_byte_seconds", seconds(summary.timeToFirstByteMs()));
        value.put("time_to_complete_ms", summary.timeToCompleteMs());
        value.put("time_to_complete_seconds", seconds(summary.timeToCompleteMs()));
        return value;
    }

    private static Double seconds(Long milliseconds) {
        return milliseconds == null ? null : milliseconds / 1000.0;
    }
}
