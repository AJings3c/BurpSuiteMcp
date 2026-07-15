package com.burpsuitemcp.port;

import java.time.Instant;
import java.util.List;

public record HttpExchangeData(
        Instant observedAt,
        boolean inScope,
        ProxyMetadata proxy,
        Service service,
        Request request,
        Response response,
        Timing timing) {

    public record ProxyMetadata(
            int historyId,
            int listenerPort,
            boolean edited,
            String notes,
            String highlight) {
    }

    public record Service(String host, int port, boolean secure, String ipAddress) {
    }

    public record Header(String name, String value) {
    }

    public record Request(
            String method,
            String url,
            String path,
            String query,
            String httpVersion,
            String contentType,
            List<Header> headers,
            byte[] body,
            byte[] raw) {
    }

    public record Response(
            int statusCode,
            String reasonPhrase,
            String httpVersion,
            String mimeType,
            String statedMimeType,
            String inferredMimeType,
            List<Header> headers,
            byte[] body,
            byte[] raw) {
    }

    public record Timing(
            Instant requestSentAt,
            Long timeToFirstByteMs,
            Long timeToCompleteMs,
            Long extensionElapsedMs) {
    }
}
