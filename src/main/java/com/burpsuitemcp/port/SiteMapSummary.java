package com.burpsuitemcp.port;

public record SiteMapSummary(
        String fingerprint,
        String method,
        String url,
        String host,
        Integer statusCode,
        boolean hasResponse,
        String mimeType,
        int requestBytes,
        Integer responseBytes,
        boolean inScope,
        Long timeToFirstByteMs,
        Long timeToCompleteMs) {
}
