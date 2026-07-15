package com.burpsuitemcp.port;

import java.time.Instant;

public record ProxyHttpExchangeSummary(
        int historyId,
        Instant observedAt,
        int listenerPort,
        boolean edited,
        String method,
        String url,
        String host,
        Integer statusCode,
        boolean hasResponse,
        String mimeType,
        int requestBytes,
        Integer responseBytes,
        boolean inScope,
        String notes,
        String highlight,
        Long timeToFirstByteMs,
        Long timeToCompleteMs) {
}
