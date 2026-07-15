package com.burpsuitemcp.port;

import java.time.Instant;

public record WebSocketMessageSummary(
        int messageId,
        int webSocketId,
        Instant observedAt,
        String direction,
        String host,
        String url,
        int listenerPort,
        boolean inScope,
        int payloadBytes,
        Integer editedPayloadBytes,
        String notes,
        String highlight) {
}
