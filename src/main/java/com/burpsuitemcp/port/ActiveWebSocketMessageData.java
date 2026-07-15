package com.burpsuitemcp.port;

import java.time.Instant;
import java.util.Objects;

public record ActiveWebSocketMessageData(
        String sessionId,
        long sequence,
        Instant observedAt,
        String direction,
        ActiveWebSocketGateway.MessageType messageType,
        boolean inScope,
        HttpExchangeData.Service service,
        byte[] payload) {

    public ActiveWebSocketMessageData {
        Objects.requireNonNull(sessionId);
        Objects.requireNonNull(observedAt);
        Objects.requireNonNull(direction);
        Objects.requireNonNull(messageType);
        Objects.requireNonNull(service);
        Objects.requireNonNull(payload);
        payload = payload.clone();
    }

    @Override
    public byte[] payload() {
        return payload.clone();
    }
}
