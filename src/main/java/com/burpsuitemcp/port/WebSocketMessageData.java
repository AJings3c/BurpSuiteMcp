package com.burpsuitemcp.port;

import java.time.Instant;

public record WebSocketMessageData(
        int messageId,
        int webSocketId,
        Instant observedAt,
        String direction,
        int listenerPort,
        boolean inScope,
        String notes,
        String highlight,
        HttpExchangeData.Service service,
        HttpExchangeData.Request upgradeRequest,
        byte[] payload,
        byte[] editedPayload) {

    public WebSocketMessageData {
        payload = payload.clone();
        editedPayload = editedPayload == null ? null : editedPayload.clone();
    }

    @Override
    public byte[] payload() {
        return payload.clone();
    }

    @Override
    public byte[] editedPayload() {
        return editedPayload == null ? null : editedPayload.clone();
    }
}
