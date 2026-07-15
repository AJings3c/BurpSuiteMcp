package com.burpsuitemcp.application;

import java.util.Objects;

public record ActiveWebSocketConnectRequest(
        String host,
        int port,
        boolean secure,
        byte[] upgradeRequestBytes) {

    public ActiveWebSocketConnectRequest {
        Objects.requireNonNull(host);
        Objects.requireNonNull(upgradeRequestBytes);
        upgradeRequestBytes = upgradeRequestBytes.clone();
    }

    @Override
    public byte[] upgradeRequestBytes() {
        return upgradeRequestBytes.clone();
    }
}
