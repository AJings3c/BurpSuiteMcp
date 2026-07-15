package com.burpsuitemcp.application;

import java.util.Objects;

public record HttpSendRequest(
        String host,
        int port,
        boolean secure,
        byte[] requestBytes,
        int timeoutMs,
        String protocolMode,
        boolean verifyTls) {

    public HttpSendRequest {
        Objects.requireNonNull(host);
        Objects.requireNonNull(requestBytes);
        Objects.requireNonNull(protocolMode);
        requestBytes = requestBytes.clone();
    }

    @Override
    public byte[] requestBytes() {
        return requestBytes.clone();
    }
}
