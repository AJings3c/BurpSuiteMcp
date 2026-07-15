package com.burpsuitemcp.port;

import java.util.Objects;

public record HttpSendCommand(
        String host,
        int port,
        boolean secure,
        byte[] requestBytes,
        int timeoutMs,
        ProtocolMode protocolMode,
        boolean verifyTls) {

    public enum ProtocolMode {
        AUTO,
        HTTP_1,
        HTTP_2,
        HTTP_2_IGNORE_ALPN
    }

    public HttpSendCommand {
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
