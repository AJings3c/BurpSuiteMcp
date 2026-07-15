package com.burpsuitemcp.port;

import java.util.Objects;

public record ScannerAuditCommand(
        String host,
        int port,
        boolean secure,
        byte[] requestBytes) {

    public ScannerAuditCommand {
        Objects.requireNonNull(host);
        Objects.requireNonNull(requestBytes);
        requestBytes = requestBytes.clone();
    }

    @Override
    public byte[] requestBytes() {
        return requestBytes.clone();
    }
}
