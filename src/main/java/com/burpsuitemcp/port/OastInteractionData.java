package com.burpsuitemcp.port;

import java.time.Instant;

public record OastInteractionData(
        String interactionId,
        String type,
        Instant timestamp,
        String clientIp,
        int clientPort,
        String customData,
        String correlationId,
        DnsData dns,
        HttpExchangeData http,
        SmtpData smtp) {

    public record DnsData(String queryType, byte[] rawQuery) {
        public DnsData {
            rawQuery = rawQuery == null ? null : rawQuery.clone();
        }

        @Override
        public byte[] rawQuery() {
            return rawQuery == null ? null : rawQuery.clone();
        }
    }

    public record SmtpData(String protocol, String conversation) {
    }
}
