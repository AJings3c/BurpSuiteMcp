package com.burpsuitemcp.support;

import com.burpsuitemcp.port.OastInteractionData;

import java.nio.charset.StandardCharsets;
import java.time.Instant;

public final class OastEvidenceFixtures {

    private OastEvidenceFixtures() {
    }

    public static OastInteractionData dns() {
        return new OastInteractionData(
                "dns-interaction-1",
                "DNS",
                Instant.parse("2026-07-14T09:00:01Z"),
                "192.0.2.30",
                53_000,
                "dns-check",
                "corr-dns",
                new OastInteractionData.DnsData(
                        "A",
                        new byte[]{0x01, 0x02, 0x03, (byte) 0xff}),
                null,
                null);
    }

    public static OastInteractionData http() {
        return new OastInteractionData(
                "http-interaction-1",
                "HTTP",
                Instant.parse("2026-07-14T09:00:02Z"),
                "192.0.2.31",
                54_000,
                "http-check",
                "corr-http",
                null,
                HttpEvidenceFixtures.exchange(81, false),
                null);
    }

    public static OastInteractionData smtp() {
        return new OastInteractionData(
                "smtp-interaction-1",
                "SMTP",
                Instant.parse("2026-07-14T09:00:03Z"),
                "192.0.2.32",
                25_000,
                "smtp-check",
                "corr-smtp",
                null,
                null,
                new OastInteractionData.SmtpData(
                        "SMTP",
                        "MAIL FROM:<sender@example.test>\r\nX-Token: secret-value\r\n"));
    }
}
