package com.burpsuitemcp.support;

import com.burpsuitemcp.port.HttpExchangeData;
import com.burpsuitemcp.port.ProxyHttpExchangeSummary;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;

public final class HttpEvidenceFixtures {

    private HttpEvidenceFixtures() {
    }

    public static ProxyHttpExchangeSummary summary(int id, boolean inScope) {
        return new ProxyHttpExchangeSummary(
                id,
                Instant.parse("2026-07-14T06:00:00Z").plusSeconds(id),
                8080,
                false,
                "POST",
                "https://example.test/api/items/" + id,
                "example.test",
                200,
                true,
                "JSON",
                150,
                256,
                inScope,
                "fixture " + id,
                "BLUE",
                2_150L,
                3_400L);
    }

    public static HttpExchangeData exchange(int id, boolean inScope) {
        String requestText = "POST /api/items/" + id + " HTTP/1.1\r\n"
                + "Host: example.test\r\n"
                + "Authorization: Bearer super-secret-token\r\n"
                + "Content-Type: application/json\r\n\r\n"
                + "{\"password\":\"hunter2\",\"name\":\"demo\"}";
        String responseText = "HTTP/1.1 200 OK\r\n"
                + "Content-Type: application/json\r\n"
                + "Set-Cookie: session=secret\r\n\r\n"
                + "{\"token\":\"response-secret\",\"ok\":true}";
        byte[] requestRaw = requestText.getBytes(StandardCharsets.UTF_8);
        byte[] responseRaw = responseText.getBytes(StandardCharsets.UTF_8);

        return new HttpExchangeData(
                Instant.parse("2026-07-14T06:00:00Z").plusSeconds(id),
                inScope,
                new HttpExchangeData.ProxyMetadata(id, 8080, false, "fixture " + id, "BLUE"),
                new HttpExchangeData.Service("example.test", 443, true, "192.0.2.10"),
                new HttpExchangeData.Request(
                        "POST",
                        "https://example.test/api/items/" + id,
                        "/api/items/" + id,
                        "",
                        "HTTP/1.1",
                        "JSON",
                        List.of(
                                new HttpExchangeData.Header("Host", "example.test"),
                                new HttpExchangeData.Header("Authorization", "Bearer super-secret-token"),
                                new HttpExchangeData.Header("Content-Type", "application/json")),
                        "{\"password\":\"hunter2\",\"name\":\"demo\"}".getBytes(StandardCharsets.UTF_8),
                        requestRaw),
                new HttpExchangeData.Response(
                        200,
                        "OK",
                        "HTTP/1.1",
                        "JSON",
                        "JSON",
                        "JSON",
                        List.of(
                                new HttpExchangeData.Header("Content-Type", "application/json"),
                                new HttpExchangeData.Header("Set-Cookie", "session=secret")),
                        "{\"token\":\"response-secret\",\"ok\":true}".getBytes(StandardCharsets.UTF_8),
                        responseRaw),
                new HttpExchangeData.Timing(
                        Instant.parse("2026-07-14T06:00:01Z"),
                        2_150L,
                        3_400L,
                        null));
    }
}
