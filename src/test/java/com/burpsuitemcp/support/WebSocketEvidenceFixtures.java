package com.burpsuitemcp.support;

import com.burpsuitemcp.port.HttpExchangeData;
import com.burpsuitemcp.port.WebSocketMessageData;
import com.burpsuitemcp.port.WebSocketMessageSummary;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;

public final class WebSocketEvidenceFixtures {

    private WebSocketEvidenceFixtures() {
    }

    public static WebSocketMessageSummary summary(int messageId, boolean inScope) {
        return new WebSocketMessageSummary(
                messageId,
                9,
                Instant.parse("2026-07-14T10:00:00Z").plusSeconds(messageId),
                messageId % 2 == 0 ? "SERVER_TO_CLIENT" : "CLIENT_TO_SERVER",
                "socket.example.test",
                "wss://socket.example.test/chat",
                8080,
                inScope,
                32,
                messageId == 2 ? 16 : null,
                "message " + messageId,
                "CYAN");
    }

    public static WebSocketMessageData message(int messageId, boolean inScope) {
        String upgrade = "GET /chat HTTP/1.1\r\nHost: socket.example.test\r\n"
                + "Upgrade: websocket\r\nConnection: Upgrade\r\n\r\n";
        byte[] payload = ("{\"token\":\"websocket-secret\",\"id\":" + messageId + "}")
                .getBytes(StandardCharsets.UTF_8);
        byte[] edited = messageId == 2
                ? "{\"edited\":true}".getBytes(StandardCharsets.UTF_8)
                : null;
        return new WebSocketMessageData(
                messageId,
                9,
                Instant.parse("2026-07-14T10:00:00Z").plusSeconds(messageId),
                messageId % 2 == 0 ? "SERVER_TO_CLIENT" : "CLIENT_TO_SERVER",
                8080,
                inScope,
                "message " + messageId,
                "CYAN",
                new HttpExchangeData.Service("socket.example.test", 443, true, "192.0.2.40"),
                new HttpExchangeData.Request(
                        "GET",
                        "wss://socket.example.test/chat",
                        "/chat",
                        "",
                        "HTTP/1.1",
                        "NONE",
                        List.of(
                                new HttpExchangeData.Header("Host", "socket.example.test"),
                                new HttpExchangeData.Header("Upgrade", "websocket")),
                        new byte[0],
                        upgrade.getBytes(StandardCharsets.UTF_8)),
                payload,
                edited);
    }
}
