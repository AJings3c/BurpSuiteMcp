package com.burpsuitemcp.support;

import com.burpsuitemcp.port.ActiveWebSocketGateway;
import com.burpsuitemcp.port.HttpExchangeData;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

public final class FakeActiveWebSocketGateway implements ActiveWebSocketGateway {

    private volatile boolean inScope;
    private final List<byte[]> sentPayloads = new ArrayList<>();
    private FakeConnection connection;

    public FakeActiveWebSocketGateway(boolean inScope) {
        this.inScope = inScope;
    }

    @Override
    public boolean isInScope(ConnectCommand command) {
        return inScope;
    }

    @Override
    public ConnectOutcome connect(ConnectCommand command) {
        connection = new FakeConnection();
        byte[] responseRaw = ("HTTP/1.1 101 Switching Protocols\r\n"
                + "Upgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
                .getBytes(StandardCharsets.UTF_8);
        HttpExchangeData exchange = new HttpExchangeData(
                Instant.parse("2026-07-14T10:00:00Z"),
                inScope,
                null,
                new HttpExchangeData.Service(
                        command.host(), command.port(), command.secure(), "192.0.2.30"),
                new HttpExchangeData.Request(
                        "GET",
                        (command.secure() ? "https" : "http") + "://" + command.host() + "/socket",
                        "/socket",
                        "",
                        "HTTP/1.1",
                        "NONE",
                        List.of(
                                new HttpExchangeData.Header("Host", command.host()),
                                new HttpExchangeData.Header("Upgrade", "websocket")),
                        new byte[0],
                        command.upgradeRequestBytes()),
                new HttpExchangeData.Response(
                        101,
                        "Switching Protocols",
                        "HTTP/1.1",
                        "NONE",
                        "NONE",
                        "NONE",
                        List.of(new HttpExchangeData.Header("Upgrade", "websocket")),
                        new byte[0],
                        responseRaw),
                new HttpExchangeData.Timing(
                        Instant.parse("2026-07-14T10:00:00Z"), null, null, null));
        return new ConnectOutcome("SUCCESS", exchange, connection);
    }

    public void setInScope(boolean inScope) {
        this.inScope = inScope;
    }

    public synchronized List<byte[]> sentPayloads() {
        return sentPayloads.stream().map(byte[]::clone).toList();
    }

    public void emitText(String payload) {
        connection.emit(new IncomingMessage(
                Instant.parse("2026-07-14T10:00:01Z"),
                MessageType.TEXT,
                payload.getBytes(StandardCharsets.UTF_8)));
    }

    public void emitBinary(byte[] payload) {
        connection.emit(new IncomingMessage(
                Instant.parse("2026-07-14T10:00:02Z"),
                MessageType.BINARY,
                payload));
    }

    public boolean closed() {
        return connection != null && connection.closed;
    }

    private final class FakeConnection implements Connection {

        private Listener listener;
        private boolean closed;

        @Override
        public void registerListener(Listener listener) {
            this.listener = listener;
        }

        @Override
        public void sendText(String payload) {
            send(payload.getBytes(StandardCharsets.UTF_8));
        }

        @Override
        public void sendBinary(byte[] payload) {
            send(payload);
        }

        private void send(byte[] payload) {
            if (closed) {
                throw new IllegalStateException("closed");
            }
            synchronized (FakeActiveWebSocketGateway.this) {
                sentPayloads.add(payload.clone());
            }
        }

        private void emit(IncomingMessage message) {
            listener.onMessage(message);
        }

        @Override
        public void close() {
            closed = true;
        }
    }
}
