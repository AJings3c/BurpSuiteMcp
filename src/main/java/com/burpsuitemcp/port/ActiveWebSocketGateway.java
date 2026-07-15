package com.burpsuitemcp.port;

import java.time.Instant;
import java.util.Objects;

public interface ActiveWebSocketGateway extends AutoCloseable {

    enum MessageType {
        TEXT,
        BINARY
    }

    record ConnectCommand(
            String host,
            int port,
            boolean secure,
            byte[] upgradeRequestBytes) {

        public ConnectCommand {
            Objects.requireNonNull(host);
            Objects.requireNonNull(upgradeRequestBytes);
            upgradeRequestBytes = upgradeRequestBytes.clone();
        }

        @Override
        public byte[] upgradeRequestBytes() {
            return upgradeRequestBytes.clone();
        }
    }

    record IncomingMessage(Instant observedAt, MessageType type, byte[] payload) {

        public IncomingMessage {
            Objects.requireNonNull(observedAt);
            Objects.requireNonNull(type);
            Objects.requireNonNull(payload);
            payload = payload.clone();
        }

        @Override
        public byte[] payload() {
            return payload.clone();
        }
    }

    interface Listener {

        void onMessage(IncomingMessage message);

        void onClose();
    }

    interface Connection extends AutoCloseable {

        void registerListener(Listener listener);

        void sendText(String payload);

        void sendBinary(byte[] payload);

        @Override
        void close();
    }

    record ConnectOutcome(
            String status,
            HttpExchangeData exchange,
            Connection connection) {

        public ConnectOutcome {
            Objects.requireNonNull(status);
            Objects.requireNonNull(exchange);
        }

        public boolean successful() {
            return connection != null;
        }
    }

    boolean isInScope(ConnectCommand command);

    ConnectOutcome connect(ConnectCommand command);

    @Override
    default void close() {
    }
}
