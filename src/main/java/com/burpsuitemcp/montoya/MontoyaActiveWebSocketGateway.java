package com.burpsuitemcp.montoya;

import burp.api.montoya.core.Registration;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.scope.Scope;
import burp.api.montoya.websocket.BinaryMessage;
import burp.api.montoya.websocket.TextMessage;
import burp.api.montoya.websocket.WebSockets;
import burp.api.montoya.websocket.extension.ExtensionWebSocket;
import burp.api.montoya.websocket.extension.ExtensionWebSocketCreation;
import burp.api.montoya.websocket.extension.ExtensionWebSocketMessageHandler;
import com.burpsuitemcp.port.ActiveWebSocketGateway;
import com.burpsuitemcp.port.HttpExchangeData;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.CopyOnWriteArrayList;

import static burp.api.montoya.core.ByteArray.byteArray;
import static burp.api.montoya.http.HttpService.httpService;
import static burp.api.montoya.http.message.requests.HttpRequest.httpRequest;

public final class MontoyaActiveWebSocketGateway implements ActiveWebSocketGateway {

    private final WebSockets webSockets;
    private final Scope scope;
    private final List<MontoyaConnection> connections = new CopyOnWriteArrayList<>();

    public MontoyaActiveWebSocketGateway(WebSockets webSockets, Scope scope) {
        this.webSockets = Objects.requireNonNull(webSockets);
        this.scope = Objects.requireNonNull(scope);
    }

    @Override
    public boolean isInScope(ConnectCommand command) {
        HttpRequest request = createRequest(command);
        String origin = (command.secure() ? "https" : "http")
                + "://" + uriHost(command.host()) + ':' + command.port() + '/';
        return scope.isInScope(origin) && scope.isInScope(request.url());
    }

    @Override
    public ConnectOutcome connect(ConnectCommand command) {
        HttpRequest request = createRequest(command);
        Instant observedAt = Instant.now();
        ExtensionWebSocketCreation creation = webSockets.createWebSocket(request);
        HttpResponse response = creation.upgradeResponse().orElse(null);
        ExtensionWebSocket webSocket = creation.webSocket().orElse(null);
        MontoyaConnection connection = webSocket == null ? null : new MontoyaConnection(webSocket);
        if (connection != null) {
            connections.add(connection);
        }
        return new ConnectOutcome(
                creation.status().name(),
                exchange(request, response, observedAt),
                connection);
    }

    private final class MontoyaConnection implements Connection {

        private final ExtensionWebSocket webSocket;
        private Registration registration;
        private boolean closed;

        private MontoyaConnection(ExtensionWebSocket webSocket) {
            this.webSocket = webSocket;
        }

        @Override
        public synchronized void registerListener(Listener listener) {
            Objects.requireNonNull(listener);
            if (registration != null) {
                throw new IllegalStateException("WebSocket listener is already registered");
            }
            registration = webSocket.registerMessageHandler(new ExtensionWebSocketMessageHandler() {
                @Override
                public void textMessageReceived(TextMessage message) {
                    listener.onMessage(new IncomingMessage(
                            Instant.now(),
                            MessageType.TEXT,
                            message.payload().getBytes(java.nio.charset.StandardCharsets.UTF_8)));
                }

                @Override
                public void binaryMessageReceived(BinaryMessage message) {
                    listener.onMessage(new IncomingMessage(
                            Instant.now(),
                            MessageType.BINARY,
                            message.payload().getBytes()));
                }

                @Override
                public void onClose() {
                    synchronized (MontoyaConnection.this) {
                        closed = true;
                    }
                    listener.onClose();
                    connections.remove(MontoyaConnection.this);
                }
            });
        }

        @Override
        public synchronized void sendText(String payload) {
            requireOpen();
            webSocket.sendTextMessage(payload);
        }

        @Override
        public synchronized void sendBinary(byte[] payload) {
            requireOpen();
            webSocket.sendBinaryMessage(byteArray(payload));
        }

        @Override
        public synchronized void close() {
            if (closed) {
                return;
            }
            closed = true;
            try {
                webSocket.close();
            }
            finally {
                if (registration != null && registration.isRegistered()) {
                    registration.deregister();
                }
                connections.remove(this);
            }
        }

        private void requireOpen() {
            if (closed) {
                throw new IllegalStateException("WebSocket connection is closed");
            }
        }
    }

    private HttpExchangeData exchange(
            HttpRequest request,
            HttpResponse response,
            Instant observedAt) {
        HttpService service = request.httpService();
        return new HttpExchangeData(
                observedAt,
                scope.isInScope(request.url()),
                null,
                new HttpExchangeData.Service(
                        service.host(), service.port(), service.secure(), service.ipAddress()),
                requestData(request),
                response == null ? null : responseData(response),
                new HttpExchangeData.Timing(observedAt, null, null, null));
    }

    private static HttpExchangeData.Request requestData(HttpRequest request) {
        return new HttpExchangeData.Request(
                request.method(),
                request.url(),
                request.pathWithoutQuery(),
                request.query(),
                request.httpVersion(),
                request.contentType() == null ? null : request.contentType().name(),
                headers(request.headers()),
                request.body().getBytes(),
                request.toByteArray().getBytes());
    }

    private static HttpExchangeData.Response responseData(HttpResponse response) {
        return new HttpExchangeData.Response(
                response.statusCode(),
                response.reasonPhrase(),
                response.httpVersion(),
                enumName(response.mimeType()),
                enumName(response.statedMimeType()),
                enumName(response.inferredMimeType()),
                headers(response.headers()),
                response.body().getBytes(),
                response.toByteArray().getBytes());
    }

    private static HttpRequest createRequest(ConnectCommand command) {
        HttpService service = httpService(command.host(), command.port(), command.secure());
        return httpRequest(service, byteArray(command.upgradeRequestBytes()));
    }

    private static List<HttpExchangeData.Header> headers(List<HttpHeader> headers) {
        return headers.stream()
                .map(header -> new HttpExchangeData.Header(header.name(), header.value()))
                .toList();
    }

    private static String uriHost(String host) {
        return host.contains(":") && !host.startsWith("[") ? '[' + host + ']' : host;
    }

    private static String enumName(Enum<?> value) {
        return value == null ? null : value.name();
    }

    @Override
    public void close() {
        for (MontoyaConnection connection : new ArrayList<>(connections)) {
            connection.close();
        }
        connections.clear();
    }
}
