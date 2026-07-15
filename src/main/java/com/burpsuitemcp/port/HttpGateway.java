package com.burpsuitemcp.port;

import java.util.Optional;

public interface HttpGateway extends AutoCloseable {

    record SendOutcome(String handle, HttpExchangeData exchange) {
    }

    boolean isInScope(HttpSendCommand command);

    SendOutcome send(HttpSendCommand command);

    Optional<HttpExchangeData> findByHandle(String handle);

    void release(String handle);

    @Override
    default void close() {
    }
}
