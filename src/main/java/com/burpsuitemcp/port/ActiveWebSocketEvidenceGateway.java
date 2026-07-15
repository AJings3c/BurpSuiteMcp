package com.burpsuitemcp.port;

import java.util.Optional;

public interface ActiveWebSocketEvidenceGateway {

    Optional<HttpExchangeData> findHandshake(String sessionId);

    Optional<ActiveWebSocketMessageData> findMessage(String sessionId, long sequence);

    boolean isSessionInScope(String sessionId);
}
