package com.burpsuitemcp.port;

import java.util.List;
import java.util.Optional;

public interface WebSocketHistoryGateway {

    List<WebSocketMessageSummary> list(WebSocketHistoryCriteria criteria, int limit);

    Optional<WebSocketMessageData> find(int webSocketId, int messageId);
}
