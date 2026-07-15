package com.burpsuitemcp.application;

public record WebSocketHistoryRequest(
        String cursor,
        Integer pageSize,
        String host,
        String direction,
        Boolean inScope,
        String searchText) {
}
