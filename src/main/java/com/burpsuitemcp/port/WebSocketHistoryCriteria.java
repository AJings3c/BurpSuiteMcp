package com.burpsuitemcp.port;

public record WebSocketHistoryCriteria(
        Integer maximumMessageIdExclusive,
        String host,
        String direction,
        Boolean inScope,
        String searchText) {
}
