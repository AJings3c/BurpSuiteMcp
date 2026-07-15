package com.burpsuitemcp.port;

public record ProxyHistoryCriteria(
        Integer maximumHistoryIdExclusive,
        String host,
        String method,
        Integer statusCode,
        String mimeType,
        Boolean inScope,
        String searchText) {
}
