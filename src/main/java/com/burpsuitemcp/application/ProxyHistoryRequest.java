package com.burpsuitemcp.application;

public record ProxyHistoryRequest(
        String cursor,
        Integer pageSize,
        String host,
        String method,
        Integer statusCode,
        String mimeType,
        Boolean inScope,
        String searchText) {
}
