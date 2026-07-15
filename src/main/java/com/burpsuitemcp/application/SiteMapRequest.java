package com.burpsuitemcp.application;

public record SiteMapRequest(
        String cursor,
        Integer pageSize,
        String host,
        String method,
        Integer statusCode,
        String mimeType,
        Boolean inScope,
        String searchText) {
}
