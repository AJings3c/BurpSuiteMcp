package com.burpsuitemcp.port;

public record SiteMapCriteria(
        String afterFingerprint,
        String host,
        String method,
        Integer statusCode,
        String mimeType,
        Boolean inScope,
        String searchText) {
}
