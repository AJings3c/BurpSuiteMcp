package com.burpsuitemcp.application;

import java.util.List;
import java.util.Map;

public record WebSocketHistoryPage(
        List<Map<String, Object>> items,
        List<String> artifactResourceUris,
        String nextCursor,
        int pageSize,
        DataExposureProfile profile,
        ScopeMode scopeMode) {
}
