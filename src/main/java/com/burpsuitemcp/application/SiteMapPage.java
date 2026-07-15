package com.burpsuitemcp.application;

import java.util.List;
import java.util.Map;

public record SiteMapPage(
        List<Map<String, Object>> items,
        List<String> artifactResourceUris,
        String nextCursor,
        int pageSize,
        DataExposureProfile profile,
        ScopeMode scopeMode) {
}
