package com.burpsuitemcp.application;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public record ProxyHistoryPage(
        List<ProxyHistoryEntry> entries,
        String nextCursor,
        int pageSize,
        DataExposureProfile profile,
        ScopeMode scopeMode) {

    public Map<String, Object> toMap() {
        Map<String, Object> value = new LinkedHashMap<>();
        value.put("items", entries.stream().map(ProxyHistoryEntry::toMap).toList());
        value.put("returned", entries.size());
        value.put("page_size", pageSize);
        value.put("next_cursor", nextCursor);
        value.put("data_profile", profile.name());
        value.put("scope_mode", scopeMode.name());
        return value;
    }
}
