package com.burpsuitemcp.application;

public enum ScopeMode {
    SUITE_SCOPE_ONLY("Burp suite scope only"),
    ALL_PROXY_HISTORY("All Proxy history");

    private final String displayName;

    ScopeMode(String displayName) {
        this.displayName = displayName;
    }

    @Override
    public String toString() {
        return displayName;
    }
}
