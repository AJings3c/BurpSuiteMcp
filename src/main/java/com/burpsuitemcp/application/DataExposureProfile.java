package com.burpsuitemcp.application;

public enum DataExposureProfile {
    METADATA_ONLY("Metadata only"),
    REDACTED("Redacted"),
    FULL_FIDELITY("Full fidelity");

    private final String displayName;

    DataExposureProfile(String displayName) {
        this.displayName = displayName;
    }

    @Override
    public String toString() {
        return displayName;
    }
}
