package com.burpsuitemcp.application;

import java.util.Objects;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

public final class DataAccessPolicy {

    private final AtomicReference<DataExposureProfile> profile;
    private final AtomicReference<ScopeMode> scopeMode;
    private final AtomicBoolean activeRequestsEnabled;
    private final AtomicBoolean oastEnabled;
    private final AtomicBoolean scannerAuditEnabled;
    private final AtomicBoolean activeWebSocketsEnabled;

    public DataAccessPolicy(DataExposureProfile profile, ScopeMode scopeMode) {
        this(profile, scopeMode, false, false);
    }

    public DataAccessPolicy(
            DataExposureProfile profile,
            ScopeMode scopeMode,
            boolean activeRequestsEnabled) {
        this(profile, scopeMode, activeRequestsEnabled, false);
    }

    public DataAccessPolicy(
            DataExposureProfile profile,
            ScopeMode scopeMode,
            boolean activeRequestsEnabled,
            boolean oastEnabled) {
        this(profile, scopeMode, activeRequestsEnabled, oastEnabled, false, false);
    }

    public DataAccessPolicy(
            DataExposureProfile profile,
            ScopeMode scopeMode,
            boolean activeRequestsEnabled,
            boolean oastEnabled,
            boolean scannerAuditEnabled) {
        this(
                profile,
                scopeMode,
                activeRequestsEnabled,
                oastEnabled,
                scannerAuditEnabled,
                false);
    }

    public DataAccessPolicy(
            DataExposureProfile profile,
            ScopeMode scopeMode,
            boolean activeRequestsEnabled,
            boolean oastEnabled,
            boolean scannerAuditEnabled,
            boolean activeWebSocketsEnabled) {
        this.profile = new AtomicReference<>(Objects.requireNonNull(profile));
        this.scopeMode = new AtomicReference<>(Objects.requireNonNull(scopeMode));
        this.activeRequestsEnabled = new AtomicBoolean(activeRequestsEnabled);
        this.oastEnabled = new AtomicBoolean(oastEnabled);
        this.scannerAuditEnabled = new AtomicBoolean(scannerAuditEnabled);
        this.activeWebSocketsEnabled = new AtomicBoolean(activeWebSocketsEnabled);
    }

    public DataExposureProfile profile() {
        return profile.get();
    }

    public void setProfile(DataExposureProfile profile) {
        this.profile.set(Objects.requireNonNull(profile));
    }

    public ScopeMode scopeMode() {
        return scopeMode.get();
    }

    public void setScopeMode(ScopeMode scopeMode) {
        this.scopeMode.set(Objects.requireNonNull(scopeMode));
    }

    public boolean permits(boolean inScope) {
        return inScope || scopeMode() == ScopeMode.ALL_PROXY_HISTORY;
    }

    public boolean activeRequestsEnabled() {
        return activeRequestsEnabled.get();
    }

    public void setActiveRequestsEnabled(boolean enabled) {
        activeRequestsEnabled.set(enabled);
    }

    public boolean oastEnabled() {
        return oastEnabled.get();
    }

    public void setOastEnabled(boolean enabled) {
        oastEnabled.set(enabled);
    }

    public boolean scannerAuditEnabled() {
        return scannerAuditEnabled.get();
    }

    public void setScannerAuditEnabled(boolean enabled) {
        scannerAuditEnabled.set(enabled);
    }

    public boolean activeWebSocketsEnabled() {
        return activeWebSocketsEnabled.get();
    }

    public void setActiveWebSocketsEnabled(boolean enabled) {
        activeWebSocketsEnabled.set(enabled);
    }
}
