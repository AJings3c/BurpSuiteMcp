package com.burpsuitemcp.settings;

import burp.api.montoya.persistence.Preferences;
import com.burpsuitemcp.application.DataExposureProfile;
import com.burpsuitemcp.application.ScopeMode;

import java.util.Objects;

public final class BurpSettingsRepository {

    private static final String TOKEN_KEY = "burpsuitemcp.server.bearer-token";
    private static final String PORT_KEY = "burpsuitemcp.server.port";
    private static final String DATA_PROFILE_KEY = "burpsuitemcp.data.profile";
    private static final String SCOPE_MODE_KEY = "burpsuitemcp.data.scope-mode";
    private static final String ACTIVE_REQUESTS_KEY = "burpsuitemcp.actions.active-http";
    private static final String OAST_ENABLED_KEY = "burpsuitemcp.actions.oast";
    private static final String SCANNER_AUDIT_ENABLED_KEY = "burpsuitemcp.actions.scanner-audit";
    private static final String ACTIVE_WEBSOCKETS_ENABLED_KEY = "burpsuitemcp.actions.active-websockets";
    private static final String AUDIT_PERSISTENCE_ENABLED_KEY = "burpsuitemcp.audit.persistence-enabled";
    private static final int DEFAULT_PORT = 9876;

    private final Preferences preferences;

    public BurpSettingsRepository(Preferences preferences) {
        this.preferences = Objects.requireNonNull(preferences);
    }

    public String loadOrCreateBearerToken() {
        String token = preferences.getString(TOKEN_KEY);
        if (token == null || token.isBlank()) {
            token = TokenGenerator.generate();
            preferences.setString(TOKEN_KEY, token);
        }
        return token;
    }

    public int loadPort() {
        Integer port = preferences.getInteger(PORT_KEY);
        if (port == null || port < 1 || port > 65535) {
            return DEFAULT_PORT;
        }
        return port;
    }

    public DataExposureProfile loadDataExposureProfile() {
        return loadEnum(DATA_PROFILE_KEY, DataExposureProfile.class, DataExposureProfile.REDACTED);
    }

    public void saveDataExposureProfile(DataExposureProfile profile) {
        preferences.setString(DATA_PROFILE_KEY, Objects.requireNonNull(profile).name());
    }

    public ScopeMode loadScopeMode() {
        return loadEnum(SCOPE_MODE_KEY, ScopeMode.class, ScopeMode.SUITE_SCOPE_ONLY);
    }

    public void saveScopeMode(ScopeMode scopeMode) {
        preferences.setString(SCOPE_MODE_KEY, Objects.requireNonNull(scopeMode).name());
    }

    public boolean loadActiveRequestsEnabled() {
        return Boolean.TRUE.equals(preferences.getBoolean(ACTIVE_REQUESTS_KEY));
    }

    public void saveActiveRequestsEnabled(boolean enabled) {
        preferences.setBoolean(ACTIVE_REQUESTS_KEY, enabled);
    }

    public boolean loadOastEnabled() {
        return Boolean.TRUE.equals(preferences.getBoolean(OAST_ENABLED_KEY));
    }

    public void saveOastEnabled(boolean enabled) {
        preferences.setBoolean(OAST_ENABLED_KEY, enabled);
    }

    public boolean loadScannerAuditEnabled() {
        return Boolean.TRUE.equals(preferences.getBoolean(SCANNER_AUDIT_ENABLED_KEY));
    }

    public void saveScannerAuditEnabled(boolean enabled) {
        preferences.setBoolean(SCANNER_AUDIT_ENABLED_KEY, enabled);
    }

    public boolean loadActiveWebSocketsEnabled() {
        return Boolean.TRUE.equals(preferences.getBoolean(ACTIVE_WEBSOCKETS_ENABLED_KEY));
    }

    public void saveActiveWebSocketsEnabled(boolean enabled) {
        preferences.setBoolean(ACTIVE_WEBSOCKETS_ENABLED_KEY, enabled);
    }

    public boolean loadAuditPersistenceEnabled() {
        return Boolean.TRUE.equals(preferences.getBoolean(AUDIT_PERSISTENCE_ENABLED_KEY));
    }

    public void saveAuditPersistenceEnabled(boolean enabled) {
        preferences.setBoolean(AUDIT_PERSISTENCE_ENABLED_KEY, enabled);
    }

    private <T extends Enum<T>> T loadEnum(String key, Class<T> type, T defaultValue) {
        String stored = preferences.getString(key);
        if (stored == null || stored.isBlank()) {
            return defaultValue;
        }
        try {
            return Enum.valueOf(type, stored);
        }
        catch (IllegalArgumentException exception) {
            return defaultValue;
        }
    }
}
