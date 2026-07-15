package com.burpsuitemcp.extension;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.BurpSuiteEdition;
import burp.api.montoya.core.Registration;
import com.burpsuitemcp.application.DataAccessPolicy;
import com.burpsuitemcp.application.HttpEvidenceService;
import com.burpsuitemcp.application.OperatorSelectionStore;
import com.burpsuitemcp.application.ScannerAuditService;
import com.burpsuitemcp.application.ActiveWebSocketService;
import com.burpsuitemcp.audit.McpAuditStore;
import com.burpsuitemcp.audit.EncryptedAuditJournal;
import com.burpsuitemcp.evidence.EvidenceStore;
import com.burpsuitemcp.evidence.PrincipalIds;
import com.burpsuitemcp.montoya.MontoyaHttpGateway;
import com.burpsuitemcp.montoya.MontoyaCollaboratorGateway;
import com.burpsuitemcp.montoya.MontoyaProxyHistoryGateway;
import com.burpsuitemcp.montoya.MontoyaScannerIssueGateway;
import com.burpsuitemcp.montoya.MontoyaScannerAuditGateway;
import com.burpsuitemcp.montoya.MontoyaWebSocketHistoryGateway;
import com.burpsuitemcp.montoya.MontoyaActiveWebSocketGateway;
import com.burpsuitemcp.montoya.MontoyaSiteMapGateway;
import com.burpsuitemcp.montoya.OperatorSelectionContextMenu;
import com.burpsuitemcp.port.HttpGateway;
import com.burpsuitemcp.port.CollaboratorGateway;
import com.burpsuitemcp.port.ScannerIssueGateway;
import com.burpsuitemcp.port.WebSocketHistoryGateway;
import com.burpsuitemcp.port.SiteMapGateway;
import com.burpsuitemcp.server.McpHttpServer;
import com.burpsuitemcp.server.McpServerConfiguration;
import com.burpsuitemcp.settings.BurpSettingsRepository;
import com.burpsuitemcp.support.RuntimeLog;
import com.burpsuitemcp.ui.McpControlPanel;

import javax.swing.JComponent;
import java.time.Duration;
import java.util.Objects;

public final class ExtensionRuntime implements AutoCloseable {

    public static final String VERSION = "0.1.0";

    private final McpHttpServer server;
    private final McpControlPanel controlPanel;
    private final EvidenceStore evidenceStore;
    private final HttpGateway httpGateway;
    private final CollaboratorGateway collaboratorGateway;
    private final OperatorSelectionStore selectionStore;
    private final ScannerAuditService scannerAuditService;
    private final ActiveWebSocketService activeWebSocketService;
    private final McpAuditStore auditStore;
    private final Registration selectionMenuRegistration;
    private final RuntimeLog log;

    private ExtensionRuntime(
            McpHttpServer server,
            McpControlPanel controlPanel,
            EvidenceStore evidenceStore,
            HttpGateway httpGateway,
            CollaboratorGateway collaboratorGateway,
            OperatorSelectionStore selectionStore,
            ScannerAuditService scannerAuditService,
            ActiveWebSocketService activeWebSocketService,
            McpAuditStore auditStore,
            Registration selectionMenuRegistration,
            RuntimeLog log) {
        this.server = Objects.requireNonNull(server);
        this.controlPanel = Objects.requireNonNull(controlPanel);
        this.evidenceStore = Objects.requireNonNull(evidenceStore);
        this.httpGateway = Objects.requireNonNull(httpGateway);
        this.collaboratorGateway = collaboratorGateway;
        this.selectionStore = Objects.requireNonNull(selectionStore);
        this.scannerAuditService = scannerAuditService;
        this.activeWebSocketService = Objects.requireNonNull(activeWebSocketService);
        this.auditStore = Objects.requireNonNull(auditStore);
        this.selectionMenuRegistration = Objects.requireNonNull(selectionMenuRegistration);
        this.log = Objects.requireNonNull(log);
    }

    public static ExtensionRuntime create(MontoyaApi api) {
        RuntimeLog log = RuntimeLog.fromMontoya(api.logging());
        BurpSettingsRepository settings = new BurpSettingsRepository(api.persistence().preferences());
        String token = settings.loadOrCreateBearerToken();
        int port = settings.loadPort();
        McpAuditStore auditStore = new McpAuditStore();
        if (settings.loadAuditPersistenceEnabled()) {
            try {
                auditStore.enablePersistence(EncryptedAuditJournal.defaultPath(), token);
            }
            catch (RuntimeException exception) {
                settings.saveAuditPersistenceEnabled(false);
                log.error("Encrypted MCP audit persistence could not be enabled", exception);
            }
        }

        McpServerConfiguration configuration = McpServerConfiguration.localhost(port, token, VERSION);
        DataAccessPolicy dataAccessPolicy = new DataAccessPolicy(
                settings.loadDataExposureProfile(),
                settings.loadScopeMode(),
                settings.loadActiveRequestsEnabled(),
                settings.loadOastEnabled(),
                settings.loadScannerAuditEnabled(),
                settings.loadActiveWebSocketsEnabled());
        EvidenceStore evidenceStore = new EvidenceStore(Duration.ofMinutes(30), 500);
        HttpGateway httpGateway = new MontoyaHttpGateway(
                api.http(),
                api.scope(),
                Duration.ofMinutes(30),
                500,
                auditStore);
        CollaboratorGateway collaboratorGateway = api.burpSuite().version().edition()
                == BurpSuiteEdition.PROFESSIONAL
                ? new MontoyaCollaboratorGateway(api.collaborator(), Duration.ofMinutes(30), 20, 1_000)
                : null;
        WebSocketHistoryGateway webSocketGateway = new MontoyaWebSocketHistoryGateway(
                api.proxy(), api.scope());
        MontoyaScannerIssueGateway montoyaScannerGateway = api.burpSuite().version().edition()
                == BurpSuiteEdition.PROFESSIONAL
                ? new MontoyaScannerIssueGateway(api.siteMap(), api.scope())
                : null;
        ScannerIssueGateway scannerGateway = montoyaScannerGateway;
        SiteMapGateway siteMapGateway = new MontoyaSiteMapGateway(api.siteMap(), api.scope());
        OperatorSelectionStore selectionStore = new OperatorSelectionStore(
                Duration.ofMinutes(30), 20, 100);
        String principalId = PrincipalIds.fromBearerToken(token);
        ActiveWebSocketService activeWebSocketService = new ActiveWebSocketService(
                new MontoyaActiveWebSocketGateway(api.websockets(), api.scope()),
                evidenceStore,
                dataAccessPolicy,
                principalId,
                configuration.host(),
                configuration.port(),
                Duration.ofMinutes(30),
                20,
                1_000,
                auditStore);
        Registration selectionMenuRegistration = api.userInterface().registerContextMenuItemsProvider(
                new OperatorSelectionContextMenu(selectionStore, log));
        HttpEvidenceService evidenceService = new HttpEvidenceService(
                new MontoyaProxyHistoryGateway(api.proxy(), api.scope()),
                evidenceStore,
                dataAccessPolicy,
                principalId,
                httpGateway,
                configuration.host(),
                configuration.port(),
                collaboratorGateway,
                webSocketGateway,
                scannerGateway,
                siteMapGateway,
                selectionStore,
                activeWebSocketService);
        ScannerAuditService scannerAuditService = api.burpSuite().version().edition()
                == BurpSuiteEdition.PROFESSIONAL
                ? new ScannerAuditService(
                        evidenceService,
                        new MontoyaScannerAuditGateway(
                                api.scanner(), api.scope(), montoyaScannerGateway),
                        dataAccessPolicy,
                        configuration.host(),
                        configuration.port(),
                        Duration.ofHours(2),
                        100,
                        auditStore)
                : null;
        McpHttpServer server = new McpHttpServer(
                configuration,
                log,
                evidenceService,
                scannerAuditService,
                activeWebSocketService,
                auditStore);
        McpControlPanel panel = new McpControlPanel(
                api,
                server,
                configuration,
                dataAccessPolicy,
                settings,
                log,
                auditStore);
        return new ExtensionRuntime(
                server,
                panel,
                evidenceStore,
                httpGateway,
                collaboratorGateway,
                selectionStore,
                scannerAuditService,
                activeWebSocketService,
                auditStore,
                selectionMenuRegistration,
                log);
    }

    public JComponent component() {
        return controlPanel.component();
    }

    public void start() {
        try {
            server.start();
            log.info("BurpSuiteMcp listening on " + server.endpoint());
        }
        catch (RuntimeException exception) {
            log.error("Failed to start BurpSuiteMcp server", exception);
        }
    }

    @Override
    public void close() {
        controlPanel.close();
        server.close();
        if (scannerAuditService != null) {
            scannerAuditService.close();
        }
        activeWebSocketService.close();
        evidenceStore.close();
        httpGateway.close();
        if (collaboratorGateway != null) {
            collaboratorGateway.close();
        }
        selectionMenuRegistration.deregister();
        selectionStore.close();
        auditStore.close();
        log.info("BurpSuiteMcp stopped");
    }
}
