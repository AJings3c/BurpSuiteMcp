package com.burpsuitemcp.ui;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.ui.editor.EditorOptions;
import burp.api.montoya.ui.editor.HttpRequestEditor;
import burp.api.montoya.ui.editor.HttpResponseEditor;
import com.burpsuitemcp.application.DataAccessPolicy;
import com.burpsuitemcp.application.DataExposureProfile;
import com.burpsuitemcp.application.ScopeMode;
import com.burpsuitemcp.audit.McpAuditStore;
import com.burpsuitemcp.audit.EncryptedAuditJournal;
import com.burpsuitemcp.server.McpHttpServer;
import com.burpsuitemcp.server.McpServerConfiguration;
import com.burpsuitemcp.server.ServerState;
import com.burpsuitemcp.settings.BurpSettingsRepository;
import com.burpsuitemcp.support.RuntimeLog;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTabbedPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.ListSelectionModel;
import javax.swing.SwingConstants;
import javax.swing.SwingUtilities;
import javax.swing.Timer;
import javax.swing.table.AbstractTableModel;
import javax.swing.table.DefaultTableCellRenderer;
import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.List;

public final class McpControlPanel implements AutoCloseable {

    private static final DateTimeFormatter TIME_FORMAT = DateTimeFormatter.ofPattern("HH:mm:ss.SSS")
            .withZone(ZoneId.systemDefault());

    private final MontoyaApi api;
    private final McpHttpServer server;
    private final RuntimeLog log;
    private final McpAuditStore auditStore;
    private final JPanel root = new JPanel(new BorderLayout());
    private final JLabel stateValue = new JLabel();
    private final JLabel toolCallCount = new JLabel("0");
    private final JLabel activeHttpCount = new JLabel("0");
    private final JButton startStopButton = new JButton();
    private final JCheckBox auditPersistenceEnabled = new JCheckBox(
            "使用当前 Bearer Token 加密保存完整审计；关闭后已有文件仍保留");
    private final JLabel auditPersistenceStatus = new JLabel();
    private final ToolCallTableModel toolCallModel = new ToolCallTableModel();
    private final ActiveHttpTableModel activeHttpModel = new ActiveHttpTableModel();
    private final AuditEventTableModel auditEventModel = new AuditEventTableModel();
    private final JTextArea toolCallOverview = detailArea();
    private final JTextArea toolCallInput = detailArea();
    private final JTextArea toolCallOutput = detailArea();
    private final JTextArea toolCallRelatedActivity = detailArea();
    private final JTextArea auditEventDetails = detailArea();
    private final JCheckBox revealSensitiveToolDetails = new JCheckBox("显示敏感内容");
    private final HttpRequestEditor requestEditor;
    private final HttpResponseEditor responseEditor;
    private final JLabel httpDetailStatus = new JLabel("选择一条记录查看完整请求与响应。", SwingConstants.LEFT);
    private final JButton sendToRepeaterButton = new JButton("发送到 Repeater");
    private final JButton addToSiteMapButton = new JButton("加入 Site map");
    private final Timer refreshTimer;

    private long displayedAuditVersion = -1;
    private long selectedToolCallId = -1;
    private long displayedEventOperationId = -1;
    private long selectedAuditEventId = -1;
    private JTable auditEventTable;
    private McpAuditStore.ActiveHttpEntry selectedHttpEntry;

    public McpControlPanel(
            MontoyaApi api,
            McpHttpServer server,
            McpServerConfiguration configuration,
            DataAccessPolicy dataAccessPolicy,
            BurpSettingsRepository settings,
            RuntimeLog log,
            McpAuditStore auditStore) {
        this.api = api;
        this.server = server;
        this.log = log;
        this.auditStore = auditStore;
        this.requestEditor = api.userInterface().createHttpRequestEditor(EditorOptions.READ_ONLY);
        this.responseEditor = api.userInterface().createHttpResponseEditor(EditorOptions.READ_ONLY);

        JTabbedPane tabs = new JTabbedPane();
        tabs.addTab("服务概览", buildOverview(configuration, dataAccessPolicy, settings));
        tabs.addTab("MCP 调用记录", buildToolCallsTab());
        tabs.addTab("AI 发包记录", buildActiveHttpTab());
        root.add(tabs, BorderLayout.CENTER);

        refreshTimer = new Timer(500, event -> refresh());
        refreshTimer.start();
        refresh();
    }

    public JComponent component() {
        return root;
    }

    private JComponent buildOverview(
            McpServerConfiguration configuration,
            DataAccessPolicy dataAccessPolicy,
            BurpSettingsRepository settings) {
        JPanel content = new JPanel(new GridBagLayout());
        content.setBorder(BorderFactory.createEmptyBorder(16, 16, 16, 16));

        JTextField endpoint = readonlyField(configuration.endpoint());
        JTextField token = readonlyField(configuration.bearerToken());
        JButton copyToken = new JButton("复制令牌");
        copyToken.addActionListener(event -> copy(configuration.bearerToken()));

        int row = 0;
        addSectionTitle(content, row++, "连接状态");
        addRow(content, row++, "服务状态", stateValue, null);
        addRow(content, row++, "MCP 地址", endpoint, null);
        addRow(content, row++, "Bearer 令牌", token, copyToken);
        addRow(content, row++, "已记录调用", toolCallCount, null);
        addRow(content, row++, "AI 主动请求", activeHttpCount, null);

        JPanel actions = new JPanel(new FlowLayout(FlowLayout.LEFT, 0, 0));
        startStopButton.addActionListener(event -> toggleServer());
        actions.add(startStopButton);
        addRow(content, row++, "服务控制", actions, null);

        addSectionTitle(content, row++, "数据访问策略");
        JComboBox<LocalizedChoice<DataExposureProfile>> profile = new JComboBox<>();
        profile.addItem(new LocalizedChoice<>(DataExposureProfile.METADATA_ONLY, "仅元数据"));
        profile.addItem(new LocalizedChoice<>(DataExposureProfile.REDACTED, "脱敏数据"));
        profile.addItem(new LocalizedChoice<>(DataExposureProfile.FULL_FIDELITY, "完整数据"));
        selectChoice(profile, dataAccessPolicy.profile());
        profile.addActionListener(event -> {
            LocalizedChoice<DataExposureProfile> selected = selectedChoice(profile);
            if (selected != null) {
                dataAccessPolicy.setProfile(selected.value());
                if (settings != null) {
                    settings.saveDataExposureProfile(selected.value());
                }
            }
        });
        addRow(content, row++, "证据内容", profile, null);

        JComboBox<LocalizedChoice<ScopeMode>> scopeMode = new JComboBox<>();
        scopeMode.addItem(new LocalizedChoice<>(ScopeMode.SUITE_SCOPE_ONLY, "仅 Burp 目标范围"));
        scopeMode.addItem(new LocalizedChoice<>(ScopeMode.ALL_PROXY_HISTORY, "全部历史记录"));
        selectChoice(scopeMode, dataAccessPolicy.scopeMode());
        scopeMode.addActionListener(event -> {
            LocalizedChoice<ScopeMode> selected = selectedChoice(scopeMode);
            if (selected != null) {
                dataAccessPolicy.setScopeMode(selected.value());
                if (settings != null) {
                    settings.saveScopeMode(selected.value());
                }
            }
        });
        addRow(content, row++, "流量范围", scopeMode, null);

        addSectionTitle(content, row++, "审计存储");
        auditPersistenceEnabled.setSelected(auditStore.persistenceEnabled());
        auditPersistenceEnabled.addActionListener(event -> {
            boolean enabled = auditPersistenceEnabled.isSelected();
            try {
                if (enabled) {
                    auditStore.enablePersistence(
                            EncryptedAuditJournal.defaultPath(),
                            configuration.bearerToken());
                }
                else {
                    auditStore.disablePersistence();
                }
                if (settings != null) {
                    settings.saveAuditPersistenceEnabled(enabled);
                }
            }
            catch (RuntimeException exception) {
                auditPersistenceEnabled.setSelected(auditStore.persistenceEnabled());
                if (settings != null) {
                    settings.saveAuditPersistenceEnabled(false);
                }
                log.error("Unable to change encrypted audit persistence", exception);
                auditPersistenceStatus.setText("启用失败；现有文件可能由其他 Token 加密，详情见扩展日志");
                return;
            }
            refreshAuditPersistenceStatus();
        });
        addRow(content, row++, "持久化审计", auditPersistenceEnabled, null);
        addRow(
                content,
                row++,
                "审计文件",
                readonlyField(EncryptedAuditJournal.defaultPath().toString()),
                null);
        addRow(content, row++, "保存状态", auditPersistenceStatus, null);

        addSectionTitle(content, row++, "AI 主动能力");
        JCheckBox activeRequests = policyCheckBox(
                "允许 AI 向当前 Burp 目标范围内的地址发送 HTTP 请求",
                dataAccessPolicy.activeRequestsEnabled(),
                enabled -> {
                    dataAccessPolicy.setActiveRequestsEnabled(enabled);
                    if (settings != null) {
                        settings.saveActiveRequestsEnabled(enabled);
                    }
                });
        addRow(content, row++, "主动 HTTP", activeRequests, null);

        JCheckBox activeWebSockets = policyCheckBox(
                "允许 AI 创建 WebSocket 连接并发送消息（仅限目标范围）",
                dataAccessPolicy.activeWebSocketsEnabled(),
                enabled -> {
                    dataAccessPolicy.setActiveWebSocketsEnabled(enabled);
                    if (settings != null) {
                        settings.saveActiveWebSocketsEnabled(enabled);
                    }
                });
        addRow(content, row++, "主动 WebSocket", activeWebSockets, null);

        JCheckBox scannerAudit = policyCheckBox(
                "允许 AI 对目标范围内的 HTTP 证据启动主动扫描（仅专业版）",
                dataAccessPolicy.scannerAuditEnabled(),
                enabled -> {
                    dataAccessPolicy.setScannerAuditEnabled(enabled);
                    if (settings != null) {
                        settings.saveScannerAuditEnabled(enabled);
                    }
                });
        addRow(content, row++, "主动扫描", scannerAudit, null);

        JCheckBox oast = policyCheckBox(
                "允许 AI 创建并轮询 Burp Collaborator 客户端（仅专业版）",
                dataAccessPolicy.oastEnabled(),
                enabled -> {
                    dataAccessPolicy.setOastEnabled(enabled);
                    if (settings != null) {
                        settings.saveOastEnabled(enabled);
                    }
                });
        addRow(content, row++, "Collaborator", oast, null);

        JLabel note = new JLabel(
                "提示：AI 主动请求不保证进入 Proxy history；请以“AI 发包记录”页签作为审计依据。");
        addRow(content, row++, "审计说明", note, null);

        GridBagConstraints filler = new GridBagConstraints();
        filler.gridx = 0;
        filler.gridy = row;
        filler.gridwidth = 3;
        filler.weightx = 1;
        filler.weighty = 1;
        filler.fill = GridBagConstraints.BOTH;
        content.add(new JPanel(), filler);
        return new JScrollPane(content);
    }

    private JComponent buildToolCallsTab() {
        JTable table = new JTable(toolCallModel);
        configureTable(table);
        table.setAutoCreateRowSorter(true);
        table.getSelectionModel().addListSelectionListener(event -> {
            if (!event.getValueIsAdjusting() && table.getSelectedRow() >= 0) {
                int modelRow = table.convertRowIndexToModel(table.getSelectedRow());
                McpAuditStore.ToolCallEntry entry = toolCallModel.entryAt(modelRow);
                selectedToolCallId = entry.id();
                showToolCallEntry(entry);
            }
        });

        JPanel toolbar = new JPanel(new BorderLayout());
        JLabel explanation = new JLabel("记录所有工具调用和资源读取；“主动”表示可能改变目标或 Burp 状态。");
        toolbar.add(explanation, BorderLayout.WEST);
        revealSensitiveToolDetails.setToolTipText("显示审计存储中的完整参数和结果，包括认证信息与消息内容。");
        revealSensitiveToolDetails.addActionListener(event -> refreshSelectedToolCall());
        JButton clear = new JButton("清空调用记录");
        clear.addActionListener(event -> {
            auditStore.clearToolCalls();
            selectedToolCallId = -1;
            clearToolCallDetails("暂无 MCP 调用。连接 AI 客户端并调用工具后，这里会实时显示记录。");
        });
        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 0));
        buttons.add(revealSensitiveToolDetails);
        buttons.add(clear);
        toolbar.add(buttons, BorderLayout.EAST);

        clearToolCallDetails("暂无 MCP 调用。连接 AI 客户端并调用工具后，这里会实时显示记录。");
        JTabbedPane detailTabs = new JTabbedPane();
        detailTabs.addTab("概览", textDetailPanel(toolCallOverview, "复制概览"));
        detailTabs.addTab("输入", textDetailPanel(toolCallInput, "复制输入"));
        detailTabs.addTab("输出", textDetailPanel(toolCallOutput, "复制输出"));
        detailTabs.addTab("关联活动", textDetailPanel(toolCallRelatedActivity, "复制关联活动"));
        detailTabs.addTab("异步事件", buildAuditEventsPanel());
        JSplitPane split = new JSplitPane(
                JSplitPane.VERTICAL_SPLIT,
                new JScrollPane(table),
                detailTabs);
        split.setResizeWeight(0.62);
        split.setDividerLocation(360);

        JPanel panel = new JPanel(new BorderLayout(0, 6));
        panel.setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));
        panel.add(toolbar, BorderLayout.NORTH);
        panel.add(split, BorderLayout.CENTER);
        return panel;
    }

    private JComponent buildActiveHttpTab() {
        JTable table = new JTable(activeHttpModel);
        configureTable(table);
        table.setAutoCreateRowSorter(true);
        table.getSelectionModel().addListSelectionListener(event -> {
            if (!event.getValueIsAdjusting() && table.getSelectedRow() >= 0) {
                int modelRow = table.convertRowIndexToModel(table.getSelectedRow());
                showHttpEntry(activeHttpModel.entryAt(modelRow));
            }
        });

        JPanel toolbar = new JPanel(new BorderLayout());
        JLabel explanation = new JLabel("仅记录 AI 通过 MCP 发出的主动 HTTP；包括 timing compare 的每个样本。");
        toolbar.add(explanation, BorderLayout.WEST);
        sendToRepeaterButton.setEnabled(false);
        sendToRepeaterButton.addActionListener(event -> sendSelectedToRepeater());
        addToSiteMapButton.setEnabled(false);
        addToSiteMapButton.addActionListener(event -> addSelectedToSiteMap());
        JButton clear = new JButton("清空发包记录");
        clear.addActionListener(event -> {
            auditStore.clearActiveHttp();
            selectedHttpEntry = null;
            sendToRepeaterButton.setEnabled(false);
            addToSiteMapButton.setEnabled(false);
            requestEditor.setRequest(null);
            responseEditor.setResponse(null);
            httpDetailStatus.setText("暂无 AI 主动请求。需在服务概览中启用“主动 HTTP”后调用 http_send。 ");
        });
        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 0));
        buttons.add(sendToRepeaterButton);
        buttons.add(addToSiteMapButton);
        buttons.add(clear);
        toolbar.add(buttons, BorderLayout.EAST);

        JTabbedPane editors = new JTabbedPane();
        editors.addTab("请求", requestEditor.uiComponent());
        editors.addTab("响应", responseEditor.uiComponent());
        JPanel details = new JPanel(new BorderLayout(0, 4));
        details.add(httpDetailStatus, BorderLayout.NORTH);
        details.add(editors, BorderLayout.CENTER);

        JSplitPane split = new JSplitPane(
                JSplitPane.VERTICAL_SPLIT,
                new JScrollPane(table),
                details);
        split.setResizeWeight(0.45);
        split.setDividerLocation(280);

        JPanel panel = new JPanel(new BorderLayout(0, 6));
        panel.setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));
        panel.add(toolbar, BorderLayout.NORTH);
        panel.add(split, BorderLayout.CENTER);
        return panel;
    }

    private void showHttpEntry(McpAuditStore.ActiveHttpEntry entry) {
        selectedHttpEntry = entry;
        HttpService service = HttpService.httpService(entry.host(), entry.port(), entry.secure());
        requestEditor.setRequest(HttpRequest.httpRequest(service, ByteArray.byteArray(entry.requestBytes())));
        responseEditor.setResponse(entry.responseBytes().length == 0
                ? null
                : HttpResponse.httpResponse(ByteArray.byteArray(entry.responseBytes())));
        sendToRepeaterButton.setEnabled(true);
        addToSiteMapButton.setEnabled(true);
        String result = entry.error() == null
                ? "HTTP " + (entry.statusCode() == null ? "无响应" : entry.statusCode())
                : "失败：" + entry.error();
        String operation = entry.operationId() == null ? "未关联调用" : "调用 #" + entry.operationId();
        httpDetailStatus.setText(
                entry.protocolMode() + " · " + result + " · " + entry.durationMs() + " ms · " + operation);
    }

    private void sendSelectedToRepeater() {
        McpAuditStore.ActiveHttpEntry entry = selectedHttpEntry;
        if (entry == null) {
            return;
        }
        HttpService service = HttpService.httpService(entry.host(), entry.port(), entry.secure());
        HttpRequest request = HttpRequest.httpRequest(service, ByteArray.byteArray(entry.requestBytes()));
        api.repeater().sendToRepeater(request, "MCP-" + entry.method());
    }

    private void addSelectedToSiteMap() {
        McpAuditStore.ActiveHttpEntry entry = selectedHttpEntry;
        if (entry == null) {
            return;
        }
        HttpService service = HttpService.httpService(entry.host(), entry.port(), entry.secure());
        HttpRequest request = HttpRequest.httpRequest(service, ByteArray.byteArray(entry.requestBytes()));
        HttpResponse response = entry.responseBytes().length == 0
                ? HttpResponse.httpResponse()
                : HttpResponse.httpResponse(ByteArray.byteArray(entry.responseBytes()));
        HttpRequestResponse requestResponse = HttpRequestResponse.httpRequestResponse(request, response);
        requestResponse.annotations().setNotes("[MCP] AI 主动 HTTP 请求");
        api.siteMap().add(requestResponse);
        httpDetailStatus.setText("已加入 Site map · " + entry.url());
    }

    private void toggleServer() {
        startStopButton.setEnabled(false);
        Thread thread = new Thread(() -> {
            try {
                if (server.state() == ServerState.RUNNING) {
                    server.stop();
                }
                else {
                    server.start();
                }
            }
            catch (RuntimeException exception) {
                log.error("Unable to change MCP server state", exception);
            }
            finally {
                SwingUtilities.invokeLater(this::refresh);
            }
        }, "burp-mcp-server-toggle");
        thread.setDaemon(true);
        thread.start();
    }

    private void refresh() {
        ServerState state = server.state();
        stateValue.setText(localizedState(state));
        startStopButton.setText(state == ServerState.RUNNING ? "停止服务" : "启动服务");
        startStopButton.setEnabled(state != ServerState.STARTING && state != ServerState.STOPPING);

        McpAuditStore.Snapshot snapshot = auditStore.snapshot();
        toolCallCount.setText(String.valueOf(snapshot.toolCalls().size()));
        activeHttpCount.setText(String.valueOf(snapshot.activeHttpEntries().size()));
        refreshAuditPersistenceStatus();
        if (snapshot.version() != displayedAuditVersion) {
            toolCallModel.setEntries(snapshot.toolCalls());
            activeHttpModel.setEntries(snapshot.activeHttpEntries());
            displayedAuditVersion = snapshot.version();
            refreshSelectedToolCall();
        }
    }

    private void refreshAuditPersistenceStatus() {
        McpAuditStore.PersistenceStatus persistence = auditStore.persistenceStatus();
        auditPersistenceEnabled.setSelected(persistence.enabled());
        if (!persistence.enabled()) {
            auditPersistenceStatus.setText("已关闭（默认）；审计仅保存在当前 Burp 进程内");
            return;
        }
        String state = switch (persistence.state()) {
            case IDLE -> "等待首次保存";
            case PENDING -> "等待保存";
            case SAVING -> "正在保存";
            case SAVED -> "已加密保存";
            case ERROR -> "保存失败";
        };
        if (persistence.lastSavedAt() != null) {
            state += " · " + TIME_FORMAT.format(persistence.lastSavedAt());
        }
        if (persistence.lastError() != null) {
            state += " · " + truncateForLabel(persistence.lastError(), 120);
        }
        auditPersistenceStatus.setText(state);
    }

    private static String truncateForLabel(String value, int limit) {
        return value.length() <= limit ? value : value.substring(0, limit) + "…";
    }

    private void refreshSelectedToolCall() {
        if (selectedToolCallId < 0) {
            return;
        }
        McpAuditStore.ToolCallEntry entry = toolCallModel.entryById(selectedToolCallId);
        if (entry == null) {
            selectedToolCallId = -1;
            clearToolCallDetails("所选调用已被清除或淘汰。");
            return;
        }
        showToolCallEntry(entry);
    }

    private void showToolCallEntry(McpAuditStore.ToolCallEntry entry) {
        McpAuditStore.AuditDetail detail = entry.detail();
        boolean reveal = revealSensitiveToolDetails.isSelected();
        toolCallOverview.setText(toolCallOverview(entry));
        toolCallInput.setText(reveal ? detail.fullArguments() : detail.redactedArguments());
        toolCallOutput.setText(reveal ? detail.fullResult() : detail.redactedResult());
        toolCallRelatedActivity.setText(relatedActivity(entry));
        showAuditEvents(entry, reveal);
        toolCallOverview.setCaretPosition(0);
        toolCallInput.setCaretPosition(0);
        toolCallOutput.setCaretPosition(0);
        toolCallRelatedActivity.setCaretPosition(0);
    }

    private void clearToolCallDetails(String message) {
        toolCallOverview.setText(message);
        toolCallInput.setText(message);
        toolCallOutput.setText(message);
        toolCallRelatedActivity.setText(message);
        auditEventModel.setEntries(List.of());
        auditEventDetails.setText(message);
        displayedEventOperationId = -1;
        selectedAuditEventId = -1;
    }

    private static String toolCallOverview(McpAuditStore.ToolCallEntry entry) {
        String detailState = entry.detail().evicted()
                ? "详情已因存储预算限制被淘汰"
                : (entry.detail().argumentsTruncated() || entry.detail().resultTruncated()
                        ? "部分详情达到单字段上限"
                        : "完整详情已保留");
        return "调用 ID：#" + entry.id() + '\n'
                + "时间：" + TIME_FORMAT.format(entry.startedAt()) + '\n'
                + "客户端：" + entry.client() + '\n'
                + "会话：" + entry.sessionId() + '\n'
                + "工具：" + entry.toolName() + '\n'
                + "类型：" + localizedKind(entry.kind()) + '\n'
                + "目标：" + entry.target() + '\n'
                + "状态：" + localizedOperationStatus(entry.status()) + '\n'
                + "耗时：" + entry.durationMs() + " ms\n"
                + "证据：" + detailState + '\n'
                + "关联标识：" + entry.correlations().size() + " 个\n\n"
                + "参数摘要：\n" + entry.argumentsSummary() + "\n\n"
                + "结果摘要：\n" + entry.resultSummary();
    }

    private String relatedActivity(McpAuditStore.ToolCallEntry entry) {
        List<McpAuditStore.ToolCallEntry> relatedCalls = auditStore.relatedToolCalls(entry.id());
        List<McpAuditStore.ActiveHttpEntry> httpEntries = activeHttpModel.entriesForOperation(entry.id());
        List<McpAuditStore.AuditEventEntry> events = auditStore.relatedEvents(entry.id());
        StringBuilder value = new StringBuilder();

        value.append("关联标识（").append(entry.correlations().size()).append("）\n");
        if (entry.correlations().isEmpty()) {
            value.append("暂无 artifact、task、session 或 OAST 关联标识。\n");
        }
        else {
            for (McpAuditStore.CorrelationRef reference : entry.correlations()) {
                value.append("- ")
                        .append(localizedCorrelationKind(reference.kind()))
                        .append(": ")
                        .append(reference.value())
                        .append('\n');
            }
        }

        value.append("\n相关 MCP 调用（").append(relatedCalls.size()).append("）\n");
        if (relatedCalls.isEmpty()) {
            value.append("暂无使用相同关联标识的其他调用。\n");
        }
        else {
            for (McpAuditStore.ToolCallEntry related : relatedCalls) {
                value.append("- ")
                        .append(TIME_FORMAT.format(related.startedAt()))
                        .append(" · #").append(related.id())
                        .append(" · ").append(related.toolName())
                        .append(" · ").append(localizedOperationStatus(related.status()))
                        .append(" · ").append(related.target())
                        .append('\n');
            }
        }

        value.append("\n主动 HTTP 子步骤（").append(httpEntries.size()).append("）\n");
        if (httpEntries.isEmpty()) {
            value.append("本调用没有通过主动 HTTP gateway 发送请求。\n");
        }
        else {
            for (McpAuditStore.ActiveHttpEntry http : httpEntries) {
                String result = http.error() != null
                        ? "失败"
                        : http.statusCode() == null ? "无响应" : "HTTP " + http.statusCode();
                value.append("- ")
                        .append(TIME_FORMAT.format(http.observedAt()))
                        .append(" · 发包 #").append(http.id())
                        .append(" · ").append(http.method())
                        .append(' ').append(http.url())
                        .append(" · ").append(result)
                        .append(" · ").append(http.durationMs()).append(" ms")
                        .append('\n');
            }
            value.append("\n在“AI 发包记录”页签选择对应发包，可查看精确请求与响应。\n");
        }
        value.append("\n异步事件（").append(events.size()).append("）\n")
                .append(events.isEmpty()
                        ? "暂无 WebSocket listener 或 Scanner 状态事件。\n"
                        : "在“异步事件”页签选择事件，可查看完整属性。\n");
        return value.toString();
    }

    private static JComponent textDetailPanel(JTextArea area, String copyLabel) {
        JPanel panel = new JPanel(new BorderLayout());
        JButton copyButton = new JButton(copyLabel);
        copyButton.addActionListener(event -> copy(area.getText()));
        JPanel toolbar = new JPanel(new FlowLayout(FlowLayout.RIGHT, 0, 0));
        toolbar.setBorder(BorderFactory.createEmptyBorder(4, 4, 4, 4));
        toolbar.add(copyButton);
        panel.add(toolbar, BorderLayout.NORTH);
        panel.add(new JScrollPane(area), BorderLayout.CENTER);
        return panel;
    }

    private JComponent buildAuditEventsPanel() {
        auditEventTable = new JTable(auditEventModel);
        configureTable(auditEventTable);
        auditEventTable.setAutoCreateRowSorter(true);
        auditEventTable.getSelectionModel().addListSelectionListener(event -> {
            if (!event.getValueIsAdjusting() && auditEventTable.getSelectedRow() >= 0) {
                int modelRow = auditEventTable.convertRowIndexToModel(auditEventTable.getSelectedRow());
                McpAuditStore.AuditEventEntry entry = auditEventModel.entryAt(modelRow);
                selectedAuditEventId = entry.id();
                showAuditEvent(entry, revealSensitiveToolDetails.isSelected());
            }
        });

        JButton copyButton = new JButton("复制事件详情");
        copyButton.addActionListener(event -> copy(auditEventDetails.getText()));
        JPanel detailToolbar = new JPanel(new FlowLayout(FlowLayout.RIGHT, 0, 0));
        detailToolbar.setBorder(BorderFactory.createEmptyBorder(4, 4, 4, 4));
        detailToolbar.add(copyButton);
        JPanel details = new JPanel(new BorderLayout());
        details.add(detailToolbar, BorderLayout.NORTH);
        details.add(new JScrollPane(auditEventDetails), BorderLayout.CENTER);

        auditEventDetails.setText("选择一条异步事件查看完整属性。WebSocket 收帧和 Scanner 状态变化会显示在这里。");
        JSplitPane split = new JSplitPane(
                JSplitPane.VERTICAL_SPLIT,
                new JScrollPane(auditEventTable),
                details);
        split.setResizeWeight(0.5);
        split.setDividerLocation(180);
        return split;
    }

    private void showAuditEvents(McpAuditStore.ToolCallEntry operation, boolean reveal) {
        boolean operationChanged = displayedEventOperationId != operation.id();
        List<McpAuditStore.AuditEventEntry> events = auditStore.relatedEvents(operation.id());
        auditEventModel.setEntries(events);
        displayedEventOperationId = operation.id();
        if (operationChanged) {
            selectedAuditEventId = -1;
            if (auditEventTable != null) {
                auditEventTable.clearSelection();
            }
            auditEventDetails.setText(events.isEmpty()
                    ? "暂无关联异步事件。WebSocket 收帧、连接关闭或 Scanner 状态变化后会在此实时出现。"
                    : "共 " + events.size() + " 条关联异步事件。选择一行查看完整属性。");
            return;
        }
        McpAuditStore.AuditEventEntry selected = auditEventModel.entryById(selectedAuditEventId);
        if (selected != null) {
            showAuditEvent(selected, reveal);
        }
        else if (events.isEmpty()) {
            auditEventDetails.setText(
                    "暂无关联异步事件。WebSocket 收帧、连接关闭或 Scanner 状态变化后会在此实时出现。");
        }
    }

    private void showAuditEvent(McpAuditStore.AuditEventEntry event, boolean reveal) {
        String detailState = event.truncated() ? "部分属性达到事件详情上限" : "完整属性已保留";
        auditEventDetails.setText(
                "事件 ID：#" + event.id() + '\n'
                        + "父调用：" + (event.parentOperationId() == null
                                ? "未绑定"
                                : "#" + event.parentOperationId()) + '\n'
                        + "时间：" + TIME_FORMAT.format(event.observedAt()) + '\n'
                        + "类别：" + localizedEventCategory(event.category()) + '\n'
                        + "事件：" + event.action() + '\n'
                        + "摘要：" + event.summary() + '\n'
                        + "证据：" + detailState + "\n\n"
                        + (reveal ? event.fullDetails() : event.redactedDetails()));
        auditEventDetails.setCaretPosition(0);
    }

    private static JTextArea detailArea() {
        JTextArea area = new JTextArea();
        area.setEditable(false);
        area.setLineWrap(true);
        area.setWrapStyleWord(true);
        area.setFont(new Font(Font.MONOSPACED, Font.PLAIN, area.getFont().getSize()));
        area.setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));
        return area;
    }

    private static void configureTable(JTable table) {
        table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        table.setAutoResizeMode(JTable.AUTO_RESIZE_LAST_COLUMN);
        table.setFillsViewportHeight(true);
        table.setRowHeight(Math.max(table.getRowHeight(), 22));
        DefaultTableCellRenderer center = new DefaultTableCellRenderer();
        center.setHorizontalAlignment(SwingConstants.CENTER);
        for (int column : new int[]{0, 2, 4, 5, 7}) {
            if (column < table.getColumnCount()) {
                table.getColumnModel().getColumn(column).setCellRenderer(center);
            }
        }
    }

    private static String localizedState(ServerState state) {
        return switch (state) {
            case STOPPED -> "已停止";
            case STARTING -> "启动中";
            case RUNNING -> "运行中";
            case STOPPING -> "停止中";
            case FAILED -> "启动失败";
        };
    }

    private static String localizedKind(McpAuditStore.ToolKind kind) {
        return switch (kind) {
            case READ_ONLY -> "只读";
            case ACTIVE -> "主动";
            case CONTROL -> "控制";
        };
    }

    private static String localizedOperationStatus(McpAuditStore.OperationStatus status) {
        return switch (status) {
            case RUNNING -> "执行中";
            case SUCCEEDED -> "成功";
            case FAILED -> "失败";
        };
    }

    private static String localizedCorrelationKind(McpAuditStore.CorrelationKind kind) {
        return switch (kind) {
            case ARTIFACT -> "证据 artifact";
            case RESOURCE -> "资源 URI";
            case SCANNER_TASK -> "Scanner task";
            case SCANNER_ISSUE -> "Scanner issue";
            case WEBSOCKET_SESSION -> "WebSocket session";
            case OAST_CLIENT -> "OAST client";
            case OAST_INTERACTION -> "OAST interaction";
            case OPERATOR_SELECTION -> "Operator selection";
        };
    }

    private static String localizedEventCategory(com.burpsuitemcp.port.AuditEventSink.Category category) {
        return switch (category) {
            case WEBSOCKET -> "WebSocket";
            case SCANNER -> "Scanner";
        };
    }

    private static JTextField readonlyField(String value) {
        JTextField field = new JTextField(value, 56);
        field.setEditable(false);
        field.setCaretPosition(0);
        return field;
    }

    private static JCheckBox policyCheckBox(
            String text,
            boolean selected,
            java.util.function.Consumer<Boolean> changeHandler) {
        JCheckBox checkBox = new JCheckBox(text, selected);
        checkBox.addActionListener(event -> changeHandler.accept(checkBox.isSelected()));
        return checkBox;
    }

    private static void addSectionTitle(JPanel panel, int row, String title) {
        JLabel label = new JLabel(title);
        label.setFont(label.getFont().deriveFont(Font.BOLD));
        GridBagConstraints constraints = new GridBagConstraints();
        constraints.gridx = 0;
        constraints.gridy = row;
        constraints.gridwidth = 3;
        constraints.weightx = 1;
        constraints.fill = GridBagConstraints.HORIZONTAL;
        constraints.anchor = GridBagConstraints.LINE_START;
        constraints.insets = new Insets(row == 0 ? 0 : 14, 0, 6, 0);
        panel.add(label, constraints);
    }

    private static void addRow(JPanel panel, int row, String label, JComponent value, JComponent action) {
        GridBagConstraints labelConstraints = new GridBagConstraints();
        labelConstraints.gridx = 0;
        labelConstraints.gridy = row;
        labelConstraints.anchor = GridBagConstraints.LINE_START;
        labelConstraints.insets = new Insets(4, 0, 4, 12);
        panel.add(new JLabel(label), labelConstraints);

        GridBagConstraints valueConstraints = new GridBagConstraints();
        valueConstraints.gridx = 1;
        valueConstraints.gridy = row;
        valueConstraints.weightx = 1;
        valueConstraints.fill = GridBagConstraints.HORIZONTAL;
        valueConstraints.insets = new Insets(4, 0, 4, 8);
        panel.add(value, valueConstraints);

        if (action != null) {
            GridBagConstraints actionConstraints = new GridBagConstraints();
            actionConstraints.gridx = 2;
            actionConstraints.gridy = row;
            actionConstraints.anchor = GridBagConstraints.LINE_START;
            actionConstraints.insets = new Insets(4, 0, 4, 0);
            panel.add(action, actionConstraints);
        }
    }

    private static void copy(String value) {
        Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(value), null);
    }

    @SuppressWarnings("unchecked")
    private static <T> LocalizedChoice<T> selectedChoice(JComboBox<LocalizedChoice<T>> comboBox) {
        return (LocalizedChoice<T>) comboBox.getSelectedItem();
    }

    private static <T> void selectChoice(JComboBox<LocalizedChoice<T>> comboBox, T value) {
        for (int index = 0; index < comboBox.getItemCount(); index++) {
            LocalizedChoice<T> choice = comboBox.getItemAt(index);
            if (choice.value().equals(value)) {
                comboBox.setSelectedIndex(index);
                return;
            }
        }
    }

    @Override
    public void close() {
        refreshTimer.stop();
    }

    private record LocalizedChoice<T>(T value, String label) {
        @Override
        public String toString() {
            return label;
        }
    }

    private static final class ToolCallTableModel extends AbstractTableModel {

        private static final String[] COLUMNS = {"时间", "工具", "类型", "客户端", "结果", "耗时", "目标"};
        private List<McpAuditStore.ToolCallEntry> entries = List.of();

        void setEntries(List<McpAuditStore.ToolCallEntry> entries) {
            this.entries = entries;
            fireTableDataChanged();
        }

        McpAuditStore.ToolCallEntry entryAt(int row) {
            return entries.get(row);
        }

        McpAuditStore.ToolCallEntry entryById(long identifier) {
            return entries.stream()
                    .filter(entry -> entry.id() == identifier)
                    .findFirst()
                    .orElse(null);
        }

        @Override
        public int getRowCount() {
            return entries.size();
        }

        @Override
        public int getColumnCount() {
            return COLUMNS.length;
        }

        @Override
        public String getColumnName(int column) {
            return COLUMNS[column];
        }

        @Override
        public Object getValueAt(int row, int column) {
            McpAuditStore.ToolCallEntry entry = entries.get(row);
            return switch (column) {
                case 0 -> TIME_FORMAT.format(entry.startedAt());
                case 1 -> entry.toolName();
                case 2 -> localizedKind(entry.kind());
                case 3 -> entry.client();
                case 4 -> localizedOperationStatus(entry.status());
                case 5 -> entry.status() == McpAuditStore.OperationStatus.RUNNING
                        ? "—"
                        : entry.durationMs() + " ms";
                case 6 -> entry.target();
                default -> "";
            };
        }
    }

    private static final class AuditEventTableModel extends AbstractTableModel {

        private static final String[] COLUMNS = {"时间", "类别", "事件", "摘要", "父调用"};
        private List<McpAuditStore.AuditEventEntry> entries = List.of();

        void setEntries(List<McpAuditStore.AuditEventEntry> entries) {
            this.entries = entries;
            fireTableDataChanged();
        }

        McpAuditStore.AuditEventEntry entryAt(int row) {
            return entries.get(row);
        }

        McpAuditStore.AuditEventEntry entryById(long identifier) {
            return entries.stream()
                    .filter(entry -> entry.id() == identifier)
                    .findFirst()
                    .orElse(null);
        }

        @Override
        public int getRowCount() {
            return entries.size();
        }

        @Override
        public int getColumnCount() {
            return COLUMNS.length;
        }

        @Override
        public String getColumnName(int column) {
            return COLUMNS[column];
        }

        @Override
        public Object getValueAt(int row, int column) {
            McpAuditStore.AuditEventEntry entry = entries.get(row);
            return switch (column) {
                case 0 -> TIME_FORMAT.format(entry.observedAt());
                case 1 -> localizedEventCategory(entry.category());
                case 2 -> entry.action();
                case 3 -> entry.summary();
                case 4 -> entry.parentOperationId() == null ? "-" : "#" + entry.parentOperationId();
                default -> "";
            };
        }
    }

    private static final class ActiveHttpTableModel extends AbstractTableModel {

        private static final String[] COLUMNS = {
                "时间", "方法", "URL", "状态", "响应大小", "耗时", "协议", "来源调用"};
        private List<McpAuditStore.ActiveHttpEntry> entries = List.of();

        void setEntries(List<McpAuditStore.ActiveHttpEntry> entries) {
            this.entries = entries;
            fireTableDataChanged();
        }

        McpAuditStore.ActiveHttpEntry entryAt(int row) {
            return entries.get(row);
        }

        List<McpAuditStore.ActiveHttpEntry> entriesForOperation(long operationId) {
            return entries.stream()
                    .filter(entry -> entry.operationId() != null && entry.operationId() == operationId)
                    .sorted(java.util.Comparator.comparing(McpAuditStore.ActiveHttpEntry::observedAt))
                    .toList();
        }

        @Override
        public int getRowCount() {
            return entries.size();
        }

        @Override
        public int getColumnCount() {
            return COLUMNS.length;
        }

        @Override
        public String getColumnName(int column) {
            return COLUMNS[column];
        }

        @Override
        public Object getValueAt(int row, int column) {
            McpAuditStore.ActiveHttpEntry entry = entries.get(row);
            return switch (column) {
                case 0 -> TIME_FORMAT.format(entry.observedAt());
                case 1 -> entry.method();
                case 2 -> entry.url();
                case 3 -> entry.error() != null ? "失败" : entry.statusCode();
                case 4 -> entry.responseLength();
                case 5 -> entry.durationMs() + " ms";
                case 6 -> entry.protocolMode();
                case 7 -> entry.operationId() == null ? "-" : "#" + entry.operationId();
                default -> "";
            };
        }
    }
}
