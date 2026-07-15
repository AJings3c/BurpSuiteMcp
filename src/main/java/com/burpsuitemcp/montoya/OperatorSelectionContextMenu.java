package com.burpsuitemcp.montoya;

import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.handler.TimingData;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import com.burpsuitemcp.application.OperatorSelectionStore;
import com.burpsuitemcp.port.HttpExchangeData;
import com.burpsuitemcp.support.RuntimeLog;

import javax.swing.JMenuItem;
import java.awt.Component;
import java.time.Duration;
import java.time.Instant;
import java.time.ZonedDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

public final class OperatorSelectionContextMenu implements ContextMenuItemsProvider {

    private final OperatorSelectionStore store;
    private final RuntimeLog log;

    public OperatorSelectionContextMenu(OperatorSelectionStore store, RuntimeLog log) {
        this.store = Objects.requireNonNull(store);
        this.log = Objects.requireNonNull(log);
    }

    @Override
    public List<Component> provideMenuItems(ContextMenuEvent event) {
        List<HttpRequestResponse> selected = new ArrayList<>(event.selectedRequestResponses());
        if (selected.isEmpty()) {
            event.messageEditorRequestResponse().ifPresent(editor -> selected.add(editor.requestResponse()));
        }
        if (selected.isEmpty()) {
            return List.of();
        }

        String source = event.toolType().name() + ':' + event.invocationType().name();
        JMenuItem item = new JMenuItem("Expose selected HTTP message(s) to MCP");
        item.addActionListener(ignored -> {
            Thread thread = new Thread(
                    () -> capture(source, selected),
                    "burp-mcp-capture-selection");
            thread.setDaemon(true);
            thread.start();
        });
        return List.of(item);
    }

    private void capture(String source, List<HttpRequestResponse> selected) {
        try {
            List<HttpExchangeData> exchanges = selected.stream()
                    .limit(100)
                    .map(OperatorSelectionContextMenu::toData)
                    .toList();
            OperatorSelectionStore.Selection selection = store.capture(source, exchanges);
            log.info("Captured " + selection.exchanges().size()
                    + " operator-selected HTTP message(s) for MCP selection "
                    + selection.selectionId());
        }
        catch (RuntimeException exception) {
            log.error("Unable to capture operator-selected HTTP messages", exception);
        }
    }

    private static HttpExchangeData toData(HttpRequestResponse exchange) {
        HttpRequest request = exchange.request();
        HttpResponse response = exchange.hasResponse() ? exchange.response() : null;
        HttpService service = exchange.httpService();
        TimingData timing = exchange.timingData().orElse(null);
        return new HttpExchangeData(
                timing == null ? Instant.now() : toInstant(timing.timeRequestSent()),
                request.isInScope(),
                null,
                new HttpExchangeData.Service(
                        service.host(), service.port(), service.secure(), service.ipAddress()),
                new HttpExchangeData.Request(
                        request.method(), request.url(), request.pathWithoutQuery(), request.query(),
                        request.httpVersion(),
                        request.contentType() == null ? null : request.contentType().name(),
                        headers(request.headers()), request.body().getBytes(), request.toByteArray().getBytes()),
                response == null ? null : new HttpExchangeData.Response(
                        response.statusCode(), response.reasonPhrase(), response.httpVersion(),
                        enumName(response.mimeType()), enumName(response.statedMimeType()),
                        enumName(response.inferredMimeType()), headers(response.headers()),
                        response.body().getBytes(), response.toByteArray().getBytes()),
                timing == null ? null : new HttpExchangeData.Timing(
                        toInstant(timing.timeRequestSent()),
                        durationMillis(timing.timeBetweenRequestSentAndStartOfResponse()),
                        durationMillis(timing.timeBetweenRequestSentAndEndOfResponse()),
                        null));
    }

    private static List<HttpExchangeData.Header> headers(List<HttpHeader> headers) {
        return headers.stream()
                .map(header -> new HttpExchangeData.Header(header.name(), header.value()))
                .toList();
    }

    private static String enumName(Enum<?> value) {
        return value == null ? null : value.name();
    }

    private static Instant toInstant(ZonedDateTime value) {
        return value == null ? null : value.toInstant();
    }

    private static Long durationMillis(Duration duration) {
        return duration == null ? null : duration.toMillis();
    }
}
