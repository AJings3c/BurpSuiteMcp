package com.burpsuitemcp.montoya;

import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.scanner.AuditConfiguration;
import burp.api.montoya.scanner.BuiltInAuditConfiguration;
import burp.api.montoya.scanner.Scanner;
import burp.api.montoya.scanner.audit.Audit;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scope.Scope;
import com.burpsuitemcp.port.ScannerAuditCommand;
import com.burpsuitemcp.port.ScannerAuditGateway;
import com.burpsuitemcp.port.ScannerAuditSnapshot;
import com.burpsuitemcp.port.ScannerIssueData;

import java.util.List;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicBoolean;

import static burp.api.montoya.core.ByteArray.byteArray;
import static burp.api.montoya.http.HttpService.httpService;
import static burp.api.montoya.http.message.requests.HttpRequest.httpRequest;
import static burp.api.montoya.scanner.AuditConfiguration.auditConfiguration;

public final class MontoyaScannerAuditGateway implements ScannerAuditGateway {

    private final Scanner scanner;
    private final Scope scope;
    private final MontoyaScannerIssueGateway issueMapper;

    public MontoyaScannerAuditGateway(
            Scanner scanner,
            Scope scope,
            MontoyaScannerIssueGateway issueMapper) {
        this.scanner = Objects.requireNonNull(scanner);
        this.scope = Objects.requireNonNull(scope);
        this.issueMapper = Objects.requireNonNull(issueMapper);
    }

    @Override
    public boolean isInScope(ScannerAuditCommand command) {
        HttpRequest request = createRequest(command);
        String origin = (command.secure() ? "https" : "http")
                + "://" + uriHost(command.host()) + ':' + command.port() + '/';
        return scope.isInScope(origin) && scope.isInScope(request.url());
    }

    @Override
    public Task start(ScannerAuditCommand command) {
        HttpRequest request = createRequest(command);
        AuditConfiguration configuration = auditConfiguration(
                BuiltInAuditConfiguration.LEGACY_ACTIVE_AUDIT_CHECKS);
        Audit audit = scanner.startAudit(configuration);
        try {
            audit.addRequest(request);
        }
        catch (RuntimeException exception) {
            audit.delete();
            throw exception;
        }
        return new MontoyaTask(audit, issueMapper);
    }

    private static HttpRequest createRequest(ScannerAuditCommand command) {
        HttpService service = httpService(command.host(), command.port(), command.secure());
        return httpRequest(service, byteArray(command.requestBytes()));
    }

    private static String uriHost(String host) {
        return host.contains(":") && !host.startsWith("[") ? '[' + host + ']' : host;
    }

    private static final class MontoyaTask implements Task {

        private final Audit audit;
        private final MontoyaScannerIssueGateway issueMapper;
        private final AtomicBoolean cancelled = new AtomicBoolean();

        private MontoyaTask(Audit audit, MontoyaScannerIssueGateway issueMapper) {
            this.audit = audit;
            this.issueMapper = issueMapper;
        }

        @Override
        public ScannerAuditSnapshot snapshot(int maximumIssues) {
            if (cancelled.get()) {
                throw new IllegalStateException("Scanner audit has been cancelled");
            }
            List<AuditIssue> allIssues = audit.issues();
            List<ScannerIssueData> issues = allIssues.stream()
                    .limit(maximumIssues)
                    .map(issueMapper::toData)
                    .toList();
            return new ScannerAuditSnapshot(
                    audit.statusMessage(),
                    audit.requestCount(),
                    audit.errorCount(),
                    audit.insertionPointCount(),
                    allIssues.size(),
                    issues);
        }

        @Override
        public void cancel() {
            if (cancelled.compareAndSet(false, true)) {
                audit.delete();
            }
        }
    }
}
