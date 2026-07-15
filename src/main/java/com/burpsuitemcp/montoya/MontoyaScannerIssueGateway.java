package com.burpsuitemcp.montoya;

import burp.api.montoya.collaborator.DnsDetails;
import burp.api.montoya.collaborator.HttpDetails;
import burp.api.montoya.collaborator.Interaction;
import burp.api.montoya.collaborator.SmtpDetails;
import burp.api.montoya.core.Marker;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.handler.TimingData;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueDefinition;
import burp.api.montoya.scope.Scope;
import burp.api.montoya.sitemap.SiteMap;
import com.burpsuitemcp.port.HttpExchangeData;
import com.burpsuitemcp.port.OastInteractionData;
import com.burpsuitemcp.port.ScannerIssueCriteria;
import com.burpsuitemcp.port.ScannerIssueData;
import com.burpsuitemcp.port.ScannerIssueGateway;
import com.burpsuitemcp.port.ScannerIssueSummary;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.time.Instant;
import java.time.ZonedDateTime;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;

public final class MontoyaScannerIssueGateway implements ScannerIssueGateway {

    private final SiteMap siteMap;
    private final Scope scope;

    public MontoyaScannerIssueGateway(SiteMap siteMap, Scope scope) {
        this.siteMap = Objects.requireNonNull(siteMap);
        this.scope = Objects.requireNonNull(scope);
    }

    @Override
    public List<ScannerIssueSummary> list(ScannerIssueCriteria criteria, int limit) {
        Objects.requireNonNull(criteria);
        if (limit < 1) {
            throw new IllegalArgumentException("limit must be positive");
        }
        return siteMap.issues().stream()
                .map(issue -> new IssueWithFingerprint(issue, fingerprint(issue)))
                .filter(value -> matches(value, criteria))
                .sorted(Comparator.comparing(IssueWithFingerprint::fingerprint))
                .limit(limit)
                .map(value -> toSummary(value.issue(), value.fingerprint()))
                .toList();
    }

    @Override
    public Optional<ScannerIssueData> find(String fingerprint) {
        return siteMap.issues().stream()
                .filter(issue -> fingerprint(issue).equals(fingerprint))
                .findFirst()
                .map(issue -> toData(issue, fingerprint));
    }

    private boolean matches(IssueWithFingerprint value, ScannerIssueCriteria criteria) {
        AuditIssue issue = value.issue();
        if (criteria.afterFingerprint() != null
                && value.fingerprint().compareTo(criteria.afterFingerprint()) <= 0) {
            return false;
        }
        String host = issue.httpService() == null ? null : issue.httpService().host();
        if (hasText(criteria.host()) && !containsIgnoreCase(host, criteria.host())) {
            return false;
        }
        if (hasText(criteria.severity())
                && !issue.severity().name().equalsIgnoreCase(criteria.severity())) {
            return false;
        }
        if (hasText(criteria.confidence())
                && !issue.confidence().name().equalsIgnoreCase(criteria.confidence())) {
            return false;
        }
        boolean inScope = isInScope(issue.baseUrl());
        if (criteria.inScope() != null && criteria.inScope() != inScope) {
            return false;
        }
        if (hasText(criteria.searchText())) {
            String haystack = nullToEmpty(issue.name()) + '\n'
                    + nullToEmpty(issue.baseUrl()) + '\n'
                    + nullToEmpty(issue.detail()) + '\n'
                    + nullToEmpty(issue.remediation());
            return containsIgnoreCase(haystack, criteria.searchText());
        }
        return true;
    }

    private ScannerIssueSummary toSummary(AuditIssue issue, String fingerprint) {
        AuditIssueDefinition definition = issue.definition();
        return new ScannerIssueSummary(
                fingerprint,
                issue.name(),
                issue.baseUrl(),
                issue.httpService() == null ? null : issue.httpService().host(),
                issue.severity().name(),
                issue.confidence().name(),
                isInScope(issue.baseUrl()),
                issue.requestResponses().size(),
                issue.collaboratorInteractions().size(),
                definition == null ? -1 : definition.typeIndex());
    }

    private ScannerIssueData toData(AuditIssue issue, String fingerprint) {
        ScannerIssueSummary summary = toSummary(issue, fingerprint);
        AuditIssueDefinition definition = issue.definition();
        HttpService service = issue.httpService();
        List<ScannerIssueData.ScannerHttpEvidence> evidence = issue.requestResponses().stream()
                .map(this::toScannerEvidence)
                .toList();
        List<OastInteractionData> interactions = issue.collaboratorInteractions().stream()
                .map(this::toInteractionData)
                .toList();
        return new ScannerIssueData(
                summary,
                issue.detail(),
                issue.remediation(),
                definition == null ? null : definition.name(),
                definition == null ? null : definition.background(),
                definition == null ? null : definition.remediation(),
                definition == null || definition.typicalSeverity() == null
                        ? null
                        : definition.typicalSeverity().name(),
                service == null ? null : new HttpExchangeData.Service(
                        service.host(), service.port(), service.secure(), service.ipAddress()),
                evidence,
                interactions);
    }

    ScannerIssueData toData(AuditIssue issue) {
        return toData(issue, fingerprint(issue));
    }

    private ScannerIssueData.ScannerHttpEvidence toScannerEvidence(HttpRequestResponse exchange) {
        return new ScannerIssueData.ScannerHttpEvidence(
                toHttpExchange(exchange, null, scope.isInScope(exchange.request().url())),
                markers(exchange.requestMarkers()),
                markers(exchange.responseMarkers()));
    }

    private OastInteractionData toInteractionData(Interaction interaction) {
        DnsDetails dns = interaction.dnsDetails().orElse(null);
        HttpDetails http = interaction.httpDetails().orElse(null);
        SmtpDetails smtp = interaction.smtpDetails().orElse(null);
        String customData = interaction.customData().orElse(null);
        return new OastInteractionData(
                interaction.id().toString(),
                interaction.type().name(),
                toInstant(interaction.timeStamp()),
                interaction.clientIp() == null ? null : interaction.clientIp().getHostAddress(),
                interaction.clientPort(),
                customData,
                customData,
                dns == null ? null : new OastInteractionData.DnsData(
                        dns.queryType().name(), dns.query().getBytes()),
                http == null ? null : toHttpExchange(
                        http.requestResponse(),
                        interaction.timeStamp(),
                        false),
                smtp == null ? null : new OastInteractionData.SmtpData(
                        smtp.protocol().name(), smtp.conversation()));
    }

    private static HttpExchangeData toHttpExchange(
            HttpRequestResponse exchange,
            ZonedDateTime observedAt,
            boolean inScope) {
        HttpRequest request = exchange.request();
        HttpResponse response = exchange.hasResponse() ? exchange.response() : null;
        HttpService service = exchange.httpService();
        TimingData timing = exchange.timingData().orElse(null);
        Instant observed = observedAt == null
                ? timing == null ? null : toInstant(timing.timeRequestSent())
                : toInstant(observedAt);
        return new HttpExchangeData(
                observed,
                inScope,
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

    private static List<ScannerIssueData.MarkerRange> markers(List<Marker> markers) {
        return markers.stream()
                .map(marker -> new ScannerIssueData.MarkerRange(
                        marker.range().startIndexInclusive(),
                        marker.range().endIndexExclusive()))
                .toList();
    }

    private static List<HttpExchangeData.Header> headers(List<HttpHeader> headers) {
        return headers.stream()
                .map(header -> new HttpExchangeData.Header(header.name(), header.value()))
                .toList();
    }

    private static String fingerprint(AuditIssue issue) {
        String firstRequestHash = issue.requestResponses().isEmpty()
                ? ""
                : sha256(issue.requestResponses().get(0).request().toByteArray().getBytes());
        AuditIssueDefinition definition = issue.definition();
        String canonical = String.join("|",
                nullToEmpty(issue.name()),
                nullToEmpty(issue.baseUrl()),
                issue.severity().name(),
                issue.confidence().name(),
                definition == null ? "" : Integer.toString(definition.typeIndex()),
                sha256(nullToEmpty(issue.detail()).getBytes(StandardCharsets.UTF_8)),
                firstRequestHash);
        return sha256(canonical.getBytes(StandardCharsets.UTF_8));
    }

    private static String sha256(byte[] bytes) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
        }
        catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException("SHA-256 is unavailable", exception);
        }
    }

    private static boolean hasText(String value) {
        return value != null && !value.isBlank();
    }

    private static boolean containsIgnoreCase(String value, String expected) {
        return value != null && value.toLowerCase(Locale.ROOT)
                .contains(expected.toLowerCase(Locale.ROOT));
    }

    private static String nullToEmpty(String value) {
        return value == null ? "" : value;
    }

    private boolean isInScope(String url) {
        return url != null && scope.isInScope(url);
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

    private record IssueWithFingerprint(AuditIssue issue, String fingerprint) {
    }
}
