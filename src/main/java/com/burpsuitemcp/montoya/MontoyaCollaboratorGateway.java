package com.burpsuitemcp.montoya;

import burp.api.montoya.collaborator.Collaborator;
import burp.api.montoya.collaborator.CollaboratorClient;
import burp.api.montoya.collaborator.CollaboratorPayload;
import burp.api.montoya.collaborator.DnsDetails;
import burp.api.montoya.collaborator.HttpDetails;
import burp.api.montoya.collaborator.Interaction;
import burp.api.montoya.collaborator.PayloadOption;
import burp.api.montoya.collaborator.SmtpDetails;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.handler.TimingData;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import com.burpsuitemcp.port.CollaboratorGateway;
import com.burpsuitemcp.port.HttpExchangeData;
import com.burpsuitemcp.port.OastInteractionData;

import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.time.ZonedDateTime;
import java.util.Base64;
import java.util.Comparator;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

public final class MontoyaCollaboratorGateway implements CollaboratorGateway {

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private final Collaborator collaborator;
    private final Duration clientTtl;
    private final int maximumClients;
    private final int maximumInteractionsPerClient;
    private final LinkedHashMap<String, ClientEntry> clients = new LinkedHashMap<>(16, 0.75f, true);

    public MontoyaCollaboratorGateway(
            Collaborator collaborator,
            Duration clientTtl,
            int maximumClients,
            int maximumInteractionsPerClient) {
        this.collaborator = Objects.requireNonNull(collaborator);
        this.clientTtl = Objects.requireNonNull(clientTtl);
        if (clientTtl.isZero() || clientTtl.isNegative()) {
            throw new IllegalArgumentException("clientTtl must be positive");
        }
        if (maximumClients < 1 || maximumInteractionsPerClient < 1) {
            throw new IllegalArgumentException("Collaborator limits must be positive");
        }
        this.maximumClients = maximumClients;
        this.maximumInteractionsPerClient = maximumInteractionsPerClient;
    }

    @Override
    public synchronized ClientRegistration createClient() {
        Instant now = Instant.now();
        removeExpired(now);
        while (clients.size() >= maximumClients) {
            evictEldestClient();
        }

        CollaboratorClient client = collaborator.createClient();
        String handle = randomId();
        Instant expiresAt = now.plus(clientTtl);
        clients.put(handle, new ClientEntry(client, expiresAt));
        return new ClientRegistration(handle, expiresAt, client.server().address());
    }

    @Override
    public synchronized Payload generatePayload(
            String clientHandle,
            String customData,
            boolean includeServerLocation) {
        ClientEntry entry = requireClient(clientHandle);
        String correlationId = randomId();
        PayloadOption[] options = includeServerLocation
                ? new PayloadOption[0]
                : new PayloadOption[]{PayloadOption.WITHOUT_SERVER_LOCATION};
        CollaboratorPayload payload = entry.client().generatePayload(correlationId, options);
        String interactionId = payload.id().toString();
        PayloadMetadata metadata = new PayloadMetadata(correlationId, customData);
        entry.payloadMetadata().put(interactionId, metadata);
        entry.payloadMetadata().put("correlation:" + correlationId, metadata);
        while (entry.payloadMetadata().size() > maximumInteractionsPerClient * 2) {
            Iterator<String> iterator = entry.payloadMetadata().keySet().iterator();
            if (iterator.hasNext()) {
                iterator.next();
                iterator.remove();
            }
        }
        return new Payload(payload.toString(), interactionId, correlationId, customData);
    }

    @Override
    public synchronized List<SequencedInteraction> poll(
            String clientHandle,
            long afterSequence,
            int limit) {
        if (afterSequence < 0 || limit < 1) {
            throw new IllegalArgumentException("Invalid Collaborator poll range");
        }
        ClientEntry entry = requireClient(clientHandle);
        refresh(entry);
        return entry.interactions().values().stream()
                .filter(interaction -> interaction.sequence() > afterSequence)
                .limit(limit)
                .toList();
    }

    @Override
    public synchronized Optional<OastInteractionData> findInteraction(
        String clientHandle,
            String interactionId) {
        ClientEntry entry = requireClient(clientHandle);
        SequencedInteraction interaction = entry.interactions().get(interactionId);
        if (interaction == null) {
            refresh(entry);
            interaction = entry.interactions().get(interactionId);
        }
        return interaction == null ? Optional.empty() : Optional.of(interaction.interaction());
    }

    @Override
    public synchronized void close() {
        clients.clear();
    }

    private ClientEntry requireClient(String clientHandle) {
        ClientEntry entry = clients.get(clientHandle);
        if (entry == null) {
            throw new IllegalArgumentException("Collaborator client was not found");
        }
        if (!Instant.now().isBefore(entry.expiresAt())) {
            clients.remove(clientHandle);
            throw new IllegalArgumentException("Collaborator client has expired");
        }
        return entry;
    }

    private void refresh(ClientEntry entry) {
        List<Interaction> fetched = entry.client().getAllInteractions().stream()
                .sorted(Comparator
                        .comparing(Interaction::timeStamp)
                        .thenComparing(interaction -> interaction.id().toString()))
                .toList();
        for (Interaction interaction : fetched) {
            String interactionId = interaction.id().toString();
            if (entry.interactions().containsKey(interactionId)) {
                continue;
            }
            if (entry.interactions().size() >= maximumInteractionsPerClient) {
                throw new IllegalStateException(
                        "Collaborator interaction capacity reached; create a new client handle");
            }
            long sequence = ++entry.lastSequence;
            entry.interactions().put(
                    interactionId,
                    new SequencedInteraction(sequence, toInteractionData(entry, interaction)));
        }
    }

    private OastInteractionData toInteractionData(ClientEntry entry, Interaction interaction) {
        String interactionId = interaction.id().toString();
        PayloadMetadata payloadMetadata = entry.payloadMetadata().get(interactionId);
        String interactionCustomData = interaction.customData().orElse(null);
        if (payloadMetadata == null && interactionCustomData != null) {
            payloadMetadata = entry.payloadMetadata().get("correlation:" + interactionCustomData);
        }
        String correlationId = payloadMetadata == null
                ? interactionCustomData
                : payloadMetadata.correlationId();
        String customData = payloadMetadata == null
                ? interactionCustomData
                : payloadMetadata.customData();
        DnsDetails dns = interaction.dnsDetails().orElse(null);
        HttpDetails http = interaction.httpDetails().orElse(null);
        SmtpDetails smtp = interaction.smtpDetails().orElse(null);

        return new OastInteractionData(
                interactionId,
                interaction.type().name(),
                toInstant(interaction.timeStamp()),
                interaction.clientIp() == null ? null : interaction.clientIp().getHostAddress(),
                interaction.clientPort(),
                customData,
                correlationId,
                dns == null ? null : new OastInteractionData.DnsData(
                        dns.queryType().name(),
                        dns.query().getBytes()),
                http == null ? null : toHttpExchange(http.requestResponse(), interaction.timeStamp()),
                smtp == null ? null : new OastInteractionData.SmtpData(
                        smtp.protocol().name(),
                        smtp.conversation()));
    }

    private static HttpExchangeData toHttpExchange(
            HttpRequestResponse exchange,
            ZonedDateTime interactionTime) {
        HttpRequest request = exchange.request();
        HttpResponse response = exchange.hasResponse() ? exchange.response() : null;
        HttpService service = exchange.httpService();
        TimingData timing = exchange.timingData().orElse(null);

        return new HttpExchangeData(
                toInstant(interactionTime),
                false,
                null,
                new HttpExchangeData.Service(
                        service.host(),
                        service.port(),
                        service.secure(),
                        service.ipAddress()),
                new HttpExchangeData.Request(
                        request.method(),
                        request.url(),
                        request.pathWithoutQuery(),
                        request.query(),
                        request.httpVersion(),
                        request.contentType() == null ? null : request.contentType().name(),
                        headers(request.headers()),
                        request.body().getBytes(),
                        request.toByteArray().getBytes()),
                response == null ? null : new HttpExchangeData.Response(
                        response.statusCode(),
                        response.reasonPhrase(),
                        response.httpVersion(),
                        enumName(response.mimeType()),
                        enumName(response.statedMimeType()),
                        enumName(response.inferredMimeType()),
                        headers(response.headers()),
                        response.body().getBytes(),
                        response.toByteArray().getBytes()),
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

    private void removeExpired(Instant now) {
        clients.entrySet().removeIf(entry -> !now.isBefore(entry.getValue().expiresAt()));
    }

    private void evictEldestClient() {
        Iterator<String> iterator = clients.keySet().iterator();
        if (iterator.hasNext()) {
            iterator.next();
            iterator.remove();
        }
    }

    private static String randomId() {
        byte[] bytes = new byte[16];
        SECURE_RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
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

    private static final class ClientEntry {

        private final CollaboratorClient client;
        private final Instant expiresAt;
        private final LinkedHashMap<String, PayloadMetadata> payloadMetadata = new LinkedHashMap<>();
        private final LinkedHashMap<String, SequencedInteraction> interactions = new LinkedHashMap<>();
        private long lastSequence;

        private ClientEntry(CollaboratorClient client, Instant expiresAt) {
            this.client = client;
            this.expiresAt = expiresAt;
        }

        private CollaboratorClient client() {
            return client;
        }

        private Instant expiresAt() {
            return expiresAt;
        }

        private LinkedHashMap<String, PayloadMetadata> payloadMetadata() {
            return payloadMetadata;
        }

        private LinkedHashMap<String, SequencedInteraction> interactions() {
            return interactions;
        }
    }

    private record PayloadMetadata(String correlationId, String customData) {
    }
}
