package com.burpsuitemcp.support;

import com.burpsuitemcp.port.CollaboratorGateway;
import com.burpsuitemcp.port.OastInteractionData;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;

public final class FakeCollaboratorGateway implements CollaboratorGateway {

    public static final String CLIENT_HANDLE = "clienthandle0000000001";

    private final List<SequencedInteraction> interactions = new ArrayList<>();
    private final AtomicInteger payloadSequence = new AtomicInteger();

    public FakeCollaboratorGateway(List<OastInteractionData> interactions) {
        long sequence = 0;
        for (OastInteractionData interaction : interactions) {
            this.interactions.add(new SequencedInteraction(++sequence, interaction));
        }
    }

    @Override
    public ClientRegistration createClient() {
        return new ClientRegistration(
                CLIENT_HANDLE,
                Instant.parse("2026-07-14T09:30:00Z"),
                "oast.example.test");
    }

    @Override
    public Payload generatePayload(String clientHandle, String customData, boolean includeServerLocation) {
        requireHandle(clientHandle);
        int sequence = payloadSequence.incrementAndGet();
        String correlation = String.format("correlation%011d", sequence);
        String interactionId = "interaction-" + sequence;
        String payload = includeServerLocation
                ? correlation + ".oast.example.test"
                : correlation;
        return new Payload(payload, interactionId, correlation, customData);
    }

    @Override
    public synchronized List<SequencedInteraction> poll(String clientHandle, long afterSequence, int limit) {
        requireHandle(clientHandle);
        return interactions.stream()
                .filter(interaction -> interaction.sequence() > afterSequence)
                .limit(limit)
                .toList();
    }

    @Override
    public synchronized Optional<OastInteractionData> findInteraction(
            String clientHandle,
            String interactionId) {
        requireHandle(clientHandle);
        return interactions.stream()
                .map(SequencedInteraction::interaction)
                .filter(interaction -> interaction.interactionId().equals(interactionId))
                .findFirst();
    }

    public synchronized void add(OastInteractionData interaction) {
        interactions.add(new SequencedInteraction(interactions.size() + 1L, interaction));
    }

    private static void requireHandle(String clientHandle) {
        if (!CLIENT_HANDLE.equals(clientHandle)) {
            throw new IllegalArgumentException("Collaborator client was not found");
        }
    }
}
