package com.burpsuitemcp.port;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

public interface CollaboratorGateway extends AutoCloseable {

    record ClientRegistration(String clientHandle, Instant expiresAt, String serverAddress) {
    }

    record Payload(
            String payload,
            String interactionId,
            String correlationId,
            String customData) {
    }

    record SequencedInteraction(long sequence, OastInteractionData interaction) {
    }

    ClientRegistration createClient();

    Payload generatePayload(String clientHandle, String customData, boolean includeServerLocation);

    List<SequencedInteraction> poll(String clientHandle, long afterSequence, int limit);

    Optional<OastInteractionData> findInteraction(String clientHandle, String interactionId);

    @Override
    default void close() {
    }
}
