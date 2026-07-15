package com.burpsuitemcp.application;

import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;

public record ArtifactChunk(
        String artifactId,
        String side,
        int offset,
        int returnedBytes,
        int totalBytes,
        Integer nextOffset,
        boolean eof,
        String sha256,
        byte[] bytes) {

    public Map<String, Object> metadata() {
        Map<String, Object> value = new LinkedHashMap<>();
        value.put("artifact_id", artifactId);
        value.put("side", side);
        value.put("offset", offset);
        value.put("returned_bytes", returnedBytes);
        value.put("total_bytes", totalBytes);
        value.put("next_offset", nextOffset);
        value.put("eof", eof);
        value.put("sha256", sha256);
        return value;
    }

    public Map<String, Object> toToolMap() {
        Map<String, Object> value = new LinkedHashMap<>(metadata());
        value.put("encoding", "base64");
        value.put("data_base64", Base64.getEncoder().encodeToString(bytes));
        return value;
    }
}
