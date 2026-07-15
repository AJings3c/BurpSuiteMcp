package com.burpsuitemcp.application;

public record HttpTimingInput(HttpSendRequest request, String artifactId) {

    public HttpTimingInput {
        if ((request == null) == (artifactId == null || artifactId.isBlank())) {
            throw new IllegalArgumentException("exactly one of request or artifactId is required");
        }
    }

    public static HttpTimingInput request(HttpSendRequest request) {
        return new HttpTimingInput(request, null);
    }

    public static HttpTimingInput artifact(String artifactId) {
        return new HttpTimingInput(null, artifactId);
    }
}
