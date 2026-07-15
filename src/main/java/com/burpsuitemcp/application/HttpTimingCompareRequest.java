package com.burpsuitemcp.application;

import java.util.Objects;

public record HttpTimingCompareRequest(
        HttpTimingInput baseline,
        HttpTimingInput probe,
        int warmupCount,
        int sampleCount,
        TimingMetric metric,
        Long expectedDelayMs) {

    public HttpTimingCompareRequest {
        Objects.requireNonNull(baseline);
        Objects.requireNonNull(probe);
        Objects.requireNonNull(metric);
    }

    public HttpTimingCompareRequest(
            HttpSendRequest baseline,
            HttpSendRequest probe,
            int warmupCount,
            int sampleCount,
            TimingMetric metric,
            Long expectedDelayMs) {
        this(
                HttpTimingInput.request(baseline),
                HttpTimingInput.request(probe),
                warmupCount,
                sampleCount,
                metric,
                expectedDelayMs);
    }
}
