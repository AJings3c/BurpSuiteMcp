package com.burpsuitemcp.application;

import java.util.List;
import java.util.Map;

public record OastPollResult(Map<String, Object> data, List<String> artifactResourceUris) {
}
