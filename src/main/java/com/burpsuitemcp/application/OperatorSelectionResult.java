package com.burpsuitemcp.application;

import java.util.List;
import java.util.Map;

public record OperatorSelectionResult(Map<String, Object> data, List<String> artifactResourceUris) {
}
