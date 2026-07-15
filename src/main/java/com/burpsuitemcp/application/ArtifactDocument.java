package com.burpsuitemcp.application;

import java.util.List;
import java.util.Map;

public record ArtifactDocument(Map<String, Object> data, List<String> linkedResourceUris) {
}
