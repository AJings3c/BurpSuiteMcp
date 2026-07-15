package com.burpsuitemcp.port;

import java.util.List;
import java.util.Optional;

public interface SiteMapGateway {

    List<SiteMapSummary> list(SiteMapCriteria criteria, int limit);

    Optional<HttpExchangeData> find(String fingerprint);
}
