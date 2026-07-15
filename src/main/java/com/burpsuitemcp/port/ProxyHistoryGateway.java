package com.burpsuitemcp.port;

import java.util.List;
import java.util.Optional;

public interface ProxyHistoryGateway {

    List<ProxyHttpExchangeSummary> list(ProxyHistoryCriteria criteria, int limit);

    Optional<HttpExchangeData> findByHistoryId(int historyId);
}
