package com.burpsuitemcp.port;

public interface ScannerAuditGateway {

    boolean isInScope(ScannerAuditCommand command);

    Task start(ScannerAuditCommand command);

    interface Task {

        ScannerAuditSnapshot snapshot(int maximumIssues);

        void cancel();
    }
}
