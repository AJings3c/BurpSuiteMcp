package com.burpsuitemcp.support;

import com.burpsuitemcp.port.ScannerAuditCommand;
import com.burpsuitemcp.port.ScannerAuditGateway;
import com.burpsuitemcp.port.ScannerAuditSnapshot;
import com.burpsuitemcp.port.ScannerIssueData;

import java.util.ArrayList;
import java.util.List;

public final class FakeScannerAuditGateway implements ScannerAuditGateway {

    private boolean inScope;
    private final List<FakeTask> tasks = new ArrayList<>();
    private ScannerAuditCommand lastCommand;

    public FakeScannerAuditGateway(boolean inScope) {
        this.inScope = inScope;
    }

    @Override
    public boolean isInScope(ScannerAuditCommand command) {
        lastCommand = command;
        return inScope;
    }

    @Override
    public Task start(ScannerAuditCommand command) {
        lastCommand = command;
        FakeTask task = new FakeTask();
        tasks.add(task);
        return task;
    }

    public ScannerAuditCommand lastCommand() {
        return lastCommand;
    }

    public void setInScope(boolean inScope) {
        this.inScope = inScope;
    }

    public List<FakeTask> tasks() {
        return List.copyOf(tasks);
    }

    public static final class FakeTask implements Task {

        private boolean cancelled;

        @Override
        public ScannerAuditSnapshot snapshot(int maximumIssues) {
            List<ScannerIssueData> all = List.of(
                    ScannerEvidenceFixtures.issue('x', true),
                    ScannerEvidenceFixtures.issue('y', true));
            return new ScannerAuditSnapshot(
                    "Auditing",
                    7,
                    1,
                    4,
                    all.size(),
                    all.stream().limit(maximumIssues).toList());
        }

        @Override
        public void cancel() {
            cancelled = true;
        }

        public boolean cancelled() {
            return cancelled;
        }

    }
}
