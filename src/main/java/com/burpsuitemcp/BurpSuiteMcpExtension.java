package com.burpsuitemcp;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import com.burpsuitemcp.extension.ExtensionRuntime;

public final class BurpSuiteMcpExtension implements BurpExtension {

    private ExtensionRuntime runtime;

    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("BurpSuiteMcp");

        runtime = ExtensionRuntime.create(api);
        api.userInterface().registerSuiteTab("MCP", runtime.component());
        api.extension().registerUnloadingHandler(this::closeRuntime);

        runtime.start();
    }

    private void closeRuntime() {
        if (runtime != null) {
            runtime.close();
            runtime = null;
        }
    }
}
