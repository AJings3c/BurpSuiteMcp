package com.burpsuitemcp.support;

import burp.api.montoya.logging.Logging;

public interface RuntimeLog {

    void info(String message);

    void error(String message, Throwable throwable);

    static RuntimeLog fromMontoya(Logging logging) {
        return new RuntimeLog() {
            @Override
            public void info(String message) {
                logging.logToOutput(message);
            }

            @Override
            public void error(String message, Throwable throwable) {
                logging.logToError(message);
                logging.logToError(throwable);
            }
        };
    }

    static RuntimeLog noop() {
        return new RuntimeLog() {
            @Override
            public void info(String message) {
            }

            @Override
            public void error(String message, Throwable throwable) {
            }
        };
    }
}
