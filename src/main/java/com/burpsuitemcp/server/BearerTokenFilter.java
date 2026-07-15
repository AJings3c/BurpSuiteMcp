package com.burpsuitemcp.server;

import jakarta.servlet.Filter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.ReadListener;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.ServletInputStream;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpServletResponse;

import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Objects;
import java.util.function.BooleanSupplier;

public final class BearerTokenFilter implements Filter {

    private static final String AUTHORIZATION = "Authorization";
    private static final String BEARER_PREFIX = "Bearer ";

    private final byte[] expectedToken;
    private final BooleanSupplier acceptingRequests;
    private final int maxRequestBytes;

    public BearerTokenFilter(String expectedToken, BooleanSupplier acceptingRequests, int maxRequestBytes) {
        this.expectedToken = Objects.requireNonNull(expectedToken).getBytes(StandardCharsets.UTF_8);
        this.acceptingRequests = Objects.requireNonNull(acceptingRequests);
        this.maxRequestBytes = maxRequestBytes;
    }

    @Override
    public void doFilter(ServletRequest servletRequest, ServletResponse servletResponse, FilterChain chain)
            throws IOException, ServletException {
        HttpServletRequest request = (HttpServletRequest) servletRequest;
        HttpServletResponse response = (HttpServletResponse) servletResponse;

        response.setHeader("Cache-Control", "no-store");

        if (!acceptingRequests.getAsBoolean()) {
            reject(response, HttpServletResponse.SC_SERVICE_UNAVAILABLE, "server_not_running");
            return;
        }

        long contentLength = request.getContentLengthLong();
        if (contentLength > maxRequestBytes) {
            reject(response, HttpServletResponse.SC_REQUEST_ENTITY_TOO_LARGE, "request_too_large");
            return;
        }

        String authorization = request.getHeader(AUTHORIZATION);
        if (!validAuthorization(authorization)) {
            response.setHeader("WWW-Authenticate", "Bearer");
            reject(response, HttpServletResponse.SC_UNAUTHORIZED, "invalid_bearer_token");
            return;
        }

        if (request.getContentLengthLong() != 0 && methodMayHaveBody(request.getMethod())) {
            byte[] body = readBody(request, response);
            if (body == null) {
                return;
            }
            chain.doFilter(new CachedBodyRequest(request, body), response);
            return;
        }

        chain.doFilter(request, response);
    }

    private boolean validAuthorization(String authorization) {
        if (authorization == null || !authorization.startsWith(BEARER_PREFIX)) {
            return false;
        }
        byte[] supplied = authorization.substring(BEARER_PREFIX.length()).getBytes(StandardCharsets.UTF_8);
        return MessageDigest.isEqual(expectedToken, supplied);
    }

    private byte[] readBody(HttpServletRequest request, HttpServletResponse response) throws IOException {
        ByteArrayOutputStream output = new ByteArrayOutputStream(Math.min(maxRequestBytes, 8192));
        byte[] buffer = new byte[8192];
        int total = 0;
        int read;
        while ((read = request.getInputStream().read(buffer)) != -1) {
            total += read;
            if (total > maxRequestBytes) {
                reject(response, HttpServletResponse.SC_REQUEST_ENTITY_TOO_LARGE, "request_too_large");
                return null;
            }
            output.write(buffer, 0, read);
        }
        return output.toByteArray();
    }

    private static boolean methodMayHaveBody(String method) {
        return "POST".equalsIgnoreCase(method) || "PUT".equalsIgnoreCase(method) || "PATCH".equalsIgnoreCase(method);
    }

    private static void reject(HttpServletResponse response, int status, String code) throws IOException {
        response.setStatus(status);
        response.setCharacterEncoding(StandardCharsets.UTF_8.name());
        response.setContentType("application/json");
        response.getWriter().write("{\"error\":\"" + code + "\"}");
    }

    private static final class CachedBodyRequest extends HttpServletRequestWrapper {

        private final byte[] body;

        private CachedBodyRequest(HttpServletRequest request, byte[] body) {
            super(request);
            this.body = body;
        }

        @Override
        public ServletInputStream getInputStream() {
            return new CachedBodyServletInputStream(body);
        }

        @Override
        public BufferedReader getReader() {
            String encoding = getCharacterEncoding();
            return new BufferedReader(new InputStreamReader(
                    new ByteArrayInputStream(body),
                    encoding == null ? StandardCharsets.UTF_8 : java.nio.charset.Charset.forName(encoding)));
        }

        @Override
        public int getContentLength() {
            return body.length;
        }

        @Override
        public long getContentLengthLong() {
            return body.length;
        }
    }

    private static final class CachedBodyServletInputStream extends ServletInputStream {

        private final ByteArrayInputStream delegate;

        private CachedBodyServletInputStream(byte[] body) {
            this.delegate = new ByteArrayInputStream(body);
        }

        @Override
        public int read() {
            return delegate.read();
        }

        @Override
        public int read(byte[] bytes, int offset, int length) {
            return delegate.read(bytes, offset, length);
        }

        @Override
        public boolean isFinished() {
            return delegate.available() == 0;
        }

        @Override
        public boolean isReady() {
            return true;
        }

        @Override
        public void setReadListener(ReadListener readListener) {
            Objects.requireNonNull(readListener);
            try {
                if (!isFinished()) {
                    readListener.onDataAvailable();
                }
                if (isFinished()) {
                    readListener.onAllDataRead();
                }
            }
            catch (IOException exception) {
                readListener.onError(exception);
            }
        }
    }
}
