package com.burpsuitemcp.server;

import com.burpsuitemcp.audit.AuditOperationContext;

import java.time.Duration;
import java.util.Objects;
import java.util.concurrent.Callable;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.Semaphore;
import java.util.concurrent.SynchronousQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

public final class BoundedVirtualThreadExecutor implements AutoCloseable {

    private final ExecutorService executor;
    private final Semaphore permits;
    private final AtomicInteger activeTasks = new AtomicInteger();
    private final AtomicInteger threadCounter = new AtomicInteger();
    private final AtomicBoolean closed = new AtomicBoolean();

    public BoundedVirtualThreadExecutor(int maxConcurrency) {
        if (maxConcurrency < 1) {
            throw new IllegalArgumentException("maxConcurrency must be positive");
        }
        this.permits = new Semaphore(maxConcurrency);
        this.executor = new ThreadPoolExecutor(
                0,
                maxConcurrency,
                0L,
                TimeUnit.MILLISECONDS,
                new SynchronousQueue<>(),
                runnable -> {
                    Thread thread = new Thread(
                            runnable,
                            "burp-mcp-tool-" + threadCounter.getAndIncrement());
                    thread.setDaemon(true);
                    return thread;
                });
    }

    public <T> CompletableFuture<T> submit(Callable<T> task) {
        Objects.requireNonNull(task);
        Long operationId = AuditOperationContext.currentOperationId();

        if (closed.get()) {
            return CompletableFuture.failedFuture(new RejectedExecutionException("Tool executor is closed"));
        }
        if (!permits.tryAcquire()) {
            return CompletableFuture.failedFuture(new RejectedExecutionException("Too many concurrent tool calls"));
        }

        try {
            return CompletableFuture.supplyAsync(() -> {
                activeTasks.incrementAndGet();
                try (AuditOperationContext.Scope ignored = AuditOperationContext.open(operationId)) {
                    return task.call();
                }
                catch (RuntimeException runtimeException) {
                    throw runtimeException;
                }
                catch (Exception exception) {
                    throw new IllegalStateException("Tool execution failed", exception);
                }
                finally {
                    activeTasks.decrementAndGet();
                    permits.release();
                }
            }, executor);
        }
        catch (RuntimeException exception) {
            permits.release();
            return CompletableFuture.failedFuture(exception);
        }
    }

    public int activeTasks() {
        return activeTasks.get();
    }

    @Override
    public void close() {
        if (!closed.compareAndSet(false, true)) {
            return;
        }

        executor.shutdown();
        try {
            if (!executor.awaitTermination(Duration.ofSeconds(5).toMillis(), TimeUnit.MILLISECONDS)) {
                executor.shutdownNow();
            }
        }
        catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
            executor.shutdownNow();
        }
    }
}
