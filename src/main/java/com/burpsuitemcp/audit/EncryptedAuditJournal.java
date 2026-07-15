package com.burpsuitemcp.audit;

import com.burpsuitemcp.port.AuditEventSink;

import javax.crypto.Cipher;
import javax.crypto.CipherInputStream;
import javax.crypto.CipherOutputStream;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.ObjectInputFilter;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermission;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.function.Supplier;

public final class EncryptedAuditJournal implements AutoCloseable {

    private static final byte[] MAGIC = "BSMCPAUDIT".getBytes(StandardCharsets.US_ASCII);
    private static final int VERSION = 1;
    private static final int NONCE_BYTES = 12;
    private static final int GCM_TAG_BITS = 128;
    private static final long MAXIMUM_FILE_BYTES = 512L * 1024 * 1024;
    private static final Duration SAVE_DEBOUNCE = Duration.ofSeconds(2);
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private final Path path;
    private final SecretKeySpec key;
    private final ScheduledExecutorService executor;
    private final Object scheduleLock = new Object();
    private final Object ioLock = new Object();

    private volatile SaveState state = SaveState.IDLE;
    private volatile Instant lastSavedAt;
    private volatile String lastError;
    private ScheduledFuture<?> pendingSave;
    private Supplier<McpAuditStore.Snapshot> pendingSnapshot;
    private boolean closed;

    public EncryptedAuditJournal(Path path, String bearerToken) {
        this.path = path.toAbsolutePath().normalize();
        this.key = deriveKey(bearerToken);
        this.executor = Executors.newSingleThreadScheduledExecutor(runnable -> {
            Thread thread = new Thread(runnable, "burp-mcp-audit-persistence");
            thread.setDaemon(true);
            return thread;
        });
    }

    public static Path defaultPath() {
        String home = System.getProperty("user.home");
        if (home == null || home.isBlank()) {
            home = System.getProperty("java.io.tmpdir");
        }
        return Path.of(home, ".burpsuitemcp", "audit-v1.enc").toAbsolutePath().normalize();
    }

    public Path path() {
        return path;
    }

    public Optional<McpAuditStore.Snapshot> load() throws IOException {
        if (!Files.exists(path)) {
            state = SaveState.IDLE;
            lastError = null;
            return Optional.empty();
        }
        long size = Files.size(path);
        if (size < MAGIC.length + Integer.BYTES + NONCE_BYTES || size > MAXIMUM_FILE_BYTES) {
            throw new IOException("Encrypted audit file has an invalid size");
        }

        try (DataInputStream input = new DataInputStream(new BufferedInputStream(Files.newInputStream(path)))) {
            byte[] magic = input.readNBytes(MAGIC.length);
            if (!Arrays.equals(MAGIC, magic)) {
                throw new IOException("Encrypted audit file has an invalid header");
            }
            int version = input.readInt();
            if (version != VERSION) {
                throw new IOException("Unsupported encrypted audit version " + version);
            }
            byte[] nonce = input.readNBytes(NONCE_BYTES);
            if (nonce.length != NONCE_BYTES) {
                throw new IOException("Encrypted audit file has a truncated nonce");
            }

            Cipher cipher = cipher(Cipher.DECRYPT_MODE, nonce);
            try (CipherInputStream cipherInput = new CipherInputStream(input, cipher);
                    ObjectInputStream objectInput = new ObjectInputStream(cipherInput)) {
                objectInput.setObjectInputFilter(EncryptedAuditJournal::filter);
                Object value = objectInput.readObject();
                while (objectInput.read() != -1) {
                    // Drain the GCM stream so authentication is verified before accepting the snapshot.
                }
                if (!(value instanceof McpAuditStore.Snapshot snapshot)) {
                    throw new IOException("Encrypted audit file does not contain an audit snapshot");
                }
                lastSavedAt = Files.getLastModifiedTime(path).toInstant();
                state = SaveState.SAVED;
                lastError = null;
                return Optional.of(snapshot);
            }
            catch (ClassNotFoundException exception) {
                throw new IOException("Encrypted audit snapshot uses an unavailable class", exception);
            }
        }
        catch (GeneralSecurityException exception) {
            throw new IOException("Unable to initialize encrypted audit decryption", exception);
        }
        catch (IOException exception) {
            state = SaveState.ERROR;
            lastError = safeMessage(exception);
            throw exception;
        }
    }

    public void requestSave(Supplier<McpAuditStore.Snapshot> snapshotSupplier) {
        synchronized (scheduleLock) {
            if (closed) {
                return;
            }
            pendingSnapshot = snapshotSupplier;
            if (pendingSave != null) {
                pendingSave.cancel(false);
            }
            state = SaveState.PENDING;
            pendingSave = executor.schedule(
                    this::savePending,
                    SAVE_DEBOUNCE.toMillis(),
                    TimeUnit.MILLISECONDS);
        }
    }

    public void flush(McpAuditStore.Snapshot snapshot) {
        synchronized (scheduleLock) {
            if (pendingSave != null) {
                pendingSave.cancel(false);
                pendingSave = null;
            }
            pendingSnapshot = null;
        }
        save(snapshot);
    }

    public Status status() {
        return new Status(path, state, lastSavedAt, lastError);
    }

    private void savePending() {
        Supplier<McpAuditStore.Snapshot> supplier;
        synchronized (scheduleLock) {
            supplier = pendingSnapshot;
            pendingSnapshot = null;
            pendingSave = null;
        }
        if (supplier != null) {
            save(supplier.get());
        }
    }

    private void save(McpAuditStore.Snapshot snapshot) {
        synchronized (ioLock) {
            saveLocked(snapshot);
        }
    }

    private void saveLocked(McpAuditStore.Snapshot snapshot) {
        state = SaveState.SAVING;
        Path parent = path.getParent();
        Path temporary = path.resolveSibling(path.getFileName() + ".tmp");
        try {
            if (parent != null) {
                Files.createDirectories(parent);
                restrictDirectory(parent);
            }
            byte[] nonce = new byte[NONCE_BYTES];
            SECURE_RANDOM.nextBytes(nonce);
            Cipher cipher = cipher(Cipher.ENCRYPT_MODE, nonce);
            try (DataOutputStream output = new DataOutputStream(
                    new BufferedOutputStream(Files.newOutputStream(temporary)))) {
                output.write(MAGIC);
                output.writeInt(VERSION);
                output.write(nonce);
                output.flush();
                try (CipherOutputStream cipherOutput = new CipherOutputStream(output, cipher);
                        ObjectOutputStream objectOutput = new ObjectOutputStream(cipherOutput)) {
                    objectOutput.writeObject(snapshot);
                }
            }
            restrictFile(temporary);
            moveAtomically(temporary, path);
            restrictFile(path);
            lastSavedAt = Instant.now();
            lastError = null;
            state = SaveState.SAVED;
        }
        catch (IOException | GeneralSecurityException exception) {
            lastError = safeMessage(exception);
            state = SaveState.ERROR;
            try {
                Files.deleteIfExists(temporary);
            }
            catch (IOException ignored) {
            }
        }
    }

    private Cipher cipher(int mode, byte[] nonce) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(mode, key, new GCMParameterSpec(GCM_TAG_BITS, nonce));
        cipher.updateAAD(MAGIC);
        cipher.updateAAD(ByteBuffer.allocate(Integer.BYTES).putInt(VERSION).array());
        return cipher;
    }

    private static SecretKeySpec deriveKey(String bearerToken) {
        if (bearerToken == null || bearerToken.isBlank()) {
            throw new IllegalArgumentException("bearerToken must not be blank");
        }
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            digest.update("BurpSuiteMcp audit key v1\u0000".getBytes(StandardCharsets.UTF_8));
            byte[] keyBytes = digest.digest(bearerToken.getBytes(StandardCharsets.UTF_8));
            SecretKeySpec result = new SecretKeySpec(keyBytes, "AES");
            Arrays.fill(keyBytes, (byte) 0);
            return result;
        }
        catch (GeneralSecurityException exception) {
            throw new IllegalStateException("SHA-256 is unavailable", exception);
        }
    }

    private static ObjectInputFilter.Status filter(ObjectInputFilter.FilterInfo info) {
        if (info.depth() > 64 || info.references() > 100_000) {
            return ObjectInputFilter.Status.REJECTED;
        }
        if (info.arrayLength() > MAXIMUM_FILE_BYTES) {
            return ObjectInputFilter.Status.REJECTED;
        }
        Class<?> type = info.serialClass();
        if (type == null || type.isPrimitive()) {
            return ObjectInputFilter.Status.UNDECIDED;
        }
        String name = type.getName();
        if (type.isArray()) {
            Class<?> component = type;
            while (component.isArray()) {
                component = component.getComponentType();
            }
            return component.isPrimitive()
                    || component.getName().startsWith("java.lang.")
                    || component.getName().startsWith("com.burpsuitemcp.audit.McpAuditStore$")
                    ? ObjectInputFilter.Status.ALLOWED
                    : ObjectInputFilter.Status.REJECTED;
        }
        if (name.startsWith("com.burpsuitemcp.audit.McpAuditStore$")
                || type == AuditEventSink.Category.class
                || name.startsWith("java.lang.")
                || name.startsWith("java.time.")
                || name.startsWith("java.util.")) {
            return ObjectInputFilter.Status.ALLOWED;
        }
        return ObjectInputFilter.Status.REJECTED;
    }

    private static void moveAtomically(Path source, Path target) throws IOException {
        try {
            Files.move(
                    source,
                    target,
                    StandardCopyOption.ATOMIC_MOVE,
                    StandardCopyOption.REPLACE_EXISTING);
        }
        catch (AtomicMoveNotSupportedException ignored) {
            Files.move(source, target, StandardCopyOption.REPLACE_EXISTING);
        }
    }

    private static void restrictDirectory(Path directory) {
        setPermissions(directory, EnumSet.of(
                PosixFilePermission.OWNER_READ,
                PosixFilePermission.OWNER_WRITE,
                PosixFilePermission.OWNER_EXECUTE));
    }

    private static void restrictFile(Path file) {
        setPermissions(file, EnumSet.of(
                PosixFilePermission.OWNER_READ,
                PosixFilePermission.OWNER_WRITE));
    }

    private static void setPermissions(Path path, Set<PosixFilePermission> permissions) {
        try {
            Files.setPosixFilePermissions(path, permissions);
        }
        catch (IOException | UnsupportedOperationException ignored) {
            // Windows ACLs and unsupported filesystems keep their platform defaults.
        }
    }

    private static String safeMessage(Exception exception) {
        String message = exception.getMessage();
        return exception.getClass().getSimpleName()
                + (message == null || message.isBlank() ? "" : ": " + message);
    }

    @Override
    public void close() {
        synchronized (scheduleLock) {
            closed = true;
            if (pendingSave != null) {
                pendingSave.cancel(false);
                pendingSave = null;
            }
            pendingSnapshot = null;
        }
        executor.shutdownNow();
    }

    public enum SaveState {
        IDLE,
        PENDING,
        SAVING,
        SAVED,
        ERROR
    }

    public record Status(Path path, SaveState state, Instant lastSavedAt, String lastError) {
    }
}
