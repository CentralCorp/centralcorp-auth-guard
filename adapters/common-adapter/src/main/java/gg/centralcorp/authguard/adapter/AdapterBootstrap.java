package gg.centralcorp.authguard.adapter;

import gg.centralcorp.authguard.core.AuthGuardConfig;
import gg.centralcorp.authguard.core.ServerAuthVerifier;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;

/**
 * Shared bootstrap helper for Minecraft server/client adapters to avoid duplicating config loading,
 * default template creation, and background verification thread management.
 */
public final class AdapterBootstrap {

    public static final String CONFIG_FILE_NAME = "centralcorp-auth-guard.properties";
    public static final int DEFAULT_VERIFICATION_QUEUE_CAPACITY = 256;

    private AdapterBootstrap() {
    }

    /**
     * Loads {@code <configDir>/centralcorp-auth-guard.properties}, writing a default template if
     * it does not yet exist. Never logs the server token.
     */
    public static AuthGuardConfig loadOrCreateConfig(Path configDir, Consumer<String> infoLogger, Consumer<String> warnLogger) {
        Path configFile = configDir.resolve(CONFIG_FILE_NAME);
        try {
            if (!Files.exists(configFile)) {
                Files.createDirectories(configDir);
                String template = AuthGuardConfig.defaults().getDefaultPropertiesTemplate();
                Files.write(configFile, template.getBytes(StandardCharsets.UTF_8));
                if (infoLogger != null) {
                    infoLogger.accept("[CentralCorp Auth-Guard] Created default config at " + configFile);
                }
            }
            AuthGuardConfig cfg = AuthGuardConfig.loadProperties(configFile);
            if (infoLogger != null) {
                infoLogger.accept("[CentralCorp Auth-Guard] Loaded config (mode=" + cfg.getMode()
                        + ", instance='" + cfg.getInstance()
                        + "', offlineFallback=" + cfg.isAllowOfflineFallback() + ")");
            }
            return cfg;
        } catch (IOException | IllegalArgumentException e) {
            if (warnLogger != null) {
                warnLogger.accept("[CentralCorp Auth-Guard] Failed to load config from " + configFile
                        + ": " + e.getMessage() + " — using defaults.");
            }
            return AuthGuardConfig.defaults();
        }
    }

    public static ServerAuthVerifier createVerifier(Path configDir, Consumer<String> infoLogger, Consumer<String> warnLogger) {
        ServerAuthVerifier verifier = new ServerAuthVerifier(loadOrCreateConfig(configDir, infoLogger, warnLogger));
        verifier.setWarnLogger(warnLogger);
        return verifier;
    }

    /**
     * Creates a bounded daemon thread pool for asynchronous Auth-Guard HTTP/crypto verification so
     * server Netty event loops and tick threads are never blocked or exhausted.
     */
    public static ExecutorService createVerificationExecutor(int threads) {
        return createVerificationExecutor(threads, DEFAULT_VERIFICATION_QUEUE_CAPACITY);
    }

    /**
     * Creates a bounded daemon thread pool with an explicit queue capacity.
     */
    public static ExecutorService createVerificationExecutor(int threads, int queueCapacity) {
        final int count = Math.max(1, threads);
        final int capacity = Math.max(1, queueCapacity);
        final AtomicInteger idx = new AtomicInteger(1);
        return new ThreadPoolExecutor(
                count,
                count,
                0L,
                TimeUnit.MILLISECONDS,
                new LinkedBlockingQueue<Runnable>(capacity),
                new ThreadFactory() {
                    @Override
                    public Thread newThread(Runnable r) {
                        Thread t = new Thread(r, "cc-auth-guard-verify-" + idx.getAndIncrement());
                        t.setDaemon(true);
                        return t;
                    }
                },
                new ThreadPoolExecutor.AbortPolicy()
        );
    }
}
