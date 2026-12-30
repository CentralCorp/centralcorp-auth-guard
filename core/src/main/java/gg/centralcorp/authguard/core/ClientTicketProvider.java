package gg.centralcorp.authguard.core;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.function.LongSupplier;

/**
 * Client-side Auth-Guard ticket loader and IPC refresher (zero external dependencies, Java 8+).
 *
 * <p>Reads the ephemeral handoff file from {@code CENTRALCORP_AUTH_TICKET_FILE}, deletes it
 * immediately after reading (best effort), caches the parsed {@code ccag-handoff-v1} ticket in
 * memory, and refreshes via the launcher loopback IPC server when expired or switching instances.
 * Never logs raw ticket strings or IPC Bearer tokens.
 */
public final class ClientTicketProvider {

    public static final String ENV_TICKET_FILE = "CENTRALCORP_AUTH_TICKET_FILE";
    public static final String ENV_IPC_URL = "CENTRALCORP_AUTH_IPC_URL";
    public static final String ENV_IPC_TOKEN = "CENTRALCORP_AUTH_IPC_TOKEN";

    private static final long MIN_REMAINING_SECONDS = 5L;
    private static final int MAX_IPC_RESPONSE_BYTES = 64 * 1024;
    private static final int DEFAULT_CONNECT_TIMEOUT_MS = 2000;
    private static final int DEFAULT_READ_TIMEOUT_MS = 4000;

    private final Path ticketFilePath;
    private final String ipcUrl;
    private final String ipcToken;
    private final int connectTimeoutMs;
    private final int readTimeoutMs;
    private final LongSupplier epochSecondsSupplier;

    private volatile boolean initialFileLoaded = false;
    private volatile HandoffTicket cachedTicket = null;

    public ClientTicketProvider() {
        this(
                resolvePathEnv(ENV_TICKET_FILE),
                System.getenv(ENV_IPC_URL),
                System.getenv(ENV_IPC_TOKEN),
                DEFAULT_CONNECT_TIMEOUT_MS,
                DEFAULT_READ_TIMEOUT_MS,
                new LongSupplier() {
                    @Override
                    public long getAsLong() {
                        return System.currentTimeMillis() / 1000L;
                    }
                }
        );
    }

    public ClientTicketProvider(Path ticketFilePath, String ipcUrl, String ipcToken) {
        this(
                ticketFilePath,
                ipcUrl,
                ipcToken,
                DEFAULT_CONNECT_TIMEOUT_MS,
                DEFAULT_READ_TIMEOUT_MS,
                new LongSupplier() {
                    @Override
                    public long getAsLong() {
                        return System.currentTimeMillis() / 1000L;
                    }
                }
        );
    }

    public ClientTicketProvider(
            Path ticketFilePath,
            String ipcUrl,
            String ipcToken,
            int connectTimeoutMs,
            int readTimeoutMs,
            LongSupplier epochSecondsSupplier
    ) {
        this.ticketFilePath = ticketFilePath;
        this.ipcUrl = ipcUrl != null ? ipcUrl.trim() : "";
        this.ipcToken = ipcToken != null ? ipcToken.trim() : "";
        this.connectTimeoutMs = Math.max(100, connectTimeoutMs);
        this.readTimeoutMs = Math.max(100, readTimeoutMs);
        this.epochSecondsSupplier = epochSecondsSupplier != null ? epochSecondsSupplier : new LongSupplier() {
            @Override
            public long getAsLong() {
                return System.currentTimeMillis() / 1000L;
            }
        };
    }

    private static Path resolvePathEnv(String name) {
        String val = System.getenv(name);
        if (val == null || val.trim().isEmpty()) {
            return null;
        }
        return Paths.get(val.trim());
    }

    /**
     * Loads and immediately deletes the handoff ticket file once (idempotent).
     */
    public synchronized void loadInitialFileIfNeeded() {
        if (initialFileLoaded) {
            return;
        }
        initialFileLoaded = true;
        if (ticketFilePath == null) {
            return;
        }
        boolean isSymlink = false;
        try {
            if (!Files.exists(ticketFilePath, LinkOption.NOFOLLOW_LINKS)) {
                return;
            }
            if (Files.isSymbolicLink(ticketFilePath)) {
                isSymlink = true;
                return;
            }
            if (!Files.isRegularFile(ticketFilePath, LinkOption.NOFOLLOW_LINKS)) {
                return;
            }
            long fileSize = Files.size(ticketFilePath);
            if (fileSize < 0L || fileSize > MAX_IPC_RESPONSE_BYTES) {
                return;
            }
            byte[] bytes = Files.readAllBytes(ticketFilePath);
            if (bytes.length > MAX_IPC_RESPONSE_BYTES) {
                return;
            }
            String json = new String(bytes, StandardCharsets.UTF_8);
            HandoffTicket parsed = parseHandoffJson(json);
            if (parsed != null) {
                this.cachedTicket = parsed;
            }
        } catch (IOException | IllegalArgumentException ignored) {
            // Best-effort load without exposing sensitive ticket data
        } finally {
            if (!isSymlink) {
                try {
                    Files.deleteIfExists(ticketFilePath);
                } catch (IOException ignored) {
                    // Best-effort deletion
                }
            }
        }
    }

    /**
     * Returns a valid ticket string for the given server instance slug, refreshing from the
     * launcher loopback IPC endpoint if needed. Returns {@code null} when unavailable.
     */
    public synchronized String getTicketForServer(String instanceSlug) {
        loadInitialFileIfNeeded();
        long now = epochSecondsSupplier.getAsLong();

        HandoffTicket current = this.cachedTicket;
        if (isUsable(current, instanceSlug, now)) {
            return current.ticket;
        }

        if (!ipcUrl.isEmpty() && !ipcToken.isEmpty()) {
            HandoffTicket refreshed = fetchFromIpc(instanceSlug);
            if (refreshed != null) {
                this.cachedTicket = refreshed;
                if (isUsable(refreshed, instanceSlug, epochSecondsSupplier.getAsLong())) {
                    return refreshed.ticket;
                }
            }
        }
        return null;
    }

    /**
     * Builds an encoded {@link AuthProtocol#MSG_RESPONSE} packet for the given server challenge.
     */
    public byte[] buildResponse(AuthProtocol.Challenge challenge) {
        return buildResponse(challenge, "");
    }

    /**
     * Builds an encoded {@link AuthProtocol#MSG_RESPONSE} packet including an optional mod hash.
     */
    public byte[] buildResponse(AuthProtocol.Challenge challenge, String modHashHex) {
        if (challenge == null) {
            return AuthProtocol.encodeResponse("", "", modHashHex != null ? modHashHex : "");
        }
        String ticket = getTicketForServer(challenge.getServerId());
        if (ticket == null || ticket.isEmpty()) {
            return AuthProtocol.encodeResponse("", "", modHashHex != null ? modHashHex : "");
        }
        String proof = CryptoUtils.computeProof(challenge.getNonceHex(), ticket);
        if (!ipcUrl.isEmpty() && !ipcToken.isEmpty()) {
            synchronized (this) {
                this.cachedTicket = null;
            }
        }
        return AuthProtocol.encodeResponse(ticket, proof, modHashHex != null ? modHashHex : "");
    }

    private boolean isUsable(HandoffTicket ticket, String requestedInstance, long nowEpochSec) {
        if (ticket == null || ticket.ticket.isEmpty()) {
            return false;
        }
        if (ticket.expiresAt - nowEpochSec <= MIN_REMAINING_SECONDS) {
            return false;
        }
        if (requestedInstance != null && !requestedInstance.trim().isEmpty()) {
            if (!ticket.instance.isEmpty() && !ticket.instance.equalsIgnoreCase(requestedInstance.trim())) {
                return false;
            }
        }
        return true;
    }

    private HandoffTicket fetchFromIpc(String instanceSlug) {
        HttpURLConnection conn = null;
        try {
            Map<String, Object> req = new LinkedHashMap<String, Object>();
            if (instanceSlug != null && !instanceSlug.trim().isEmpty()) {
                req.put("instance", instanceSlug.trim());
            }
            byte[] body = MiniJson.stringify(req).getBytes(StandardCharsets.UTF_8);

            URL url = JwksCache.validateHttpUrl(ipcUrl, true);
            conn = (HttpURLConnection) url.openConnection();
            conn.setInstanceFollowRedirects(false);
            conn.setRequestMethod("POST");
            conn.setConnectTimeout(connectTimeoutMs);
            conn.setReadTimeout(readTimeoutMs);
            conn.setDoOutput(true);
            conn.setUseCaches(false);
            conn.setRequestProperty("Authorization", "Bearer " + ipcToken);
            conn.setRequestProperty("Content-Type", "application/json; charset=UTF-8");
            conn.setRequestProperty("Accept", "application/json");
            conn.setFixedLengthStreamingMode(body.length);
            try (OutputStream os = conn.getOutputStream()) {
                os.write(body);
            }

            int status = conn.getResponseCode();
            if (status < 200 || status >= 300) {
                return null;
            }
            InputStream in = conn.getInputStream();
            String respText = JwksCache.readLimitedUtf8(in, MAX_IPC_RESPONSE_BYTES);
            return parseHandoffJson(respText);
        } catch (IOException | IllegalArgumentException e) {
            return null;
        } finally {
            if (conn != null) {
                conn.disconnect();
            }
        }
    }

    public static HandoffTicket parseHandoffJson(String json) {
        Map<String, Object> map = MiniJson.parseObject(json);
        long version = MiniJson.getLongOrDefault(map, "version", 1L);
        if (version != 1L) {
            return null;
        }
        String ticket = MiniJson.getString(map, "ticket");
        if (ticket == null || ticket.trim().isEmpty()) {
            return null;
        }
        String jti = MiniJson.getStringOrDefault(map, "jti", "");
        long expiresAt = MiniJson.getLongOrDefault(map, "expires_at", 0L);
        String instance = MiniJson.getStringOrDefault(map, "instance", "");
        String launcherVersion = MiniJson.getStringOrDefault(map, "launcher_version", "");
        String binaryHash = MiniJson.getStringOrDefault(map, "binary_hash", "");
        return new HandoffTicket((int) version, ticket.trim(), jti, expiresAt, instance, launcherVersion, binaryHash);
    }

    public static final class HandoffTicket {
        private final int version;
        private final String ticket;
        private final String jti;
        private final long expiresAt;
        private final String instance;
        private final String launcherVersion;
        private final String binaryHash;

        public HandoffTicket(
                int version,
                String ticket,
                String jti,
                long expiresAt,
                String instance,
                String launcherVersion,
                String binaryHash
        ) {
            this.version = version;
            this.ticket = ticket;
            this.jti = jti;
            this.expiresAt = expiresAt;
            this.instance = instance;
            this.launcherVersion = launcherVersion;
            this.binaryHash = binaryHash;
        }

        public int getVersion() {
            return version;
        }

        public String getJti() {
            return jti;
        }

        public long getExpiresAt() {
            return expiresAt;
        }

        public String getInstance() {
            return instance;
        }

        public String getLauncherVersion() {
            return launcherVersion;
        }

        public String getBinaryHash() {
            return binaryHash;
        }

        @Override
        public String toString() {
            return "HandoffTicket{version=" + version
                    + ", jti='" + jti + '\''
                    + ", expiresAt=" + expiresAt
                    + ", instance='" + instance + '\''
                    + ", ticket=[REDACTED]}";
        }
    }
}
