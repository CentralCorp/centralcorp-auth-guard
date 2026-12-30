package gg.centralcorp.authguard.core;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Fetches and caches Ed25519 public keys from a CentralCorp Auth-Guard JWKS endpoint with ETag
 * ({@code If-None-Match}) support and pinned-key fallback.
 */
public final class JwksCache {

    private static final int MAX_RESPONSE_BYTES = 1024 * 1024;
    private static final long REFRESH_COOLDOWN_MS = 30_000L;

    private final String jwksUrl;
    private final int connectTimeoutMs;
    private final int readTimeoutMs;
    private final Map<String, byte[]> pinnedKeys;

    private volatile Map<String, byte[]> remoteKeys = Collections.emptyMap();
    private volatile String etag = null;
    private volatile long lastFetchEpochMs = 0L;
    private volatile long lastAttemptEpochMs = 0L;
    private volatile int lastHttpStatus = 0;

    public JwksCache(AuthGuardConfig config) {
        this(
                config.getJwksUrl(),
                config.getPinnedPublicKeys(),
                config.getConnectTimeoutMs(),
                config.getReadTimeoutMs()
        );
    }

    public JwksCache(
            String jwksUrl,
            Map<String, String> pinnedPublicKeysB64u,
            int connectTimeoutMs,
            int readTimeoutMs
    ) {
        this.jwksUrl = jwksUrl != null ? jwksUrl.trim() : "";
        this.connectTimeoutMs = Math.max(100, connectTimeoutMs);
        this.readTimeoutMs = Math.max(100, readTimeoutMs);

        Map<String, byte[]> parsedPinned = new LinkedHashMap<String, byte[]>();
        if (pinnedPublicKeysB64u != null) {
            for (Map.Entry<String, String> entry : pinnedPublicKeysB64u.entrySet()) {
                byte[] decoded = Base64Url.decodeOrNull(entry.getValue());
                if (decoded != null && decoded.length == 32) {
                    parsedPinned.put(entry.getKey().trim(), decoded);
                }
            }
        }
        this.pinnedKeys = Collections.unmodifiableMap(parsedPinned);
    }

    /**
     * Resolves the 32-byte Ed25519 public key for {@code kid}, refreshing from the remote JWKS
     * endpoint if missing locally and a URL is configured (subject to a 30s cooldown).
     */
    public byte[] getPublicKey(String kid) {
        if (kid == null || kid.trim().isEmpty()) {
            return null;
        }
        String keyId = kid.trim();

        byte[] found = lookupCached(keyId);
        if (found != null) {
            return found.clone();
        }

        if (!jwksUrl.isEmpty()) {
            long nowMs = System.currentTimeMillis();
            if (lastAttemptEpochMs == 0L || (nowMs - lastAttemptEpochMs) >= REFRESH_COOLDOWN_MS) {
                try {
                    refresh();
                } catch (IOException ignored) {
                    // Best-effort refresh; fall back to cached/pinned keys below
                }
                found = lookupCached(keyId);
                if (found != null) {
                    return found.clone();
                }
            }
        }
        return null;
    }

    private byte[] lookupCached(String keyId) {
        byte[] pinned = pinnedKeys.get(keyId);
        if (pinned != null) {
            return pinned;
        }
        return remoteKeys.get(keyId);
    }

    /**
     * Performs a conditional {@code GET} against the configured JWKS URL using {@code If-None-Match}.
     *
     * @return {@code true} if new keys were downloaded and parsed, {@code false} on 304 Not Modified
     *         or if no JWKS URL is configured.
     */
    public synchronized boolean refresh() throws IOException {
        if (jwksUrl.isEmpty()) {
            return false;
        }
        this.lastAttemptEpochMs = System.currentTimeMillis();
        URL url = validateHttpUrl(jwksUrl, true);
        HttpURLConnection conn = (HttpURLConnection) url.openConnection();
        conn.setInstanceFollowRedirects(false);
        conn.setRequestMethod("GET");
        conn.setConnectTimeout(connectTimeoutMs);
        conn.setReadTimeout(readTimeoutMs);
        conn.setUseCaches(false);
        conn.setRequestProperty("Accept", "application/json");
        conn.setRequestProperty("User-Agent", "CentralCorp-AuthGuard/1.0");
        String currentEtag = this.etag;
        if (currentEtag != null && !currentEtag.isEmpty()) {
            conn.setRequestProperty("If-None-Match", currentEtag);
        }

        try {
            int status = conn.getResponseCode();
            this.lastHttpStatus = status;
            this.lastFetchEpochMs = System.currentTimeMillis();

            if (status == HttpURLConnection.HTTP_NOT_MODIFIED) {
                return false;
            }
            if (status < 200 || status >= 300) {
                throw new IOException("JWKS fetch failed with HTTP " + status);
            }

            String body = readLimitedUtf8(conn.getInputStream(), MAX_RESPONSE_BYTES);
            Map<String, byte[]> parsed = parseJwksJson(body);
            this.remoteKeys = Collections.unmodifiableMap(parsed);

            String newEtag = conn.getHeaderField("ETag");
            if (newEtag != null && !newEtag.trim().isEmpty()) {
                this.etag = newEtag.trim();
            }
            return true;
        } finally {
            conn.disconnect();
        }
    }

    public static Map<String, byte[]> parseJwksJson(String json) {
        Map<String, Object> root = MiniJson.parseObject(json);
        List<Object> keys = MiniJson.getArray(root, "keys");
        Map<String, byte[]> out = new LinkedHashMap<String, byte[]>();
        if (keys == null) {
            return out;
        }
        for (Object item : keys) {
            if (!(item instanceof Map)) {
                continue;
            }
            @SuppressWarnings("unchecked")
            Map<String, Object> entry = (Map<String, Object>) item;
            String kid = MiniJson.getString(entry, "kid");
            String kty = MiniJson.getString(entry, "kty");
            String crv = MiniJson.getString(entry, "crv");
            String x = MiniJson.getString(entry, "x");
            String status = MiniJson.getString(entry, "status");

            if (kid == null || kid.trim().isEmpty() || x == null || x.trim().isEmpty()) {
                continue;
            }
            if (kty != null && !"OKP".equals(kty)) {
                continue;
            }
            if (crv != null && !"Ed25519".equals(crv)) {
                continue;
            }
            if (status != null && !status.trim().isEmpty()) {
                String normStatus = status.trim().toLowerCase(Locale.ROOT);
                if (!"active".equals(normStatus) && !"grace".equals(normStatus)) {
                    continue;
                }
            }

            String trimmedKid = kid.trim();
            byte[] decoded = Base64Url.decodeOrNull(x.trim());
            if (decoded != null && decoded.length == 32 && CryptoUtils.computeKid(decoded).equals(trimmedKid)) {
                out.put(trimmedKid, decoded);
            }
        }
        return out;
    }

    public Map<String, byte[]> getEffectiveKeys() {
        Map<String, byte[]> merged = new LinkedHashMap<String, byte[]>(remoteKeys);
        merged.putAll(pinnedKeys);
        return Collections.unmodifiableMap(merged);
    }

    public String getEtag() {
        return etag;
    }

    public long getLastFetchEpochMs() {
        return lastFetchEpochMs;
    }

    public int getLastHttpStatus() {
        return lastHttpStatus;
    }

    static URL validateHttpUrl(String rawUrl, boolean allowLoopbackHttp) throws IOException {
        if (rawUrl == null || rawUrl.trim().isEmpty()) {
            throw new IOException("URL must not be empty");
        }
        URL url = new URL(rawUrl.trim());
        String protocol = url.getProtocol() != null ? url.getProtocol().toLowerCase(Locale.ROOT) : "";
        String host = url.getHost() != null ? url.getHost().toLowerCase(Locale.ROOT) : "";
        if (host.isEmpty()) {
            throw new IOException("URL must include a host");
        }
        if ("https".equals(protocol)) {
            return url;
        }
        if (allowLoopbackHttp && "http".equals(protocol) && isLoopbackHost(host)) {
            return url;
        }
        throw new IOException("Refusing non-HTTPS URL for remote endpoint (scheme=" + protocol + ", host=" + host + ")");
    }

    private static boolean isLoopbackHost(String host) {
        String normalized = host;
        if (normalized.startsWith("[") && normalized.endsWith("]")) {
            normalized = normalized.substring(1, normalized.length() - 1);
        }
        return "127.0.0.1".equals(normalized) || "localhost".equals(normalized) || "::1".equals(normalized);
    }

    static String readLimitedUtf8(InputStream in, int maxBytes) throws IOException {
        if (in == null) {
            return "";
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[4096];
        int total = 0;
        int n;
        while ((n = in.read(buf)) != -1) {
            total += n;
            if (total > maxBytes) {
                throw new IOException("HTTP response exceeds maximum allowed size of " + maxBytes + " bytes");
            }
            out.write(buf, 0, n);
        }
        return new String(out.toByteArray(), StandardCharsets.UTF_8);
    }
}
