package gg.centralcorp.authguard.core;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.function.Consumer;
import java.util.function.LongSupplier;

/**
 * Complete server-side CentralCorp Auth-Guard v1 ({@code cc-ag-v1}) verification engine.
 *
 * <p>Supports online verification via Panel/Plugin {@code POST /verify} with automatic, strictly
 * scoped offline Ed25519 verification fallback on network failure or HTTP 5xx only. Explicit HTTP
 * 4xx denials from the Panel/Plugin are NEVER bypassed via offline fallback.
 */
public final class ServerAuthVerifier {

    private static final int MAX_RESPONSE_BYTES = 256 * 1024;

    private final AuthGuardConfig config;
    private final JwksCache jwksCache;
    private final ReplayCache replayCache;
    private final LongSupplier epochSecondsSupplier;
    private volatile Consumer<String> warnLogger;

    public ServerAuthVerifier(AuthGuardConfig config) {
        this(config, new JwksCache(config), new ReplayCache(), defaultClock());
    }

    public ServerAuthVerifier(AuthGuardConfig config, JwksCache jwksCache, ReplayCache replayCache) {
        this(config, jwksCache, replayCache, defaultClock());
    }

    public ServerAuthVerifier(
            AuthGuardConfig config,
            JwksCache jwksCache,
            ReplayCache replayCache,
            LongSupplier epochSecondsSupplier
    ) {
        if (config == null) {
            throw new IllegalArgumentException("config must not be null");
        }
        this.config = config;
        this.jwksCache = jwksCache != null ? jwksCache : new JwksCache(config);
        this.replayCache = replayCache != null ? replayCache : new ReplayCache();
        this.epochSecondsSupplier = epochSecondsSupplier != null ? epochSecondsSupplier : defaultClock();
    }

    public void setWarnLogger(Consumer<String> warnLogger) {
        this.warnLogger = warnLogger;
    }

    private void logWarn(String message) {
        Consumer<String> logger = this.warnLogger;
        if (logger != null) {
            logger.accept("[CentralCorp Auth-Guard] " + message);
        }
    }

    private static LongSupplier defaultClock() {
        return new LongSupplier() {
            @Override
            public long getAsLong() {
                return System.currentTimeMillis() / 1000L;
            }
        };
    }

    public AuthGuardConfig getConfig() {
        return config;
    }

    public JwksCache getJwksCache() {
        return jwksCache;
    }

    public ReplayCache getReplayCache() {
        return replayCache;
    }

    /**
     * Creates a fresh random challenge for a connecting client.
     */
    public AuthProtocol.Challenge createChallenge() {
        String nonce = CryptoUtils.generateNonceHex();
        String serverId = config.getInstance();
        String mode = config.getMode().name().toLowerCase(Locale.ROOT);
        return new AuthProtocol.Challenge(nonce, serverId, mode);
    }

    /**
     * Verifies a client's {@link AuthProtocol.Response} against the issued challenge and claimed
     * Minecraft identity.
     */
    public VerificationResult verifyResponse(
            AuthProtocol.Challenge challenge,
            String claimedUsername,
            String claimedUuidOrNull,
            String playerIpOrNull,
            AuthProtocol.Response response
    ) {
        if (config.getMode() == AuthGuardConfig.Mode.OFF) {
            return VerificationResult.allow(
                    "mode_off",
                    "Auth-Guard disabled.",
                    claimedUuidOrNull != null ? CryptoUtils.canonicalUuid(claimedUuidOrNull) : "",
                    claimedUsername != null ? claimedUsername : "",
                    "",
                    "",
                    "",
                    false
            );
        }

        String ticket = (response != null && response.getTicket() != null) ? response.getTicket().trim() : "";
        String proof = (response != null && response.getProofHex() != null) ? response.getProofHex().trim() : "";

        if (ticket.isEmpty()) {
            if (config.getMode() == AuthGuardConfig.Mode.PERMISSIVE) {
                return VerificationResult.allow(
                        "permissive_missing",
                        "Allowed in permissive mode without ticket.",
                        claimedUuidOrNull != null ? CryptoUtils.canonicalUuid(claimedUuidOrNull) : "",
                        claimedUsername != null ? claimedUsername : "",
                        "",
                        "",
                        "",
                        false
                );
            }
            return VerificationResult.deny("missing_ticket", config.formatKickMessage("missing_ticket", claimedUsername));
        }

        if (claimedUsername == null || claimedUsername.trim().isEmpty()) {
            return VerificationResult.deny("invalid_username", config.formatKickMessage("invalid_username", claimedUsername));
        }
        String username = claimedUsername.trim();

        // Parse ticket structurally before any network call
        TicketPayload payload;
        try {
            payload = TicketParser.parse(ticket);
        } catch (IllegalArgumentException e) {
            String msg = e.getMessage() != null ? e.getMessage() : "malformed_ticket";
            String code = msg.startsWith("unsupported_version") ? "unsupported_version" : "malformed_ticket";
            return VerificationResult.deny(code, config.formatKickMessage(code, username));
        }

        // Verify challenge proof (constant-time)
        if (challenge == null || challenge.getNonceHex().isEmpty() || proof.isEmpty()) {
            return VerificationResult.deny("invalid_proof", config.formatKickMessage("invalid_proof", username), payload);
        }
        String expectedProof = CryptoUtils.computeProof(challenge.getNonceHex(), ticket);
        if (!CryptoUtils.constantTimeEquals(expectedProof, proof.toLowerCase(Locale.ROOT))) {
            return VerificationResult.deny("invalid_proof", config.formatKickMessage("invalid_proof", username), payload);
        }

        // Attempt online verification against Panel/Plugin when configured
        String verifyUrl = config.getVerifyUrl();
        if (verifyUrl != null && !verifyUrl.isEmpty()) {
            OnlineAttempt attempt = callOnlineVerify(verifyUrl, ticket, username, claimedUuidOrNull, playerIpOrNull, challenge.getNonceHex(), proof);
            if (attempt.definitiveResult != null) {
                return attempt.definitiveResult;
            }
            // Network error or HTTP 5xx -> consider offline fallback
            if (config.isAllowOfflineFallback()) {
                return verifyOffline(payload, username, claimedUuidOrNull, playerIpOrNull);
            }
            if (!config.isFailClosedOnError()) {
                return VerificationResult.allow(
                        "panel_unreachable_fail_open",
                        "Panel unreachable; allowed due to fail_closed_on_error=false.",
                        payload.getSub(),
                        payload.getName(),
                        payload.getProvider(),
                        payload.getLver(),
                        payload.getJti(),
                        false
                );
            }
            return VerificationResult.deny("panel_unreachable", config.formatKickMessage("panel_unreachable", username), payload);
        }

        // No verify URL configured: use offline verification if enabled
        if (config.isAllowOfflineFallback()) {
            return verifyOffline(payload, username, claimedUuidOrNull, playerIpOrNull);
        }
        return VerificationResult.deny("panel_unreachable", config.formatKickMessage("panel_unreachable", username), payload);
    }

    private OnlineAttempt callOnlineVerify(
            String verifyUrl,
            String ticket,
            String username,
            String claimedUuidOrNull,
            String playerIpOrNull,
            String nonce,
            String proof
    ) {
        Map<String, Object> body = new LinkedHashMap<String, Object>();
        body.put("ticket", ticket);
        body.put("username", username);
        if (claimedUuidOrNull != null && !claimedUuidOrNull.trim().isEmpty()) {
            body.put("uuid", CryptoUtils.canonicalUuid(claimedUuidOrNull));
        } else {
            body.put("uuid", "");
        }
        body.put("instance", config.getInstance());
        body.put("nonce", nonce);
        body.put("proof", proof.toLowerCase(Locale.ROOT));
        if (playerIpOrNull != null && !playerIpOrNull.trim().isEmpty()) {
            String trimmedIp = playerIpOrNull.trim();
            body.put("player_ip", trimmedIp);
            body.put("client_ip", trimmedIp);
        }

        byte[] payloadBytes = MiniJson.stringify(body).getBytes(StandardCharsets.UTF_8);
        HttpURLConnection conn = null;
        try {
            URL url = JwksCache.validateHttpUrl(verifyUrl, true);
            conn = (HttpURLConnection) url.openConnection();
            conn.setInstanceFollowRedirects(false);
            conn.setRequestMethod("POST");
            conn.setConnectTimeout(config.getConnectTimeoutMs());
            conn.setReadTimeout(config.getReadTimeoutMs());
            conn.setDoOutput(true);
            conn.setUseCaches(false);
            conn.setRequestProperty("Content-Type", "application/json; charset=UTF-8");
            conn.setRequestProperty("Accept", "application/json");
            conn.setRequestProperty("User-Agent", "CentralCorp-AuthGuard/1.0");
            if (!config.getServerToken().isEmpty()) {
                conn.setRequestProperty("Authorization", "Bearer " + config.getServerToken());
            }
            conn.setFixedLengthStreamingMode(payloadBytes.length);
            try (OutputStream os = conn.getOutputStream()) {
                os.write(payloadBytes);
            }

            int status = conn.getResponseCode();
            if (status >= 500) {
                logWarn("Online verify failed (HTTP " + status + ") at " + verifyUrl);
                return OnlineAttempt.transientFailure();
            }

            if (status >= 300 && status < 400) {
                String loc = conn.getHeaderField("Location");
                logWarn("Online verify hit redirect (HTTP " + status + " -> " + (loc != null ? loc : "?") + ") at " + verifyUrl + " — use the final https:// URL directly.");
                return OnlineAttempt.transientFailure();
            }

            InputStream stream = (status >= 200 && status < 300) ? conn.getInputStream() : conn.getErrorStream();
            String respText = JwksCache.readLimitedUtf8(stream, MAX_RESPONSE_BYTES);
            Map<String, Object> json = parseJsonQuietly(respText);

            if (status == HttpURLConnection.HTTP_OK && isOnlineSuccess(json)) {
                String uuid = firstNonBlank(
                        MiniJson.getString(json, "uuid"),
                        MiniJson.getString(json, "sub"),
                        claimedUuidOrNull != null ? CryptoUtils.canonicalUuid(claimedUuidOrNull) : ""
                );
                String name = firstNonBlank(
                        MiniJson.getString(json, "username"),
                        MiniJson.getString(json, "name"),
                        username
                );
                String provider = firstNonBlank(MiniJson.getString(json, "provider"), "");
                String lver = firstNonBlank(
                        MiniJson.getString(json, "launcher_version"),
                        MiniJson.getString(json, "lver"),
                        ""
                );
                String jti = firstNonBlank(MiniJson.getString(json, "jti"), "");
                return OnlineAttempt.definitive(VerificationResult.allow(
                        "ok",
                        "Verified",
                        uuid,
                        name,
                        provider,
                        lver,
                        jti,
                        false
                ));
            }

            if (status >= 400 && status < 500) {
                String rawCode = firstNonBlank(
                        json != null ? MiniJson.getString(json, "error") : null,
                        json != null ? MiniJson.getString(json, "reason") : null,
                        ""
                );
                String code = rawCode.isEmpty() ? ("http_" + status) : rawCode;
                if (rawCode.isEmpty()) {
                    logWarn("Online verify rejected with HTTP " + status + " (non-JSON or missing error/reason) at " + verifyUrl);
                }
                String serverMsg = config.formatKickMessage(code, username);
                String panelMsg = json != null ? MiniJson.getString(json, "message") : null;
                String message = config.isUseServerKickMessages()
                        ? serverMsg
                        : AuthGuardConfig.ensureNonEmptyMessage(panelMsg, serverMsg);
                return OnlineAttempt.definitive(VerificationResult.deny(code, message));
            }

            // Unexpected non-200/non-3xx/non-4xx/non-5xx status
            logWarn("Online verify returned unexpected HTTP " + status + " at " + verifyUrl);
            return OnlineAttempt.transientFailure();
        } catch (IOException e) {
            logWarn("Online verify IO error at " + verifyUrl + ": " + e.getClass().getSimpleName() + ": " + e.getMessage());
            return OnlineAttempt.transientFailure();
        } finally {
            if (conn != null) {
                conn.disconnect();
            }
        }
    }

    private VerificationResult verifyOffline(
            TicketPayload payload,
            String claimedUsername,
            String claimedUuidOrNull,
            String playerIpOrNull
    ) {
        long now = epochSecondsSupplier.getAsLong();
        long skew = config.getClockSkewSeconds();

        // 1. Lookup public key by kid & verify Ed25519 signature
        byte[] pubKey = jwksCache.getPublicKey(payload.getKid());
        if (pubKey == null || pubKey.length != 32) {
            return VerificationResult.deny("unknown_key", config.formatKickMessage("unknown_key", claimedUsername), payload);
        }
        if (!Ed25519Verifier.verify(payload.signedBytes(), payload.getSignature(), pubKey)) {
            return VerificationResult.deny("invalid_signature", config.formatKickMessage("invalid_signature", claimedUsername), payload);
        }

        // 2. Expiration / not-before with clock skew
        if (payload.getExp() + skew < now) {
            return VerificationResult.deny("ticket_expired", config.formatKickMessage("ticket_expired", claimedUsername), payload);
        }
        if (payload.getIat() - skew > now) {
            return VerificationResult.deny("ticket_not_yet_valid", config.formatKickMessage("ticket_not_yet_valid", claimedUsername), payload);
        }

        // 3. Instance match
        String expectedInstance = config.getInstance();
        if (expectedInstance != null && !expectedInstance.isEmpty()) {
            if (!expectedInstance.equalsIgnoreCase(payload.getInstance())) {
                return VerificationResult.deny("instance_mismatch", config.formatKickMessage("instance_mismatch", claimedUsername), payload);
            }
        }

        // 4. Username match (case-insensitive)
        if (!payload.getName().equalsIgnoreCase(claimedUsername)) {
            return VerificationResult.deny("username_mismatch", config.formatKickMessage("username_mismatch", claimedUsername), payload);
        }

        // 5. UUID match (accept null/empty or OfflinePlayer v3 UUID used by online-mode=false hybrid servers;
        //    still strictly reject any other mismatched UUID)
        String ticketUuid = CryptoUtils.canonicalUuid(payload.getSub());
        if (claimedUuidOrNull != null && !claimedUuidOrNull.trim().isEmpty()) {
            String providedUuid = CryptoUtils.canonicalUuid(claimedUuidOrNull);
            String offlineUuid = java.util.UUID.nameUUIDFromBytes(
                    ("OfflinePlayer:" + claimedUsername).getBytes(StandardCharsets.UTF_8)
            ).toString().toLowerCase(Locale.ROOT);
            if (!CryptoUtils.constantTimeEquals(ticketUuid, providedUuid)
                    && !CryptoUtils.constantTimeEquals(offlineUuid, providedUuid)) {
                return VerificationResult.deny("uuid_mismatch", config.formatKickMessage("uuid_mismatch", claimedUsername), payload);
            }
        }

        // 6. Minimum launcher version floor (if configured)
        String minLver = config.getMinLauncherVersion();
        if (minLver != null && !minLver.trim().isEmpty()) {
            if (!LauncherModVersion.meetsMinimum(payload.getLver(), minLver)) {
                return VerificationResult.deny("outdated_launcher", config.formatKickMessage("outdated_launcher", claimedUsername), payload);
            }
        }

        // 7. Optional IP hash binding
        String ticketIpHash = payload.getIpHash();
        if (ticketIpHash != null && !ticketIpHash.trim().isEmpty()
                && playerIpOrNull != null && !playerIpOrNull.trim().isEmpty()) {
            String actualIpHash = CryptoUtils.hashIp(playerIpOrNull);
            if (actualIpHash == null || !CryptoUtils.constantTimeEquals(ticketIpHash.trim().toLowerCase(Locale.ROOT), actualIpHash)) {
                return VerificationResult.deny("ip_mismatch", config.formatKickMessage("ip_mismatch", claimedUsername), payload);
            }
        }

        // 8. Replay protection
        if (!replayCache.consumeIfNew(payload.getJti(), payload.getExp() + skew, now)) {
            return VerificationResult.deny("ticket_replayed", config.formatKickMessage("ticket_replayed", claimedUsername), payload);
        }

        return VerificationResult.allow(
                "ok_offline",
                "Verified offline",
                ticketUuid,
                payload.getName(),
                payload.getProvider(),
                payload.getLver(),
                payload.getJti(),
                true
        );
    }

    private static boolean isOnlineSuccess(Map<String, Object> json) {
        if (json == null) {
            return false;
        }
        Boolean ok = MiniJson.getBoolean(json, "ok");
        if (ok != null) {
            return ok.booleanValue();
        }
        Boolean valid = MiniJson.getBoolean(json, "valid");
        return valid != null && valid.booleanValue();
    }

    private static Map<String, Object> parseJsonQuietly(String text) {
        if (text == null || text.trim().isEmpty()) {
            return null;
        }
        try {
            return MiniJson.parseObject(text);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static String firstNonBlank(String a, String b) {
        if (a != null && !a.trim().isEmpty()) {
            return a.trim();
        }
        return b != null ? b.trim() : "";
    }

    private static String firstNonBlank(String a, String b, String c) {
        if (a != null && !a.trim().isEmpty()) {
            return a.trim();
        }
        if (b != null && !b.trim().isEmpty()) {
            return b.trim();
        }
        return c != null ? c.trim() : "";
    }

    private static final class OnlineAttempt {
        final VerificationResult definitiveResult;

        private OnlineAttempt(VerificationResult definitiveResult) {
            this.definitiveResult = definitiveResult;
        }

        static OnlineAttempt definitive(VerificationResult result) {
            return new OnlineAttempt(result);
        }

        static OnlineAttempt transientFailure() {
            return new OnlineAttempt(null);
        }
    }
}
