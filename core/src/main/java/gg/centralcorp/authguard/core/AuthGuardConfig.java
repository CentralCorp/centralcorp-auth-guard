package gg.centralcorp.authguard.core;

import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;

/**
 * Configuration model for CentralCorp Auth-Guard server verification, loadable from Java
 * {@code .properties} or JSON files.
 */
public final class AuthGuardConfig {

    public enum Mode {
        STRICT,
        PERMISSIVE,
        OFF;

        public static Mode parse(String value, Mode fallback) {
            if (value == null || value.trim().isEmpty()) {
                return fallback;
            }
            String norm = value.trim().toUpperCase(Locale.ROOT);
            if ("STRICT".equals(norm)) {
                return STRICT;
            }
            if ("PERMISSIVE".equals(norm)) {
                return PERMISSIVE;
            }
            if ("OFF".equals(norm) || "DISABLED".equals(norm)) {
                return OFF;
            }
            return fallback;
        }
    }

    public static final String DEFAULT_KICK_MESSAGE_MISSING =
            "Please launch the game using the official CentralCorp Launcher. [{code}]";
    public static final String DEFAULT_KICK_MESSAGE_TIMEOUT =
            "No authentication response from client mod in time. Install CentralCorp Auth-Guard and keep the launcher running. [{code}]";
    public static final String DEFAULT_KICK_MESSAGE_INVALID =
            "Authentication failed ({code}). Please restart via the official CentralCorp Launcher.";
    public static final String DEFAULT_KICK_MESSAGE_EXPIRED =
            "Your authentication ticket has expired ({code}). Please keep the launcher open or restart the game.";
    public static final String DEFAULT_KICK_MESSAGE_REPLAYED =
            "Your authentication ticket was already used ({code}). Keep the launcher open or restart the game to reconnect.";
    public static final String DEFAULT_KICK_MESSAGE_OUTDATED =
            "Your CentralCorp Launcher is outdated ({code}). Please update to version {min_version} or newer.";
    public static final String DEFAULT_KICK_MESSAGE_MANIFEST =
            "Unofficial or modified launcher detected ({code}). Please download the official build.";
    public static final String DEFAULT_KICK_MESSAGE_PANEL_UNREACHABLE =
            "Authentication service temporarily unreachable ({code}). Please try again in a moment.";
    public static final String DEFAULT_KICK_MESSAGE_USERNAME_RESERVED =
            "This username belongs to an official Microsoft account ({code}). Please sign in with Microsoft or choose another username.";
    public static final String DEFAULT_KICK_MESSAGE_BANNED =
            "Your account is banned from this server ({code}).";
    public static final String DEFAULT_KICK_MESSAGE_MAINTENANCE =
            "This server is currently under maintenance ({code}).";
    public static final String DEFAULT_KICK_MESSAGE_NOT_WHITELISTED =
            "Your account is not whitelisted on this server ({code}).";

    private final Mode mode;
    private final String instance;
    private final String verifyUrl;
    private final String jwksUrl;
    private final String serverToken;
    private final String minLauncherVersion;
    private final boolean allowOfflineFallback;
    private final Map<String, String> pinnedPublicKeys;
    private final long clockSkewSeconds;
    private final int connectTimeoutMs;
    private final int readTimeoutMs;
    private final int authTimeoutSeconds;
    private final boolean useServerKickMessages;
    private final String kickMessageMissing;
    private final String kickMessageTimeout;
    private final String kickMessageInvalid;
    private final String kickMessageExpired;
    private final String kickMessageReplayed;
    private final String kickMessageOutdated;
    private final String kickMessageManifest;
    private final String kickMessagePanelUnreachable;
    private final String kickMessageUsernameReserved;
    private final String kickMessageBanned;
    private final String kickMessageMaintenance;
    private final String kickMessageNotWhitelisted;
    private final boolean failClosedOnError;

    public AuthGuardConfig(Builder builder) {
        this.mode = builder.mode;
        this.instance = builder.instance;
        this.verifyUrl = builder.verifyUrl;
        this.jwksUrl = builder.jwksUrl;
        this.serverToken = builder.serverToken;
        this.minLauncherVersion = builder.minLauncherVersion;
        this.allowOfflineFallback = builder.allowOfflineFallback;
        this.pinnedPublicKeys = Collections.unmodifiableMap(new LinkedHashMap<String, String>(builder.pinnedPublicKeys));
        this.clockSkewSeconds = builder.clockSkewSeconds;
        this.connectTimeoutMs = builder.connectTimeoutMs;
        this.readTimeoutMs = builder.readTimeoutMs;
        this.authTimeoutSeconds = builder.authTimeoutSeconds;
        this.useServerKickMessages = builder.useServerKickMessages;
        this.kickMessageMissing = nonBlankOrDefault(builder.kickMessageMissing, DEFAULT_KICK_MESSAGE_MISSING);
        this.kickMessageTimeout = nonBlankOrDefault(builder.kickMessageTimeout, DEFAULT_KICK_MESSAGE_TIMEOUT);
        this.kickMessageInvalid = nonBlankOrDefault(builder.kickMessageInvalid, DEFAULT_KICK_MESSAGE_INVALID);
        this.kickMessageExpired = nonBlankOrDefault(builder.kickMessageExpired, DEFAULT_KICK_MESSAGE_EXPIRED);
        this.kickMessageReplayed = nonBlankOrDefault(builder.kickMessageReplayed, DEFAULT_KICK_MESSAGE_REPLAYED);
        this.kickMessageOutdated = nonBlankOrDefault(builder.kickMessageOutdated, DEFAULT_KICK_MESSAGE_OUTDATED);
        this.kickMessageManifest = nonBlankOrDefault(builder.kickMessageManifest, DEFAULT_KICK_MESSAGE_MANIFEST);
        this.kickMessagePanelUnreachable = nonBlankOrDefault(builder.kickMessagePanelUnreachable, DEFAULT_KICK_MESSAGE_PANEL_UNREACHABLE);
        this.kickMessageUsernameReserved = nonBlankOrDefault(builder.kickMessageUsernameReserved, DEFAULT_KICK_MESSAGE_USERNAME_RESERVED);
        this.kickMessageBanned = nonBlankOrDefault(builder.kickMessageBanned, DEFAULT_KICK_MESSAGE_BANNED);
        this.kickMessageMaintenance = nonBlankOrDefault(builder.kickMessageMaintenance, DEFAULT_KICK_MESSAGE_MAINTENANCE);
        this.kickMessageNotWhitelisted = nonBlankOrDefault(builder.kickMessageNotWhitelisted, DEFAULT_KICK_MESSAGE_NOT_WHITELISTED);
        this.failClosedOnError = builder.failClosedOnError;
    }

    public static Builder builder() {
        return new Builder();
    }

    public static AuthGuardConfig defaults() {
        return builder().build();
    }

    public static AuthGuardConfig loadProperties(Path path) throws IOException {
        Properties props = new Properties();
        try (InputStream in = Files.newInputStream(path);
             InputStreamReader reader = new InputStreamReader(in, StandardCharsets.UTF_8)) {
            props.load(reader);
        }
        return fromProperties(props);
    }

    public static AuthGuardConfig fromProperties(Properties props) {
        Builder b = builder();
        b.mode(Mode.parse(props.getProperty("mode"), Mode.STRICT));
        b.instance(trimOrDefault(props.getProperty("instance"), ""));
        b.verifyUrl(trimOrDefault(props.getProperty("verify_url", props.getProperty("verifyUrl")), ""));
        b.jwksUrl(trimOrDefault(props.getProperty("jwks_url", props.getProperty("jwksUrl")), ""));
        b.serverToken(trimOrDefault(props.getProperty("server_token", props.getProperty("serverToken")), ""));
        b.minLauncherVersion(trimOrNull(props.getProperty("min_launcher_version", props.getProperty("minLauncherVersion"))));
        b.allowOfflineFallback(parseBool(props.getProperty("allow_offline_fallback", props.getProperty("allowOfflineFallback")), true));
        b.clockSkewSeconds(parseLong(props.getProperty("clock_skew_seconds", props.getProperty("clockSkewSeconds")), 5L));
        b.connectTimeoutMs(parseInt(props.getProperty("connect_timeout_ms", props.getProperty("connectTimeoutMs")), 3000));
        b.readTimeoutMs(parseInt(props.getProperty("read_timeout_ms", props.getProperty("readTimeoutMs")), 5000));
        b.authTimeoutSeconds(parseInt(props.getProperty("auth_timeout_seconds", props.getProperty("authTimeoutSeconds")), 8));
        b.failClosedOnError(parseBool(props.getProperty("fail_closed_on_error", props.getProperty("failClosedOnError")), true));
        b.useServerKickMessages(parseBool(props.getProperty("use_server_kick_messages", props.getProperty("useServerKickMessages")), true));

        String kickMissing = props.getProperty("kick_message_missing", props.getProperty("kickMessageMissing"));
        if (kickMissing != null && !kickMissing.trim().isEmpty()) {
            b.kickMessageMissing(kickMissing.trim());
        }
        String kickTimeout = props.getProperty("kick_message_timeout", props.getProperty("kickMessageTimeout"));
        if (kickTimeout != null && !kickTimeout.trim().isEmpty()) {
            b.kickMessageTimeout(kickTimeout.trim());
        }
        String kickInvalid = props.getProperty("kick_message_invalid", props.getProperty("kickMessageInvalid"));
        if (kickInvalid != null && !kickInvalid.trim().isEmpty()) {
            b.kickMessageInvalid(kickInvalid.trim());
        }
        String kickExpired = props.getProperty("kick_message_expired", props.getProperty("kickMessageExpired"));
        if (kickExpired != null && !kickExpired.trim().isEmpty()) {
            b.kickMessageExpired(kickExpired.trim());
        }
        String kickReplayed = props.getProperty("kick_message_replayed", props.getProperty("kickMessageReplayed"));
        if (kickReplayed != null && !kickReplayed.trim().isEmpty()) {
            b.kickMessageReplayed(kickReplayed.trim());
        }
        String kickOutdated = props.getProperty("kick_message_outdated", props.getProperty("kickMessageOutdated"));
        if (kickOutdated != null && !kickOutdated.trim().isEmpty()) {
            b.kickMessageOutdated(kickOutdated.trim());
        }
        String kickManifest = props.getProperty("kick_message_manifest", props.getProperty("kickMessageManifest"));
        if (kickManifest != null && !kickManifest.trim().isEmpty()) {
            b.kickMessageManifest(kickManifest.trim());
        }
        String kickPanelUnreachable = props.getProperty("kick_message_panel_unreachable", props.getProperty("kickMessagePanelUnreachable"));
        if (kickPanelUnreachable != null && !kickPanelUnreachable.trim().isEmpty()) {
            b.kickMessagePanelUnreachable(kickPanelUnreachable.trim());
        }
        String kickUsernameReserved = props.getProperty("kick_message_username_reserved", props.getProperty("kickMessageUsernameReserved"));
        if (kickUsernameReserved != null && !kickUsernameReserved.trim().isEmpty()) {
            b.kickMessageUsernameReserved(kickUsernameReserved.trim());
        }
        String kickBanned = props.getProperty("kick_message_banned", props.getProperty("kickMessageBanned"));
        if (kickBanned != null && !kickBanned.trim().isEmpty()) {
            b.kickMessageBanned(kickBanned.trim());
        }
        String kickMaintenance = props.getProperty("kick_message_maintenance", props.getProperty("kickMessageMaintenance"));
        if (kickMaintenance != null && !kickMaintenance.trim().isEmpty()) {
            b.kickMessageMaintenance(kickMaintenance.trim());
        }
        String kickNotWhitelisted = props.getProperty("kick_message_not_whitelisted", props.getProperty("kickMessageNotWhitelisted"));
        if (kickNotWhitelisted != null && !kickNotWhitelisted.trim().isEmpty()) {
            b.kickMessageNotWhitelisted(kickNotWhitelisted.trim());
        }

        for (String name : props.stringPropertyNames()) {
            if (name.startsWith("pinned_public_keys.") || name.startsWith("pinnedPublicKeys.")) {
                String kid = name.substring(name.indexOf('.') + 1).trim();
                String xB64u = props.getProperty(name, "").trim();
                if (!kid.isEmpty() && !xB64u.isEmpty()) {
                    b.pinPublicKey(kid, xB64u);
                }
            }
        }
        return b.build();
    }

    public static AuthGuardConfig loadJson(Path path) throws IOException {
        byte[] bytes = Files.readAllBytes(path);
        return fromJson(new String(bytes, StandardCharsets.UTF_8));
    }

    public static AuthGuardConfig fromJson(String json) {
        Map<String, Object> map = MiniJson.parseObject(json);
        Builder b = builder();
        b.mode(Mode.parse(MiniJson.getString(map, "mode"), Mode.STRICT));
        b.instance(trimOrDefault(MiniJson.getString(map, "instance"), ""));
        b.verifyUrl(trimOrDefault(firstNonNull(MiniJson.getString(map, "verify_url"), MiniJson.getString(map, "verifyUrl")), ""));
        b.jwksUrl(trimOrDefault(firstNonNull(MiniJson.getString(map, "jwks_url"), MiniJson.getString(map, "jwksUrl")), ""));
        b.serverToken(trimOrDefault(firstNonNull(MiniJson.getString(map, "server_token"), MiniJson.getString(map, "serverToken")), ""));
        b.minLauncherVersion(trimOrNull(firstNonNull(MiniJson.getString(map, "min_launcher_version"), MiniJson.getString(map, "minLauncherVersion"))));

        Boolean offlineFallback = firstNonNullBool(
                MiniJson.getBoolean(map, "allow_offline_fallback"),
                MiniJson.getBoolean(map, "allowOfflineFallback")
        );
        if (offlineFallback != null) {
            b.allowOfflineFallback(offlineFallback);
        }

        Long skew = firstNonNullLong(
                MiniJson.getLong(map, "clock_skew_seconds"),
                MiniJson.getLong(map, "clockSkewSeconds")
        );
        if (skew != null) {
            b.clockSkewSeconds(skew);
        }

        Long connectTimeout = firstNonNullLong(
                MiniJson.getLong(map, "connect_timeout_ms"),
                MiniJson.getLong(map, "connectTimeoutMs")
        );
        if (connectTimeout != null) {
            b.connectTimeoutMs(connectTimeout.intValue());
        }

        Long readTimeout = firstNonNullLong(
                MiniJson.getLong(map, "read_timeout_ms"),
                MiniJson.getLong(map, "readTimeoutMs")
        );
        if (readTimeout != null) {
            b.readTimeoutMs(readTimeout.intValue());
        }

        Long authTimeout = firstNonNullLong(
                MiniJson.getLong(map, "auth_timeout_seconds"),
                MiniJson.getLong(map, "authTimeoutSeconds")
        );
        if (authTimeout != null) {
            b.authTimeoutSeconds(authTimeout.intValue());
        }

        Boolean failClosed = firstNonNullBool(
                MiniJson.getBoolean(map, "fail_closed_on_error"),
                MiniJson.getBoolean(map, "failClosedOnError")
        );
        if (failClosed != null) {
            b.failClosedOnError(failClosed);
        }

        Boolean useServerKick = firstNonNullBool(
                MiniJson.getBoolean(map, "use_server_kick_messages"),
                MiniJson.getBoolean(map, "useServerKickMessages")
        );
        if (useServerKick != null) {
            b.useServerKickMessages(useServerKick);
        }

        String km = firstNonNull(MiniJson.getString(map, "kick_message_missing"), MiniJson.getString(map, "kickMessageMissing"));
        if (km != null && !km.trim().isEmpty()) {
            b.kickMessageMissing(km.trim());
        }
        String kt = firstNonNull(MiniJson.getString(map, "kick_message_timeout"), MiniJson.getString(map, "kickMessageTimeout"));
        if (kt != null && !kt.trim().isEmpty()) {
            b.kickMessageTimeout(kt.trim());
        }
        String ki = firstNonNull(MiniJson.getString(map, "kick_message_invalid"), MiniJson.getString(map, "kickMessageInvalid"));
        if (ki != null && !ki.trim().isEmpty()) {
            b.kickMessageInvalid(ki.trim());
        }
        String ke = firstNonNull(MiniJson.getString(map, "kick_message_expired"), MiniJson.getString(map, "kickMessageExpired"));
        if (ke != null && !ke.trim().isEmpty()) {
            b.kickMessageExpired(ke.trim());
        }
        String kr = firstNonNull(MiniJson.getString(map, "kick_message_replayed"), MiniJson.getString(map, "kickMessageReplayed"));
        if (kr != null && !kr.trim().isEmpty()) {
            b.kickMessageReplayed(kr.trim());
        }
        String ko = firstNonNull(MiniJson.getString(map, "kick_message_outdated"), MiniJson.getString(map, "kickMessageOutdated"));
        if (ko != null && !ko.trim().isEmpty()) {
            b.kickMessageOutdated(ko.trim());
        }
        String kman = firstNonNull(MiniJson.getString(map, "kick_message_manifest"), MiniJson.getString(map, "kickMessageManifest"));
        if (kman != null && !kman.trim().isEmpty()) {
            b.kickMessageManifest(kman.trim());
        }
        String kpu = firstNonNull(MiniJson.getString(map, "kick_message_panel_unreachable"), MiniJson.getString(map, "kickMessagePanelUnreachable"));
        if (kpu != null && !kpu.trim().isEmpty()) {
            b.kickMessagePanelUnreachable(kpu.trim());
        }
        String kur = firstNonNull(MiniJson.getString(map, "kick_message_username_reserved"), MiniJson.getString(map, "kickMessageUsernameReserved"));
        if (kur != null && !kur.trim().isEmpty()) {
            b.kickMessageUsernameReserved(kur.trim());
        }
        String kban = firstNonNull(MiniJson.getString(map, "kick_message_banned"), MiniJson.getString(map, "kickMessageBanned"));
        if (kban != null && !kban.trim().isEmpty()) {
            b.kickMessageBanned(kban.trim());
        }
        String kmaint = firstNonNull(MiniJson.getString(map, "kick_message_maintenance"), MiniJson.getString(map, "kickMessageMaintenance"));
        if (kmaint != null && !kmaint.trim().isEmpty()) {
            b.kickMessageMaintenance(kmaint.trim());
        }
        String knw = firstNonNull(MiniJson.getString(map, "kick_message_not_whitelisted"), MiniJson.getString(map, "kickMessageNotWhitelisted"));
        if (knw != null && !knw.trim().isEmpty()) {
            b.kickMessageNotWhitelisted(knw.trim());
        }

        Map<String, Object> pinned = MiniJson.getObject(map, "pinned_public_keys");
        if (pinned == null) {
            pinned = MiniJson.getObject(map, "pinnedPublicKeys");
        }
        if (pinned != null) {
            for (Map.Entry<String, Object> entry : pinned.entrySet()) {
                if (entry.getValue() instanceof String) {
                    b.pinPublicKey(entry.getKey().trim(), ((String) entry.getValue()).trim());
                }
            }
        }
        return b.build();
    }

    public String getDefaultPropertiesTemplate() {
        return "# CentralCorp Auth-Guard v1 configuration\n"
                + "mode=STRICT\n"
                + "instance=\n"
                + "verify_url=https://panel.example.com/utils/auth-guard/verify\n"
                + "jwks_url=https://panel.example.com/utils/auth-guard/jwks\n"
                + "# Panel standalone token prefix: cc_ag_... | Azuriom Plugin token prefix: ccag_srv_...\n"
                + "server_token=cc_ag_REPLACE_ME\n"
                + "min_launcher_version=\n"
                + "allow_offline_fallback=true\n"
                + "clock_skew_seconds=5\n"
                + "connect_timeout_ms=3000\n"
                + "read_timeout_ms=5000\n"
                + "auth_timeout_seconds=8\n"
                + "fail_closed_on_error=true\n"
                + "\n"
                + "# When true (default), server kick_message_* templates below override Panel/Plugin JSON messages.\n"
                + "# When false, Panel/Plugin JSON messages are used when present (falling back to templates below).\n"
                + "use_server_kick_messages=true\n"
                + "\n"
                + "# Customizable player-facing disconnect messages (uncomment to override defaults).\n"
                + "# Supported placeholders: {code}, {username}, {instance}, {min_version}\n"
                + "# kick_message_missing=" + DEFAULT_KICK_MESSAGE_MISSING + "\n"
                + "# kick_message_timeout=" + DEFAULT_KICK_MESSAGE_TIMEOUT + "\n"
                + "# kick_message_invalid=" + DEFAULT_KICK_MESSAGE_INVALID + "\n"
                + "# kick_message_expired=" + DEFAULT_KICK_MESSAGE_EXPIRED + "\n"
                + "# kick_message_replayed=" + DEFAULT_KICK_MESSAGE_REPLAYED + "\n"
                + "# kick_message_outdated=" + DEFAULT_KICK_MESSAGE_OUTDATED + "\n"
                + "# kick_message_manifest=" + DEFAULT_KICK_MESSAGE_MANIFEST + "\n"
                + "# kick_message_panel_unreachable=" + DEFAULT_KICK_MESSAGE_PANEL_UNREACHABLE + "\n"
                + "# kick_message_username_reserved=" + DEFAULT_KICK_MESSAGE_USERNAME_RESERVED + "\n"
                + "# kick_message_banned=" + DEFAULT_KICK_MESSAGE_BANNED + "\n"
                + "# kick_message_maintenance=" + DEFAULT_KICK_MESSAGE_MAINTENANCE + "\n"
                + "# kick_message_not_whitelisted=" + DEFAULT_KICK_MESSAGE_NOT_WHITELISTED + "\n";
    }

    /**
     * Resolves and formats a player-facing disconnect message for the given error code and username.
     * Replaces {@code {code}}, {@code {username}}, {@code {instance}}, and {@code {min_version}}.
     * Always returns non-empty text (never blank or bare {@code "Disconnected"}).
     */
    public String formatKickMessage(String code, String username) {
        String safeCode = (code != null && !code.trim().isEmpty()) ? code.trim() : "auth_failed";
        String safeUsername = username != null ? username.trim() : "";
        String safeInstance = instance != null ? instance.trim() : "";
        String safeMinVersion = (minLauncherVersion != null && !minLauncherVersion.trim().isEmpty())
                ? minLauncherVersion.trim()
                : "latest";

        String template = selectKickTemplate(safeCode);
        String formatted = applyPlaceholders(template, safeCode, safeUsername, safeInstance, safeMinVersion);
        if (isBlankOrBareDisconnected(formatted)) {
            String fallback = nonBlankOrDefault(this.kickMessageInvalid, DEFAULT_KICK_MESSAGE_INVALID);
            formatted = applyPlaceholders(fallback, safeCode, safeUsername, safeInstance, safeMinVersion);
        }
        if (isBlankOrBareDisconnected(formatted)) {
            formatted = applyPlaceholders(DEFAULT_KICK_MESSAGE_INVALID, safeCode, safeUsername, safeInstance, safeMinVersion);
        }
        return formatted;
    }

    /**
     * Returns {@code message} trimmed if it is non-blank and not a bare {@code "Disconnected"},
     * otherwise returns {@code fallback} (or the default invalid auth message if both are unusable).
     */
    public static String ensureNonEmptyMessage(String message, String fallback) {
        if (!isBlankOrBareDisconnected(message)) {
            return message.trim();
        }
        if (!isBlankOrBareDisconnected(fallback)) {
            return fallback.trim();
        }
        return DEFAULT_KICK_MESSAGE_INVALID.replace("{code}", "auth_failed");
    }

    private String selectKickTemplate(String code) {
        String norm = code.toLowerCase(Locale.ROOT);
        // Check timeout before missing because "missing_ticket_timeout" contains "missing".
        if (norm.contains("timeout")) {
            return kickMessageTimeout;
        }
        if (norm.contains("missing_ticket") || "missing".equals(norm)
                || norm.contains("missing_channel") || "no_ticket".equals(norm)) {
            return kickMessageMissing;
        }
        if (norm.contains("replay")) {
            return kickMessageReplayed;
        }
        if (norm.contains("expired")) {
            return kickMessageExpired;
        }
        if (norm.contains("outdated")) {
            return kickMessageOutdated;
        }
        if (norm.contains("manifest") || norm.contains("build_hash") || "invalid_build".equals(norm)) {
            return kickMessageManifest;
        }
        if (norm.contains("unreachable")) {
            return kickMessagePanelUnreachable;
        }
        if (norm.contains("username_reserved") || norm.contains("reserved_microsoft")) {
            return kickMessageUsernameReserved;
        }
        if (norm.contains("banned") || "ban".equals(norm)) {
            return kickMessageBanned;
        }
        if (norm.contains("maintenance")) {
            return kickMessageMaintenance;
        }
        if (norm.contains("whitelist")) {
            return kickMessageNotWhitelisted;
        }
        return kickMessageInvalid;
    }

    private static String applyPlaceholders(
            String template,
            String code,
            String username,
            String instance,
            String minVersion
    ) {
        return template
                .replace("{code}", code)
                .replace("{username}", username)
                .replace("{instance}", instance)
                .replace("{min_version}", minVersion)
                .trim();
    }

    private static boolean isBlankOrBareDisconnected(String s) {
        if (s == null) {
            return true;
        }
        String t = s.trim();
        return t.isEmpty() || "disconnected".equalsIgnoreCase(t);
    }

    private static String nonBlankOrDefault(String value, String fallback) {
        return isBlankOrBareDisconnected(value) ? fallback : value.trim();
    }

    public Mode getMode() {
        return mode;
    }

    public String getInstance() {
        return instance;
    }

    public String getVerifyUrl() {
        return verifyUrl;
    }

    public String getJwksUrl() {
        return jwksUrl;
    }

    public String getServerToken() {
        return serverToken;
    }

    public String getMinLauncherVersion() {
        return minLauncherVersion;
    }

    public boolean isAllowOfflineFallback() {
        return allowOfflineFallback;
    }

    public Map<String, String> getPinnedPublicKeys() {
        return pinnedPublicKeys;
    }

    public long getClockSkewSeconds() {
        return clockSkewSeconds;
    }

    public int getConnectTimeoutMs() {
        return connectTimeoutMs;
    }

    public int getReadTimeoutMs() {
        return readTimeoutMs;
    }

    public int getAuthTimeoutSeconds() {
        return authTimeoutSeconds;
    }

    public boolean isUseServerKickMessages() {
        return useServerKickMessages;
    }

    public String getKickMessageMissing() {
        return kickMessageMissing;
    }

    public String getKickMessageTimeout() {
        return kickMessageTimeout;
    }

    public String getKickMessageInvalid() {
        return kickMessageInvalid;
    }

    public String getKickMessageExpired() {
        return kickMessageExpired;
    }

    public String getKickMessageReplayed() {
        return kickMessageReplayed;
    }

    public String getKickMessageOutdated() {
        return kickMessageOutdated;
    }

    public String getKickMessageManifest() {
        return kickMessageManifest;
    }

    public String getKickMessagePanelUnreachable() {
        return kickMessagePanelUnreachable;
    }

    public String getKickMessageUsernameReserved() {
        return kickMessageUsernameReserved;
    }

    public String getKickMessageBanned() {
        return kickMessageBanned;
    }

    public String getKickMessageMaintenance() {
        return kickMessageMaintenance;
    }

    public String getKickMessageNotWhitelisted() {
        return kickMessageNotWhitelisted;
    }

    public boolean isFailClosedOnError() {
        return failClosedOnError;
    }

    private static String trimOrDefault(String s, String def) {
        return s == null ? def : s.trim();
    }

    private static String trimOrNull(String s) {
        if (s == null) {
            return null;
        }
        String t = s.trim();
        return t.isEmpty() ? null : t;
    }

    private static boolean parseBool(String s, boolean def) {
        if (s == null || s.trim().isEmpty()) {
            return def;
        }
        String t = s.trim().toLowerCase(Locale.ROOT);
        if ("true".equals(t) || "1".equals(t) || "yes".equals(t)) {
            return true;
        }
        if ("false".equals(t) || "0".equals(t) || "no".equals(t)) {
            return false;
        }
        return def;
    }

    private static long parseLong(String s, long def) {
        if (s == null || s.trim().isEmpty()) {
            return def;
        }
        try {
            return Long.parseLong(s.trim());
        } catch (NumberFormatException e) {
            return def;
        }
    }

    private static int parseInt(String s, int def) {
        if (s == null || s.trim().isEmpty()) {
            return def;
        }
        try {
            return Integer.parseInt(s.trim());
        } catch (NumberFormatException e) {
            return def;
        }
    }

    private static String firstNonNull(String a, String b) {
        return a != null ? a : b;
    }

    private static Boolean firstNonNullBool(Boolean a, Boolean b) {
        return a != null ? a : b;
    }

    private static Long firstNonNullLong(Long a, Long b) {
        return a != null ? a : b;
    }

    public static final class Builder {
        private Mode mode = Mode.STRICT;
        private String instance = "";
        private String verifyUrl = "";
        private String jwksUrl = "";
        private String serverToken = "";
        private String minLauncherVersion = null;
        private boolean allowOfflineFallback = true;
        private final Map<String, String> pinnedPublicKeys = new LinkedHashMap<String, String>();
        private long clockSkewSeconds = 5L;
        private int connectTimeoutMs = 3000;
        private int readTimeoutMs = 5000;
        private int authTimeoutSeconds = 8;
        private boolean useServerKickMessages = true;
        private String kickMessageMissing = DEFAULT_KICK_MESSAGE_MISSING;
        private String kickMessageTimeout = DEFAULT_KICK_MESSAGE_TIMEOUT;
        private String kickMessageInvalid = DEFAULT_KICK_MESSAGE_INVALID;
        private String kickMessageExpired = DEFAULT_KICK_MESSAGE_EXPIRED;
        private String kickMessageReplayed = DEFAULT_KICK_MESSAGE_REPLAYED;
        private String kickMessageOutdated = DEFAULT_KICK_MESSAGE_OUTDATED;
        private String kickMessageManifest = DEFAULT_KICK_MESSAGE_MANIFEST;
        private String kickMessagePanelUnreachable = DEFAULT_KICK_MESSAGE_PANEL_UNREACHABLE;
        private String kickMessageUsernameReserved = DEFAULT_KICK_MESSAGE_USERNAME_RESERVED;
        private String kickMessageBanned = DEFAULT_KICK_MESSAGE_BANNED;
        private String kickMessageMaintenance = DEFAULT_KICK_MESSAGE_MAINTENANCE;
        private String kickMessageNotWhitelisted = DEFAULT_KICK_MESSAGE_NOT_WHITELISTED;
        private boolean failClosedOnError = true;

        public Builder mode(Mode mode) {
            this.mode = mode != null ? mode : Mode.STRICT;
            return this;
        }

        public Builder instance(String instance) {
            this.instance = instance != null ? instance : "";
            return this;
        }

        public Builder verifyUrl(String verifyUrl) {
            this.verifyUrl = verifyUrl != null ? verifyUrl : "";
            return this;
        }

        public Builder jwksUrl(String jwksUrl) {
            this.jwksUrl = jwksUrl != null ? jwksUrl : "";
            return this;
        }

        public Builder serverToken(String serverToken) {
            this.serverToken = serverToken != null ? serverToken : "";
            return this;
        }

        public Builder minLauncherVersion(String minLauncherVersion) {
            this.minLauncherVersion = minLauncherVersion;
            return this;
        }

        public Builder allowOfflineFallback(boolean allowOfflineFallback) {
            this.allowOfflineFallback = allowOfflineFallback;
            return this;
        }

        public Builder pinPublicKey(String kid, String xB64u) {
            if (kid != null && !kid.isEmpty() && xB64u != null && !xB64u.isEmpty()) {
                this.pinnedPublicKeys.put(kid, xB64u);
            }
            return this;
        }

        public Builder pinnedPublicKeys(Map<String, String> keys) {
            this.pinnedPublicKeys.clear();
            if (keys != null) {
                this.pinnedPublicKeys.putAll(keys);
            }
            return this;
        }

        public Builder clockSkewSeconds(long clockSkewSeconds) {
            this.clockSkewSeconds = Math.max(0L, clockSkewSeconds);
            return this;
        }

        public Builder connectTimeoutMs(int connectTimeoutMs) {
            this.connectTimeoutMs = Math.max(100, connectTimeoutMs);
            return this;
        }

        public Builder readTimeoutMs(int readTimeoutMs) {
            this.readTimeoutMs = Math.max(100, readTimeoutMs);
            return this;
        }

        public Builder authTimeoutSeconds(int authTimeoutSeconds) {
            this.authTimeoutSeconds = Math.max(1, authTimeoutSeconds);
            return this;
        }

        public Builder useServerKickMessages(boolean useServerKickMessages) {
            this.useServerKickMessages = useServerKickMessages;
            return this;
        }

        public Builder kickMessageMissing(String msg) {
            this.kickMessageMissing = msg;
            return this;
        }

        public Builder kickMessageTimeout(String msg) {
            this.kickMessageTimeout = msg;
            return this;
        }

        public Builder kickMessageInvalid(String msg) {
            this.kickMessageInvalid = msg;
            return this;
        }

        public Builder kickMessageExpired(String msg) {
            this.kickMessageExpired = msg;
            return this;
        }

        public Builder kickMessageReplayed(String msg) {
            this.kickMessageReplayed = msg;
            return this;
        }

        public Builder kickMessageOutdated(String msg) {
            this.kickMessageOutdated = msg;
            return this;
        }

        public Builder kickMessageManifest(String msg) {
            this.kickMessageManifest = msg;
            return this;
        }

        public Builder kickMessagePanelUnreachable(String msg) {
            this.kickMessagePanelUnreachable = msg;
            return this;
        }

        public Builder kickMessageUsernameReserved(String msg) {
            this.kickMessageUsernameReserved = msg;
            return this;
        }

        public Builder kickMessageBanned(String msg) {
            this.kickMessageBanned = msg;
            return this;
        }

        public Builder kickMessageMaintenance(String msg) {
            this.kickMessageMaintenance = msg;
            return this;
        }

        public Builder kickMessageNotWhitelisted(String msg) {
            this.kickMessageNotWhitelisted = msg;
            return this;
        }

        public Builder failClosedOnError(boolean failClosedOnError) {
            this.failClosedOnError = failClosedOnError;
            return this;
        }

        public AuthGuardConfig build() {
            return new AuthGuardConfig(this);
        }
    }
}
