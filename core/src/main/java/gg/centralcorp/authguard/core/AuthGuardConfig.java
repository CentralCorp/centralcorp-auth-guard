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
    private final String kickMessageMissing;
    private final String kickMessageInvalid;
    private final String kickMessageExpired;
    private final String kickMessageOutdated;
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
        this.kickMessageMissing = builder.kickMessageMissing;
        this.kickMessageInvalid = builder.kickMessageInvalid;
        this.kickMessageExpired = builder.kickMessageExpired;
        this.kickMessageOutdated = builder.kickMessageOutdated;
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

        String kickMissing = props.getProperty("kick_message_missing", props.getProperty("kickMessageMissing"));
        if (kickMissing != null && !kickMissing.trim().isEmpty()) {
            b.kickMessageMissing(kickMissing.trim());
        }
        String kickInvalid = props.getProperty("kick_message_invalid", props.getProperty("kickMessageInvalid"));
        if (kickInvalid != null && !kickInvalid.trim().isEmpty()) {
            b.kickMessageInvalid(kickInvalid.trim());
        }
        String kickExpired = props.getProperty("kick_message_expired", props.getProperty("kickMessageExpired"));
        if (kickExpired != null && !kickExpired.trim().isEmpty()) {
            b.kickMessageExpired(kickExpired.trim());
        }
        String kickOutdated = props.getProperty("kick_message_outdated", props.getProperty("kickMessageOutdated"));
        if (kickOutdated != null && !kickOutdated.trim().isEmpty()) {
            b.kickMessageOutdated(kickOutdated.trim());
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

        String km = firstNonNull(MiniJson.getString(map, "kick_message_missing"), MiniJson.getString(map, "kickMessageMissing"));
        if (km != null && !km.trim().isEmpty()) {
            b.kickMessageMissing(km.trim());
        }
        String ki = firstNonNull(MiniJson.getString(map, "kick_message_invalid"), MiniJson.getString(map, "kickMessageInvalid"));
        if (ki != null && !ki.trim().isEmpty()) {
            b.kickMessageInvalid(ki.trim());
        }
        String ke = firstNonNull(MiniJson.getString(map, "kick_message_expired"), MiniJson.getString(map, "kickMessageExpired"));
        if (ke != null && !ke.trim().isEmpty()) {
            b.kickMessageExpired(ke.trim());
        }
        String ko = firstNonNull(MiniJson.getString(map, "kick_message_outdated"), MiniJson.getString(map, "kickMessageOutdated"));
        if (ko != null && !ko.trim().isEmpty()) {
            b.kickMessageOutdated(ko.trim());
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
                + "fail_closed_on_error=true\n";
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

    public String getKickMessageMissing() {
        return kickMessageMissing;
    }

    public String getKickMessageInvalid() {
        return kickMessageInvalid;
    }

    public String getKickMessageExpired() {
        return kickMessageExpired;
    }

    public String getKickMessageOutdated() {
        return kickMessageOutdated;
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
        private String kickMessageMissing = "Please launch the game using the official CentralCorp Launcher.";
        private String kickMessageInvalid = "Authentication ticket rejected by CentralCorp Auth-Guard.";
        private String kickMessageExpired = "Your CentralCorp authentication ticket has expired. Please relaunch or reconnect.";
        private String kickMessageOutdated = "Your CentralCorp Launcher is outdated. Please update to join this server.";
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

        public Builder kickMessageMissing(String msg) {
            this.kickMessageMissing = msg;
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

        public Builder kickMessageOutdated(String msg) {
            this.kickMessageOutdated = msg;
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
