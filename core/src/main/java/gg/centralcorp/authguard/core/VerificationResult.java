package gg.centralcorp.authguard.core;

/**
 * Immutable outcome of verifying a player's Auth-Guard v1 handshake response.
 */
public final class VerificationResult {

    private final boolean ok;
    private final String code;
    private final String message;
    private final String uuid;
    private final String username;
    private final String provider;
    private final String launcherVersion;
    private final String jti;
    private final boolean offlineVerified;

    public VerificationResult(
            boolean ok,
            String code,
            String message,
            String uuid,
            String username,
            String provider,
            String launcherVersion,
            String jti,
            boolean offlineVerified
    ) {
        this.ok = ok;
        this.code = code != null ? code : "";
        this.message = message != null ? message : "";
        this.uuid = uuid != null ? uuid : "";
        this.username = username != null ? username : "";
        this.provider = provider != null ? provider : "";
        this.launcherVersion = launcherVersion != null ? launcherVersion : "";
        this.jti = jti != null ? jti : "";
        this.offlineVerified = offlineVerified;
    }

    public static VerificationResult allow(
            String code,
            String message,
            String uuid,
            String username,
            String provider,
            String launcherVersion,
            String jti,
            boolean offlineVerified
    ) {
        return new VerificationResult(true, code, message, uuid, username, provider, launcherVersion, jti, offlineVerified);
    }

    public static VerificationResult deny(String code, String message) {
        return new VerificationResult(false, code, message, "", "", "", "", "", false);
    }

    public static VerificationResult deny(String code, String message, TicketPayload payload) {
        if (payload == null) {
            return deny(code, message);
        }
        return new VerificationResult(
                false,
                code,
                message,
                payload.getSub(),
                payload.getName(),
                payload.getProvider(),
                payload.getLver(),
                payload.getJti(),
                false
        );
    }

    public boolean isOk() {
        return ok;
    }

    public String getCode() {
        return code;
    }

    public String getMessage() {
        return message;
    }

    public String getUuid() {
        return uuid;
    }

    public String getUsername() {
        return username;
    }

    public String getProvider() {
        return provider;
    }

    public String getLauncherVersion() {
        return launcherVersion;
    }

    public String getJti() {
        return jti;
    }

    public boolean isOfflineVerified() {
        return offlineVerified;
    }

    @Override
    public String toString() {
        return "VerificationResult{ok=" + ok
                + ", code='" + code + '\''
                + ", username='" + username + '\''
                + ", offlineVerified=" + offlineVerified
                + '}';
    }
}
