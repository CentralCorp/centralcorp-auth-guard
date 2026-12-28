package gg.centralcorp.authguard.core;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/**
 * Immutable parsed representation of a {@code ccag1.<payload_b64u>.<sig_b64u>} ticket.
 */
public final class TicketPayload {

    private final int version;
    private final String kid;
    private final String jti;
    private final String sub;
    private final String name;
    private final String provider;
    private final String instance;
    private final String lver;
    private final String bhash;
    private final long iat;
    private final long exp;
    private final String ipHash;

    private final String rawTicket;
    private final String payloadB64u;
    private final byte[] signature;

    public TicketPayload(
            int version,
            String kid,
            String jti,
            String sub,
            String name,
            String provider,
            String instance,
            String lver,
            String bhash,
            long iat,
            long exp,
            String ipHash,
            String rawTicket,
            String payloadB64u,
            byte[] signature
    ) {
        this.version = version;
        this.kid = kid;
        this.jti = jti;
        this.sub = sub;
        this.name = name;
        this.provider = provider;
        this.instance = instance;
        this.lver = lver != null ? lver : "";
        this.bhash = bhash != null ? bhash : "";
        this.iat = iat;
        this.exp = exp;
        this.ipHash = ipHash;
        this.rawTicket = rawTicket;
        this.payloadB64u = payloadB64u;
        this.signature = Arrays.copyOf(signature, signature.length);
    }

    public int getVersion() {
        return version;
    }

    public String getKid() {
        return kid;
    }

    public String getJti() {
        return jti;
    }

    public String getSub() {
        return sub;
    }

    public String getName() {
        return name;
    }

    public String getProvider() {
        return provider;
    }

    public String getInstance() {
        return instance;
    }

    public String getLver() {
        return lver;
    }

    public String getBhash() {
        return bhash;
    }

    public long getIat() {
        return iat;
    }

    public long getExp() {
        return exp;
    }

    public String getIpHash() {
        return ipHash;
    }

    public String getRawTicket() {
        return rawTicket;
    }

    public String getPayloadB64u() {
        return payloadB64u;
    }

    public byte[] getSignature() {
        return Arrays.copyOf(signature, signature.length);
    }

    /**
     * Exact bytes covered by the Ed25519 signature: ASCII bytes of {@code "ccag1." + payload_b64u}.
     */
    public byte[] signedBytes() {
        return (TicketParser.PREFIX + "." + payloadB64u).getBytes(StandardCharsets.US_ASCII);
    }

    @Override
    public String toString() {
        return "TicketPayload{v=" + version
                + ", kid='" + kid + '\''
                + ", jti='" + jti + '\''
                + ", sub='" + sub + '\''
                + ", name='" + name + '\''
                + ", provider='" + provider + '\''
                + ", instance='" + instance + '\''
                + ", iat=" + iat
                + ", exp=" + exp
                + ", ticket=[REDACTED]}";
    }
}
