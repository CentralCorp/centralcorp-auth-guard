package gg.centralcorp.authguard.core;

import java.nio.charset.StandardCharsets;
import java.util.Map;

/**
 * Parser and structural validator for {@code ccag1.<payload_b64u>.<sig_b64u>} tickets.
 */
public final class TicketParser {

    public static final String PREFIX = "ccag1";
    public static final int PROTOCOL_VERSION = 1;
    public static final int MAX_TICKET_LENGTH = 8192;

    private TicketParser() {
    }

    /**
     * Parses a ticket string without verifying its cryptographic signature.
     *
     * @throws IllegalArgumentException if the format, encoding, JSON, or required claims are invalid
     */
    public static TicketPayload parse(String ticket) {
        if (ticket == null) {
            throw new IllegalArgumentException("malformed_ticket: ticket is null");
        }
        String trimmed = ticket.trim();
        if (trimmed.isEmpty() || trimmed.length() > MAX_TICKET_LENGTH) {
            throw new IllegalArgumentException("malformed_ticket: invalid ticket length");
        }

        String[] parts = trimmed.split("\\.", -1);
        if (parts.length != 3) {
            throw new IllegalArgumentException("malformed_ticket: expected 3 dot-separated segments");
        }
        String prefix = parts[0];
        String payloadB64u = parts[1];
        String sigB64u = parts[2];

        if (!PREFIX.equals(prefix)) {
            throw new IllegalArgumentException("unsupported_version: unsupported ticket prefix");
        }

        byte[] payloadBytes;
        byte[] sigBytes;
        try {
            payloadBytes = Base64Url.decode(payloadB64u);
            sigBytes = Base64Url.decode(sigB64u);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("malformed_ticket: invalid base64url segment", e);
        }

        if (sigBytes.length != 64) {
            throw new IllegalArgumentException("malformed_ticket: Ed25519 signature must be 64 bytes");
        }

        String payloadJson = new String(payloadBytes, StandardCharsets.UTF_8);
        Map<String, Object> map;
        try {
            map = MiniJson.parseObject(payloadJson);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("malformed_ticket: invalid payload JSON", e);
        }

        Long vLong = MiniJson.getLong(map, "v");
        if (vLong == null || vLong.longValue() != PROTOCOL_VERSION) {
            throw new IllegalArgumentException("unsupported_version: ticket version must be 1");
        }

        String kid = requireNonBlank(map, "kid");
        String jti = requireNonBlank(map, "jti");
        String sub = requireNonBlank(map, "sub");
        String name = requireNonBlank(map, "name");
        String provider = MiniJson.getStringOrDefault(map, "provider", "");
        String instance = MiniJson.getStringOrDefault(map, "instance", "");
        String lver = MiniJson.getStringOrDefault(map, "lver", "");
        String bhash = MiniJson.getStringOrDefault(map, "bhash", "");
        Long iat = MiniJson.getLong(map, "iat");
        Long exp = MiniJson.getLong(map, "exp");
        String ipHash = MiniJson.getString(map, "ip_hash");

        if (iat == null || exp == null) {
            throw new IllegalArgumentException("malformed_ticket: missing iat or exp claim");
        }

        return new TicketPayload(
                PROTOCOL_VERSION,
                kid,
                jti,
                sub,
                name,
                provider,
                instance,
                lver,
                bhash,
                iat.longValue(),
                exp.longValue(),
                ipHash,
                trimmed,
                payloadB64u,
                sigBytes
        );
    }

    private static String requireNonBlank(Map<String, Object> map, String field) {
        String val = MiniJson.getString(map, field);
        if (val == null || val.trim().isEmpty()) {
            throw new IllegalArgumentException("malformed_ticket: missing required claim '" + field + "'");
        }
        return val;
    }
}
