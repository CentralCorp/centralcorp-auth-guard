package gg.centralcorp.authguard.core;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Locale;

/**
 * Shared cryptographic and encoding helpers matching the CentralCorp Auth-Guard v1 contract.
 */
public final class CryptoUtils {

    private static final char[] HEX = "0123456789abcdef".toCharArray();
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private CryptoUtils() {
    }

    public static byte[] sha256(byte[] data) {
        if (data == null) {
            throw new IllegalArgumentException("Input bytes must not be null");
        }
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return md.digest(data);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable in JVM", e);
        }
    }

    public static String sha256Hex(byte[] data) {
        return toHexLower(sha256(data));
    }

    public static String sha256Hex(String value) {
        if (value == null) {
            throw new IllegalArgumentException("Input string must not be null");
        }
        return sha256Hex(value.getBytes(StandardCharsets.UTF_8));
    }

    /**
     * Computes the Auth-Guard key ID: first 16 lowercase hex chars of SHA-256(rawPublicKey32).
     */
    public static String computeKid(byte[] pubKey32) {
        if (pubKey32 == null || pubKey32.length != 32) {
            throw new IllegalArgumentException("Ed25519 public key must be exactly 32 bytes");
        }
        return sha256Hex(pubKey32).substring(0, 16);
    }

    /**
     * Computes the Auth-Guard challenge proof: sha256Hex(nonce + ":" + ticket).
     */
    public static String computeProof(String nonce, String ticket) {
        if (nonce == null || ticket == null) {
            throw new IllegalArgumentException("Nonce and ticket must not be null");
        }
        return sha256Hex(nonce + ":" + ticket);
    }

    /**
     * Generates a 32-byte cryptographically random nonce encoded as 64 lowercase hex chars.
     */
    public static String generateNonceHex() {
        byte[] bytes = new byte[32];
        SECURE_RANDOM.nextBytes(bytes);
        return toHexLower(bytes);
    }

    /**
     * Constant-time equality comparison for strings (UTF-8 bytes).
     */
    public static boolean constantTimeEquals(String a, String b) {
        if (a == null || b == null) {
            return false;
        }
        return MessageDigest.isEqual(
                a.getBytes(StandardCharsets.UTF_8),
                b.getBytes(StandardCharsets.UTF_8)
        );
    }

    /**
     * Normalizes a UUID string (with or without dashes) into lowercase canonical hyphenated form.
     */
    public static String canonicalUuid(String uuid) {
        if (uuid == null) {
            return "";
        }
        String clean = uuid.trim().replace("-", "").toLowerCase(Locale.ROOT);
        if (clean.length() == 32 && isHex(clean)) {
            return clean.substring(0, 8)
                    + "-" + clean.substring(8, 12)
                    + "-" + clean.substring(12, 16)
                    + "-" + clean.substring(16, 20)
                    + "-" + clean.substring(20, 32);
        }
        return uuid.trim().toLowerCase(Locale.ROOT);
    }

    /**
     * Computes SHA-256 hex of a trimmed IP address, or returns null when absent/blank.
     */
    public static String hashIp(String ip) {
        if (ip == null) {
            return null;
        }
        String trimmed = ip.trim();
        return trimmed.isEmpty() ? null : sha256Hex(trimmed);
    }

    public static String toHexLower(byte[] bytes) {
        char[] out = new char[bytes.length * 2];
        for (int i = 0; i < bytes.length; i++) {
            int v = bytes[i] & 0xFF;
            out[i * 2] = HEX[v >>> 4];
            out[i * 2 + 1] = HEX[v & 0x0F];
        }
        return new String(out);
    }

    public static byte[] fromHex(String hex) {
        if (hex == null || (hex.length() & 1) != 0) {
            throw new IllegalArgumentException("Invalid hex string");
        }
        byte[] out = new byte[hex.length() / 2];
        for (int i = 0; i < out.length; i++) {
            int hi = Character.digit(hex.charAt(i * 2), 16);
            int lo = Character.digit(hex.charAt(i * 2 + 1), 16);
            if (hi < 0 || lo < 0) {
                throw new IllegalArgumentException("Invalid hex character");
            }
            out[i] = (byte) ((hi << 4) | lo);
        }
        return out;
    }

    public static boolean isHex(String s) {
        if (s == null || s.isEmpty()) {
            return false;
        }
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            boolean ok = (c >= '0' && c <= '9')
                    || (c >= 'a' && c <= 'f')
                    || (c >= 'A' && c <= 'F');
            if (!ok) {
                return false;
            }
        }
        return true;
    }
}
