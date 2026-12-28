package gg.centralcorp.authguard.core;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

/**
 * Strict RFC 4648 base64url (no padding) encoder/decoder compatible with Java 8+.
 */
public final class Base64Url {

    private static final Base64.Encoder ENCODER = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder DECODER = Base64.getUrlDecoder();

    private Base64Url() {
    }

    public static String encode(byte[] data) {
        if (data == null) {
            throw new IllegalArgumentException("Input bytes must not be null");
        }
        return ENCODER.encodeToString(data);
    }

    public static String encodeUtf8(String value) {
        if (value == null) {
            throw new IllegalArgumentException("Input string must not be null");
        }
        return encode(value.getBytes(StandardCharsets.UTF_8));
    }

    /**
     * Strictly decodes an unpadded base64url string.
     *
     * @throws IllegalArgumentException if the input is null, empty (when disallowed), contains
     *                                  padding/invalid characters, or has an invalid length.
     */
    public static byte[] decode(String encoded) {
        if (encoded == null || encoded.isEmpty()) {
            throw new IllegalArgumentException("Base64url input must not be null or empty");
        }
        int len = encoded.length();
        if (len % 4 == 1) {
            throw new IllegalArgumentException("Invalid base64url length: " + len);
        }
        for (int i = 0; i < len; i++) {
            char c = encoded.charAt(i);
            boolean ok = (c >= 'A' && c <= 'Z')
                    || (c >= 'a' && c <= 'z')
                    || (c >= '0' && c <= '9')
                    || c == '-'
                    || c == '_';
            if (!ok) {
                throw new IllegalArgumentException("Invalid base64url character at index " + i);
            }
        }
        byte[] decoded = DECODER.decode(encoded);
        // Reject non-canonical trailing bits
        if (!ENCODER.encodeToString(decoded).equals(encoded)) {
            throw new IllegalArgumentException("Non-canonical base64url encoding");
        }
        return decoded;
    }

    public static byte[] decodeOrNull(String encoded) {
        try {
            return decode(encoded);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }
}
