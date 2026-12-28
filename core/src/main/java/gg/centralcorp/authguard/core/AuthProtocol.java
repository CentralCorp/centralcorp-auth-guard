package gg.centralcorp.authguard.core;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;

/**
 * Binary wire codec for CentralCorp Auth-Guard v1 ({@code cc-ag-v1}) login/configuration packets.
 *
 * <p>All integers are Big-Endian. Strings are encoded as {@code u16} byte length followed by UTF-8
 * bytes, with strict bounds validation to defend against malformed or oversized packets.
 */
public final class AuthProtocol {

    public static final String CHANNEL_MODERN = "centralcorp:auth";
    public static final String CHANNEL_LEGACY = "cc_auth";

    public static final int PROTOCOL_VERSION = 1;
    public static final byte MSG_CHALLENGE = 0x01;
    public static final byte MSG_RESPONSE = 0x02;
    public static final byte MSG_RESULT = 0x03;

    public static final int MAX_PACKET_SIZE = 16384;
    public static final int MAX_NONCE_BYTES = 128;
    public static final int MAX_SERVER_ID_BYTES = 128;
    public static final int MAX_MODE_BYTES = 32;
    public static final int MAX_TICKET_BYTES = 8192;
    public static final int MAX_PROOF_BYTES = 128;
    public static final int MAX_MOD_HASH_BYTES = 128;
    public static final int MAX_CODE_BYTES = 64;
    public static final int MAX_MESSAGE_BYTES = 512;

    private AuthProtocol() {
    }

    public static byte[] encodeChallenge(String nonceHex, String serverId, String mode) {
        ByteArrayOutputStream out = new ByteArrayOutputStream(128);
        out.write(PROTOCOL_VERSION);
        out.write(MSG_CHALLENGE);
        writeU16String(out, nonNull(nonceHex), MAX_NONCE_BYTES, "nonce");
        writeU16String(out, nonNull(serverId), MAX_SERVER_ID_BYTES, "serverId");
        writeU16String(out, nonNull(mode), MAX_MODE_BYTES, "mode");
        return out.toByteArray();
    }

    public static Challenge decodeChallenge(byte[] data) {
        Reader r = new Reader(data, MSG_CHALLENGE);
        String nonce = r.readU16String(MAX_NONCE_BYTES, "nonce");
        String serverId = r.readU16String(MAX_SERVER_ID_BYTES, "serverId");
        String mode = r.readU16String(MAX_MODE_BYTES, "mode");
        r.ensureEnd();
        return new Challenge(nonce, serverId, mode);
    }

    public static byte[] encodeResponse(String ticket, String proofHex, String modHashHex) {
        ByteArrayOutputStream out = new ByteArrayOutputStream(512);
        out.write(PROTOCOL_VERSION);
        out.write(MSG_RESPONSE);
        writeU16String(out, nonNull(ticket), MAX_TICKET_BYTES, "ticket");
        writeU16String(out, nonNull(proofHex), MAX_PROOF_BYTES, "proof");
        writeU16String(out, nonNull(modHashHex), MAX_MOD_HASH_BYTES, "modHash");
        return out.toByteArray();
    }

    public static Response decodeResponse(byte[] data) {
        Reader r = new Reader(data, MSG_RESPONSE);
        String ticket = r.readU16String(MAX_TICKET_BYTES, "ticket");
        String proof = r.readU16String(MAX_PROOF_BYTES, "proof");
        String modHash = r.readU16String(MAX_MOD_HASH_BYTES, "modHash");
        r.ensureEnd();
        return new Response(ticket, proof, modHash);
    }

    public static byte[] encodeResult(boolean ok, String code, String message) {
        ByteArrayOutputStream out = new ByteArrayOutputStream(128);
        out.write(PROTOCOL_VERSION);
        out.write(MSG_RESULT);
        out.write(ok ? 1 : 0);
        writeU16String(out, nonNull(code), MAX_CODE_BYTES, "code");
        writeU16String(out, nonNull(message), MAX_MESSAGE_BYTES, "message");
        return out.toByteArray();
    }

    public static Result decodeResult(byte[] data) {
        Reader r = new Reader(data, MSG_RESULT);
        int okByte = r.readU8("ok");
        if (okByte != 0 && okByte != 1) {
            throw new IllegalArgumentException("Invalid boolean byte for ok: " + okByte);
        }
        String code = r.readU16String(MAX_CODE_BYTES, "code");
        String message = r.readU16String(MAX_MESSAGE_BYTES, "message");
        r.ensureEnd();
        return new Result(okByte == 1, code, message);
    }

    private static String nonNull(String value) {
        return value != null ? value : "";
    }

    private static void writeU16String(ByteArrayOutputStream out, String value, int maxBytes, String field) {
        byte[] bytes = value.getBytes(StandardCharsets.UTF_8);
        if (bytes.length > maxBytes || bytes.length > 0xFFFF) {
            throw new IllegalArgumentException("Field '" + field + "' exceeds maximum byte length " + maxBytes);
        }
        out.write((bytes.length >>> 8) & 0xFF);
        out.write(bytes.length & 0xFF);
        out.write(bytes, 0, bytes.length);
    }

    private static final class Reader {
        private final byte[] data;
        private int pos;

        Reader(byte[] data, byte expectedMsgId) {
            if (data == null) {
                throw new IllegalArgumentException("Packet bytes must not be null");
            }
            if (data.length < 2) {
                throw new IllegalArgumentException("Packet too short: " + data.length);
            }
            if (data.length > MAX_PACKET_SIZE) {
                throw new IllegalArgumentException("Packet exceeds maximum size: " + data.length);
            }
            this.data = data;
            int version = readU8("version");
            if (version != PROTOCOL_VERSION) {
                throw new IllegalArgumentException("Unsupported protocol version: " + version);
            }
            int msgId = readU8("msgId");
            if (msgId != (expectedMsgId & 0xFF)) {
                throw new IllegalArgumentException("Unexpected message id: " + msgId + " (expected " + (expectedMsgId & 0xFF) + ")");
            }
        }

        int readU8(String field) {
            if (pos + 1 > data.length) {
                throw new IllegalArgumentException("Truncated packet while reading " + field);
            }
            return data[pos++] & 0xFF;
        }

        int readU16(String field) {
            if (pos + 2 > data.length) {
                throw new IllegalArgumentException("Truncated packet while reading " + field + " length");
            }
            int hi = data[pos++] & 0xFF;
            int lo = data[pos++] & 0xFF;
            return (hi << 8) | lo;
        }

        String readU16String(int maxBytes, String field) {
            int len = readU16(field);
            if (len > maxBytes) {
                throw new IllegalArgumentException("Field '" + field + "' length " + len + " exceeds max " + maxBytes);
            }
            if (pos + len > data.length) {
                throw new IllegalArgumentException("Truncated packet while reading field '" + field + "'");
            }
            String s = new String(data, pos, len, StandardCharsets.UTF_8);
            pos += len;
            return s;
        }

        void ensureEnd() {
            if (pos != data.length) {
                throw new IllegalArgumentException("Unexpected trailing bytes in packet: " + (data.length - pos));
            }
        }
    }

    public static final class Challenge {
        private final String nonceHex;
        private final String serverId;
        private final String mode;

        public Challenge(String nonceHex, String serverId, String mode) {
            this.nonceHex = nonceHex != null ? nonceHex : "";
            this.serverId = serverId != null ? serverId : "";
            this.mode = mode != null ? mode : "";
        }

        public String getNonceHex() {
            return nonceHex;
        }

        public String getServerId() {
            return serverId;
        }

        public String getMode() {
            return mode;
        }
    }

    public static final class Response {
        private final String ticket;
        private final String proofHex;
        private final String modHashHex;

        public Response(String ticket, String proofHex, String modHashHex) {
            this.ticket = ticket != null ? ticket : "";
            this.proofHex = proofHex != null ? proofHex : "";
            this.modHashHex = modHashHex != null ? modHashHex : "";
        }

        public String getTicket() {
            return ticket;
        }

        public String getProofHex() {
            return proofHex;
        }

        public String getModHashHex() {
            return modHashHex;
        }
    }

    public static final class Result {
        private final boolean ok;
        private final String code;
        private final String message;

        public Result(boolean ok, String code, String message) {
            this.ok = ok;
            this.code = code != null ? code : "";
            this.message = message != null ? message : "";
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
    }
}
