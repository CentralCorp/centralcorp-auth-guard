package gg.centralcorp.authguard.core;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.io.OutputStream;
import java.math.BigInteger;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

public class AuthGuardCoreTest {

    // Exact cross-language PHP ext-sodium test vector (cc-ag-v1)
    private static final String VEC_PUB_B64U = "E9u3c3vm4Mdu7nPuuEalcT2CedXS11TrysxmxhL3mpg";
    private static final String VEC_KID = "165d9bf28c2c941a";
    private static final String VEC_TICKET = "ccag1.eyJ2IjoxLCJraWQiOiIxNjVkOWJmMjhjMmM5NDFhIiwianRpIjoiMTExMTExMTEtMjIyMi00MzMzLTg0NDQtNTU1NTU1NTU1NTU1Iiwic3ViIjoiNTUwZTg0MDAtZTI5Yi00MWQ0LWE3MTYtNDQ2NjU1NDQwMDAwIiwibmFtZSI6IlJpcHRpYXoiLCJwcm92aWRlciI6Im1pY3Jvc29mdCIsImluc3RhbmNlIjoic3Vydml2YWwiLCJsdmVyIjoiMi41LjAiLCJiaGFzaCI6IiIsImlhdCI6MTc5ODQ5ODAwMCwiZXhwIjoxNzk4NDk4MDYwfQ.A_m_nxUz2ptbX79rRoaw0Ss7039idaQfXV7SxLWIPiqXDRTuepyhhPOKZ3foNHrMtB6GhsShzXieLB8QKsjQCA";
    private static final String VEC_NONCE = "cc-vector-nonce-01";
    private static final String VEC_PROOF = "f28764335d40298c6f8f0171737af5bcf58893ba6411bb5a68f14a3428214907";
    private static final String VEC_SUB = "550e8400-e29b-41d4-a716-446655440000";
    private static final String VEC_NAME = "Riptiaz";
    private static final String VEC_INSTANCE = "survival";
    private static final long VEC_IAT = 1798498000L;
    private static final long VEC_EXP = 1798498060L;

    @Test
    void testPhpSodiumCrossLanguageVector() {
        byte[] pubKey = Base64Url.decode(VEC_PUB_B64U);
        assertEquals(32, pubKey.length);
        assertEquals(VEC_KID, CryptoUtils.computeKid(pubKey));

        TicketPayload payload = TicketParser.parse(VEC_TICKET);
        assertEquals(1, payload.getVersion());
        assertEquals(VEC_KID, payload.getKid());
        assertEquals("11111111-2222-4333-8444-555555555555", payload.getJti());
        assertEquals(VEC_SUB, payload.getSub());
        assertEquals(VEC_NAME, payload.getName());
        assertEquals("microsoft", payload.getProvider());
        assertEquals(VEC_INSTANCE, payload.getInstance());
        assertEquals("2.5.0", payload.getLver());
        assertEquals("", payload.getBhash());
        assertEquals(VEC_IAT, payload.getIat());
        assertEquals(VEC_EXP, payload.getExp());

        assertEquals(VEC_PROOF, CryptoUtils.computeProof(VEC_NONCE, VEC_TICKET));
        assertTrue(Ed25519Verifier.verify(payload.signedBytes(), payload.getSignature(), pubKey));
    }

    @Test
    void testEd25519RejectsTamperedAndMalleableSignatures() {
        byte[] pubKey = Base64Url.decode(VEC_PUB_B64U);
        TicketPayload payload = TicketParser.parse(VEC_TICKET);
        byte[] signed = payload.signedBytes();
        byte[] sig = payload.getSignature();

        // 1. Tampered payload
        byte[] tamperedMsg = Arrays.copyOf(signed, signed.length);
        tamperedMsg[tamperedMsg.length - 1] ^= 0x01;
        assertFalse(Ed25519Verifier.verify(tamperedMsg, sig, pubKey));

        // 2. Tampered signature
        byte[] tamperedSig = Arrays.copyOf(sig, sig.length);
        tamperedSig[0] ^= 0x01;
        assertFalse(Ed25519Verifier.verify(signed, tamperedSig, pubKey));

        // 3. Wrong public key (valid point on curve: RFC 8032 TV1 pubkey)
        byte[] otherPub = CryptoUtils.fromHex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        assertFalse(Ed25519Verifier.verify(signed, sig, otherPub));

        // 4. Malleable signature (S' = S + L >= L)
        BigInteger l = BigInteger.ONE.shiftLeft(252)
                .add(new BigInteger("27742317777372353535851937790883648493"));
        byte[] sBytes = Arrays.copyOfRange(sig, 32, 64);
        byte[] sBe = new byte[32];
        for (int i = 0; i < 32; i++) {
            sBe[31 - i] = sBytes[i];
        }
        BigInteger sPlusL = new BigInteger(1, sBe).add(l);
        byte[] sPlusLBe = sPlusL.toByteArray();
        byte[] malleableSig = Arrays.copyOf(sig, 64);
        Arrays.fill(malleableSig, 32, 64, (byte) 0);
        for (int i = 0; i < 32; i++) {
            int srcIdx = sPlusLBe.length - 1 - i;
            if (srcIdx >= 0) {
                malleableSig[32 + i] = sPlusLBe[srcIdx];
            }
        }
        assertFalse(Ed25519Verifier.verify(signed, malleableSig, pubKey));

        // 5. Invalid lengths
        assertFalse(Ed25519Verifier.verify(signed, new byte[63], pubKey));
        assertFalse(Ed25519Verifier.verify(signed, sig, new byte[31]));
    }

    @Test
    void testRfc8032OfficialTestVectors() {
        // RFC 8032 §7.1 TEST 1: empty message
        byte[] pk1 = CryptoUtils.fromHex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        byte[] sig1 = CryptoUtils.fromHex(
                "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
                        + "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b");
        assertTrue(Ed25519Verifier.verify(new byte[0], sig1, pk1));

        // RFC 8032 §7.1 TEST 2: 1-byte message 0x72
        byte[] pk2 = CryptoUtils.fromHex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");
        byte[] sig2 = CryptoUtils.fromHex(
                "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
                        + "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00");
        assertTrue(Ed25519Verifier.verify(new byte[]{0x72}, sig2, pk2));

        // RFC 8032 §7.1 TEST 3: 2-byte message 0xaf82
        byte[] pk3 = CryptoUtils.fromHex("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025");
        byte[] sig3 = CryptoUtils.fromHex(
                "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
                        + "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a");
        assertTrue(Ed25519Verifier.verify(new byte[]{(byte) 0xaf, (byte) 0x82}, sig3, pk3));
    }

    @Test
    void testMiniJsonEdgeCases() {
        String raw = "{\"s\":\"hello\\n\\\"world\\\"\\u0041\",\"n\":42,\"neg\":-7,\"f\":3.5,"
                + "\"b1\":true,\"b2\":false,\"nil\":null,\"arr\":[1,2,{\"x\":\"ok\"}]}";
        Map<String, Object> obj = MiniJson.parseObject(raw);
        assertEquals("hello\n\"world\"A", MiniJson.getString(obj, "s"));
        assertEquals(Long.valueOf(42L), MiniJson.getLong(obj, "n"));
        assertEquals(Long.valueOf(-7L), MiniJson.getLong(obj, "neg"));
        assertEquals(3.5, obj.get("f"));
        assertEquals(Boolean.TRUE, MiniJson.getBoolean(obj, "b1"));
        assertEquals(Boolean.FALSE, MiniJson.getBoolean(obj, "b2"));
        assertNull(obj.get("nil"));
        List<Object> arr = MiniJson.getArray(obj, "arr");
        assertEquals(3, arr.size());

        String roundTrip = MiniJson.stringify(obj);
        Map<String, Object> reparsed = MiniJson.parseObject(roundTrip);
        assertEquals(obj, reparsed);

        assertThrows(IllegalArgumentException.class, () -> MiniJson.parse("{invalid}"));
        assertThrows(IllegalArgumentException.class, () -> MiniJson.parse("{\"a\":1} trailing"));
        assertThrows(IllegalArgumentException.class, () -> MiniJson.parse("{\"a\":01}"));
        assertThrows(IllegalArgumentException.class, () -> MiniJson.parse("[\"unterminated"));
    }

    @Test
    void testAuthProtocolRoundTripAndBounds() {
        byte[] chBytes = AuthProtocol.encodeChallenge(VEC_NONCE, VEC_INSTANCE, "strict");
        AuthProtocol.Challenge ch = AuthProtocol.decodeChallenge(chBytes);
        assertEquals(VEC_NONCE, ch.getNonceHex());
        assertEquals(VEC_INSTANCE, ch.getServerId());
        assertEquals("strict", ch.getMode());

        byte[] respBytes = AuthProtocol.encodeResponse(VEC_TICKET, VEC_PROOF, "abcd");
        AuthProtocol.Response resp = AuthProtocol.decodeResponse(respBytes);
        assertEquals(VEC_TICKET, resp.getTicket());
        assertEquals(VEC_PROOF, resp.getProofHex());
        assertEquals("abcd", resp.getModHashHex());

        byte[] resBytes = AuthProtocol.encodeResult(true, "ok", "Welcome");
        AuthProtocol.Result res = AuthProtocol.decodeResult(resBytes);
        assertTrue(res.isOk());
        assertEquals("ok", res.getCode());
        assertEquals("Welcome", res.getMessage());

        // Reject wrong message id
        assertThrows(IllegalArgumentException.class, () -> AuthProtocol.decodeChallenge(respBytes));
        // Reject trailing byte
        byte[] withTrailing = Arrays.copyOf(resBytes, resBytes.length + 1);
        assertThrows(IllegalArgumentException.class, () -> AuthProtocol.decodeResult(withTrailing));
        // Reject truncated
        assertThrows(IllegalArgumentException.class, () -> AuthProtocol.decodeResult(Arrays.copyOf(resBytes, 3)));
        // Reject oversized field
        char[] huge = new char[AuthProtocol.MAX_TICKET_BYTES + 10];
        Arrays.fill(huge, 'a');
        assertThrows(IllegalArgumentException.class, () -> AuthProtocol.encodeResponse(new String(huge), "", ""));
        // Reject channel name lengths for legacy 1.7.10/1.12.2 compatibility
        assertTrue(AuthProtocol.CHANNEL_LEGACY.length() <= 20);
        assertEquals("centralcorp:auth", AuthProtocol.CHANNEL_MODERN);
    }

    @Test
    void testClientTicketProviderFileDeleteAndIpcRefresh(@TempDir Path tempDir) throws Exception {
        Path handoffFile = tempDir.resolve(".cc_auth_ticket_test.tmp");
        java.util.Map<String, Object> initialMap = new java.util.LinkedHashMap<String, Object>();
        initialMap.put("version", 1);
        initialMap.put("ticket", VEC_TICKET);
        initialMap.put("jti", "jti-1");
        initialMap.put("expires_at", VEC_EXP);
        initialMap.put("instance", VEC_INSTANCE);
        initialMap.put("launcher_version", "2.5.0");
        initialMap.put("binary_hash", "");
        String initialJson = MiniJson.stringify(initialMap);
        Files.write(handoffFile, initialJson.getBytes(StandardCharsets.UTF_8));

        AtomicReference<String> seenAuth = new AtomicReference<>("");
        HttpServer ipcServer = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        int port = ipcServer.getAddress().getPort();
        ipcServer.createContext("/ticket", exchange -> {
            seenAuth.set(exchange.getRequestHeaders().getFirst("Authorization"));
            java.util.Map<String, Object> freshMap = new java.util.LinkedHashMap<String, Object>();
            freshMap.put("version", 1);
            freshMap.put("ticket", "ccag1.fresh.ticket");
            freshMap.put("jti", "jti-2");
            freshMap.put("expires_at", VEC_EXP + 600);
            freshMap.put("instance", "skyblock");
            freshMap.put("launcher_version", "2.5.0");
            freshMap.put("binary_hash", "");
            sendJson(exchange, 200, MiniJson.stringify(freshMap));
        });
        ipcServer.start();

        try {
            ClientTicketProvider provider = new ClientTicketProvider(
                    handoffFile,
                    "http://127.0.0.1:" + port + "/ticket",
                    "ephemeral-ipc-token",
                    2000,
                    2000,
                    () -> VEC_IAT + 10
            );

            // Reads initial ticket AND deletes temp file immediately
            assertEquals(VEC_TICKET, provider.getTicketForServer(VEC_INSTANCE));
            assertFalse(Files.exists(handoffFile), "Handoff file must be deleted after reading");

            // Switching instance triggers loopback IPC refresh with Bearer token
            assertEquals("ccag1.fresh.ticket", provider.getTicketForServer("skyblock"));
            assertEquals("Bearer ephemeral-ipc-token", seenAuth.get());
        } finally {
            ipcServer.stop(0);
        }
    }

    @Test
    void testServerAuthVerifierFullFlows() throws Exception {
        AtomicInteger verifyStatus = new AtomicInteger(200);
        AtomicReference<String> verifyBody = new AtomicReference<>("");
        AtomicReference<String> receivedAuth = new AtomicReference<>("");
        AtomicReference<String> receivedBody = new AtomicReference<>("");

        HttpServer panelServer = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        int port = panelServer.getAddress().getPort();
        panelServer.createContext("/verify", exchange -> {
            receivedAuth.set(exchange.getRequestHeaders().getFirst("Authorization"));
            receivedBody.set(JwksCache.readLimitedUtf8(exchange.getRequestBody(), 65536));
            sendJson(exchange, verifyStatus.get(), verifyBody.get());
        });
        panelServer.start();

        try {
            String verifyUrl = "http://127.0.0.1:" + port + "/verify";
            AuthProtocol.Challenge ch = new AuthProtocol.Challenge(VEC_NONCE, VEC_INSTANCE, "strict");
            AuthProtocol.Response goodResp = new AuthProtocol.Response(VEC_TICKET, VEC_PROOF, "");

            // 1. Online 200 OK (Panel format using valid/sub/name)
            verifyStatus.set(200);
            verifyBody.set("{\"valid\":true,\"status\":\"ok\",\"sub\":\"" + VEC_SUB + "\",\"name\":\"" + VEC_NAME + "\",\"provider\":\"microsoft\",\"lver\":\"2.5.0\",\"jti\":\"jti-online\"}");
            AuthGuardConfig cfgOnline = AuthGuardConfig.builder()
                    .mode(AuthGuardConfig.Mode.STRICT)
                    .instance(VEC_INSTANCE)
                    .verifyUrl(verifyUrl)
                    .serverToken("ccag_srv_secret")
                    .pinPublicKey(VEC_KID, VEC_PUB_B64U)
                    .build();
            ServerAuthVerifier verifierOnline = new ServerAuthVerifier(cfgOnline, new JwksCache(cfgOnline), new ReplayCache(), () -> VEC_IAT + 5);
            VerificationResult r1 = verifierOnline.verifyResponse(ch, VEC_NAME, VEC_SUB, "127.0.0.1", goodResp);
            assertTrue(r1.isOk());
            assertFalse(r1.isOfflineVerified());
            assertEquals(VEC_SUB, r1.getUuid());
            assertEquals("Bearer ccag_srv_secret", receivedAuth.get());
            assertTrue(receivedBody.get().contains("\"player_ip\":\"127.0.0.1\""));
            assertTrue(receivedBody.get().contains("\"client_ip\":\"127.0.0.1\""));

            // 2. Explicit HTTP 403 MUST NOT trigger offline fallback even when allowOfflineFallback=true
            verifyStatus.set(403);
            verifyBody.set("{\"valid\":false,\"reason\":\"ticket_replayed\",\"message\":\"Already used\"}");
            VerificationResult r2 = verifierOnline.verifyResponse(ch, VEC_NAME, VEC_SUB, "127.0.0.1", goodResp);
            assertFalse(r2.isOk());
            assertEquals("ticket_replayed", r2.getCode());

            // 3. HTTP 503 with allowOfflineFallback=true verifies locally AND rejects replay
            verifyStatus.set(503);
            verifyBody.set("{\"error\":\"unavailable\"}");
            ReplayCache replay = new ReplayCache();
            ServerAuthVerifier verifierFallback = new ServerAuthVerifier(cfgOnline, new JwksCache(cfgOnline), replay, () -> VEC_IAT + 5);
            VerificationResult r3 = verifierFallback.verifyResponse(ch, VEC_NAME.toLowerCase(), VEC_SUB, "127.0.0.1", goodResp);
            assertTrue(r3.isOk());
            assertTrue(r3.isOfflineVerified());
            assertEquals("ok_offline", r3.getCode());
            // Replay rejected
            VerificationResult r3Replay = verifierFallback.verifyResponse(ch, VEC_NAME, VEC_SUB, "127.0.0.1", goodResp);
            assertFalse(r3Replay.isOk());
            assertEquals("ticket_replayed", r3Replay.getCode());

            // 4. HTTP 503 with allowOfflineFallback=false denies panel_unreachable
            AuthGuardConfig cfgNoFallback = AuthGuardConfig.builder()
                    .mode(AuthGuardConfig.Mode.STRICT)
                    .instance(VEC_INSTANCE)
                    .verifyUrl(verifyUrl)
                    .allowOfflineFallback(false)
                    .pinPublicKey(VEC_KID, VEC_PUB_B64U)
                    .build();
            ServerAuthVerifier verifierNoFallback = new ServerAuthVerifier(cfgNoFallback, new JwksCache(cfgNoFallback), new ReplayCache(), () -> VEC_IAT + 5);
            VerificationResult r4 = verifierNoFallback.verifyResponse(ch, VEC_NAME, VEC_SUB, null, goodResp);
            assertFalse(r4.isOk());
            assertEquals("panel_unreachable", r4.getCode());

            // 5. Proof mismatch denied
            char[] zeros = new char[64];
            Arrays.fill(zeros, '0');
            VerificationResult r5 = verifierFallback.verifyResponse(ch, VEC_NAME, VEC_SUB, null,
                    new AuthProtocol.Response(VEC_TICKET, new String(zeros), ""));
            assertFalse(r5.isOk());
            assertEquals("invalid_proof", r5.getCode());

            // 6. Wrong instance / wrong username / expired ticket denied (offline mode, no verifyUrl)
            AuthGuardConfig cfgWrongInst = AuthGuardConfig.builder()
                    .mode(AuthGuardConfig.Mode.STRICT)
                    .instance("creative")
                    .pinPublicKey(VEC_KID, VEC_PUB_B64U)
                    .build();
            VerificationResult rInst = new ServerAuthVerifier(cfgWrongInst, new JwksCache(cfgWrongInst), new ReplayCache(), () -> VEC_IAT + 5)
                    .verifyResponse(ch, VEC_NAME, VEC_SUB, null, goodResp);
            assertFalse(rInst.isOk());
            assertEquals("instance_mismatch", rInst.getCode());

            AuthGuardConfig cfgOffline = AuthGuardConfig.builder()
                    .mode(AuthGuardConfig.Mode.STRICT)
                    .instance(VEC_INSTANCE)
                    .pinPublicKey(VEC_KID, VEC_PUB_B64U)
                    .build();
            VerificationResult rUser = new ServerAuthVerifier(cfgOffline, new JwksCache(cfgOffline), new ReplayCache(), () -> VEC_IAT + 5)
                    .verifyResponse(ch, "OtherPlayer", VEC_SUB, null, goodResp);
            assertFalse(rUser.isOk());
            assertEquals("username_mismatch", rUser.getCode());

            VerificationResult rExp = new ServerAuthVerifier(cfgOffline, new JwksCache(cfgOffline), new ReplayCache(), () -> VEC_EXP + 60)
                    .verifyResponse(ch, VEC_NAME, VEC_SUB, null, goodResp);
            assertFalse(rExp.isOk());
            assertEquals("ticket_expired", rExp.getCode());

            // 7. Permissive mode allows missing ticket with code permissive_missing
            AuthGuardConfig cfgPermissive = AuthGuardConfig.builder()
                    .mode(AuthGuardConfig.Mode.PERMISSIVE)
                    .instance(VEC_INSTANCE)
                    .build();
            VerificationResult rPerm = new ServerAuthVerifier(cfgPermissive)
                    .verifyResponse(ch, VEC_NAME, VEC_SUB, null, new AuthProtocol.Response("", "", ""));
            assertTrue(rPerm.isOk());
            assertEquals("permissive_missing", rPerm.getCode());
        } finally {
            panelServer.stop(0);
        }
    }

    @Test
    void testJwksCacheEtag304Handling() throws Exception {
        AtomicInteger hits = new AtomicInteger(0);
        AtomicReference<String> seenIfNoneMatch = new AtomicReference<>("");
        HttpServer jwksServer = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        int port = jwksServer.getAddress().getPort();
        jwksServer.createContext("/jwks", new HttpHandler() {
            @Override
            public void handle(HttpExchange exchange) throws IOException {
                hits.incrementAndGet();
                String inm = exchange.getRequestHeaders().getFirst("If-None-Match");
                seenIfNoneMatch.set(inm != null ? inm : "");
                if ("\"etag-v1\"".equals(inm)) {
                    exchange.sendResponseHeaders(304, -1);
                    exchange.close();
                    return;
                }
                String body = "{\"version\":1,\"keys\":["
                        + "{\"kid\":\"" + VEC_KID + "\",\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"" + VEC_PUB_B64U + "\",\"status\":\"active\"},"
                        + "{\"kid\":\"revoked01\",\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"" + VEC_PUB_B64U + "\",\"status\":\"revoked\"}"
                        + "]}";
                exchange.getResponseHeaders().set("ETag", "\"etag-v1\"");
                sendJson(exchange, 200, body);
            }
        });
        jwksServer.start();

        try {
            JwksCache cache = new JwksCache("http://127.0.0.1:" + port + "/jwks", null, 2000, 2000);
            assertTrue(cache.refresh());
            assertEquals("\"etag-v1\"", cache.getEtag());
            assertNotNull(cache.getPublicKey(VEC_KID));
            assertNull(cache.getEffectiveKeys().get("revoked01"));

            // Second refresh sends If-None-Match and handles 304 without dropping cached keys
            assertFalse(cache.refresh());
            assertEquals("\"etag-v1\"", seenIfNoneMatch.get());
            assertEquals(304, cache.getLastHttpStatus());
            assertNotNull(cache.getPublicKey(VEC_KID));
            assertEquals(2, hits.get());
        } finally {
            jwksServer.stop(0);
        }
    }

    @Test
    void testLauncherModVersionSemverComparisons() {
        assertTrue(LauncherModVersion.compareVersions("5.0.0-preview.21", "5.0.0-preview.20") > 0);
        assertTrue(LauncherModVersion.compareVersions("5.0.0-preview.21", "5.0.0") < 0);
        assertTrue(LauncherModVersion.compareVersions("5.0.0", "5.0.0-preview.99") > 0);
        assertEquals(0, LauncherModVersion.compareVersions("v5.0.0-preview.21", "5.0.0-preview.21+build.4"));
        assertTrue(LauncherModVersion.meetsMinimum("5.0.0-preview.21", "5.0.0-preview.20"));
        assertFalse(LauncherModVersion.meetsMinimum("5.0.0-preview.19", "5.0.0-preview.20"));
        assertTrue(LauncherModVersion.meetsMinimum("2.5.0", ""));
        assertFalse(LauncherModVersion.meetsMinimum("", "2.5.0"));
    }

    private static void sendJson(HttpExchange exchange, int status, String json) throws IOException {
        byte[] bytes = json.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json; charset=UTF-8");
        exchange.sendResponseHeaders(status, bytes.length);
        try (OutputStream os = exchange.getResponseBody()) {
            os.write(bytes);
        }
    }
}
