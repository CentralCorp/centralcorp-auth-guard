package gg.centralcorp.authguard.core;

import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.OutputStream;
import java.io.StringReader;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Properties;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

public class KickMessageConfigTest {

    private static final String VEC_PUB_B64U = "E9u3c3vm4Mdu7nPuuEalcT2CedXS11TrysxmxhL3mpg";
    private static final String VEC_KID = "165d9bf28c2c941a";
    private static final String VEC_TICKET = "ccag1.eyJ2IjoxLCJraWQiOiIxNjVkOWJmMjhjMmM5NDFhIiwianRpIjoiMTExMTExMTEtMjIyMi00MzMzLTg0NDQtNTU1NTU1NTU1NTU1Iiwic3ViIjoiNTUwZTg0MDAtZTI5Yi00MWQ0LWE3MTYtNDQ2NjU1NDQwMDAwIiwibmFtZSI6IlJpcHRpYXoiLCJwcm92aWRlciI6Im1pY3Jvc29mdCIsImluc3RhbmNlIjoic3Vydml2YWwiLCJsdmVyIjoiMi41LjAiLCJiaGFzaCI6IiIsImlhdCI6MTc5ODQ5ODAwMCwiZXhwIjoxNzk4NDk4MDYwfQ.A_m_nxUz2ptbX79rRoaw0Ss7039idaQfXV7SxLWIPiqXDRTuepyhhPOKZ3foNHrMtB6GhsShzXieLB8QKsjQCA";
    private static final String VEC_NONCE = "cc-vector-nonce-01";
    private static final String VEC_PROOF = "f28764335d40298c6f8f0171737af5bcf58893ba6411bb5a68f14a3428214907";
    private static final String VEC_SUB = "550e8400-e29b-41d4-a716-446655440000";
    private static final String VEC_NAME = "Riptiaz";
    private static final String VEC_INSTANCE = "survival";
    private static final long VEC_IAT = 1798498000L;

    @Test
    void testFormatKickMessageMapsEveryCodeAndSubstitutesPlaceholders() {
        AuthGuardConfig cfg = AuthGuardConfig.builder()
                .instance("skyblock")
                .minLauncherVersion("5.2.0")
                .kickMessageMissing("MISSING|{code}|{username}|{instance}|{min_version}")
                .kickMessageTimeout("TIMEOUT|{code}|{username}|{instance}|{min_version}")
                .kickMessageInvalid("INVALID|{code}|{username}|{instance}|{min_version}")
                .kickMessageExpired("EXPIRED|{code}|{username}|{instance}|{min_version}")
                .kickMessageReplayed("REPLAYED|{code}|{username}|{instance}|{min_version}")
                .kickMessageOutdated("OUTDATED|{code}|{username}|{instance}|{min_version}")
                .kickMessageManifest("MANIFEST|{code}|{username}|{instance}|{min_version}")
                .kickMessagePanelUnreachable("UNREACHABLE|{code}|{username}|{instance}|{min_version}")
                .kickMessageUsernameReserved("RESERVED|{code}|{username}|{instance}|{min_version}")
                .kickMessageBanned("BANNED|{code}|{username}|{instance}|{min_version}")
                .kickMessageMaintenance("MAINT|{code}|{username}|{instance}|{min_version}")
                .kickMessageNotWhitelisted("WHITELIST|{code}|{username}|{instance}|{min_version}")
                .build();

        assertEquals("MISSING|missing_ticket|Steve|skyblock|5.2.0", cfg.formatKickMessage("missing_ticket", "Steve"));
        assertEquals("TIMEOUT|missing_ticket_timeout|Steve|skyblock|5.2.0", cfg.formatKickMessage("missing_ticket_timeout", "Steve"));
        assertEquals("TIMEOUT|auth_timeout|Steve|skyblock|5.2.0", cfg.formatKickMessage("auth_timeout", "Steve"));
        assertEquals("INVALID|missing_challenge_state|Steve|skyblock|5.2.0", cfg.formatKickMessage("missing_challenge_state", "Steve"));
        assertEquals("INVALID|invalid_proof|Steve|skyblock|5.2.0", cfg.formatKickMessage("invalid_proof", "Steve"));
        assertEquals("INVALID|unknown_custom_error|Steve|skyblock|5.2.0", cfg.formatKickMessage("unknown_custom_error", "Steve"));
        assertEquals("EXPIRED|ticket_expired|Steve|skyblock|5.2.0", cfg.formatKickMessage("ticket_expired", "Steve"));
        assertEquals("REPLAYED|ticket_replayed|Steve|skyblock|5.2.0", cfg.formatKickMessage("ticket_replayed", "Steve"));
        assertEquals("OUTDATED|launcher_outdated|Steve|skyblock|5.2.0", cfg.formatKickMessage("launcher_outdated", "Steve"));
        assertEquals("OUTDATED|outdated_launcher|Steve|skyblock|5.2.0", cfg.formatKickMessage("outdated_launcher", "Steve"));
        assertEquals("MANIFEST|invalid_build_manifest|Steve|skyblock|5.2.0", cfg.formatKickMessage("invalid_build_manifest", "Steve"));
        assertEquals("MANIFEST|invalid_build_hash|Steve|skyblock|5.2.0", cfg.formatKickMessage("invalid_build_hash", "Steve"));
        assertEquals("UNREACHABLE|panel_unreachable|Steve|skyblock|5.2.0", cfg.formatKickMessage("panel_unreachable", "Steve"));
        assertEquals("RESERVED|username_reserved_microsoft|Steve|skyblock|5.2.0", cfg.formatKickMessage("username_reserved_microsoft", "Steve"));
        assertEquals("BANNED|account_banned|Steve|skyblock|5.2.0", cfg.formatKickMessage("account_banned", "Steve"));
        assertEquals("MAINT|maintenance|Steve|skyblock|5.2.0", cfg.formatKickMessage("maintenance", "Steve"));
        assertEquals("WHITELIST|not_whitelisted|Steve|skyblock|5.2.0", cfg.formatKickMessage("not_whitelisted", "Steve"));
    }

    @Test
    void testDefaultMessagesAndNonEmptyFallbacks() {
        AuthGuardConfig defaults = AuthGuardConfig.defaults();
        assertTrue(defaults.isUseServerKickMessages());

        assertEquals(
                "Please launch the game using the official CentralCorp Launcher. [missing_ticket]",
                defaults.formatKickMessage("missing_ticket", "Alex")
        );
        assertEquals(
                "No authentication response from client mod in time. Install CentralCorp Auth-Guard and keep the launcher running. [missing_ticket_timeout]",
                defaults.formatKickMessage("missing_ticket_timeout", "Alex")
        );
        assertEquals(
                "Your CentralCorp Launcher is outdated (launcher_outdated). Please update to version latest or newer.",
                defaults.formatKickMessage("launcher_outdated", "Alex")
        );

        // Blank or bare "Disconnected" values are never returned.
        AuthGuardConfig guarded = AuthGuardConfig.builder()
                .kickMessageMissing("   ")
                .kickMessageInvalid("Disconnected")
                .kickMessageBanned("")
                .build();
        assertFalse(guarded.formatKickMessage("missing_ticket", "Alex").trim().isEmpty());
        assertNotEquals("Disconnected", guarded.formatKickMessage("invalid_proof", "Alex"));
        assertFalse(guarded.formatKickMessage("account_banned", "Alex").trim().isEmpty());

        assertEquals("Fallback reason", AuthGuardConfig.ensureNonEmptyMessage("", "Fallback reason"));
        assertEquals("Fallback reason", AuthGuardConfig.ensureNonEmptyMessage("Disconnected", "Fallback reason"));
        assertEquals("Fallback reason", AuthGuardConfig.ensureNonEmptyMessage(null, "Fallback reason"));
        assertEquals("Real reason", AuthGuardConfig.ensureNonEmptyMessage("Real reason", "Fallback reason"));
        assertNotEquals("Disconnected", AuthGuardConfig.ensureNonEmptyMessage("Disconnected", "disconnected"));
        assertFalse(AuthGuardConfig.ensureNonEmptyMessage("", "").trim().isEmpty());
    }

    @Test
    void testUseServerKickMessagesOverridesOrDefersToPanelMessage() throws Exception {
        AtomicReference<String> panelResponse = new AtomicReference<>("");
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        int port = server.getAddress().getPort();
        server.createContext("/verify", exchange -> {
            byte[] bytes = panelResponse.get().getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "application/json; charset=UTF-8");
            exchange.sendResponseHeaders(403, bytes.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(bytes);
            }
        });
        server.start();

        try {
            String verifyUrl = "http://127.0.0.1:" + port + "/verify";
            AuthProtocol.Challenge ch = new AuthProtocol.Challenge(VEC_NONCE, VEC_INSTANCE, "strict");
            AuthProtocol.Response resp = new AuthProtocol.Response(VEC_TICKET, VEC_PROOF, "");
            panelResponse.set("{\"valid\":false,\"reason\":\"ticket_replayed\",\"message\":\"Raw English panel text\"}");

            // 1. use_server_kick_messages=true overrides Panel JSON message
            AuthGuardConfig cfgServer = AuthGuardConfig.builder()
                    .mode(AuthGuardConfig.Mode.STRICT)
                    .instance(VEC_INSTANCE)
                    .verifyUrl(verifyUrl)
                    .useServerKickMessages(true)
                    .kickMessageReplayed("Ticket deja utilise ({code}) pour {username} sur {instance}.")
                    .pinPublicKey(VEC_KID, VEC_PUB_B64U)
                    .build();
            VerificationResult rServer = new ServerAuthVerifier(cfgServer, new JwksCache(cfgServer), new ReplayCache(), () -> VEC_IAT + 5)
                    .verifyResponse(ch, VEC_NAME, VEC_SUB, "127.0.0.1", resp);
            assertFalse(rServer.isOk());
            assertEquals("ticket_replayed", rServer.getCode());
            assertEquals("Ticket deja utilise (ticket_replayed) pour Riptiaz sur survival.", rServer.getMessage());

            // 2. use_server_kick_messages=false uses Panel JSON message
            AuthGuardConfig cfgPanel = AuthGuardConfig.builder()
                    .mode(AuthGuardConfig.Mode.STRICT)
                    .instance(VEC_INSTANCE)
                    .verifyUrl(verifyUrl)
                    .useServerKickMessages(false)
                    .kickMessageReplayed("Server template should not win")
                    .pinPublicKey(VEC_KID, VEC_PUB_B64U)
                    .build();
            VerificationResult rPanel = new ServerAuthVerifier(cfgPanel, new JwksCache(cfgPanel), new ReplayCache(), () -> VEC_IAT + 5)
                    .verifyResponse(ch, VEC_NAME, VEC_SUB, "127.0.0.1", resp);
            assertFalse(rPanel.isOk());
            assertEquals("ticket_replayed", rPanel.getCode());
            assertEquals("Raw English panel text", rPanel.getMessage());

            // 3. use_server_kick_messages=false falls back if Panel JSON message is blank or "Disconnected"
            panelResponse.set("{\"valid\":false,\"reason\":\"ticket_replayed\",\"message\":\"Disconnected\"}");
            VerificationResult rFallback = new ServerAuthVerifier(cfgPanel, new JwksCache(cfgPanel), new ReplayCache(), () -> VEC_IAT + 5)
                    .verifyResponse(ch, VEC_NAME, VEC_SUB, "127.0.0.1", resp);
            assertFalse(rFallback.isOk());
            assertEquals("Server template should not win", rFallback.getMessage());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void testDefaultPropertiesTemplateAndJsonRoundTrip() throws IOException {
        AuthGuardConfig defaults = AuthGuardConfig.defaults();
        String template = defaults.getDefaultPropertiesTemplate();

        // 1. As-is template loads cleanly with defaults
        Properties rawProps = new Properties();
        rawProps.load(new StringReader(template));
        AuthGuardConfig fromRaw = AuthGuardConfig.fromProperties(rawProps);
        assertTrue(fromRaw.isUseServerKickMessages());
        assertEquals(defaults.getKickMessageMissing(), fromRaw.getKickMessageMissing());
        assertEquals(defaults.getKickMessageTimeout(), fromRaw.getKickMessageTimeout());
        assertEquals(defaults.getKickMessageInvalid(), fromRaw.getKickMessageInvalid());
        assertEquals(defaults.getKickMessageExpired(), fromRaw.getKickMessageExpired());
        assertEquals(defaults.getKickMessageReplayed(), fromRaw.getKickMessageReplayed());
        assertEquals(defaults.getKickMessageOutdated(), fromRaw.getKickMessageOutdated());
        assertEquals(defaults.getKickMessageManifest(), fromRaw.getKickMessageManifest());
        assertEquals(defaults.getKickMessagePanelUnreachable(), fromRaw.getKickMessagePanelUnreachable());
        assertEquals(defaults.getKickMessageUsernameReserved(), fromRaw.getKickMessageUsernameReserved());
        assertEquals(defaults.getKickMessageBanned(), fromRaw.getKickMessageBanned());
        assertEquals(defaults.getKickMessageMaintenance(), fromRaw.getKickMessageMaintenance());
        assertEquals(defaults.getKickMessageNotWhitelisted(), fromRaw.getKickMessageNotWhitelisted());

        // 2. Uncommenting every kick_message_* line round-trips identically
        String uncommented = template.replaceAll("(?m)^#\\s*(kick_message_)", "$1");
        Properties activeProps = new Properties();
        activeProps.load(new StringReader(uncommented));
        AuthGuardConfig fromActive = AuthGuardConfig.fromProperties(activeProps);
        assertEquals(12, activeProps.stringPropertyNames().stream().filter(k -> k.startsWith("kick_message_")).count());
        assertEquals(defaults.getKickMessageMissing(), fromActive.getKickMessageMissing());
        assertEquals(defaults.getKickMessageTimeout(), fromActive.getKickMessageTimeout());
        assertEquals(defaults.getKickMessageInvalid(), fromActive.getKickMessageInvalid());
        assertEquals(defaults.getKickMessageExpired(), fromActive.getKickMessageExpired());
        assertEquals(defaults.getKickMessageReplayed(), fromActive.getKickMessageReplayed());
        assertEquals(defaults.getKickMessageOutdated(), fromActive.getKickMessageOutdated());
        assertEquals(defaults.getKickMessageManifest(), fromActive.getKickMessageManifest());
        assertEquals(defaults.getKickMessagePanelUnreachable(), fromActive.getKickMessagePanelUnreachable());
        assertEquals(defaults.getKickMessageUsernameReserved(), fromActive.getKickMessageUsernameReserved());
        assertEquals(defaults.getKickMessageBanned(), fromActive.getKickMessageBanned());
        assertEquals(defaults.getKickMessageMaintenance(), fromActive.getKickMessageMaintenance());
        assertEquals(defaults.getKickMessageNotWhitelisted(), fromActive.getKickMessageNotWhitelisted());

        // 3. JSON config parses use_server_kick_messages and all custom messages
        String json = "{"
                + "\"use_server_kick_messages\":false,"
                + "\"kick_message_missing\":\"m\","
                + "\"kick_message_timeout\":\"t\","
                + "\"kick_message_invalid\":\"i\","
                + "\"kick_message_expired\":\"e\","
                + "\"kick_message_replayed\":\"r\","
                + "\"kick_message_outdated\":\"o\","
                + "\"kick_message_manifest\":\"man\","
                + "\"kick_message_panel_unreachable\":\"pu\","
                + "\"kick_message_username_reserved\":\"ur\","
                + "\"kick_message_banned\":\"b\","
                + "\"kick_message_maintenance\":\"mt\","
                + "\"kick_message_not_whitelisted\":\"nw\""
                + "}";
        AuthGuardConfig fromJson = AuthGuardConfig.fromJson(json);
        assertFalse(fromJson.isUseServerKickMessages());
        assertEquals("m", fromJson.getKickMessageMissing());
        assertEquals("t", fromJson.getKickMessageTimeout());
        assertEquals("i", fromJson.getKickMessageInvalid());
        assertEquals("e", fromJson.getKickMessageExpired());
        assertEquals("r", fromJson.getKickMessageReplayed());
        assertEquals("o", fromJson.getKickMessageOutdated());
        assertEquals("man", fromJson.getKickMessageManifest());
        assertEquals("pu", fromJson.getKickMessagePanelUnreachable());
        assertEquals("ur", fromJson.getKickMessageUsernameReserved());
        assertEquals("b", fromJson.getKickMessageBanned());
        assertEquals("mt", fromJson.getKickMessageMaintenance());
        assertEquals("nw", fromJson.getKickMessageNotWhitelisted());
    }
}
