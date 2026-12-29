package gg.centralcorp.authguard.forge;

import gg.centralcorp.authguard.core.AuthProtocol;
import gg.centralcorp.authguard.core.ClientTicketProvider;
import net.minecraftforge.event.network.CustomPayloadEvent;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Forge 1.21.4 client-side responder for CentralCorp Auth-Guard v1.
 */
public final class CentralCorpAuthGuardForgeClient {

    private static final Logger LOGGER = LoggerFactory.getLogger("CentralCorpAuthGuardClient");
    private static final ClientTicketProvider TICKET_PROVIDER = new ClientTicketProvider();
    private static final ExecutorService CLIENT_EXECUTOR = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "cc-auth-guard-client");
        t.setDaemon(true);
        return t;
    });

    private CentralCorpAuthGuardForgeClient() {
    }

    public static void handleChallenge(
            CentralCorpAuthGuardForge.ChallengePacket packet,
            CustomPayloadEvent.Context ctx
    ) {
        ctx.setPacketHandled(true);
        TICKET_PROVIDER.loadInitialFileIfNeeded();
        byte[] challengeBytes = packet.data;

        CLIENT_EXECUTOR.submit(() -> {
            byte[] responseBytes;
            try {
                AuthProtocol.Challenge challenge = AuthProtocol.decodeChallenge(challengeBytes);
                responseBytes = TICKET_PROVIDER.buildResponse(challenge);
            } catch (Exception e) {
                LOGGER.warn("[CentralCorp Auth-Guard] Invalid Forge challenge: {}", e.getMessage());
                responseBytes = AuthProtocol.encodeResponse("", "", "");
            }
            CentralCorpAuthGuardForge.CHANNEL.reply(
                    new CentralCorpAuthGuardForge.ResponsePacket(responseBytes),
                    ctx
            );
        });
    }
}
