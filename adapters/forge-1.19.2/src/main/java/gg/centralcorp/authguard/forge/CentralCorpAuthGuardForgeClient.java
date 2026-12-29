package gg.centralcorp.authguard.forge;

import gg.centralcorp.authguard.core.AuthProtocol;
import gg.centralcorp.authguard.core.ClientTicketProvider;
import net.minecraftforge.network.NetworkEvent;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.function.Supplier;

/**
 * Forge 1.19.2 client-side LOGIN negotiation responder for CentralCorp Auth-Guard v1.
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

    public static void handleHello(
            CentralCorpAuthGuardForge.HelloPacket packet,
            Supplier<NetworkEvent.Context> ctxSupplier
    ) {
        NetworkEvent.Context ctx = ctxSupplier.get();
        ctx.setPacketHandled(true);
        TICKET_PROVIDER.loadInitialFileIfNeeded();
        CentralCorpAuthGuardForge.CHANNEL.reply(
                new CentralCorpAuthGuardForge.HelloAckPacket(),
                ctx
        );
    }

    public static void handleChallenge(
            CentralCorpAuthGuardForge.ChallengePacket packet,
            Supplier<NetworkEvent.Context> ctxSupplier
    ) {
        NetworkEvent.Context ctx = ctxSupplier.get();
        ctx.setPacketHandled(true);
        byte[] challengeBytes = packet.data;

        CLIENT_EXECUTOR.submit(() -> {
            byte[] responseBytes;
            try {
                AuthProtocol.Challenge challenge = AuthProtocol.decodeChallenge(challengeBytes);
                responseBytes = TICKET_PROVIDER.buildResponse(challenge);
                if (AuthProtocol.decodeResponse(responseBytes).getTicket().isEmpty()) {
                    LOGGER.warn("[CentralCorp Auth-Guard] No valid ticket available for instance '{}' (initial ticket expired or launcher closed?).", challenge.getServerId());
                }
            } catch (Exception e) {
                LOGGER.warn("[CentralCorp Auth-Guard] Invalid Forge login challenge: {}", e.getMessage());
                responseBytes = AuthProtocol.encodeResponse("", "", "");
            }

            CentralCorpAuthGuardForge.CHANNEL.reply(
                    new CentralCorpAuthGuardForge.ResponsePacket(responseBytes),
                    ctx
            );
        });
    }
}
