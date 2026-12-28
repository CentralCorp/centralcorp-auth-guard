package gg.centralcorp.authguard.forge;

import gg.centralcorp.authguard.core.AuthProtocol;
import gg.centralcorp.authguard.core.ClientTicketProvider;
import net.minecraftforge.network.NetworkEvent;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.function.Supplier;

/**
 * Forge 1.20.1 client-side LOGIN negotiation responder for CentralCorp Auth-Guard v1.
 */
public final class CentralCorpAuthGuardForgeClient {

    private static final Logger LOGGER = LoggerFactory.getLogger("CentralCorpAuthGuardClient");
    private static final ClientTicketProvider TICKET_PROVIDER = new ClientTicketProvider();

    private CentralCorpAuthGuardForgeClient() {
    }

    public static void handleChallenge(
            CentralCorpAuthGuardForge.ChallengePacket packet,
            Supplier<NetworkEvent.Context> ctxSupplier
    ) {
        NetworkEvent.Context ctx = ctxSupplier.get();
        ctx.setPacketHandled(true);
        TICKET_PROVIDER.loadInitialFileIfNeeded();

        byte[] responseBytes;
        try {
            AuthProtocol.Challenge challenge = AuthProtocol.decodeChallenge(packet.data);
            responseBytes = TICKET_PROVIDER.buildResponse(challenge);
        } catch (IllegalArgumentException e) {
            LOGGER.warn("[CentralCorp Auth-Guard] Invalid Forge login challenge: {}", e.getMessage());
            responseBytes = AuthProtocol.encodeResponse("", "", "");
        }

        CentralCorpAuthGuardForge.CHANNEL.reply(
                new CentralCorpAuthGuardForge.ResponsePacket(responseBytes),
                ctx
        );
    }
}
