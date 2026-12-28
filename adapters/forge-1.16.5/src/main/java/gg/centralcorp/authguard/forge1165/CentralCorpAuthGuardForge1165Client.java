package gg.centralcorp.authguard.forge1165;

import gg.centralcorp.authguard.core.AuthProtocol;
import gg.centralcorp.authguard.core.ClientTicketProvider;
import net.minecraftforge.fml.network.FMLHandshakeHandler;
import net.minecraftforge.fml.network.NetworkEvent;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import java.util.function.Supplier;

/**
 * Client-side LOGIN-phase handshake handler for Forge 1.16.5 ({@code centralcorp:auth}).
 */
public final class CentralCorpAuthGuardForge1165Client {

    private static final Logger LOGGER = LogManager.getLogger("CentralCorpAuthGuard");
    private static final ClientTicketProvider TICKET_PROVIDER = new ClientTicketProvider();

    private CentralCorpAuthGuardForge1165Client() {
    }

    public static void handleHello(
            FMLHandshakeHandler handler,
            CentralCorpAuthGuardForge1165.HelloPacket packet,
            Supplier<NetworkEvent.Context> ctxSupplier
    ) {
        NetworkEvent.Context ctx = ctxSupplier.get();
        ctx.setPacketHandled(true);
        CentralCorpAuthGuardForge1165.CHANNEL.reply(new CentralCorpAuthGuardForge1165.HelloAckPacket(), ctx);
    }

    public static void handleChallenge(
            FMLHandshakeHandler handler,
            CentralCorpAuthGuardForge1165.ChallengePacket packet,
            Supplier<NetworkEvent.Context> ctxSupplier
    ) {
        NetworkEvent.Context ctx = ctxSupplier.get();
        ctx.setPacketHandled(true);

        AuthProtocol.Challenge challenge;
        try {
            challenge = AuthProtocol.decodeChallenge(packet.data);
        } catch (IllegalArgumentException e) {
            LOGGER.warn("[CentralCorp Auth-Guard] Malformed Forge 1.16.5 challenge packet: {}", e.getMessage());
            CentralCorpAuthGuardForge1165.CHANNEL.reply(
                    new CentralCorpAuthGuardForge1165.ResponsePacket(AuthProtocol.encodeResponse("", "", "")),
                    ctx
            );
            return;
        }

        byte[] responseBytes = TICKET_PROVIDER.buildResponse(challenge);
        CentralCorpAuthGuardForge1165.CHANNEL.reply(
                new CentralCorpAuthGuardForge1165.ResponsePacket(responseBytes),
                ctx
        );
    }
}
