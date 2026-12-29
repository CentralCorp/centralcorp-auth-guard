package gg.centralcorp.authguard.neoforge;

import gg.centralcorp.authguard.core.AuthProtocol;
import gg.centralcorp.authguard.core.ClientTicketProvider;
import net.neoforged.neoforge.network.handling.ConfigurationPayloadContext;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.concurrent.CompletableFuture;

/**
 * NeoForge 1.20.4 client-side CONFIGURATION-phase responder for CentralCorp Auth-Guard v1.
 */
public final class CentralCorpAuthGuardNeoForgeClient {

    private static final Logger LOGGER = LoggerFactory.getLogger("CentralCorpAuthGuardClient");
    private static final ClientTicketProvider TICKET_PROVIDER = new ClientTicketProvider();

    private CentralCorpAuthGuardNeoForgeClient() {
    }

    public static void handleChallenge(
            CentralCorpAuthGuardNeoForge.AuthPayload payload,
            ConfigurationPayloadContext context
    ) {
        TICKET_PROVIDER.loadInitialFileIfNeeded();
        CompletableFuture.runAsync(() -> {
            byte[] responseBytes;
            try {
                AuthProtocol.Challenge challenge = AuthProtocol.decodeChallenge(payload.data());
                responseBytes = TICKET_PROVIDER.buildResponse(challenge);
            } catch (IllegalArgumentException e) {
                LOGGER.warn("[CentralCorp Auth-Guard] Invalid NeoForge challenge payload: {}", e.getMessage());
                responseBytes = AuthProtocol.encodeResponse("", "", "");
            }
            byte[] finalBytes = responseBytes;
            context.workHandler().execute(() -> context.replyHandler().send(new CentralCorpAuthGuardNeoForge.AuthPayload(finalBytes)));
        });
    }
}
