# CentralCorp Auth-Guard (`cc-ag-v1`)

Pre-join cryptographic authentication mod & zero-dependency Java 8 core library for the **CentralCorp Auth-Guard v1 (`cc-ag-v1`)** protocol.

Ensures players joining protected Minecraft servers launched from the official **CentralCorp Launcher** with a valid, single-use Ed25519-signed `ccag1` ticket issued by **CentralPanel v2** or **centralcorp-panel-plugin**.

## Repository Structure

| Module | Java Target | Description |
| :--- | :--- | :--- |
| `core/` | Java 8 (`--release 8`) | Zero-dependency runtime library: strict `Base64Url`, `MiniJson`, pure Java 8 RFC 8032 `Ed25519Verifier`, `CryptoUtils`, `TicketParser`, binary `AuthProtocol`, `AuthGuardConfig`, `ReplayCache`, `JwksCache`, `ServerAuthVerifier`, `ClientTicketProvider`, `LauncherModVersion`. |
| `adapters/common-adapter/` | Java 8 (`--release 8`) | Shared config bootstrap (`centralcorp-auth-guard.properties`) and daemon verification thread pool factory. |
| `adapters/fabric-1.21.1/` | Java 21 | Fabric Login Query adapter (`centralcorp:auth`) using `ServerLoginNetworking` / `ClientLoginNetworking` + async `LoginSynchronizer.waitFor(...)`. |
| `adapters/fabric-1.20.1/` | Java 17 | Fabric 1.20.1 Login Query adapter (`centralcorp:auth`). |
| `adapters/neoforge-1.21.1/` | Java 21 | NeoForge `CONFIGURATION`-phase custom payload adapter (`RegisterPayloadHandlersEvent` + `RegisterConfigurationTasksEvent` + `ICustomConfigurationTask`). |
| `adapters/forge-1.20.1/` | Java 17 | Forge `SimpleChannel` + `PlayerNegotiationEvent` async pre-join handshake adapter. |

## Wire Protocol (`cc-ag-v1`)

- Modern channel: `centralcorp:auth`
- Legacy channel (1.7.10 / 1.12.2): `cc_auth`
- Encoding: Big-Endian, `u8 version (1)`, `u8 msgId`, `u16`-length-prefixed UTF-8 strings with strict bounds checks.
  - `0x01 CHALLENGE`: `(nonceHex, serverId, mode)`
  - `0x02 RESPONSE`: `(ticket, proofHex, modHashHex)` where `proofHex = sha256(nonceHex + ":" + ticket)`
  - `0x03 RESULT`: `(ok, code, message)`

## Verification Flow

1. Server generates a 32-byte random hex nonce and sends `CHALLENGE` during `LOGIN` / `CONFIGURATION` phase.
2. Client loads `ccag-handoff-v1` ticket from `CENTRALCORP_AUTH_TICKET_FILE` (deleting the ephemeral file immediately) or refreshes via loopback IPC (`CENTRALCORP_AUTH_IPC_URL` + `CENTRALCORP_AUTH_IPC_TOKEN`), computes `proof = sha256(nonce + ":" + ticket)`, and sends `RESPONSE`.
3. Server validates structure & proof, then calls `POST verify_url` with `Authorization: Bearer <server_token>`:
   - `200 OK`: allows join with canonical UUID & username.
   - `4xx`: denies immediately (never falls back to offline verification).
   - Network failure / `5xx`: if `allow_offline_fallback=true`, verifies Ed25519 signature locally via `JwksCache` (ETag `If-None-Match` + pinned keys), clock skew, `instance`, username, UUID (required for `microsoft`), optional `min_launcher_version`, optional `ip_hash`, and single-use `ReplayCache`.

## Server Configuration (`config/centralcorp-auth-guard.properties`)

```properties
mode=STRICT
instance=survival
verify_url=https://panel.example.com/utils/auth-guard/verify
jwks_url=https://panel.example.com/utils/auth-guard/jwks
server_token=ccag_srv_REPLACE_ME
min_launcher_version=
allow_offline_fallback=true
clock_skew_seconds=5
connect_timeout_ms=3000
read_timeout_ms=5000
fail_closed_on_error=true
# Optional pinned fallback keys:
# pinned_public_keys.<kid>=<base64url_32byte_ed25519_pubkey>
```

## Building & Testing

```bash
# Core library + unit tests (Java 8 target, zero runtime dependencies)
gradle :core:build :adapters:common-adapter:build

# Individual mod adapters (run inside the adapter directory)
cd adapters/fabric-1.21.1 && gradle build
cd adapters/fabric-1.20.1 && gradle build
cd adapters/neoforge-1.21.1 && gradle build
cd adapters/forge-1.20.1 && gradle build
```

## License

Licensed under the [PolyForm Noncommercial License 1.0.0](LICENSE).
Copyright CentralCorp (https://github.com/CentralCorp).
