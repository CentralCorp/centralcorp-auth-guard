# CentralCorp Auth-Guard (`cc-ag-v1`)

Pre-join cryptographic authentication mod, proxy/server plugins, and zero-dependency Java 8 core library for the **CentralCorp Auth-Guard v1 (`cc-ag-v1`)** protocol.

Ensures players joining protected Minecraft servers launched from the official **CentralCorp Launcher** present a valid, single-use Ed25519-signed `ccag1` ticket issued by **CentralPanel v2** or **centralcorp-panel-plugin**.

## Compatibility & Status Matrix

Every GitHub Release publishes **only ready-to-use end-user JARs** (38 JARs + `SHA256SUMS.txt` — `core`, `common-adapter`, `-dev.jar`, and thin non-`jarJar` JARs are excluded, and Forge `*-all.jar` artifacts are renamed cleanly to `centralcorp-auth-guard-forge-<mc>-1.0.0.jar`).

| Loader / Platform | Supported Versions | Java | Verification Phase | Status |
| :--- | :--- | :--- | :--- | :--- |
| **Fabric** (14) | `1.16.5`, `1.18.2`, `1.19.2`, `1.19.4`, `1.20.1`, `1.20.4`, `1.20.6`, `1.21.1`, `1.21.4`, `1.21.8`, `1.21.11`, `26.1.2`, `26.2`, `26.3` | 8 (`1.16.5`), 17 (`1.18.2–1.20.4`), 21 (`1.20.6–1.21.11`), 25 (`26.x`) | Pre-world `LOGIN` query (`centralcorp:auth`) | **CI Green (14/14)** |
| **NeoForge** (10) | `1.20.4`, `1.20.6`, `1.21.1`, `1.21.4`, `1.21.5`, `1.21.8`, `1.21.11`, `26.1.2`, `26.2`, `26.3` | 17 (`1.20.4`), 21 (`1.20.6–1.21.11`), 25 (`26.x`) | Pre-world `CONFIGURATION` task (`centralcorp:auth`) | **CI Green (10/10)** |
| **Forge** (11) | `1.7.10`, `1.12.2`, `1.16.5`, `1.18.2`, `1.19.2`, `1.19.4`, `1.20.1`, `1.20.4`, `1.21.1`, `1.21.4`, `1.21.8` | 8 (`1.7.10–1.16.5`), 17 (`1.18.2–1.20.4`), 21 (`1.21.x`) | Post-login freeze (`1.7.10`, `1.12.2`, `1.20.4–1.21.8`) / Pre-world `LOGIN` (`1.16.5–1.20.1`) | **CI Green (11/11)** |
| **Velocity** | `3.3+ / 3.4` | 21 | Pre-world `LOGIN` (`PreLoginEvent`) | **CI Green** |
| **Paper** | `1.21+` | 21 | Post-login freeze (`LegacyFreezeManager`) | **CI Green** |
| **BungeeCord** | `1.21` | 21 | Post-login freeze (`LegacyFreezeManager`) | **CI Green** |

> **Security Recommendation for Paper Networks:** Because Bukkit/Paper plugins only receive plugin messages after `PlayerJoinEvent`, standalone Paper uses `LegacyFreezeManager` post-login gating. For **true pre-world login gating** (blocking unauthenticated players before any world chunk or entity packet is sent), run the **Velocity plugin** in front of Paper with Velocity modern forwarding enabled.

## Wire Protocol (`cc-ag-v1`)

- Modern channel: `centralcorp:auth`
- Legacy channel (1.7.10 / 1.12.2): `cc_auth`
- Encoding: Big-Endian, `u8 version (1)`, `u8 msgId`, `u16`-length-prefixed UTF-8 strings with strict bounds checks.
  - `0x01 CHALLENGE`: `(nonceHex, serverId, mode)`
  - `0x02 RESPONSE`: `(ticket, proofHex, modHashHex)` where `proofHex = sha256(nonceHex + ":" + ticket)`
  - `0x03 RESULT`: `(ok, code, message)`

## Verification Flow

1. Server generates a 32-byte random hex nonce and sends `CHALLENGE` during `LOGIN` / `CONFIGURATION` (or immediately post-join on legacy/Paper/BungeeCord platforms).
2. Client loads `ccag-handoff-v1` ticket from `CENTRALCORP_AUTH_TICKET_FILE` (deleting the ephemeral file immediately) or refreshes via loopback IPC (`CENTRALCORP_AUTH_IPC_URL` + `CENTRALCORP_AUTH_IPC_TOKEN`), computes `proof = sha256(nonce + ":" + ticket)`, and sends `RESPONSE`.
3. Server validates structure & proof asynchronously off the Netty/server thread, then calls `POST verify_url` with `Authorization: Bearer <server_token>`:
   - `200 OK`: allows join / unfreezes player with canonical UUID & username.
   - `4xx`: denies immediately (never falls back to offline verification).
   - Network failure / `5xx`: if `allow_offline_fallback=true`, verifies Ed25519 signature locally via `JwksCache` (ETag `If-None-Match` + pinned keys), clock skew, `instance`, username, UUID (required for `microsoft`), optional `min_launcher_version`, optional `ip_hash`, and single-use `ReplayCache`.

## Server Configuration (`centralcorp-auth-guard.properties`)

Placed in `config/centralcorp-auth-guard.properties` (Forge/Fabric/NeoForge) or `plugins/centralcorp-auth-guard/` / `plugins/CentralCorpAuthGuard/` (Velocity/Paper/BungeeCord).

### Strict Production Example

```properties
mode=STRICT
instance=survival
verify_url=https://panel.example.com/utils/auth-guard/verify
jwks_url=https://panel.example.com/utils/auth-guard/jwks
server_token=ccag_srv_REPLACE_ME
min_launcher_version=2.5.0
allow_offline_fallback=true
clock_skew_seconds=5
connect_timeout_ms=3000
read_timeout_ms=5000
auth_timeout_seconds=8
fail_closed_on_error=true
# Optional pinned fallback keys:
# pinned_public_keys.<kid>=<base64url_32byte_ed25519_pubkey>
```

### Gradual Rollout / Migration Example

```properties
mode=PERMISSIVE
instance=lobby
verify_url=https://panel.example.com/utils/auth-guard/verify
jwks_url=https://panel.example.com/utils/auth-guard/jwks
server_token=ccag_srv_REPLACE_ME
auth_timeout_seconds=8
allow_offline_fallback=true
fail_closed_on_error=false
```

### Customizable Disconnect / Kick Messages

By default, `use_server_kick_messages=true` ensures server-side `kick_message_*` templates override any Panel/Plugin JSON `message`. Set `use_server_kick_messages=false` to prefer the Panel/Plugin JSON `message` when present (falling back to the templates below if missing, blank, or `"Disconnected"`).

Supported placeholders:

| Placeholder | Description |
| :--- | :--- |
| `{code}` | Machine error code (e.g. `missing_ticket_timeout`, `ticket_replayed`, `launcher_outdated`) |
| `{username}` | Player's claimed Minecraft username |
| `{instance}` | Configured server `instance` slug |
| `{min_version}` | Configured `min_launcher_version` (defaults to `latest` when unset) |

Available keys in `centralcorp-auth-guard.properties` (and JSON config):

| Property Key | Mapped Error Codes | Default Message |
| :--- | :--- | :--- |
| `use_server_kick_messages` | — | `true` |
| `kick_message_missing` | `missing_ticket`, `missing`, `missing_channel`, `no_ticket` | `Please launch the game using the official CentralCorp Launcher. [{code}]` |
| `kick_message_timeout` | `missing_ticket_timeout`, `auth_timeout`, `*timeout*` | `No authentication response from client mod in time. Install CentralCorp Auth-Guard and keep the launcher running. [{code}]` |
| `kick_message_invalid` | `invalid_proof`, `invalid_signature`, `malformed_ticket`, `malformed_packet`, `missing_challenge_state`, `unknown_key`, `instance_mismatch`, `username_mismatch`, `uuid_mismatch`, `ip_mismatch`, fallback | `Authentication failed ({code}). Please restart via the official CentralCorp Launcher.` |
| `kick_message_expired` | `ticket_expired`, `*expired*` | `Your authentication ticket has expired ({code}). Please keep the launcher open or restart the game.` |
| `kick_message_replayed` | `ticket_replayed`, `*replay*` | `Your authentication ticket was already used ({code}). Keep the launcher open or restart the game to reconnect.` |
| `kick_message_outdated` | `launcher_outdated`, `outdated_launcher`, `*outdated*` | `Your CentralCorp Launcher is outdated ({code}). Please update to version {min_version} or newer.` |
| `kick_message_manifest` | `invalid_build_manifest`, `invalid_build_hash`, `*manifest*`, `*build_hash*` | `Unofficial or modified launcher detected ({code}). Please download the official build.` |
| `kick_message_panel_unreachable` | `panel_unreachable`, `*unreachable*` | `Authentication service temporarily unreachable ({code}). Please try again in a moment.` |
| `kick_message_username_reserved` | `username_reserved_microsoft`, `*username_reserved*`, `*reserved_microsoft*` | `This username belongs to an official Microsoft account ({code}). Please sign in with Microsoft or choose another username.` |
| `kick_message_banned` | `account_banned`, `banned`, `ban` | `Your account is banned from this server ({code}).` |
| `kick_message_maintenance` | `maintenance`, `*maintenance*` | `This server is currently under maintenance ({code}).` |
| `kick_message_not_whitelisted` | `not_whitelisted`, `*whitelist*` | `Your account is not whitelisted on this server ({code}).` |

## Building & Testing

```bash
# Default build: core + tests + common-adapter + Velocity, Paper, and BungeeCord plugins
gradle build

# Individual standalone mod adapters (run inside the adapter directory)
cd adapters/fabric-1.21.1 && gradle build
cd adapters/fabric-1.20.1 && gradle build
cd adapters/neoforge-1.21.1 && gradle build
cd adapters/forge-1.20.1 && gradle build
cd adapters/forge-1.16.5 && gradle build
cd adapters/legacy-1.12.2 && gradle build
cd adapters/legacy-1.7.10 && gradle build
```

## License

Licensed under the [PolyForm Noncommercial License 1.0.0](LICENSE).
Copyright CentralCorp (https://github.com/CentralCorp).
