# CentralCorp Auth-Guard (`cc-ag-v1`)

**CentralCorp Auth-Guard** protects your Minecraft servers by ensuring every joining player launched the game from your **official [CentralCorp Launcher](https://github.com/CentralCorp/CentralCorp-Launcher)** and owns their claimed username — preventing impersonation even on offline-mode or Hybrid (Azuriom + Microsoft) servers.

<p>
  <a href="https://github.com/CentralCorp/centralcorp-auth-guard/releases"><img src="https://img.shields.io/github/v/release/CentralCorp/centralcorp-auth-guard?include_prereleases&label=release" alt="Latest release"></a>
  <a href="https://github.com/CentralCorp/centralcorp-auth-guard/actions"><img src="https://img.shields.io/github/actions/workflow/status/CentralCorp/centralcorp-auth-guard/build.yml?branch=main&label=build" alt="Build status"></a>
  <a href="https://centralcorp.github.io/en/features/auth-guard"><img src="https://img.shields.io/badge/docs-Auth--Guard%20Guide-0ea5e9.svg" alt="Documentation"></a>
  <a href="https://discord.gg/VCmNXHvf77"><img src="https://img.shields.io/badge/Discord-Join%20Server-5865F2.svg?logo=discord&logoColor=white" alt="Discord"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-PolyForm%20Noncommercial%201.0.0-3451b2.svg" alt="License"></a>
</p>

**[Step-by-Step Setup Guide](https://centralcorp.github.io/en/features/auth-guard)** · **[Download Ready-to-Use JARs](https://github.com/CentralCorp/centralcorp-auth-guard/releases)** · **[Documentation](https://centralcorp.github.io/en/)** · **[Discord Support](https://discord.gg/VCmNXHvf77)**

---

## Features

- **Single-Use Ed25519 Signed Tickets (`ccag1`)** — Issued by **CentralCorp Panel v2** (token prefix `cc_ag_...`) or the **Azuriom Panel Plugin** (token prefix `ccag_srv_...`), verified asynchronously off the main thread.
- **Anti-Spoof & Hybrid Collision Protection** — Blocks Azuriom accounts from claiming official Microsoft/Mojang usernames in Hybrid mode.
- **Seamless Reconnects** — Loopback IPC handoff lets players disconnect and rejoin without restarting Minecraft while the launcher stays open.
- **Offline Signature Fallback** — Optional local verification via cached JWKS (`If-None-Match` ETag + optional pinned keys) if your web panel is temporarily unreachable.
- **Customizable Kick Messages** — Replace generic `"Disconnected"` messages with localized templates supporting `{code}`, `{username}`, `{instance}`, and `{min_version}`.
- **Only End-User JARs Released** — Each GitHub release ships clean ready-to-drop JARs + `SHA256SUMS.txt` (no `-dev`, thin, or library JAR clutter).

## Supported Platforms & Versions

| Loader / Platform | Supported Versions | Where to Install |
| --- | --- | --- |
| **Fabric** (14) | `1.16.5`, `1.18.2`, `1.19.2`, `1.19.4`, `1.20.1`, `1.20.4`, `1.20.6`, `1.21.1`, `1.21.4`, `1.21.8`, `1.21.11`, `26.1.2`, `26.2`, `26.3` | Server `mods/` **and** Launcher `mods/` |
| **NeoForge** (10) | `1.20.4`, `1.20.6`, `1.21.1`, `1.21.4`, `1.21.5`, `1.21.8`, `1.21.11`, `26.1.2`, `26.2`, `26.3` | Server `mods/` **and** Launcher `mods/` |
| **Forge** (11) | `1.7.10`, `1.12.2`, `1.16.5`, `1.18.2`, `1.19.2`, `1.19.4`, `1.20.1`, `1.20.4`, `1.21.1`, `1.21.4`, `1.21.8` | Server `mods/` **and** Launcher `mods/` |
| **Velocity** *(recommended for Paper)* | `3.3+ / 3.4` | Velocity `plugins/` |
| **Paper / Spigot** | Universal (`1.7.10` – `26.x`) | Server `plugins/` |
| **BungeeCord** | Universal (`1.7.10` – `26.x`) | Proxy `plugins/` |

> **Tip for Paper/Spigot networks:** For true pre-world login gating (blocking unauthenticated players before any world packet is sent), run the **Velocity plugin** in front of Paper with Velocity modern forwarding enabled.

## Quick Setup (`centralcorp-auth-guard.properties`)

1. Enable **Auth-Guard** in your Panel or Azuriom Plugin (default mode: **`strict`**) and create a **Server Token**.
2. Drop the matching `.jar` from **[Releases](https://github.com/CentralCorp/centralcorp-auth-guard/releases)** into your server (`mods/` or `plugins/`) — and for modded servers, also into the launcher instance's `mods/` folder.
3. Configure `config/centralcorp-auth-guard.properties` (mods) or `plugins/CentralCorpAuthGuard/centralcorp-auth-guard.properties` (plugins):

```properties
mode=STRICT
instance=survival
verify_url=https://panel.example.com/utils/auth-guard/verify
jwks_url=https://panel.example.com/utils/auth-guard/jwks
server_token=REPLACE_WITH_YOUR_SERVER_TOKEN
min_launcher_version=5.0.0
allow_offline_fallback=true
auth_timeout_seconds=8
fail_closed_on_error=true
use_server_kick_messages=true
```

For full beginner-friendly installation instructions, custom kick message templates, and troubleshooting, see the **[Auth-Guard Documentation](https://centralcorp.github.io/en/features/auth-guard)**.

## Building from Source

```bash
# Core + tests + Velocity, Paper, and BungeeCord plugins
gradle build

# Individual mod adapter example
cd adapters/fabric-1.21.1 && gradle build
```

## License

Licensed under the **[PolyForm Noncommercial License 1.0.0](LICENSE)** with a separate **[Game Server Additional Permission](ADDITIONAL-PERMISSIONS.md)** granted by CentralCorp:

- ✅ Allowed: operating a free-to-access Minecraft / game server, even with a store, paid ranks, cosmetics, or donations.
- ✅ Allowed: distributing the compiled launcher free of charge to players of that server.
- ❌ Forbidden: selling, reselling, renting, directly monetizing, or offering as a paid SaaS the software or any fork/derivative version.
