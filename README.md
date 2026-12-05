# add on me

Addon manager for **ArcheAge Classic** with support for private addon repositories, auto updating, and per-file syncing.

## Client (`add-on-me`)

### Features
- supports everything in the official ArcheAge Classic addon catalog
- install addons from `addon-server` sources with optional toggleable per-file sync
- start at login (`--tray`) support
- validates zip layout and full Lua 5.1 / LuaJIT grammar across all `.lua` files in an addon (via `full_moon`), surfaces non-blocking static warnings (missing `OnLoad`, broken local `require`, disallowed sandbox calls)
- preserves `.data/` across updates
- supports cryptographically signed (Ed25519 + SHA-256) self-updates from either an `addon-server` or **GitHub Releases**

> **Windows SmartScreen:** Prebuilt Windows `.exe` downloads from GitHub Releases are currently **unsigned**, so Windows Defender SmartScreen may display *"Windows protected your PC"* on first launch. Click **More info → Run anyway** to run it, or build from source below. In-app self-updates are still verified against the app's baked-in Ed25519 signing key and SHA-256 checksum before replacing the executable.

### Run & build

Requires Rust 1.91+. fontconfig-dev and cmake are required on linux.

#### Running
```sh
cargo run --release -p add-on-me
cargo run --release -p add-on-me -- --tray # start minimized to tray
```

always run any GUI portions in release mode or else your performance will be miserable

#### Compiling
```sh
cargo build --release -p add-on-me
```

compile for Windows from Linux/WSL:

```sh
cargo build --release --bin add-on-me --target x86_64-pc-windows-gnu
```

### Configuration

- auto-detects addon folder. (`AAClassic\Addon` on Windows, Steam Proton compatdata on Linux, fallback `~/addons`). Override in **Settings -> Installing**
- settings at `~/.config/add-on-me/settings.kdl` or `%APPDATA%\add-on-me\settings.kdl` on Windows. override path with `ADD_ON_ME_SETTINGS`.
  - `trusted-certificate "/path/to/ca.pem"` here to trust a private CA for self-hosted HTTPS servers.
- optional bundled `add-on-me.kdl` next to the binary (override with `ADD_ON_ME_BUNDLED_CONFIG`) to pre-install signed `https://` servers (with pinned `key="ed25519:..."`) or first-run UI defaults:
  ```kdl
  source "Guild Addons" url="https://addons.myguild.example" key="ed25519:..."
  // include-classic-catalog #false
  // appearance accent="#ff7eb6"
  ```
  prompts for explicit confirmation before applying (and remembers the reviewed file's SHA-256). `http://`, `kind="classic"`, `self-update`, `trusted-certificate`, `development`, and install-dir overrides are rejected in bundled configs—to ship a default self-updating binary, bake `ADDON_MANAGER_UPDATE_URL`, `ADDON_MANAGER_UPDATE_KEY`, and `ADDON_MANAGER_RELEASE` at build time.
- defaults to Slint's low-memory CPU renderer; toggle OpenGL under **Settings -> Advanced** for hardware rendering (or override with `SLINT_BACKEND`).
- enable *Allow plain http:// sources* / *Allow unsigned addons* under **Settings -> Advanced -> Development** when testing locally.

---

## Server (`addon-server`)

Serves `<id>.zip` addons, synced files, and signed client self-updates over HTTPS.

### Run

```sh
# Production (HTTPS required)
addon-server --dir addons --bind 0.0.0.0:3443 --tls-cert cert.pem --tls-key key.pem

# Local development (plain HTTP, using the bundled examples)
cargo run -p addon-server -- --dir example-addons --dev-http
```

### Run with Docker Compose (recommended)

[docker-compose.yml](docker-compose.yml) runs `addon-server` inside a minimal distroless non-root container (read-only rootfs, `./addons:/addons:ro`, all capabilities dropped) behind Caddy for automatic Let's Encrypt HTTPS:

```sh
ADDON_DOMAIN=addons.example.com docker compose up -d --build
```

Updating or signing addons in `./addons` takes effect immediately with no container restart. See comments in [docker-compose.yml](docker-compose.yml) for running with direct TLS certs instead of Caddy.

### Folder layout & `<id>.kdl`

```text
addons/
├── publisher.pub            # written by `addon-server sign`
├── hello-world.zip          # single top-level folder containing a valid main.lua
├── hello-world.kdl          # optional metadata & sync config
├── hello-world.sig          # written by `addon-server sign`
├── hello-world.png          # optional drop-in icon (or `<id>/icon.{png,jpg,webp}`; auto-extracted by `pack`)
└── hello-world/             # source directory for synced files (and optional README.md)
    └── HelloWorld/motd.txt
```

Example `<id>.kdl` (every field is optional; `release` is required for signing):

```kdl
id "hello-world"
name "Hello World"
alias "HW"
version "1.0.0"
release 1
description "Short summary."
long-description "Longer Markdown text."
path "HelloWorld"
tags "example" "chat"

// Optional AAC-compatible metadata
author "DevName"
repo "owner/HelloWorld"
branch "main"
icon "https://example.org/icon.png"
dependencies "CoreLib"
keywords "greeting" "chat"
warning "Needs CoreLib 2+"
library #false
kofi "devname"

// Optional Discord role gating (when Discord auth is enabled on the server)
// require-auth #true
// require-roles "111111111111111111" "222222222222222222"

// Files kept in sync from <id>/ into the user's addon folder (must live under `path`)
sync {
    file "HelloWorld/motd.txt"
    // live=#true files are signed separately by data.key (non-code data only)
    file "prices.json" to="HelloWorld/data/prices.json" live=#true
}
```

### Packing, signing & verifying

Keep the main publisher private key off the server:

```sh
addon-server keygen --out ~/publisher.key                  # once; creates publisher.key + .pub
export ADDON_SIGNING_KEY=~/publisher.key                   # lets you omit --key
addon-server pack ./MyAddon --dir addons --bump            # validate main.lua, zip, update .kdl, & sign
addon-server sign --bump --dir addons                      # bump & sign changed/new addons
addon-server sign --bump --version 1.2.0 --dir addons id   # update version, bump release, sign one
addon-server verify --dir addons                           # check all .sig & .data.sig files
```

### Live data auto-signing (`live=#true`)

For frequently changing non-code data files (e.g., prices, boss timers, MOTD), mark the sync entry `live=#true` in `<id>.kdl` and use a **separate** data-signing key so your main offline `publisher.key` never needs to touch the server (and `.lua`/executable extensions are forbidden on `live=#true` files):

```sh
# 1. Create a dedicated data-signing key once
addon-server keygen --out ~/data.key

# 2. Sign live data once (writes addons/data.pub + addons/<id>.data.sig)
addon-server sign-data --key ~/data.key --dir addons

# 3. Sign the addon with your offline publisher.key (cryptographically pins data.pub + allowed live targets)
addon-server sign --bump --key ~/publisher.key --dir addons

# 4. From then on, whenever live data files change, re-sign automatically without touching publisher.key:
addon-server sign-data --key ~/data.key --dir addons           # one-shot (for cron / bots)
addon-server watch-data --key ~/data.key --dir addons --interval 5  # continuous watcher (or Docker `--profile data-signer`)
```

When only `live=#true` files update, clients verify the `data.key` signature + `data-release` anti-rollback counter and download **only the changed data files** without re-downloading the `.zip`.

### Discord Bot-synced authentication & role gating

`addon-server` supports optional Discord authentication with granular per-addon roles (e.g., public, member-only, and officer-only addons on the same server):

1. Create a Discord Application with an OAuth2 redirect URL of `https://addons.example.com/api/auth/discord/callback` and invite its Bot to your Discord server with **zero permissions** (it only reads guild member roles via the Discord API).
2. Configure `addon-server` via environment variables (or `*_FILE` Docker secrets):
   - `DISCORD_GUILD_ID`, `ADDON_PUBLIC_URL`
   - `DISCORD_CLIENT_ID`, `DISCORD_CLIENT_SECRET`, `DISCORD_BOT_TOKEN`
   - `AUTH_SESSION_SECRET` (at least 32 random characters)
   - Optional: `DISCORD_REQUIRED_ROLES` (comma-separated server-wide role IDs), `ADDON_REQUIRE_AUTH=true` (gate all addons), `ADDON_AUTH_CLIENT_UPDATES=true` (also gate `/api/client/*`; public by default).
3. Gate individual addons in `<id>.kdl` with `require-auth #true` or `require-roles "<role-id>" ...`.
4. In `add-on-me`, click **Sign in with Discord** on the server card—login uses PKCE in your system browser and stores the server-scoped bearer token in Windows Credential Manager (or a `0600` credentials file on Linux), never in `settings.kdl`. Roles re-sync every 5 minutes (with a 1-hour grace window if Discord's API is briefly unreachable).

### Client self-updates

Place signed client binaries under `addons/client/` with `addons/client/release.kdl`:

```kdl
version "0.2.0"
release 2
expires-at "2027-01-01T00:00:00Z" // optional anti-freeze expiry (UTC)
notes "What changed."
target "linux-x86_64" "add-on-me-linux-x86_64"
target "windows-x86_64" "add-on-me-windows-x86_64.exe"
```

Sign with `addon-server sign --client --dedicated-key --bump --expires-in-days 90 --key ~/client.key --dir addons` (writes `client/client.pub` separately from `publisher.pub`) and point the client at the server under **Settings -> Installing -> App updates** (or bake `ADDON_MANAGER_UPDATE_URL`, `ADDON_MANAGER_UPDATE_KEY` / `ADDON_MANAGER_UPDATE_KEYS`, and `ADDON_MANAGER_RELEASE` at build time—baked keys are locked against `settings.kdl` overrides).

#### GitHub Releases self-updates
You can also self-update directly from **GitHub Releases** without hosting an `addon-server`:
1. Generate a dedicated client signing key (`addon-server keygen --out client-update.key`), store the private key in GitHub Actions secret `CLIENT_SIGNING_KEY`, and set repository variable `ADDON_MANAGER_UPDATE_KEYS` to the `ed25519:...` public key (comma-separated for key rotation).
2. Tag an annotated release (`git tag -a v0.2.0 -m "..." && git push origin v0.2.0`)—`.github/workflows/release.yml` bakes `ADDON_MANAGER_UPDATE_URL=<owner>/<repo>` and `ADDON_MANAGER_UPDATE_KEYS` into the binaries, turns the tag annotation into in-app release notes, runs `addon-server sign --client --dedicated-key --json-out`, and attaches `client-release.json` + `client.pub` to the GitHub Release.

### API routes

| Route | Returns |
|---|---|
| `GET /healthz` | `200 OK` (`ok`) health check |
| `GET /api/addons` | JSON list of addons (metadata, hashes, sync list, signatures; supports `ETag` / `304`) |
| `GET /api/addons/{id}` | Single addon JSON |
| `GET /api/addons/{id}/icon` | Optional server-hosted addon icon (`<id>.{png,jpg,webp}` or `<id>/icon.*`) |
| `GET /api/addons/{id}/download` | Addon `.zip` |
| `GET /api/addons/{id}/files/{path}` | Synced file listed in `<id>.kdl` |
| `GET /api/publisher-key` | Contents of `publisher.pub` |
| `GET /api/data-key` | Contents of `data.pub` (live-data signing public key) |
| `GET /api/client/publisher-key` | Contents of `client/client.pub` (falls back to `publisher.pub`) |
| `GET /api/client/release` | Signed client release metadata |
| `GET /api/client/download/{target}` | Client binary for `target` |
| `GET /api/auth/info` | Discord auth discovery & current signed-in user |
| `POST /api/auth/discord/start` | Start PKCE Discord OAuth2 sign-in |
| `GET /api/auth/discord/callback` | Discord OAuth2 redirect callback |
| `POST /api/auth/discord/poll` | Claim signed bearer token using PKCE verifier |

---

## Development

```sh
cargo test --workspace
```

Dependency resolution uses a 7-day cooldown in [`.cargo/config.toml`](.cargo/config.toml). To pull an urgent security patch immediately:

```sh
CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE=allow cargo update -p <crate> --precise <version>
```

## License

Licensed under the [MIT License](LICENSE).
