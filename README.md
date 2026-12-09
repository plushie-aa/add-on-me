# add on me

Addon manager for **ArcheAge Classic** with private addon servers, auto-updates, per-file sync, and in-client publishing.

## Client (`add-on-me`)

- supports the official ArcheAge Classic catalog (with bundled emblem)
- supports private `addon-server` repositories (with optional custom server icons)
- dedicated **Dashboard** view for installed addons across all sources
- validates addons with `full_moon` lua parser
- feature parity with AAC addon manager (mostly)
- optional per-file sync
- client and addon autoupdates
- addon publishing & moderator review queue via Discord linking
- built-in theme presets, full custom palette + HSV color wheel, and shareable theme codes

> **Windows SmartScreen:** prebuilt `.exe` downloads are unsigned. click **More info -> Run anyway**.

### Build & run

Requires Rust 1.91+. requires `fontconfig-dev` and `cmake` on Linux.

always run the gui in `--release` or else you will have terrible performance.

```sh
cargo run --release -p add-on-me                 # -- --tray (minimized) or -- --preview (clean isolated sandbox)
cargo build --release -p add-on-me               
cargo build --release --bin add-on-me --target x86_64-pc-windows-gnu # windows
```

### Configuration

- auto-detects addon folder
- settings stored in `~/.config/add-on-me/settings.kdl` or `%APPDATA%\add-on-me\settings.kdl`. override with `ADD_ON_ME_SETTINGS`. add `trusted-certificate "/path/to/ca.pem"` for a private CA.
- `add-on-me.kdl` beside the binary or set `ADD_ON_ME_BUNDLED_CONFIG` to pre-configure servers (`source "Name" url="https://..." key="ed25519:..."`) or first-run accent
- defaults to Slint's OpenGL renderer (falling back to CPU automatically if unavailable); switch to CPU software rendering under **Settings -> Advanced**, or override with `SLINT_BACKEND`.

---

## Server (`addon-server`)

Serves `<id>.zip` addons, synced files, signed client updates, and optional in-client publishing over HTTPS.

```sh
# production (HTTPS required)
addon-server --dir addons --bind 0.0.0.0:3443 --tls-cert cert.pem --tls-key key.pem

# or configure via addon-server.kdl beside the binary (see addon-server.example.kdl)
addon-server --config /etc/addon-server/addon-server.kdl

# local dev (HTTP)
cargo run -p addon-server -- --dir example-addons --dev-http

# docker compose + caddy (automatic HTTPS)
ADDON_DOMAIN=addons.example.com docker compose up -d --build
```

Precedence for server settings: CLI flags > environment variables (`ADDON_SERVER_*`, `DISCORD_*`, `PUBLISH_*`, `*_FILE` secret files) > `addon-server.kdl` (auto-loaded next to the binary unless `--no-config` is passed) > defaults. Control log verbosity with `RUST_LOG` (default: `addon_server=info,warn`).

### Folder layout & `<id>.kdl`

```text
addons/
├── publisher.pub          # Ed25519 public key
├── icon.png               # optional server emblem (`icon.{png,webp,jpg,jpeg}` or `--icon` / `ADDON_SERVER_ICON`)
├── my-addon.zip           # single top-level folder with valid main.lua
├── my-addon.kdl           # metadata, role gating, sync rules
├── my-addon.sig           # written by `addon-server sign`
├── my-addon.png           # optional icon (or `<id>/icon.{png,jpg,webp}`)
└── my-addon/              # synced files & optional README.md
```

`<id>.kdl` supports `id`, `name`, `alias`, `version`, `release` (required for signing), `description`, `long-description`, `release-notes`, `path`, `tags`, `author`, `repo`, `branch`, `icon`, `dependencies`, `keywords`, `warning`, `library`, `kofi`, `data-key`, `min-data-release`, `require-auth`, `require-roles`, and `sync { file "path" [to="dest"] [live=#true] }`.

### Packing & signing

Ensure you keep `publisher.key` offline unless online publishing is enabled!

```sh
addon-server keygen --out ~/publisher.key
export ADDON_SIGNING_KEY=~/publisher.key
addon-server pack ./MyAddon --dir addons --bump
addon-server sign --bump --dir addons
addon-server verify --dir addons
```

For frequently changing non-code `live=#true` files, delegate a separate key:

```sh
addon-server keygen --out ~/data.key
addon-server sign-data --key ~/data.key --dir addons
addon-server sign --bump --key ~/publisher.key --dir addons   # pins data.pub
addon-server watch-data --key ~/data.key --dir addons --interval 5
```

### Discord auth & in-client publishing

1. Create a Discord app with redirect `https://<host>/api/auth/discord/callback` and a zero-permission Bot in your guild.
2. Set `DISCORD_GUILD_ID`, `ADDON_PUBLIC_URL`, `DISCORD_CLIENT_ID`, `DISCORD_CLIENT_SECRET`, `DISCORD_BOT_TOKEN`, and `AUTH_SESSION_SECRET` (32+ bytes; `*_FILE` supported). Optional: `DISCORD_REQUIRED_ROLES`, `ADDON_REQUIRE_AUTH=true`, `ADDON_AUTH_CLIENT_UPDATES=true`.
3. To enable per-server publishing & review queue, also pass `--publish-key <signing.key>` (or `ADDON_PUBLISH_SIGNING_KEY`) and `--publish-reviewer-role <role-id>` (or `PUBLISH_REVIEWER_ROLES`). Optional: `--publish-data-key`, `--publish-allowed-role`, `--publish-review-updates`, `--publish-dir`, `--publish-webhook-url` (`PUBLISH_WEBHOOK_URL` / `PUBLISH_WEBHOOK_URL_FILE` for Discord moderator alerts).

### Client self-updates

put binaries + `release.kdl` in `addons/client/`, then run:

```sh
addon-server sign --client --dedicated-key --bump --expires-in-days 90 --key ~/client.key --dir addons
```

for GitHub Releases self-updates, store the private key in secret `CLIENT_SIGNING_KEY`, set variable `ADDON_MANAGER_UPDATE_KEYS`, and push an annotated tag (`git tag -a v0.x.y -m "..."`).

### API routes

- core: `GET /healthz`, `GET /metrics`, `GET /api/icon`, `GET /api/addons`, `GET /api/addons/{id}`, `/download`, `/icon`, `/files/{path}`
- keys & client updates: `GET /api/publisher-key`, `/api/data-key`, `/api/client/publisher-key`, `/api/client/release`, `/api/client/download/{target}`
- auth: `GET /api/auth/info`, `POST /api/auth/discord/start`, `GET /api/auth/discord/callback`, `POST /api/auth/discord/poll`
- publishing: `GET /api/publish/status`, `POST /api/publish/key/{challenge,register}`, `POST /api/publish/submit`, `POST /api/publish/collaborators/{request,remove}`, `POST /api/publish/review/{submission,collaborator}`, `GET /api/publish/review/submission/{id}/{files,download}`, `GET /api/publish/addon/{id}/history`, `POST /api/publish/addon/{rollback,transfer,unpublish,policy}`, `POST /api/publish/sync/{upsert,remove}`

## Development

```sh
cargo test --workspace
# optional faster local dev builds on nightly (rust-lld + Cranelift for workspace crates):
cargo +nightly check --config .cargo/config.fast.toml --workspace
```

`.cargo/config.toml` enforces a 7-day dependency cooldown. Override for urgent security fixes:

```sh
CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE=allow cargo update -p <crate> --precise <version>
```

## License

[MIT](LICENSE)
