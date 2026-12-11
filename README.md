# rust-wa-bot

A pure-Rust WhatsApp bot built on [`whatsapp-rust`](https://crates.io/crates/whatsapp-rust) 0.8,
inspired by the neonize/`neon_bot` setup in `~/work/neon_bot` (same command names and
owner/sudo/ban semantics where ported), plus a Rust HTTP backend that serves
time-limited download links for replied media and a web panel to manage them.

Single binary: WhatsApp client + axum file server/panel + rusqlite (media links) and MongoDB (bans, sudoers) when `DATABASE_URL` is set.

## The download-link flow

1. Someone replies to a **non-view-once** photo/video/document/audio/sticker with
   `.link` (aliases: `.dl`, `.getlink`, `.file`, `.media`). View-once media is refused.
2. The bot downloads the media from WhatsApp's CDN, stores it under `MEDIA_DIR`,
   and registers a random 48-hex-char token in the DB.
3. It replies with `${BASE_URL}/d/<token>`: `BASE_URL` comes from the environment
   (e.g. `https://files.example.com`), so put your real public URL/reverse proxy origin there.
4. The link lives for `LINK_TTL_HOURS` (default **5**; `0` = never expires), or
   `LINK_TTL` as a duration string (`30m`, `1h30m`, `2d`). Per-message override:
   `.link 30m`, `.link 0`, …
5. Expired links are deleted (file + row) by a 60s sweeper; revoked links return `410 Gone`.
   `/d/<token>` supports HTTP Range (video seeking) and `?inline=1`.

## Web panel: `/panel`

Enabled when `PANEL_PASSWORD` is set (otherwise `/panel`'s API returns 503 and only
links work). Log in with the password (session cookie, 7 days), or call the API with
`Authorization: Bearer <PANEL_PASSWORD>`. **Sudoers** can instead log in with a
one-time code from the login page itself: enter their number/LID, tap
"Send code", and a 6-digit code (10-minute validity) arrives in their WhatsApp PMs. Sudo OTP
sessions can view/extend/revoke/delete media and manage bans, but **not** owners'
media or accounts (owner bans only liftable by the owner, no banning owners/sudoers):

| Route | What |
| --- | --- |
| `GET /api/stats` | counts, stored bytes, `BASE_URL`, connection state |
| `GET /api/media?limit&offset&q` | list media/links (searchable) |
| `DELETE /api/media/{id}` | delete media file **and** its link |
| `POST /api/media/{id}/revoke` / `unrevoke` | kill/restore the link, keep the file |
| `POST /api/media/{id}/extend` `{"duration":"2d"}` (`0` = never) | extend a link |
| `GET /api/bans`, `POST /api/bans {user,reason}`, `DELETE /api/bans/{user}` | ban list management |
| `GET /api/sudo` | sudoers (read-only here; manage via `.sudo`) |
| `POST /api/otp/request` `{user}` / `POST /api/otp/login` `{user, code}` | sudo OTP: request a code to the sudoer's PMs (panel only, no WhatsApp command), then log in with it |
| `GET /api/profile` | public: bot pushname + picture URL, server-cached (`PROFILE_CACHE_TTL`, default 5m) for the login page/avatar |
| `GET /healthz` | liveness without auth |

## WhatsApp commands

Prefix from `CMD_PREFIX` (default `.`), mirroring neon_bot:

- General: `.start`, `.ping`, `.cmds`/`.help`, `.id`
- Media links: `.link [ttl] [name] [-f]`, `.links`, `.dellink <token|#id|name>`. Named links
  (sudo/owners only) live at `/n/<name>`; if a name is taken only an owner may overwrite
  it, with `-f`/`--force`: public (non-sudo/owner)
  links are capped at `LINK_TTL_MAX_PUBLIC_HOURS` (default 24h); links with TTL ≤
  `LINK_DEFER_BELOW` (default `1h`) are deferred (fetched from WhatsApp on first download)
- Every command also answers `-h`/`--help` with its own help text
- Owner/sudo: `.ban`, `.unban`, `.bans` (owner-bans only liftable by owner, sudoers
  can't be banned), `.sudo [-a/-rm/-c]` (owner), `.pause [on/off]` (owner),
  `.enable`/`.disable` (group), `.del`, `.kick`, `.gc_info` (group: privileged or group admin),
  `.restart`
- Owner/dev: `.bash <cmd>` (long output sent as a document, like neon_bot),
  `.logs [-t N]`. `.eval` exists only as a stub explaining Rust has no Python eval -
  use `.bash`.

Banned users are ignored; `IGNORE_PM`, `ALLOWED_CHATS`, `BANNED_USERS` and `DEV`
behave as in neon_bot (see `.env.sample`).

## Configuration

Copy `.env.sample` to `.env` (no quotes around values). Key vars:

| Variable | Default | Meaning |
| --- | --- | --- |
| `OWNER` |: | owner numbers (space separated, no `+`) |
| `PH_NUMBER` |: | bot number; enables **pair-code** pairing (below) |
| `BASE_URL` | `http://127.0.0.1:8080` + warning | public origin used in every download link |
| `LINK_TTL_HOURS` | `5` | link lifetime in hours; `0` = infinity |
| `LINK_TTL` |: | duration string override (`30m`, `2d`, `0`) |
| `LINK_TTL_MAX_PUBLIC_HOURS` | `24` | max link TTL for non-privileged users (`0` = no cap) |
| `LINK_DEFER_BELOW` | `1h` | TTL threshold for deferred saving (`0` disables) |
| `CMD_PREFIX` | `.` | command prefix |
| `PANEL_PASSWORD` |: | enables the web panel when set |
| `HTTP_HOST`/`HTTP_PORT` | `0.0.0.0`/`8080` | backend bind |
| `MEDIA_DIR` | `./media` | stored media |
| `WA_DB_PATH` / `APP_DB_PATH` | `./whatsapp.db` / `./bot.db` | WA session / bot data |

## Pairing (pair code + QR)

Set `PH_NUMBER` (bot account number, country code, no `+`) and on first run the bot
requests an 8-character **pairing code**: watch the log for
`Enter this pairing code on your phone: XXXX-XXXX` (WhatsApp → Linked devices → Link
with phone number). A QR code is printed to the log too; whichever completes first
wins, and the session persists in `WA_DB_PATH`. With `PH_NUMBER` unset it's QR-only.

## Run / test on the VPS (recommended: this is heavy to compile on a phone)

```bash
cp .env.sample .env   # fill OWNER, PH_NUMBER, BASE_URL=https://your-public-host, PANEL_PASSWORD, LINK_TTL_HOURS=5
docker compose up -d --build
docker compose logs -f   # grab the pairing code / QR, and "HTTP backend listening on ..."
curl http://127.0.0.1:8080/healthz
# panel: https://your-public-host/panel   (put BASE_URL / reverse proxy in front of :8080)
```

Without Docker: `cargo build --release`, run `./target/release/rust-wa-bot` with the
env set. State (`whatsapp.db`, `bot.db`, `media/`) must persist across restarts -
the compose file mounts a `wa-data` volume for exactly that.

Quick manual test once paired: reply to any photo with `.link`, open the returned
`BASE_URL/d/...` URL, check `/panel` lists it, revoke it there, confirm the URL 410s.

## Layout

- `src/main.rs`: entry: tracing (stdout + ring buffer for `.logs`), HTTP backend, WA bot, expiry sweeper
- `src/wa.rs`: whatsapp-rust `Bot` wiring + command handlers
- `src/web.rs` / `src/panel.html`: axum backend (`/d/<token>`, `/api/*`) and the panel UI
- `src/mongo.rs`: MongoDB users store (bans + sudoers) when `DATABASE_URL` is set, SQLite fallback otherwise
- `src/db.rs`: rusqlite: media links, bans, sudoers, disabled chats
- `src/config.rs`, `src/util.rs`, `src/state.rs`

## Notes / limits

- Unofficial WhatsApp client; using it may violate WhatsApp's ToS.
- View-once media is refused by design (also, WhatsApp strips media fields from
  quoted view-once messages, so there is nothing to download).
- `.eval` is a stub (see commands); most other neon_bot game/lookup/fun commands
  were not ported: this build focuses on media links + moderation/dev commands.
