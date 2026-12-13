use crate::config::parse_duration;
use crate::state::AppState;
use crate::util::{expiry_line, ext_for_mime, human_duration, human_size, now_ts, random_token, sanitize_filename, split_text};
use anyhow::Context as _;
use std::str::FromStr;
use std::sync::Arc;
use whatsapp_rust::download::DownloadLimits;
use whatsapp_rust::prelude::*;
use whatsapp_rust::wacore::download::MediaType;
use whatsapp_rust::waproto::whatsapp as wa;
use whatsapp_rust::{protobuf::MessageField, UploadOptions};

fn qr_ascii(code: &str) -> String {
    match qrcode::QrCode::new(code.as_bytes()) {
        Ok(qr) => qr.render::<qrcode::render::unicode::Dense1x2>().dark_color(qrcode::render::unicode::Dense1x2::Light).light_color(qrcode::render::unicode::Dense1x2::Dark).build(),
        Err(_) => code.to_string(),
    }
}

/// Bare numeric user parts identifying the sender: [pn-or-lid of sender, alt].
fn sender_ids(info: &MessageInfo) -> (Vec<String>, String, String) {
    let mut ids = Vec::new();
    let mut pn = String::new();
    let mut lid = String::new();
    let push = |j: &Jid, ids: &mut Vec<String>, pn: &mut String, lid: &mut String| {
        let u = j.user.to_string();
        if u.is_empty() {
            return;
        }
        if j.is_pn() && pn.is_empty() {
            *pn = u.clone();
        }
        if j.is_lid() && lid.is_empty() {
            *lid = u.clone();
        }
        if !ids.contains(&u) {
            ids.push(u);
        }
    };
    push(&info.source.sender, &mut ids, &mut pn, &mut lid);
    if let Some(alt) = &info.source.sender_alt {
        push(alt, &mut ids, &mut pn, &mut lid);
    }
    (ids, pn, lid)
}

async fn reply(ctx: &MessageContext, state: &AppState, text: &str) -> Option<SendResult> {
    // Quoting fails with 400 bad-request from the server in some LID-addressed
    // groups (observed in production). Fall back to a plain reply so the user
    // still sees the answer (e.g. the download link).
    match ctx.reply_quoting(text.to_string()).await {
        Ok(res) => {
            state.remember_sent(&res.message_id.as_str().to_string());
            Some(res)
        }
        Err(e) => {
            tracing::warn!("quoted reply failed ({e:?}); retrying unquoted");
            match ctx.reply(text.to_string()).await {
                Ok(res) => {
                    state.remember_sent(&res.message_id.as_str().to_string());
                    Some(res)
                }
                Err(e2) => {
                    tracing::warn!("reply failed: {e2:?}");
                    if ctx.info.source.is_group {
                        // Warm the group metadata/routing cache, then retry once:
                        // cold-cache group sends can fail on participant discovery.
                        log_group_diag(ctx).await;
                        match ctx.reply(text.to_string()).await {
                            Ok(res) => {
                                state.remember_sent(&res.message_id.as_str().to_string());
                                return Some(res);
                            }
                            Err(e3) => {
                                tracing::warn!("group retry after metadata warm also failed: {e3:?}");
                            }
                        }
                    }
                    None
                }
            }
        }
    }
}

/// After a group send fails, log why WhatsApp likely rejected it: announcement
/// groups only accept admin posts, locked groups likewise. Visible via `.logs`.
async fn log_group_diag(ctx: &MessageContext) {
    let chat = &ctx.info.source.chat;
    match ctx.client.groups().fetch_metadata(chat).await {
        Ok(meta) => {
            let my_ids: Vec<String> = [ctx.client.pn(), ctx.client.lid()]
                .into_iter()
                .flatten()
                .map(|j| j.user.to_string())
                .collect();
            let bot_part = meta.participants.iter().find(|p| {
                let cand = [
                    p.jid.user.to_string(),
                    p.phone_number.as_ref().map(|j| j.user.to_string()).unwrap_or_default(),
                    p.lid.as_ref().map(|j| j.user.to_string()).unwrap_or_default(),
                ];
                cand.iter().any(|u| !u.is_empty() && my_ids.contains(u))
            });
            tracing::warn!(
                "group diag chat={} subject={:?} announcement={} locked={} addressing={:?} bot_in_group={} bot_admin={} participants={}",
                chat,
                meta.subject,
                meta.is_announcement,
                meta.is_locked,
                meta.addressing_mode,
                bot_part.is_some(),
                bot_part.map(|p| p.is_admin()).unwrap_or(false),
                meta.participants.len()
            );
        }
        Err(e) => {
            tracing::warn!("group diag fetch_metadata failed for {chat}: {e:?}");
        }
    }
}

async fn react(ctx: &MessageContext, emoji: &str) {
    let _ = ctx.react(emoji).await;
}

/// (stanza_id, participant_jid_string) of the quoted message, if any.
fn quoted_ref(message: &wa::Message) -> Option<(String, String, wa::Message)> {
    let ci = message.context_info()?;
    let stanza_id = ci.stanza_id.clone()?;
    let participant = ci.participant.clone().unwrap_or_default();
    let quoted = (*ci.quoted_message.as_option()?).clone();
    Some((stanza_id, participant, quoted))
}

fn parse_jid(s: &str) -> Option<Jid> {
    Jid::from_str(s).ok()
}

/// Numeric user part of a jid string ("user@server" -> "user").
fn user_part(jid_str: &str) -> String {
    jid_str.split('@').next().unwrap_or("").split(':').next().unwrap_or("").to_string()
}

/// Resolve a ban/sudo/id target: explicit numeric arg (@/+ ok) wins, else the
/// replied-to author. Returns (ids, rest_of_args).
fn target_ids(message: &wa::Message, args: &str) -> (Vec<String>, String) {
    let trimmed = args.trim();
    let first = trimmed.split_whitespace().next().unwrap_or("");
    let rest = trimmed[first.len()..].trim().to_string();
    let bare = first.trim_start_matches('@');
    let digits = bare.trim_start_matches('+');
    if !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit()) {
        return (vec![digits.to_string()], rest);
    }
    if let Some((_, participant, _)) = quoted_ref(message) {
        let u = user_part(&participant);
        if !u.is_empty() {
            return (vec![u], args.to_string());
        }
    }
    (Vec::new(), args.to_string())
}

async fn caller_is_group_admin(ctx: &MessageContext, ids: &[String]) -> bool {
    let chat = &ctx.info.source.chat;
    match ctx.client.groups().fetch_metadata(chat).await {
        Ok(meta) => meta.participants.iter().any(|p| {
            p.is_admin()
                && [&p.jid.user.to_string(), &p.phone_number.as_ref().map(|j| j.user.to_string()).unwrap_or_default(), &p.lid.as_ref().map(|j| j.user.to_string()).unwrap_or_default()]
                    .iter()
                    .any(|u| !u.is_empty() && ids.contains(u))
        }),
        Err(e) => {
            tracing::debug!("fetch_metadata failed: {e:?}");
            false
        }
    }
}

struct MediaInfo {
    file_name: String,
    mime: String,
    // one of the downloadable proto clones, boxed as an enum to call download
    kind: MediaKind,
}

enum MediaKind {
    Image(wa::message::ImageMessage),
    Video(wa::message::VideoMessage),
    Document(wa::message::DocumentMessage),
    Audio(wa::message::AudioMessage),
    Sticker(wa::message::StickerMessage),
}

/// WhatsApp CDN references for a deferred (fetch-on-first-download) link.
pub struct WaRefs {
    pub kind: &'static str,
    pub direct_path: String,
    pub url: String,
    pub media_key: Vec<u8>,
    pub file_enc_sha256: Vec<u8>,
    pub file_sha256: Vec<u8>,
}

impl MediaKind {
    fn refs(&self) -> WaRefs {
        macro_rules! get {
            ($m:expr) => {
                WaRefs {
                    kind: "",
                    direct_path: $m.direct_path.clone().unwrap_or_default(),
                    url: $m.url.clone().unwrap_or_default(),
                    media_key: $m.media_key.clone().unwrap_or_default(),
                    file_enc_sha256: $m.file_enc_sha256.clone().unwrap_or_default(),
                    file_sha256: $m.file_sha256.clone().unwrap_or_default(),
                }
            };
        }
        match self {
            MediaKind::Image(m) => WaRefs { kind: "image", ..get!(m) },
            MediaKind::Video(m) => WaRefs { kind: "video", ..get!(m) },
            MediaKind::Document(m) => WaRefs { kind: "document", ..get!(m) },
            MediaKind::Audio(m) => WaRefs { kind: "audio", ..get!(m) },
            MediaKind::Sticker(m) => WaRefs { kind: "sticker", ..get!(m) },
        }
    }

    fn file_len(&self) -> u64 {
        match self {
            MediaKind::Image(m) => m.file_length.unwrap_or(0),
            MediaKind::Video(m) => m.file_length.unwrap_or(0),
            MediaKind::Document(m) => m.file_length.unwrap_or(0),
            MediaKind::Audio(m) => m.file_length.unwrap_or(0),
            MediaKind::Sticker(m) => m.file_length.unwrap_or(0),
        }
    }
}

/// Extract downloadable media from a message (unwrapped). Returns None for
/// text/unsupported, and Err=<reason> for view-once (refused by design).
fn extract_media(message: &wa::Message) -> Result<Option<MediaInfo>, String> {
    if message.is_view_once() {
        return Err("view-once media is not supported".into());
    }
    let base = message.get_base_message();
    if let Some(m) = base.image_message.as_option() {
        if m.view_once == Some(true) {
            return Err("view-once media is not supported".into());
        }
        let mime = m.mimetype.clone().unwrap_or_else(|| "image/jpeg".into());
        return Ok(Some(MediaInfo {
            file_name: format!("image.{}", ext_for_mime(&mime)),
            mime,
            kind: MediaKind::Image(m.clone()),
        }));
    }
    if let Some(m) = base.video_message.as_option() {
        if m.view_once == Some(true) {
            return Err("view-once media is not supported".into());
        }
        let mime = m.mimetype.clone().unwrap_or_else(|| "video/mp4".into());
        return Ok(Some(MediaInfo {
            file_name: format!("video.{}", ext_for_mime(&mime)),
            mime,
            kind: MediaKind::Video(m.clone()),
        }));
    }
    if let Some(m) = base.document_message.as_option() {
        let mime = m.mimetype.clone().unwrap_or_else(|| "application/octet-stream".into());
        let name = m.file_name.clone().or_else(|| m.title.clone()).unwrap_or_else(|| format!("document.{}", ext_for_mime(&mime)));
        return Ok(Some(MediaInfo { file_name: name, mime, kind: MediaKind::Document(m.clone()) }));
    }
    if let Some(m) = base.audio_message.as_option() {
        if m.view_once == Some(true) {
            return Err("view-once media is not supported".into());
        }
        let mime = m.mimetype.clone().unwrap_or_else(|| "audio/ogg".into());
        return Ok(Some(MediaInfo {
            file_name: format!("audio.{}", ext_for_mime(&mime)),
            mime,
            kind: MediaKind::Audio(m.clone()),
        }));
    }
    if let Some(m) = base.sticker_message.as_option() {
        let mime = m.mimetype.clone().unwrap_or_else(|| "image/webp".into());
        return Ok(Some(MediaInfo {
            file_name: format!("sticker.{}", ext_for_mime(&mime)),
            mime,
            kind: MediaKind::Sticker(m.clone()),
        }));
    }
    Ok(None)
}

async fn download_kind(client: &Client, kind: &MediaKind) -> anyhow::Result<Vec<u8>> {
    let bytes = match kind {
        MediaKind::Image(m) => client.download(m, DownloadLimits::default()).await,
        MediaKind::Video(m) => client.download(m, DownloadLimits::default()).await,
        MediaKind::Document(m) => client.download(m, DownloadLimits::default()).await,
        MediaKind::Audio(m) => client.download(m, DownloadLimits::default()).await,
        MediaKind::Sticker(m) => client.download(m, DownloadLimits::default()).await,
    }
    .map_err(|e| anyhow::anyhow!("download failed: {e:?}"))?;
    Ok(bytes)
}

async fn send_document(ctx: &MessageContext, state: &AppState, data: Vec<u8>, file_name: &str, caption: &str) -> anyhow::Result<()> {
    let resp = ctx
        .client
        .upload(data, MediaType::Document, UploadOptions::default())
        .await
        .map_err(|e| anyhow::anyhow!("upload failed: {e:?}"))?;
    let mut doc = wa::message::DocumentMessage::default();
    doc.url = Some(resp.url.clone());
    doc.direct_path = Some(resp.direct_path.clone());
    doc.media_key = Some(resp.media_key.to_vec());
    doc.file_enc_sha256 = Some(resp.file_enc_sha256.to_vec());
    doc.file_sha256 = Some(resp.file_sha256.to_vec());
    doc.file_length = Some(resp.file_length);
    doc.mimetype = Some("text/plain".to_string());
    doc.file_name = Some(file_name.to_string());
    if !caption.is_empty() {
        doc.caption = Some(caption.chars().take(1024).collect());
    }
    doc.context_info = MessageField::some(ctx.build_quote_context());
    let mut msg = wa::Message::default();
    msg.document_message = MessageField::some(doc);
    let res = ctx.send_message(msg).await.map_err(|e| anyhow::anyhow!("send failed: {e:?}"))?;
    state.remember_sent(&res.message_id.as_str().to_string());
    Ok(())
}

const HELP: &str = "Commands (see also the web panel for links/bans):";

/// Per-command help shown for `<cmd> -h` / `<cmd> --help` (neon_bot parity).
fn help_text(cmd: &str, p: &str) -> Option<String> {
    let s = match cmd {
        "link" | "dl" | "getlink" | "file" | "media" => format!(
            "*{p}link [ttl] [name] [-f]*\nReply to a photo, video, document, audio or sticker (view-once not supported) to get a download link.\n\n\
             *ttl:* `30m`, `5h`, `2d`, `1h30m`: `0` = never expires. Default comes from the server settings; public links may be capped.\n\
             *name* (sudoers/owners only): a short slug like `memes` gives a named link at /n/memes. If the name is taken, only an owner can overwrite it by adding `-f` (or `--force`)."
        ),
        "links" | "mylinks" => format!("*{p}links*\nList your active download links."),
        "dellink" => format!("*{p}dellink <token|#id>*\nRevoke (disable) one of your links. The file is kept; use the web panel to delete it."),
        "ban" => format!("*[Owner | Sudo] {p}ban <user|@mention>*\nBan a user from using the bot. Reply to their message or give their id (phone number or LID). Sudoers cannot ban owners or other sudoers; owner bans can only be lifted by an owner."),
        "unban" => format!("*[Owner | Sudo] {p}unban <user|@mention>*\nLift a user's ban from using the bot. Only an owner can unban users banned by an owner."),
        "bans" => format!("*[Owner | Sudo] {p}bans*\nList banned users."),
        "sudo" => format!("*[Owner] {p}sudo [-a/-rm/-c] [user|@mention]*\nWith no arguments, lists sudoers. `-a` adds, `-rm` removes (or reply to their message), `-c` clears all sudoers."),
        "pause" => format!("*[Owner] {p}pause [on|off]*\nPause or unpause the bot. While paused, only the owner is served. With no argument, shows the current state."),
        "enable" => format!("*[Owner | Sudo | Admin] {p}enable*\nRe-enable bot replies in this group. Group only."),
        "disable" => format!("*[Owner | Sudo | Admin] {p}disable*\nDisable bot replies in this group (privileged users still served). Group only."),
        "del" | "delete" => format!("*[Owner | Sudo | Admin] {p}del*\nDelete the replied message. Group only; reply required. If the bot is not a group admin, only its own messages can be deleted."),
        "kick" => format!("*[Owner | Sudo | Admin] {p}kick <user|@mention>*\nRemove a member from the group, or reply to their message. The bot must be a group admin."),
        "gc_info" => format!("*[Owner | Sudo | Admin] {p}gc_info*\nShow group info: owner, creation date, group id and admins. Group only."),
        "bash" | "sh" => format!("*[Owner | Dev] {p}bash <command>*\nRun a shell command on the bot's host and reply with its output. Longer output is sent as a file."),
        "logs" => format!("*[Owner] {p}logs [-t N]*\nSend the bot logs (last N lines as text with `-t N`, otherwise the log file as a document)."),
        "restart" => format!("*[Owner | Sudo] {p}restart*\nRestart the bot."),
        "ping" | "up" => format!("*{p}ping*\nCheck if the bot is alive."),
        "start" | "hello" | "hi" => format!("*{p}start*\nSay hi."),
        "id" => format!("*{p}id [@user]*\nShow your ids, or a replied/mentioned user's, with the chat id."),
        "cmds" | "help" => format!("*{p}cmds*\nList the bot's commands."),
        _ => return None,
    };
    Some(s)
}

fn cmds_text(prefix: &str) -> String {
    // Lines starting with "- {prefix}" are bullets in WhatsApp and, like
    // neon_bot's space_commands, never re-trigger as commands (self-loop guard).
    format!(
        "{HELP}\n\n\
         - {prefix}start - *Hi!*\n\
         - {prefix}ping - *Check if bot is alive*\n\
         - {prefix}cmds / {prefix}help - *This list*\n\
         - {prefix}id - *Show your (or a replied user's) ids*\n\n\
         *Media links:*\n\
         - {prefix}link [ttl] [name] [-f] (aliases: dl, getlink, file) - *Reply to media (not view-once) to get a download link. ttl: 30m, 5h, 2d, 0 = never. Named links (sudo/owner): /n/<name>; owner overwrite needs -f*\n\
         - {prefix}links - *Your active links*\n\
         - {prefix}dellink <token|#id> - *Revoke one of your links*\n\n\
         *Bot management:*\n\
         - {prefix}ban / {prefix}unban / {prefix}bans - *[Owner | Sudo] Ban a user from using the bot*\n\
         - {prefix}sudo [-a/-rm/-c] - *[Owner] Manage sudoers*\n\
         - {prefix}pause [on/off] - *[Owner] Pause/unpause*\n\
         - {prefix}del - *[Owner | Sudo | Admin] Delete the replied message*\n\
         - {prefix}kick <user|@mention> - *[Owner | Sudo | Admin] Remove a member (or reply)*\n\
         - {prefix}gc_info - *[Owner | Sudo | Admin] Group info*\n\
         - {prefix}enable / {prefix}disable - *[Owner | Sudo | Admin] Enable/disable bot in this group*\n\n\
         *Dev:*\n\
         - {prefix}bash <cmd> - *[Owner | Dev] Run a shell command*\n\
         - {prefix}logs [-t N] - *[Owner] Bot logs*\n\

         - {prefix}restart - *[Owner | Sudo] Restart the bot*",
        prefix = prefix
    )
}

#[allow(clippy::too_many_arguments)]
async fn handle(ctx: MessageContext, state: AppState) {
    let info = ctx.info.clone();
    let message: Arc<wa::Message> = ctx.message.clone();
    let chat_user = info.source.chat.user.to_string();
    let chat_jid_str = info.source.chat.to_string();
    let msg_id = info.id.as_str().to_string();

    let dedup_key = format!("{}:{}:{}", chat_jid_str, info.source.sender, msg_id);
    if state.mark_seen(&dedup_key) {
        return;
    }
    if state.was_sent(&msg_id) {
        return; // our own reply echoed back
    }

    let (ids, pn, lid) = sender_ids(&info);
    // Remember pushnames for the sudo login page (name + picture picker).
    // Persisted to SQLite so names survive restarts.
    if !info.push_name.is_empty() {
        let mut changed: Vec<String> = Vec::new();
        {
            let mut names = state.user_names.lock().unwrap();
            for id in &ids {
                if names.get(id).map(|s| s.as_str()) != Some(info.push_name.as_ref()) {
                    names.insert(id.clone(), info.push_name.to_string());
                    changed.push(id.clone());
                }
            }
        }
        for id in changed {
            state.db.record_user_name(&id, &info.push_name, now_ts());
        }
    }
    let owner = state.cfg.is_owner(&ids);
    let sudo = state.users.is_sudo(&ids).await;
    let privileged = owner || sudo;
    let is_group = info.source.is_group;

    // Messages sent by the bot account itself (typed on the phone/other
    // device) only count when the account is a configured owner -- except
    // that our own sends are already filtered by was_sent above.
    if info.source.is_from_me && !owner && !state.cfg.phone_number.is_empty() && ids.contains(&state.cfg.phone_number) && !privileged {
        // bot account is not an owner: ignore self-sent commands to avoid loops
        if info.source.is_from_me {
            return;
        }
    }

    // Banned users are ignored entirely (neon_bot: user_is_allowed gate).
    let (banned, owner_ban) = state.users.ban_status(&ids).await;
    if (banned || state.cfg.env_banned(&ids)) && !owner {
        tracing::debug!("ignoring banned user {ids:?}");
        return;
    }
    let _ = owner_ban;

    // Command text: plain text, or a media caption starting with the prefix.
    let text_owned: String = match message.text_content() {
        Some(t) => t.to_string(),
        None => message.get_caption().unwrap_or("").to_string(),
    };
    let text = text_owned.trim();
    let prefix = state.cfg.cmd_prefix.as_str();
    if !text.starts_with(prefix) {
        return;
    }
    let body = &text[prefix.len()..];
    let (cmd_raw, args) = match body.split_once(char::is_whitespace) {
        Some((c, a)) => (c, a.trim()),
        None => (body, ""),
    };
    let cmd = cmd_raw.to_ascii_lowercase();
    if cmd.is_empty() {
        return;
    }
    tracing::info!(
        "cmd {cmd:?} from pn={pn} lid={lid} chat={chat_jid_str} group={is_group} quoted={} args={args:?}",
        quoted_ref(&message).map(|(s, _, _)| s).unwrap_or_default()
    );
    // Per-command help: `<cmd> -h` / `<cmd> --help` (neon_bot parity).
    if args == "-h" || args == "--help" {
        if let Some(h) = help_text(&cmd, prefix) {
            reply(&ctx, &state, &h).await;
            return;
        }
    }

    // Pause gate: while paused only the owner is served (neon_bot parity).
    if state.paused.load(std::sync::atomic::Ordering::Relaxed) && !owner {
        return;
    }
    // Chat allow-list / PM / disabled-group gates (privileged bypass, neon_bot parity).
    if !privileged {
        if !state.cfg.allowed_chats.is_empty() && !state.cfg.allowed_chats.contains(&chat_user) {
            return;
        }
        if state.cfg.ignore_pm && !is_group && state.cfg.allowed_chats.is_empty() {
            return;
        }
        if is_group && state.db.chat_disabled(&chat_user) {
            return;
        }
    }

    let now = now_ts();
    match cmd.as_str() {
        "start" | "hello" | "hi" => {
            reply(&ctx, &state, "Hi!").await;
        }
        "ping" | "up" => {
            let start = std::time::Instant::now();
            if let Some(res) = reply(&ctx, &state, "…").await {
                let ms1 = start.elapsed().as_secs_f64() * 1000.0;
                let start2 = std::time::Instant::now();
                let text2 = format!("*Pong!* _{ms1:.0}ms_");
                let edited = ctx
                    .edit_message(res.message_id.clone(), wa::Message::text(text2.clone()))
                    .await
                    .is_ok();
                if edited {
                    let ms2 = start2.elapsed().as_secs_f64() * 1000.0;
                    let _ = ctx.edit_message(res.message_id.clone(), wa::Message::text(format!("1. {text2}\n2. *Pong!* _{ms2:.0}ms_"))).await;
                }
            }
        }
        "cmds" | "help" => {
            reply(&ctx, &state, &cmds_text(prefix)).await;
        }
        "id" => {
            let (tids, _) = target_ids(&message, args);
            let show = if tids.is_empty() { ids.clone() } else { tids };
            let mut lines = vec![format!("*{}*", info.push_name)];
            let mut shown_pn = String::new();
            let mut shown_lid = String::new();
            for id in &show {
                // classify by comparing with own sender alt when target is self,
                // otherwise label by which set they came from is unknowable;
                // show both candidate labels plainly.
                if id == &pn && !pn.is_empty() {
                    shown_pn = id.clone();
                } else if id == &lid && !lid.is_empty() {
                    shown_lid = id.clone();
                }
            }
            if shown_lid.is_empty() && show.len() == 1 {
                // Single unknown id: present as-is.
                lines.push(format!("- *Id:* {}", show[0]));
            } else {
                if !shown_lid.is_empty() {
                    lines.push(format!("- *LID:* {shown_lid}"));
                }
                if !shown_pn.is_empty() {
                    lines.push(format!("- *Number:* +{shown_pn}"));
                }
            }
            lines.push(format!("- *Chat:* {chat_jid_str}"));
            reply(&ctx, &state, &lines.join("\n")).await;
        }
        "link" | "dl" | "getlink" | "file" | "media" => {
            // Args: [ttl] [name] [-f] in any order. `.link 30m`, `.link myname`,
            // `.link myname 2d`, `.link myname -f` (owner overwrite). Bare = env default TTL.
            let mut ttl_secs = state.cfg.link_ttl_secs;
            let mut link_name = String::new();
            let mut force = false;
            let mut ttl_seen = false;
            for tok in args.split_whitespace() {
                if tok == "-f" || tok == "--force" {
                    force = true;
                    continue;
                }
                let is_duration = tok.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false)
                    && parse_duration(tok).is_some();
                if is_duration {
                    if ttl_seen {
                        reply(&ctx, &state, &format!("Usage: {prefix}link [ttl] [name] [-f]")).await;
                        return;
                    }
                    ttl_seen = true;
                    ttl_secs = parse_duration(tok).unwrap();
                } else if link_name.is_empty() {
                    link_name = tok.to_ascii_lowercase();
                } else {
                    reply(&ctx, &state, &format!("Usage: {prefix}link [ttl] [name] [-f]")).await;
                    return;
                }
            }
            if !link_name.is_empty() {
                let valid = (1..=32).contains(&link_name.len())
                    && link_name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
                    && link_name.chars().next().map(|c| c.is_ascii_alphanumeric()).unwrap_or(false);
                if !valid {
                    reply(&ctx, &state, "Bad link name. Use 1-32 chars: a-z, 0-9, - and _ (starting with a letter or digit).").await;
                    return;
                }
                if !privileged {
                    reply(&ctx, &state, "Named links are only for sudoers and owners. (Your link would be at /n/<name>.)").await;
                    return;
                }
            }
            // Media to link: the replied message, else media on this message.
            let (media_msg, wa_msg_id, caption) = if let Some((stanza, _, quoted)) = quoted_ref(&message) {
                let cap = quoted.get_caption().unwrap_or("").to_string();
                (quoted, stanza, cap)
            } else {
                ((*message).clone(), msg_id.clone(), message.get_caption().unwrap_or("").to_string())
            };
            let media = match extract_media(&media_msg) {
                Ok(Some(m)) => m,
                Ok(None) => {
                    reply(&ctx, &state, &format!("Reply to a media message (photo, video, document, audio or sticker) with {prefix}link: view-once media is not supported.")).await;
                    return;
                }
                Err(e) => {
                    reply(&ctx, &state, &format!("{e}.")).await;
                    return;
                }
            };
            let file_name = sanitize_filename(&media.file_name);
            let declared = media.kind.file_len();
            // Named-link collision: only an owner, with -f/--force, may overwrite.
            if !link_name.is_empty() {
                if let Ok(Some(existing)) = state.db.media_by_name(&link_name) {
                    if !owner {
                        reply(&ctx, &state, &format!("Name `{link_name}` is taken. Only an owner can overwrite a named link, with -f.")).await;
                        return;
                    }
                    if !force {
                        reply(&ctx, &state, &format!("Name `{link_name}` is taken. To overwrite it as owner, add -f (or --force): {prefix}link {link_name} -f")).await;
                        return;
                    }
                    let _ = state.db.delete_media_row(existing.id);
                    let base = std::path::Path::new(&existing.stored_path)
                        .file_name()
                        .map(|s| s.to_string_lossy().to_string())
                        .unwrap_or_else(|| existing.stored_path.clone());
                    let _ = std::fs::remove_file(state.cfg.media_dir.join(base));
                    tracing::info!("named link {link_name} overwritten by owner (old id {})", existing.id);
                }
            }
            // Public link cap: non-privileged users cannot create links that
            // outlive LINK_TTL_MAX_PUBLIC_HOURS (default 24h).
            let mut capped_note = String::new();
            if !privileged && state.cfg.link_max_public_secs >= 0 {
                let cap = state.cfg.link_max_public_secs;
                if ttl_secs < 0 || ttl_secs > cap {
                    ttl_secs = cap;
                    capped_note = format!("\n⚠️ Public links are capped at {}.", human_duration(cap));
                }
            }
            // Deferred saving: short-lived links keep only WhatsApp CDN refs;
            // the bytes are fetched from WhatsApp on first download.
            let refs = media.kind.refs();
            let refs_complete = !refs.direct_path.is_empty() && !refs.media_key.is_empty();
            let defer = state.cfg.defer_below_secs > 0
                && ttl_secs >= 0
                && ttl_secs <= state.cfg.defer_below_secs
                && refs_complete;
            if defer {
                let token = random_token();
                let stored_name = format!("{token}-{file_name}");
                let expires_at = now + ttl_secs;
                match state.db.insert_media_deferred(
                    &token, &file_name, &stored_name, &media.mime, declared as i64,
                    &chat_jid_str, &info.source.sender.to_string(), &pn, &lid, &wa_msg_id, &caption, now, expires_at,
                    refs.kind, &refs.direct_path, &refs.url, &refs.media_key, &refs.file_enc_sha256, &refs.file_sha256, &link_name,
                ) {
                    Ok(_) => {
                        let url = state.cfg.media_url(&token, &link_name);
                        reply(
                            &ctx, &state,
                            &format!(
                                "🔗 {url}\n📄 {file_name} ({})\n⏳ {}\n(Fetched from WhatsApp on first download.){}",
                                human_size(declared),
                                expiry_line(now, expires_at),
                                capped_note
                            ),
                        )
                        .await;
                        react(&ctx, "✅").await;
                        return;
                    }
                    Err(e) => {
                        reply(&ctx, &state, &format!("Database error: {e}")).await;
                        return;
                    }
                }
            }
            reply(&ctx, &state, &format!("Downloading {file_name} ({})…", if declared > 0 { human_size(declared) } else { "?".to_string() })).await;
            let bytes = match download_kind(&ctx.client, &media.kind).await {
                Ok(b) => b,
                Err(e) => {
                    tracing::warn!("media download failed: {e:?}");
                    reply(&ctx, &state, "Download failed (the quoted media may be incomplete or expired).").await;
                    return;
                }
            };
            let token = random_token();
            let stored_name = format!("{token}-{file_name}");
            if let Err(e) = std::fs::create_dir_all(&state.cfg.media_dir) {
                reply(&ctx, &state, &format!("Cannot create media dir: {e}")).await;
                return;
            }
            let stored_path = state.cfg.media_dir.join(&stored_name);
            if let Err(e) = std::fs::write(&stored_path, &bytes) {
                reply(&ctx, &state, &format!("Cannot store media: {e}")).await;
                return;
            }
            let expires_at = if ttl_secs < 0 { 0 } else { now + ttl_secs };
            let size = bytes.len() as i64;
            if let Err(e) = state.db.insert_media(
                &token, &file_name, &stored_name, &media.mime, size,
                &chat_jid_str, &info.source.sender.to_string(), &pn, &lid, &wa_msg_id, &caption, now, expires_at, &link_name,
            ) {
                let _ = std::fs::remove_file(&stored_path);
                reply(&ctx, &state, &format!("Database error: {e}")).await;
                return;
            }
            let url = state.cfg.media_url(&token, &link_name);
            reply(
                &ctx, &state,
                &format!("🔗 {url}\n📄 {file_name} ({})\n⏳ {}{}", human_size(size as u64), expiry_line(now, expires_at), capped_note),
            )
            .await;
            react(&ctx, "✅").await;
        }
        "links" | "mylinks" => {
            match state.db.list_media_by_sender(&pn, &lid, 50) {
                Ok(rows) => {
                    let live: Vec<_> = rows.into_iter().filter(|m| !m.revoked && (m.expires_at == 0 || m.expires_at > now)).collect();
                    if live.is_empty() {
                        reply(&ctx, &state, "You have no active links.").await;
                        return;
                    }
                    let mut out = format!("*Your active links ({})*\n", live.len());
                    for m in live.iter().take(15) {
                        out.push_str(&format!("\n📄 {} ({})\n🔗 {}\n⏳ {}", m.file_name, human_size(m.size.max(0) as u64), state.cfg.media_url(&m.token, &m.link_name), expiry_line(now, m.expires_at)));
                    }
                    if live.len() > 15 {
                        out.push_str("\n…more in the web panel.");
                    }
                    for chunk in split_text(&out, 3500) {
                        reply(&ctx, &state, &chunk).await;
                    }
                }
                Err(e) => {
                    reply(&ctx, &state, &format!("Error: {e}")).await;
                }
            }
        }
        "dellink" => {
            let arg = args.split_whitespace().next().unwrap_or("");
            if arg.is_empty() {
                reply(&ctx, &state, &format!("Usage: {prefix}dellink <token|#id>")).await;
                return;
            }
            let row = if let Ok(id) = arg.trim_start_matches('#').parse::<i64>() {
                state.db.media_by_id(id).ok().flatten()
            } else {
                state.db
                    .media_by_token(arg)
                    .ok()
                    .flatten()
                    .or_else(|| state.db.media_by_name(&arg.to_ascii_lowercase()).ok().flatten())
            };
            let Some(row) = row else {
                reply(&ctx, &state, "Link not found.").await;
                return;
            };
            let mine = (!pn.is_empty() && row.sender_pn == pn) || (!lid.is_empty() && row.sender_lid == lid);
            if !mine && !privileged {
                reply(&ctx, &state, "That link is not yours.").await;
                return;
            }
            match state.db.set_revoked(row.id, true) {
                Ok(_) => {
                    reply(&ctx, &state, &format!("Revoked link for *{}* (file kept; an admin can delete it in the web panel).", row.file_name)).await;
                }
                Err(e) => {
                    reply(&ctx, &state, &format!("Error: {e}")).await;
                }
            }
        }
        "ban" | "unban" => {
            if !privileged {
                react(&ctx, "🚫").await;
                return;
            }
            let (tids, _) = target_ids(&message, args);
            if tids.is_empty() {
                reply(&ctx, &state, &format!("*Reply to a message or supply an id to {} the user from using the bot.*", if cmd == "ban" { "ban" } else { "unban" })).await;
                return;
            }
            if tids.iter().any(|t| state.cfg.is_owner(std::slice::from_ref(t))) {
                reply(&ctx, &state, "*Why?*").await;
                return;
            }
            let target_is_sudo = state.users.is_sudo(&tids).await;
            let display = tids.join("+");
            if cmd == "ban" {
                if target_is_sudo {
                    reply(&ctx, &state, &format!("@{display} *is a Sudoer.*")).await;
                    return;
                }
                let (already, _) = state.users.ban_status(&tids).await;
                if already || tids.iter().any(|t| state.cfg.env_banned(std::slice::from_ref(t))) {
                    reply(&ctx, &state, &format!("@{display} *has already been banned from using the bot.*")).await;
                    return;
                }
                for t in &tids {
                    if let Err(e) = state.users.ban_user(t, owner, &ids.first().cloned().unwrap_or_default(), "", now).await {
                        reply(&ctx, &state, &format!("Error: {e}")).await;
                        return;
                    }
                }
                tracing::info!("banned {tids:?} by {ids:?}");
                reply(&ctx, &state, &format!("@{display} *has been banned from using the bot.*")).await;
            } else {
                if target_is_sudo {
                    reply(&ctx, &state, &format!("@{display} *is a Sudoer.*")).await;
                    return;
                }
                let (is_banned, by_owner) = state.users.ban_status(&tids).await;
                if !is_banned {
                    reply(&ctx, &state, &format!("@{display} *was never banned from using the bot.*")).await;
                    return;
                }
                if by_owner && !owner {
                    reply(&ctx, &state, "*You're currently not allowed to unban users banned by owner.*").await;
                    return;
                }
                for t in &tids {
                    let _ = state.users.unban_user(t).await;
                }
                reply(&ctx, &state, &format!("@{display} *ban has been lifted.*")).await;
            }
        }
        "bans" => {
            if !privileged {
                react(&ctx, "🚫").await;
                return;
            }
            match state.users.list_bans().await {
                Ok(rows) if rows.is_empty() => {
                    reply(&ctx, &state, "*No banned users.*").await;
                }
                Ok(rows) => {
                    let mut out = "*Banned users:*\n".to_string();
                    let mut seen = std::collections::HashSet::new();
                    for b in &rows {
                        if !seen.insert(format!("{}{}", b.banned_by, b.user_key)) {
                            continue;
                        }
                        out.push_str(&format!("\n- @{} ({}){}", b.user_key, if b.by_owner { "by owner" } else { "by sudo" }, if b.reason.is_empty() { String::new() } else { format!(": {}", b.reason) }));
                    }
                    reply(&ctx, &state, &out).await;
                }
                Err(e) => {
                    reply(&ctx, &state, &format!("Error: {e}")).await;
                }
            }
        }
        "sudo" => {
            if !owner {
                react(&ctx, "🚫").await;
                return;
            }
            let (flag, rest) = match args.split_once(' ') {
                Some((f, r)) if f.starts_with('-') => (f, r.trim()),
                _ => ("", args),
            };
            match flag {
                "-c" => {
                    let _ = state.users.clear_sudo().await;
                    reply(&ctx, &state, "*Cleared all sudoers*").await;
                }
                "-a" | "-rm" => {
                    let (tids, _) = target_ids(&message, rest);
                    if tids.is_empty() {
                        reply(&ctx, &state, &format!("*Reply to a message or supply an id to {}.*", if flag == "-a" { "add to sudoers" } else { "remove from sudoers" })).await;
                        return;
                    }
                    if tids.iter().any(|t| state.cfg.is_owner(std::slice::from_ref(t))) {
                        reply(&ctx, &state, "*Why?*").await;
                        return;
                    }
                    let display = tids.join("+");
                    if flag == "-a" {
                        if state.users.is_sudo(&tids).await {
                            reply(&ctx, &state, &format!("@{display} *is already a Sudoer.*")).await;
                            return;
                        }
                        for t in &tids {
                            let _ = state.users.add_sudo(t, &ids.first().cloned().unwrap_or_default(), now).await;
                        }
                        reply(&ctx, &state, &format!("@{display} *has been successfully added to sudoers.*")).await;
                    } else {
                        if !state.users.is_sudo(&tids).await {
                            reply(&ctx, &state, &format!("@{display} *is not a Sudoer.*")).await;
                            return;
                        }
                        for t in &tids {
                            let _ = state.users.remove_sudo(t).await;
                        }
                        reply(&ctx, &state, &format!("@{display} *has been successfully removed from sudoers.*")).await;
                    }
                }
                "" => match state.users.list_sudo().await {
                    Ok(list) if list.is_empty() => {
                        reply(&ctx, &state, "*No sudoers found.*").await;
                    }
                    Ok(list) => {
                        reply(&ctx, &state, &format!("*Sudoers:*\n{}", list.iter().map(|u| format!("- @{u}")).collect::<Vec<_>>().join("\n"))).await;
                    }
                    Err(e) => {
                        reply(&ctx, &state, &format!("Error: {e}")).await;
                    }
                },
                other => {
                    reply(&ctx, &state, &format!("Unknown sudo flag `{other}`. Try `-a`, `-rm` or `-c`.")).await;
                }
            }
        }
        "pause" => {
            if !owner {
                react(&ctx, "🚫").await;
                return;
            }
            let paused = state.paused.load(std::sync::atomic::Ordering::Relaxed);
            match args.to_ascii_lowercase().as_str() {
                "on" | "enable" => {
                    if paused {
                        reply(&ctx, &state, "Bot already paused.").await;
                    } else {
                        state.paused.store(true, std::sync::atomic::Ordering::Relaxed);
                        reply(&ctx, &state, "Bot has been paused.").await;
                    }
                }
                "off" | "disable" => {
                    if !paused {
                        reply(&ctx, &state, "Bot already unpaused.").await;
                    } else {
                        state.paused.store(false, std::sync::atomic::Ordering::Relaxed);
                        reply(&ctx, &state, "Bot has been unpaused.").await;
                    }
                }
                "" => {
                    reply(&ctx, &state, &format!("Bot is currently {}.", if paused { "paused" } else { "unpaused" })).await;
                }
                _ => {
                    reply(&ctx, &state, &format!("Usage: {prefix}pause [on|off]")).await;
                }
            }
        }
        "enable" | "disable" => {
            if !is_group {
                react(&ctx, "🚫").await;
                return;
            }
            if !privileged && !caller_is_group_admin(&ctx, &ids).await {
                react(&ctx, "🚫").await;
                return;
            }
            let want_disabled = cmd == "disable";
            let _ = state.db.set_chat_disabled(&chat_user, want_disabled);
            reply(&ctx, &state, if want_disabled { "Bot disabled in this group (owner/sudo/admins can still use it via privileged commands)." } else { "Bot enabled in this group." }).await;
        }
        "del" | "delete" => {
            if !is_group {
                react(&ctx, "🚫").await;
                return;
            }
            if !privileged && !caller_is_group_admin(&ctx, &ids).await {
                react(&ctx, "🚫").await;
                return;
            }
            let Some((stanza_id, participant, _)) = quoted_ref(&message) else {
                reply(&ctx, &state, "Reply to a message to delete.").await;
                return;
            };
            let mine = {
                let p_user = user_part(&participant);
                let my_pn = ctx.client.pn().map(|j| j.user.to_string()).unwrap_or_default();
                (!p_user.is_empty() && (p_user == my_pn || p_user == state.cfg.phone_number))
            };
            let revoke_type = if mine {
                whatsapp_rust::send::RevokeType::Sender
            } else {
                match parse_jid(&participant) {
                    Some(j) => whatsapp_rust::send::RevokeType::Admin { original_sender: j },
                    None => whatsapp_rust::send::RevokeType::Sender,
                }
            };
            match ctx.revoke_message_raw(stanza_id.clone(), revoke_type).await {
                Ok(res) => {
                    state.remember_sent(&res.message_id.as_str().to_string());
                    react(&ctx, "✅").await;
                }
                Err(e) => {
                    tracing::warn!("del failed: {e:?}");
                    reply(&ctx, &state, "Could not delete that message (the bot must be a group admin, or it must be the bot's own message).").await;
                }
            }
        }
        "kick" => {
            if !is_group {
                react(&ctx, "🚫").await;
                return;
            }
            if !privileged && !caller_is_group_admin(&ctx, &ids).await {
                react(&ctx, "🚫").await;
                return;
            }
            let (tids, _) = target_ids(&message, args);
            let target_jid_str = if let Some((_, participant, _)) = quoted_ref(&message) {
                if participant.contains('@') { participant } else { String::new() }
            } else {
                String::new()
            };
            let target = if !target_jid_str.is_empty() {
                parse_jid(&target_jid_str)
            } else if !tids.is_empty() {
                let server = if info.source.sender.is_lid() { "lid" } else { "s.whatsapp.net" };
                parse_jid(&format!("{}@{server}", tids[0]))
            } else {
                None
            };
            let Some(target) = target else {
                reply(&ctx, &state, &format!("Usage: {prefix}kick <user|@mention> (or reply to their message)")).await;
                return;
            };
            match ctx.client.groups().remove_participants(info.source.chat.clone(), std::slice::from_ref(&target)).await {
                Ok(res) => {
                    let ok = res.iter().any(|r| r.is_ok());
                    let kick_msg = if ok { format!("@{} *removed from the group.*", target.user) } else { "Kick failed (bot must be a group admin).".to_string() };
                    reply(&ctx, &state, &kick_msg).await;
                }
                Err(e) => {
                    tracing::warn!("kick failed: {e:?}");
                    reply(&ctx, &state, "Kick failed (bot must be a group admin).").await;
                }
            }
        }
        "gc_info" => {
            if !is_group {
                react(&ctx, "🚫").await;
                return;
            }
            if !privileged && !caller_is_group_admin(&ctx, &ids).await {
                react(&ctx, "🚫").await;
                return;
            }
            match ctx.client.groups().fetch_metadata(&info.source.chat).await {
                Ok(meta) => {
                    tracing::info!(
                        "gc_info meta subject={:?} announcement={} locked={} addressing={:?} participants={}",
                        meta.subject, meta.is_announcement, meta.is_locked, meta.addressing_mode, meta.participants.len()
                    );
                    let owner_str = meta.creator.as_ref().map(|j| format!("@{}", j.user)).filter(|s| s.len() > 1).unwrap_or_else(|| "MIA".into());
                    let created = meta.creation_time.map(|t| crate::util::fmt_ts(t as i64)).unwrap_or_else(|| "-".into());
                    let admins: Vec<String> = meta.participants.iter().filter(|p| p.is_admin()).map(|p| format!("- @{}", p.jid.user)).collect();
                    let subject = meta.subject.clone().unwrap_or_default();
                    reply(
                        &ctx, &state,
                        &format!("*{}*\n*Owner:* {}\n*Created at:* {}\n*Group Id:* {}\n\n*Admins:*\n{}", subject, owner_str, created, chat_user, admins.join("\n")),
                    )
                    .await;
                }
                Err(e) => {
                    tracing::warn!("gc_info failed: {e:?}");
                    reply(&ctx, &state, "Could not fetch group info.").await;
                }
            }
        }
        "bash" | "sh" => {
            if !owner && !state.cfg.is_dev(&ids) {
                react(&ctx, "🚫").await;
                return;
            }
            if args.is_empty() {
                reply(&ctx, &state, &format!("Usage: {prefix}bash <command>")).await;
                return;
            }
            reply(&ctx, &state, "Running…").await;
            let out = tokio::time::timeout(
                std::time::Duration::from_secs(120),
                tokio::process::Command::new(&state.cfg.shell_bin)
                    .arg(if cfg!(windows) { "/c" } else { "-c" })
                    .arg(args)
                    .output(),
            )
            .await;
            let (stdout_s, stderr_s, status_note) = match out {
                Ok(Ok(o)) => (
                    String::from_utf8_lossy(&o.stdout).to_string(),
                    String::from_utf8_lossy(&o.stderr).to_string(),
                    format!("exit code: {}", o.status.code().map(|c| c.to_string()).unwrap_or_else(|| "signal".into())),
                ),
                Ok(Err(e)) => {
                    reply(&ctx, &state, &format!("Failed to run command: {e}")).await;
                    return;
                }
                Err(_) => {
                    reply(&ctx, &state, "Command timed out after 120s.").await;
                    return;
                }
            };
            let stderr_s = if stderr_s.trim().is_empty() { "No error".to_string() } else { stderr_s };
            let stdout_s = if stdout_s.trim().is_empty() {
                "Tip:\nIf you want to see the results of your code, I suggest printing them to stdout.".to_string()
            } else {
                stdout_s
            };
            let output = format!("```bash\n{args}```\n\n_PID:_\n({status_note})\n\n```Stderr:\n{stderr_s}```\n\n```Output:\n{stdout_s}```\n");
            if output.chars().count() > 4000 {
                if let Err(e) = send_document(&ctx, &state, output.into_bytes(), "exec.txt", args).await {
                    tracing::warn!("bash doc send failed: {e:?}");
                    reply(&ctx, &state, "Command output was too long to send.").await;
                }
            } else {
                reply(&ctx, &state, &output).await;
            }
        }
        "eval" => {
            if !owner && !state.cfg.is_dev(&ids) {
                react(&ctx, "🚫").await;
                return;
            }
            reply(&ctx, &state, &format!("*eval is not available. Use {prefix}bash instead.*")).await;
        }
        "logs" => {
            if !owner {
                react(&ctx, "🚫").await;
                return;
            }
            let flag: Vec<&str> = args.split_whitespace().collect();
            if flag.len() >= 2 && flag[0] == "-t" {
                if let Ok(n) = flag[1].parse::<usize>() {
                    if n > 0 {
                        let lines = state.log_buffer.last_n(n.min(500));
                        let text = if lines.is_empty() { "Nothing here yet.".to_string() } else { lines.join("\n") };
                        for chunk in split_text(&format!("```\n{text}\n```"), 3500) {
                            reply(&ctx, &state, &chunk).await;
                        }
                        return;
                    }
                }
            }
            let all = state.log_buffer.lines().join("\n");
            if all.is_empty() {
                reply(&ctx, &state, "No logs captured yet.").await;
                return;
            }
            if let Err(e) = send_document(&ctx, &state, all.into_bytes(), "logs.txt", "bot logs").await {
                tracing::warn!("logs send failed: {e:?}");
                reply(&ctx, &state, "Could not send logs file.").await;
            }
        }
        "restart" => {
            if !privileged {
                react(&ctx, "🚫").await;
                return;
            }
            reply(&ctx, &state, "*Restarting Please Wait…*").await;
            tokio::spawn(async {
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                restart_self();
            });
        }
        other => {
            let _ = other;
            // Unknown command: stay silent (neon_bot parity).
        }
    }
}

fn restart_self() -> ! {
    let exe = std::env::current_exe().unwrap_or_else(|_| "raven".into());
    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let err = std::process::Command::new(exe).args(&args).exec();
        tracing::error!("restart exec failed: {err}");
    }
    #[cfg(not(unix))]
    {
        // Windows has no exec: spawn the replacement bot and mirror its exit
        // code, so `.restart` still works (the old process exits afterwards).
        match std::process::Command::new(&exe).args(&args).spawn() {
            Ok(mut child) => match child.wait() {
                Ok(status) => std::process::exit(status.code().unwrap_or(1)),
                Err(e) => tracing::error!("restart wait failed: {e}"),
            },
            Err(e) => tracing::error!("restart spawn failed: {e}"),
        }
    }
    std::process::exit(1);
}

pub async fn build_bot(state: AppState) -> anyhow::Result<Bot> {
    let wa_path = state.cfg.wa_db_path.to_string_lossy().to_string();
    let backend = whatsapp_rust::prelude::SqliteStore::open(&wa_path).await.context("open WA sqlite store")?;

    let st_qr = state.clone();
    let mut builder = Bot::builder()
        .with_backend(backend)
        // Linked-devices identity (mirrors the neonize fork): registration
        // DeviceProps carry the real Android identity — platform ANDROID_PHONE
        // (android icon) + os = bracket text (DEVICE_OS, default "Raven"), so
        // the phone renders "Android (Raven)". The pair-code hello display is
        // canonicalized to "Chrome (Mac OS)" below, because the server strictly
        // validates companion_platform_display (Baileys #2560; neonize client.py
        // does the same). Sending "Android (Raven)" as the hello display gets
        // a bad-request. Platform UNKNOWN previously produced a generic icon.
        .with_device_props(
            whatsapp_rust::wacore::store::DevicePropsOverride::new()
                .with_os(state.cfg.device_os.clone())
                .with_platform_type(wa::device_props::PlatformType::ANDROID_PHONE),
        )
        // NOTE: do not skip history sync. With skip on, the library acks the
        // payload receipt but drops it (RejectAndAcknowledge); the companion
        // then never finishes syncing and WhatsApp removes the device
        // (device_removed) after ~a day. Processed payloads dispatch as
        // Event::HistorySync, not into on_message, so no replay risk.
        .on_qr_code(move |code, _timeout| {
            let st = st_qr.clone();
            async move {
                let _ = &st;
                println!("Scan this QR code with WhatsApp → Settings → Linked devices:\n{}\nQR payload: {code}", qr_ascii(&code));
                tracing::info!("pairing QR issued (scan the QR above)");
            }
        })
        .on_connected({
            let st = state.clone();
            move |_client| {
                let st = st.clone();
                async move {
                    st.connected.store(true, std::sync::atomic::Ordering::Relaxed);
                    tracing::info!("connected to WhatsApp");
                }
            }
        })
        .on_logged_out({
            let st = state.clone();
            move |info| {
                let st = st.clone();
                async move {
                    st.connected.store(false, std::sync::atomic::Ordering::Relaxed);
                    tracing::warn!("logged out: {:?}", info.reason);
                }
            }
        })
        .on_message({
            let st = state.clone();
            move |ctx| {
                let st = st.clone();
                async move {
                    handle(ctx, st).await;
                }
            }
        });

    // Only request a pair code when there is no paired device yet. Otherwise
    // every boot fires a doomed pair-code IQ that races the reconnect and
    // logs a `Failed to request pair code (server rejection: None)` warning.
    let already_paired = rusqlite::Connection::open_with_flags(
        &state.cfg.wa_db_path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .and_then(|c| {
        c.query_row("SELECT pn FROM device LIMIT 1", [], |r| {
            r.get::<_, Option<String>>(0)
        })
    })
    .map(|pn| pn.map(|s| !s.is_empty()).unwrap_or(false))
    .unwrap_or(false);
    if already_paired {
        tracing::info!("already paired (WA device present); skipping pair-code request");
    }
    if !state.cfg.phone_number.is_empty() && !already_paired {
        builder = builder.with_pair_code(whatsapp_rust::pair_code::PairCodeOptions {
            phone_number: state.cfg.phone_number.clone(),
            // Hello display must be the canonical pair the server accepts for
            // Android registrations: platform id derives to Chrome from the
            // ANDROID_PHONE props, and display_os "Mac OS" verbatim yields
            // "Chrome (Mac OS)" (neonize fork / Baileys #2560). The phone's
            // Linked-devices label comes from the registered props above,
            // not from this hello string.
            display_os: Some("Mac OS".to_string()),
            ..Default::default()
        });
        let st_pc = state.clone();
        builder = builder.on_pair_code(move |code, _timeout| {
            let st = st_pc.clone();
            async move {
                let _ = &st;
                println!("Enter this pairing code on your phone: {code}");
                tracing::info!("pairing code issued: {code}");
            }
        });
    }

    builder.build().await.map_err(|e| anyhow::anyhow!("build bot: {e:?}"))
}
