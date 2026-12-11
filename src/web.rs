use crate::config::parse_duration;
use crate::state::{AppState, PanelRole, PanelSession};
use crate::util::{constant_time_eq, fmt_ts, now_ts, random_token};
use axum::{
    body::Body,
    extract::{Path, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
    Json, Router,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use tower::ServiceExt;

/// Shared auth check for /api/*: session cookie (owner password login or
/// sudo OTP login), Bearer PANEL_PASSWORD, or Bearer PANEL_TOKEN if set.
fn authorized(state: &AppState, headers: &HeaderMap) -> Option<PanelSession> {
    let pw = &state.cfg.panel_password;
    if pw.is_empty() {
        return None;
    }
    if let Some(auth) = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) {
        if let Some(tok) = auth.strip_prefix("Bearer ") {
            if constant_time_eq(tok.as_bytes(), pw.as_bytes()) {
                return Some(PanelSession { role: PanelRole::Owner, ids: Vec::new() });
            }
            if let Ok(env_tok) = std::env::var("PANEL_TOKEN") {
                if !env_tok.is_empty() && constant_time_eq(tok.as_bytes(), env_tok.trim().as_bytes()) {
                    return Some(PanelSession { role: PanelRole::Owner, ids: Vec::new() });
                }
            }
        }
    }
    if let Some(cookie) = headers.get(header::COOKIE).and_then(|v| v.to_str().ok()) {
        for part in cookie.split(';') {
            let part = part.trim();
            if let Some(sid) = part.strip_prefix("panel_session=") {
                if let Some(s) = state.sessions.lock().unwrap().get(sid) {
                    return Some(s.clone());
                }
            }
        }
    }
    None
}

/// Sudo (OTP) sessions may not touch an owner's media.
fn sudo_can_touch(state: &AppState, session: &PanelSession, row: &crate::db::MediaRow) -> bool {
    match session.role {
        PanelRole::Owner => true,
        PanelRole::Sudo => {
            !state.cfg.is_owner(&[row.sender_pn.clone(), row.sender_lid.clone()])
        }
    }
}

fn forbidden() -> Response {
    (StatusCode::FORBIDDEN, Json(json!({"error": "sudo panel sessions cannot manage owners' media or accounts"}))).into_response()
}

fn session_cookie(sid: &str, headers: &HeaderMap) -> String {
    let secure = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .map(|v| v.eq_ignore_ascii_case("https"))
        .unwrap_or(false);
    format!(
        "panel_session={sid}; HttpOnly; Path=/; SameSite=Lax; Max-Age=604800{}",
        if secure { "; Secure" } else { "" }
    )
}

fn panel_disabled(state: &AppState) -> Option<Response> {
    if state.cfg.panel_password.is_empty() {
        Some((
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error": "panel disabled: set PANEL_PASSWORD in the environment"})),
        )
            .into_response())
    } else {
        None
    }
}

fn require_auth(state: &AppState, headers: &HeaderMap) -> Result<PanelSession, Response> {
    if let Some(r) = panel_disabled(state) {
        return Err(r);
    }
    match authorized(state, headers) {
        Some(s) => Ok(s),
        None => Err((StatusCode::UNAUTHORIZED, Json(json!({"error": "unauthorized"}))).into_response()),
    }
}

#[derive(Deserialize)]
struct LoginBody {
    password: String,
}

async fn login(State(state): State<AppState>, headers: HeaderMap, Json(body): Json<LoginBody>) -> Response {
    if let Some(r) = panel_disabled(&state) {
        return r;
    }
    if !constant_time_eq(body.password.as_bytes(), state.cfg.panel_password.as_bytes()) {
        return (StatusCode::UNAUTHORIZED, Json(json!({"error": "wrong password"}))).into_response();
    }
    let sid = random_token() + &random_token();
    state.sessions.lock().unwrap().insert(sid.clone(), PanelSession { role: PanelRole::Owner, ids: Vec::new() });
    let cookie = session_cookie(&sid, &headers);
    let mut resp = Json(json!({"ok": true})).into_response();
    resp.headers_mut().insert(header::SET_COOKIE, cookie.parse().unwrap());
    resp
}

#[derive(Deserialize)]
struct OtpLoginBody {
    user: String,
    code: String,
}

#[derive(Deserialize)]
struct OtpRequestBody {
    user: String,
}

/// Request a sudo panel login code: generated here and delivered to the
/// sudoer's WhatsApp PMs (there is no WhatsApp OTP command by design).
/// Always answers `{"ok":true}` so the endpoint cannot enumerate sudoers;
/// a code is only generated/sent for actual sudoers (or owners).
async fn otp_request(State(state): State<AppState>, Json(body): Json<OtpRequestBody>) -> Response {
    if let Some(r) = panel_disabled(&state) {
        return r;
    }
    use sha2::{Digest, Sha256};
    use whatsapp_rust::wacore::proto_helpers::MessageBuilderExt;
    let user = clean_user_id(&body.user).split('@').next().unwrap_or("").trim().to_string();
    let generic = Json(json!({"ok": true})).into_response();
    if user.is_empty() {
        return generic;
    }
    let eligible = state.users.is_sudo(std::slice::from_ref(&user)).await || state.cfg.is_owner(std::slice::from_ref(&user));
    if !eligible {
        return generic;
    }
    let now = now_ts();
    // One fresh code per minute per user.
    {
        let otps = state.otps.lock().unwrap();
        if matches!(otps.get(&user), Some(e) if now - e.created_at < 60 && e.expires_at > now) {
            return generic;
        }
    }
    let Some(code) = crate::util::random_code_6() else {
        tracing::warn!("otp request: could not generate code");
        return generic;
    };
    let Some(client) = state.wa_client.lock().unwrap().clone() else {
        tracing::warn!("otp request: whatsapp client not ready");
        return generic;
    };
    // Expand the entered id to both PN and LID forms where WhatsApp tells us.
    let forms: Vec<whatsapp_rust::Jid> = [format!("{user}@s.whatsapp.net"), format!("{user}@lid")]
        .iter()
        .filter_map(|s| s.parse().ok())
        .collect();
    let mut ids: Vec<String> = vec![user.clone()];
    if let Ok(infos) = client.contacts().get_user_info(&forms).await {
        for info in infos.values() {
            for cand in [
                Some(info.jid.user.to_string()),
                info.pn_jid.as_ref().map(|j| j.user.to_string()),
                info.lid.as_ref().map(|j| j.user.to_string()),
            ]
            .into_iter()
            .flatten()
            {
                if !ids.contains(&cand) {
                    ids.push(cand);
                }
            }
        }
    }
    let hash = Sha256::digest(code.as_bytes()).to_vec();
    state.otps.lock().unwrap().insert(
        user.clone(),
        crate::state::OtpEntry { hash, expires_at: now + 600, attempts: 0, created_at: now, ids: ids.clone() },
    );
    // Deliver by PM only. Try the entered id's forms (expanded ids first).
    let mut targets: Vec<String> = Vec::new();
    for id in &ids {
        for form in [format!("{id}@s.whatsapp.net"), format!("{id}@lid")] {
            if !targets.contains(&form) {
                targets.push(form);
            }
        }
    }
    let msg_text = format!(
        "🔐 Panel login code: {code}\nValid for 10 minutes. Don't share it: anyone with this code can log into the web panel ({}) as you (limited sudo access). If you did not request this from the panel login page, ignore this message.",
        state.cfg.base_url
    );
    let mut sent = false;
    for t in &targets {
        let Ok(jid) = t.parse::<whatsapp_rust::Jid>() else { continue };
        let req = whatsapp_rust::SendRequest::new(&jid.to_non_ad(), whatsapp_rust::waproto::whatsapp::Message::text(msg_text.clone()));
        match client.send(req).await {
            Ok(res) => {
                state.remember_sent(&res.message_id.as_str().to_string());
                sent = true;
                break;
            }
            Err(e) => {
                tracing::debug!("otp PM to {t} failed: {e:?}");
            }
        }
    }
    if !sent {
        state.otps.lock().unwrap().remove(&user);
        tracing::warn!("otp PM delivery failed for {user} (tried {} forms)", targets.len());
    } else {
        tracing::info!("panel OTP issued for {user} via panel request");
    }
    generic
}

/// Sudo panel login with a code from /api/otp/request (10-minute validity,
/// 5 attempts). Creates a limited Sudo session.
async fn otp_login(State(state): State<AppState>, headers: HeaderMap, Json(body): Json<OtpLoginBody>) -> Response {
    if let Some(r) = panel_disabled(&state) {
        return r;
    }
    use sha2::{Digest, Sha256};
    let user = clean_user_id(&body.user).split('@').next().unwrap_or("").trim().to_string();
    let now = now_ts();
    let mut otps = state.otps.lock().unwrap();
    // Find the entry for this user (by key or by any of its ids).
    let key = if otps.contains_key(&user) {
        Some(user.clone())
    } else {
        otps.iter().find(|(_, e)| e.ids.iter().any(|i| i == &user)).map(|(k, _)| k.clone())
    };
    let Some(key) = key else {
        return (StatusCode::UNAUTHORIZED, Json(json!({"error": "no code requested for this user; send .panel in WhatsApp first"}))).into_response();
    };
    let entry = otps.get_mut(&key).unwrap();
    if entry.expires_at <= now {
        otps.remove(&key);
        return (StatusCode::UNAUTHORIZED, Json(json!({"error": "code expired; send .panel in WhatsApp for a new one"}))).into_response();
    }
    if entry.attempts >= 5 {
        otps.remove(&key);
        return (StatusCode::UNAUTHORIZED, Json(json!({"error": "too many wrong attempts; send .panel for a new code"}))).into_response();
    }
    entry.attempts += 1;
    let hash = Sha256::digest(body.code.trim().as_bytes()).to_vec();
    if !constant_time_eq(&hash, &entry.hash) {
        return (StatusCode::UNAUTHORIZED, Json(json!({"error": "wrong code"}))).into_response();
    }
    let ids = entry.ids.clone();
    otps.remove(&key);
    drop(otps);
    let sid = random_token() + &random_token();
    state.sessions.lock().unwrap().insert(sid.clone(), PanelSession { role: PanelRole::Sudo, ids });
    let cookie = session_cookie(&sid, &headers);
    let mut resp = Json(json!({"ok": true, "role": "sudo"})).into_response();
    resp.headers_mut().insert(header::SET_COOKIE, cookie.parse().unwrap());
    resp
}

async fn logout(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Some(cookie) = headers.get(header::COOKIE).and_then(|v| v.to_str().ok()) {
        let mut sessions = state.sessions.lock().unwrap();
        for part in cookie.split(';') {
            if let Some(sid) = part.trim().strip_prefix("panel_session=") {
                sessions.remove(sid);
            }
        }
    }
    let mut resp = Json(json!({"ok": true})).into_response();
    resp.headers_mut().insert(header::SET_COOKIE, "panel_session=; HttpOnly; Path=/; Max-Age=0".parse().unwrap());
    resp
}

/// Public bot identity for the login page/panel header (like neon_bot's
/// status-site /api/profile): pushname + profile picture URL, cached for
/// PROFILE_CACHE_TTL (default 5m). No auth: it only exposes name/picture.
async fn profile(State(state): State<AppState>) -> Json<Value> {
    let now = now_ts();
    let ttl = state.cfg.profile_cache_ttl_secs;
    {
        let cache = state.profile_cache.lock().unwrap();
        if let Some(c) = cache.as_ref() {
            if now - c.fetched_at < ttl {
                return Json(json!({
                    "pushname": c.name,
                    "picture": c.picture_url,
                    "connected": state.connected.load(std::sync::atomic::Ordering::Relaxed),
                }));
            }
        }
    }
    // Cache stale/absent: try a fresh lookup through the WhatsApp client.
    let client = state.wa_client.lock().unwrap().clone();
    if let Some(client) = client {
        use whatsapp_rust::wacore::iq::contacts::ProfilePictureType;
        use whatsapp_rust::{ProfilePictureRequest, ProfilePictureTarget};
        let name = {
            let n = client.push_name();
            if n.trim().is_empty() {
                // Never expose the bot's phone number as its public name.
                "WhatsApp bot".to_string()
            } else {
                n
            }
        };
        let mut jids: Vec<whatsapp_rust::Jid> = Vec::new();
        if let Some(pn) = client.pn() {
            jids.push(pn.to_non_ad());
        }
        if let Some(lid) = client.lid() {
            let lid = lid.to_non_ad();
            if !jids.contains(&lid) {
                jids.push(lid);
            }
        }
        let mut picture_url: Option<String> = None;
        'outer: for jid in &jids {
            for ty in [ProfilePictureType::Full, ProfilePictureType::Preview] {
                let outcome = client
                    .pictures()
                    .lookup(
                        ProfilePictureRequest::new(ProfilePictureTarget::Contact(jid), ty)
                            .timeout(Some(std::time::Duration::from_secs(10))),
                    )
                    .await;
                if let Ok(outcome) = outcome {
                    if let Some(pic) = outcome.found() {
                        picture_url = Some(pic.url.clone());
                        break 'outer;
                    }
                }
            }
        }
        let mut cache = state.profile_cache.lock().unwrap();
        *cache = Some(crate::state::ProfileCache {
            name: name.clone(),
            picture_url: picture_url.clone(),
            fetched_at: now,
        });
        return Json(json!({
            "pushname": name,
            "picture": picture_url,
            "connected": state.connected.load(std::sync::atomic::Ordering::Relaxed),
        }));
    }
    // No client yet (still pairing): serve stale cache if any, else fallback.
    if let Some(c) = state.profile_cache.lock().unwrap().clone() {
        let name = if c.name == state.cfg.phone_number || (!c.name.is_empty() && c.name.chars().all(|ch| ch.is_ascii_digit())) {
            "WhatsApp bot".to_string()
        } else {
            c.name.clone()
        };
        return Json(json!({"pushname": name, "picture": c.picture_url, "connected": false}));
    }
    Json(json!({
        "pushname": "WhatsApp bot",
        "picture": Value::Null,
        "connected": false,
    }))
}

/// Public sudoer identities for the special sudo login page: each sudoer's
/// display name (pushname captured from their messages, else WA username)
/// and profile picture URL, server-cached like /api/profile.
async fn sudo_profiles(State(state): State<AppState>) -> Json<Value> {
    use whatsapp_rust::wacore::iq::contacts::ProfilePictureType;
    use whatsapp_rust::{ProfilePictureRequest, ProfilePictureTarget};
    let now = now_ts();
    let ttl = state.cfg.profile_cache_ttl_secs;
    let keys = state.users.list_sudo().await.unwrap_or_default();
    let client = state.wa_client.lock().unwrap().clone();
    let mut out: Vec<Value> = Vec::new();
    for key in &keys {
        // Fresh cache?
        {
            let cache = state.sudo_profiles.lock().unwrap();
            if let Some(c) = cache.get(key) {
                if now - c.fetched_at < ttl {
                    out.push(json!({"user": key, "pushname": c.name, "picture": c.picture_url}));
                    continue;
                }
            }
        }
        let captured = state.user_names.lock().unwrap().get(key).cloned();
        let mut name: Option<String> = captured.clone();
        let mut picture_url: Option<String> = None;
        if let Some(client) = &client {
            let jid_forms: Vec<whatsapp_rust::Jid> = [
                format!("{key}@s.whatsapp.net"),
                format!("{key}@lid"),
            ]
            .iter()
            .filter_map(|s| s.parse().ok())
            .collect();
            // Name fallback: WA username via usync user info.
            if name.is_none() {
                if let Ok(infos) = client.contacts().get_user_info(&jid_forms).await {
                    for info in infos.values() {
                        if let Some(un) = &info.username {
                            name = Some(format!("@{un}"));
                            break;
                        }
                    }
                }
            }
            // Picture: try PN then LID form, preview then full.
            'outer: for jid in &jid_forms {
                for ty in [ProfilePictureType::Full, ProfilePictureType::Preview] {
                    let outcome = client
                        .pictures()
                        .lookup(
                            ProfilePictureRequest::new(ProfilePictureTarget::Contact(&jid.to_non_ad()), ty)
                                .timeout(Some(std::time::Duration::from_secs(10))),
                        )
                        .await;
                    if let Ok(outcome) = outcome {
                        if let Some(pic) = outcome.found() {
                            picture_url = Some(pic.url.clone());
                            break 'outer;
                        }
                    }
                }
            }
        }
        // Never display a raw phone number/LID as the public name.
        let name = name.unwrap_or_else(|| "Sudoer".to_string());
        state.sudo_profiles.lock().unwrap().insert(
            key.clone(),
            crate::state::ProfileCache { name: name.clone(), picture_url: picture_url.clone(), fetched_at: now },
        );
        out.push(json!({"user": key, "pushname": name, "picture": picture_url}));
    }
    Json(json!({"sudoers": out}))
}

async fn healthz(State(state): State<AppState>) -> Json<Value> {
    Json(json!({
        "ok": true,
        "connected": state.connected.load(std::sync::atomic::Ordering::Relaxed),
        "uptime_secs": now_ts() - state.started_at,
        "paused": state.paused.load(std::sync::atomic::Ordering::Relaxed),
    }))
}

async fn stats(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let session = match require_auth(&state, &headers) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let bans = state.users.list_bans().await.map(|v| v.len()).unwrap_or(0);
    let sudoers = state.users.list_sudo().await.map(|v| v.len()).unwrap_or(0);
    Json(json!({
        "media": state.db.count_media().unwrap_or(0),
        "bytes": state.db.total_bytes().unwrap_or(0),
        "bans": bans,
        "sudoers": sudoers,
        "base_url": state.cfg.base_url,
        "connected": state.connected.load(std::sync::atomic::Ordering::Relaxed),
        "paused": state.paused.load(std::sync::atomic::Ordering::Relaxed),
        "uptime_secs": now_ts() - state.started_at,
        "session": {
            "role": if session.role == PanelRole::Owner { "owner" } else { "sudo" },
            "ids": session.ids,
        },
    }))
    .into_response()
}

fn uf_find(parent: &mut HashMap<String, String>, x: &str) -> String {
    match parent.get(x) {
        None => {
            parent.insert(x.to_string(), x.to_string());
            x.to_string()
        }
        Some(p) if p == x => x.to_string(),
        Some(p) => {
            let p = p.clone();
            let r = uf_find(parent, &p);
            parent.insert(x.to_string(), r.clone());
            r
        }
    }
}

fn uf_union(parent: &mut HashMap<String, String>, a: &str, b: &str) {
    if a.is_empty() || b.is_empty() || a == b {
        return;
    }
    let ra = uf_find(parent, a);
    let rb = uf_find(parent, b);
    if ra != rb {
        parent.insert(rb, ra);
    }
}

fn person_mut<'a>(persons: &'a mut HashMap<String, Person>, root: &str) -> &'a mut Person {
    persons.entry(root.to_string()).or_insert_with(|| Person { role: "user".to_string(), ..Default::default() })
}

#[derive(Default)]
struct Person {
    ids: Vec<String>,
    role: String,
    name: Option<String>,
    picture: Option<String>,
    links: i64,
    active_links: i64,
    downloads: i64,
    bytes: i64,
    last_link_at: i64,
    bans_issued: i64,
    banned: Option<Value>,
    sudo_since: i64,
    sudo_added_by: String,
}

fn role_rank(role: &str) -> i32 {
    match role {
        "owner" => 0,
        "dev" => 1,
        "sudo" => 2,
        _ => 3,
    }
}

/// Everyone with recorded activity (owner, devs, sudoers, link creators,
/// ban actors/targets) with per-user stats. PN+LID ids of one person are
/// merged using sender pairs from media rows. Sudo sessions do not see
/// owner entries.
async fn users(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let session = match require_auth(&state, &headers) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let owner_session = session.role == PanelRole::Owner;
    let now = now_ts();

    let link_stats = state.db.media_stats_by_sender(now).unwrap_or_default();

    // Merge PN<->LID pairs seen on media rows (one person, two ids).
    let mut parent: HashMap<String, String> = HashMap::new();
    for s in &link_stats {
        uf_union(&mut parent, &s.pn, &s.lid);
    }
    let canon = |parent: &mut HashMap<String, String>, id: &str| -> String {
        if id.is_empty() { String::new() } else { uf_find(parent, id) }
    };

    let mut persons: HashMap<String, Person> = HashMap::new();
    for s in &link_stats {
        let key = if !s.pn.is_empty() { &s.pn } else { &s.lid };
        let root = canon(&mut parent, key);
        let p = person_mut(&mut persons, &root);
        for id in [&s.pn, &s.lid] {
            if !id.is_empty() && !p.ids.contains(&id.to_string()) {
                p.ids.push(id.to_string());
            }
        }
        p.links += s.links;
        p.active_links += s.active_links;
        p.downloads += s.downloads;
        p.bytes += s.bytes;
        p.last_link_at = p.last_link_at.max(s.last_created_at);
    }

    for id in &state.cfg.owners {
        let root = canon(&mut parent, id);
        let p = person_mut(&mut persons, &root);
        if !p.ids.contains(id) { p.ids.push(id.clone()); }
        p.role = "owner".to_string();
    }
    for id in &state.cfg.devs {
        let root = canon(&mut parent, id);
        let p = person_mut(&mut persons, &root);
        if !p.ids.contains(id) { p.ids.push(id.clone()); }
        if role_rank(&p.role) > role_rank("dev") { p.role = "dev".to_string(); }
    }
    for row in state.users.list_sudo_detailed().await.unwrap_or_default() {
        let root = canon(&mut parent, &row.user_key);
        let p = person_mut(&mut persons, &root);
        if !p.ids.contains(&row.user_key) { p.ids.push(row.user_key.clone()); }
        if role_rank(&p.role) > role_rank("sudo") { p.role = "sudo".to_string(); }
        if row.created_at > 0 && (p.sudo_since == 0 || row.created_at < p.sudo_since) {
            p.sudo_since = row.created_at;
        }
        if p.sudo_added_by.is_empty() && !row.added_by.is_empty() {
            p.sudo_added_by = row.added_by.clone();
        }
    }

    let bans = state.users.list_bans().await.unwrap_or_default();
    let owner_fallback = state.cfg.owners.iter().next().cloned().unwrap_or_default();
    for b in &bans {
        let troot = canon(&mut parent, &b.user_key);
        let p = person_mut(&mut persons, &troot);
        if !p.ids.contains(&b.user_key) { p.ids.push(b.user_key.clone()); }
        p.banned = Some(json!({
            "by_owner": b.by_owner, "banned_by": b.banned_by,
            "reason": b.reason, "created_at": b.created_at,
        }));
        let actor_key = if !b.banned_by.is_empty() { b.banned_by.clone() } else if b.by_owner { owner_fallback.clone() } else { String::new() };
        if !actor_key.is_empty() {
            let aroot = canon(&mut parent, &actor_key);
            let p = person_mut(&mut persons, &aroot);
            if !p.ids.contains(&actor_key) { p.ids.push(actor_key.clone()); }
            p.bans_issued += 1;
        }
    }

    // Display names from pushnames captured on incoming messages.
    let names = state.db.list_user_names().unwrap_or_default();
    let mut mem_names = state.user_names.lock().unwrap().clone();
    mem_names.extend(names);
    for p in persons.values_mut() {
        if p.name.is_none() {
            for id in &p.ids {
                if let Some(n) = mem_names.get(id) {
                    if !n.is_empty() {
                        p.name = Some(n.clone());
                        break;
                    }
                }
            }
        }
        if p.role.is_empty() { p.role = "user".to_string(); }
    }

    // Pictures: sudoer cache has them; fetch (and cache) for owners too.
    {
        let cache = state.sudo_profiles.lock().unwrap();
        for p in persons.values_mut() {
            for id in &p.ids {
                if let Some(c) = cache.get(id) {
                    if p.picture.is_none() { p.picture = c.picture_url.clone(); }
                    if p.name.is_none() && c.name != "Sudoer" { p.name = Some(c.name.clone()); }
                }
            }
        }
    }
    let client = state.wa_client.lock().unwrap().clone();
    if let Some(client) = &client {
        use whatsapp_rust::wacore::iq::contacts::ProfilePictureType;
        use whatsapp_rust::{ProfilePictureRequest, ProfilePictureTarget};
        let ttl = state.cfg.profile_cache_ttl_secs;
        for p in persons.values_mut() {
            if p.role != "owner" || p.picture.is_some() { continue; }
            let stale = p.ids.iter().all(|id| {
                state.sudo_profiles.lock().unwrap()
                    .get(id).map(|c| now - c.fetched_at >= ttl).unwrap_or(true)
            });
            if !stale { continue; }
            let mut picture_url: Option<String> = None;
            'outer: for id in &p.ids {
                for form in [format!("{id}@s.whatsapp.net"), format!("{id}@lid")] {
                    let Ok(jid) = form.parse::<whatsapp_rust::Jid>() else { continue };
                    for ty in [ProfilePictureType::Full, ProfilePictureType::Preview] {
                        let outcome = client.pictures().lookup(
                            ProfilePictureRequest::new(ProfilePictureTarget::Contact(&jid.to_non_ad()), ty)
                                .timeout(Some(std::time::Duration::from_secs(10))),
                        ).await;
                        if let Ok(outcome) = outcome {
                            if let Some(pic) = outcome.found() {
                                picture_url = Some(pic.url.clone());
                                break 'outer;
                            }
                        }
                    }
                }
            }
            if p.picture.is_none() { p.picture = picture_url.clone(); }
            if let Some(first) = p.ids.first() {
                state.sudo_profiles.lock().unwrap().insert(
                    first.clone(),
                    crate::state::ProfileCache {
                        name: p.name.clone().unwrap_or_else(|| "Owner".to_string()),
                        picture_url,
                        fetched_at: now,
                    },
                );
            }
        }
    }

    let session_ids: HashSet<String> = session.ids.iter().cloned().collect();
    let mut out: Vec<(String, Person)> = persons.into_iter().collect();
    if !owner_session {
        out.retain(|(_, p)| p.role != "owner");
    }
    out.sort_by(|a, b| {
        role_rank(&a.1.role).cmp(&role_rank(&b.1.role))
            .then(b.1.links.cmp(&a.1.links))
            .then(a.0.cmp(&b.0))
    });
    Json(json!({
        "users": out.iter().map(|(root, p)| json!({
            "ids": p.ids,
            "primary": root,
            "role": p.role,
            "name": p.name,
            "picture": p.picture,
            "links": p.links,
            "active_links": p.active_links,
            "downloads": p.downloads,
            "bytes": p.bytes,
            "last_link_at": p.last_link_at,
            "bans_issued": p.bans_issued,
            "banned": p.banned,
            "sudo_since": p.sudo_since,
            "sudo_added_by": p.sudo_added_by,
            "is_self": p.ids.iter().any(|i| session_ids.contains(i)),
        })).collect::<Vec<_>>(),
        "total_links": link_stats.iter().map(|s| s.links).sum::<i64>(),
    }))
    .into_response()
}

#[derive(Deserialize)]
struct PageQuery {
    limit: Option<i64>,
    offset: Option<i64>,
    q: Option<String>,
}

fn media_json(state: &AppState, m: &crate::db::MediaRow) -> Value {
    json!({
        "id": m.id,
        "token": m.token,
        "link_name": m.link_name,
        "url": state.cfg.media_url(&m.token, &m.link_name),
        "file_name": m.file_name,
        "mime": m.mime,
        "size": m.size,
        "chat_jid": m.chat_jid,
        "sender_jid": m.sender_jid,
        "sender_pn": m.sender_pn,
        "sender_lid": m.sender_lid,
        "wa_msg_id": m.wa_msg_id,
        "caption": m.caption,
        "created_at": m.created_at,
        "expires_at": m.expires_at,
        "revoked": m.revoked,
        "deferred": m.deferred,
        "downloads": m.downloads,
        "last_downloaded_at": m.last_downloaded_at,
    })
}

async fn list_media(State(state): State<AppState>, headers: HeaderMap, Query(q): Query<PageQuery>) -> Response {
    let _session = match require_auth(&state, &headers) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let limit = q.limit.unwrap_or(100).clamp(1, 500);
    let offset = q.offset.unwrap_or(0).max(0);
    let query = q.q.unwrap_or_default();
    let total = state.db.count_media().unwrap_or(0);
    match state.db.list_media(limit, offset, &query) {
        Ok(rows) => Json(json!({
            "media": rows.iter().map(|m| media_json(&state, m)).collect::<Vec<_>>(),
            "total": total, "limit": limit, "offset": offset,
        }))
        .into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": e.to_string()}))).into_response(),
    }
}

/// Resolve a row's stored file (basename only in the DB) under MEDIA_DIR.
fn stored_file(state: &AppState, row: &crate::db::MediaRow) -> std::path::PathBuf {
    let base = std::path::Path::new(&row.stored_path)
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| row.stored_path.clone());
    state.cfg.media_dir.join(base)
}

async fn delete_media(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<i64>) -> Response {
    let session = match require_auth(&state, &headers) {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Ok(Some(row)) = state.db.media_by_id(id) {
        if !sudo_can_touch(&state, &session, &row) {
            return forbidden();
        }
    }
    match state.db.delete_media_row(id) {
        Ok(Some(row)) => {
            let _ = std::fs::remove_file(stored_file(&state, &row));
            Json(json!({"ok": true, "deleted": row.id})).into_response()
        }
        Ok(None) => (StatusCode::NOT_FOUND, Json(json!({"error": "not found"}))).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": e.to_string()}))).into_response(),
    }
}

async fn revoke_media(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<i64>, revoked: bool) -> Response {
    let session = match require_auth(&state, &headers) {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Ok(Some(row)) = state.db.media_by_id(id) {
        if !sudo_can_touch(&state, &session, &row) {
            return forbidden();
        }
    }
    match state.db.set_revoked(id, revoked) {
        Ok(true) => Json(json!({"ok": true, "revoked": revoked})).into_response(),
        Ok(false) => (StatusCode::NOT_FOUND, Json(json!({"error": "not found"}))).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": e.to_string()}))).into_response(),
    }
}

#[derive(Deserialize)]
struct ExtendBody {
    duration: Option<String>,
    ttl_secs: Option<i64>,
}

async fn extend_media(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<i64>, Json(body): Json<ExtendBody>) -> Response {
    let session = match require_auth(&state, &headers) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let ttl: i64 = if let Some(d) = body.duration.as_deref() {
        match parse_duration(d) {
            Some(v) => v,
            None => return (StatusCode::BAD_REQUEST, Json(json!({"error": format!("bad duration: {d} (try 5h, 30m, 2d, 0 = never)")}))).into_response(),
        }
    } else if let Some(s) = body.ttl_secs {
        s
    } else {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": "duration required"}))).into_response();
    };
    if let Ok(Some(row)) = state.db.media_by_id(id) {
        if !sudo_can_touch(&state, &session, &row) {
            return forbidden();
        }
    }
    let expires_at = if ttl < 0 { 0 } else { now_ts() + ttl };
    match state.db.extend_media(id, expires_at) {
        Ok(true) => Json(json!({"ok": true, "expires_at": expires_at})).into_response(),
        Ok(false) => (StatusCode::NOT_FOUND, Json(json!({"error": "not found"}))).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": e.to_string()}))).into_response(),
    }
}

async fn list_bans(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let _session = match require_auth(&state, &headers) {
        Ok(s) => s,
        Err(r) => return r,
    };
    match state.users.list_bans().await {
        Ok(rows) => Json(json!({
            "bans": rows.iter().map(|b| json!({
                "user": b.user_key, "by_owner": b.by_owner, "banned_by": b.banned_by,
                "reason": b.reason, "created_at": b.created_at,
            })).collect::<Vec<_>>()
        }))
        .into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": e.to_string()}))).into_response(),
    }
}

#[derive(Deserialize)]
struct BanBody {
    user: String,
    reason: Option<String>,
}

fn clean_user_id(raw: &str) -> String {
    raw.trim().trim_start_matches('@').trim_start_matches('+').trim().to_string()
}

async fn add_ban(State(state): State<AppState>, headers: HeaderMap, Json(body): Json<BanBody>) -> Response {
    let session = match require_auth(&state, &headers) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let user = clean_user_id(&body.user);
    if user.is_empty() || !user.chars().all(|c| c.is_ascii_digit()) {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": "user must be a numeric id (phone number or LID)"}))).into_response();
    }
    if state.cfg.owners.contains(&user) {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": "cannot ban an owner"}))).into_response();
    }
    if session.role == PanelRole::Sudo && state.users.is_sudo(std::slice::from_ref(&user)).await {
        return (StatusCode::FORBIDDEN, Json(json!({"error": "sudo panel sessions cannot ban sudoers"}))).into_response();
    }
    let reason = body.reason.unwrap_or_default();
    match state.users.ban_user(&user, true, "panel", &reason, now_ts()).await {
        Ok(()) => Json(json!({"ok": true, "user": user})).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": e.to_string()}))).into_response(),
    }
}

async fn remove_ban(State(state): State<AppState>, headers: HeaderMap, Path(user): Path<String>) -> Response {
    let session = match require_auth(&state, &headers) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let user = clean_user_id(&user);
    if session.role == PanelRole::Sudo {
        if let Ok(Some(row)) = state.users.ban_row(&user).await {
            if row.by_owner {
                return (StatusCode::FORBIDDEN, Json(json!({"error": "only the owner can lift an owner's ban"}))).into_response();
            }
        }
        if state.users.is_sudo(std::slice::from_ref(&user)).await {
            return (StatusCode::FORBIDDEN, Json(json!({"error": "sudo panel sessions cannot unban sudoers"}))).into_response();
        }
    }
    match state.users.unban_user(&user).await {
        Ok(true) => Json(json!({"ok": true})).into_response(),
        Ok(false) => (StatusCode::NOT_FOUND, Json(json!({"error": "not banned"}))).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": e.to_string()}))).into_response(),
    }
}

async fn list_sudo(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let _session = match require_auth(&state, &headers) {
        Ok(s) => s,
        Err(r) => return r,
    };
    Json(json!({"sudoers": state.users.list_sudo().await.unwrap_or_default()})).into_response()
}

/// Fetch a deferred media file from WhatsApp now (first download), save it
/// locally, and clear the deferred flag. The stored CDN refs may have expired
/// since the link was created, in which case this returns Err.
async fn materialize(state: &AppState, row: &crate::db::MediaRow) -> anyhow::Result<()> {
    use whatsapp_rust::download::DownloadLimits;
    use whatsapp_rust::waproto::whatsapp as wa;
    let client = state
        .wa_client
        .lock()
        .unwrap()
        .clone()
        .ok_or_else(|| anyhow::anyhow!("bot not ready"))?;
    let opt = |s: &String| if s.is_empty() { None } else { Some(s.clone()) };
    let bytes = match row.wa_kind.as_str() {
        "image" => {
            let mut m = wa::message::ImageMessage::default();
            m.url = opt(&row.wa_url);
            m.direct_path = opt(&row.wa_direct_path);
            m.media_key = Some(row.wa_media_key.clone());
            m.file_enc_sha256 = Some(row.wa_file_enc_sha256.clone());
            m.file_sha256 = Some(row.wa_file_sha256.clone());
            m.file_length = Some(row.size.max(0) as u64);
            m.mimetype = opt(&row.mime);
            client.download(&m, DownloadLimits::default()).await
        }
        "video" => {
            let mut m = wa::message::VideoMessage::default();
            m.url = opt(&row.wa_url);
            m.direct_path = opt(&row.wa_direct_path);
            m.media_key = Some(row.wa_media_key.clone());
            m.file_enc_sha256 = Some(row.wa_file_enc_sha256.clone());
            m.file_sha256 = Some(row.wa_file_sha256.clone());
            m.file_length = Some(row.size.max(0) as u64);
            m.mimetype = opt(&row.mime);
            client.download(&m, DownloadLimits::default()).await
        }
        "document" => {
            let mut m = wa::message::DocumentMessage::default();
            m.url = opt(&row.wa_url);
            m.direct_path = opt(&row.wa_direct_path);
            m.media_key = Some(row.wa_media_key.clone());
            m.file_enc_sha256 = Some(row.wa_file_enc_sha256.clone());
            m.file_sha256 = Some(row.wa_file_sha256.clone());
            m.file_length = Some(row.size.max(0) as u64);
            m.mimetype = opt(&row.mime);
            client.download(&m, DownloadLimits::default()).await
        }
        "audio" => {
            let mut m = wa::message::AudioMessage::default();
            m.url = opt(&row.wa_url);
            m.direct_path = opt(&row.wa_direct_path);
            m.media_key = Some(row.wa_media_key.clone());
            m.file_enc_sha256 = Some(row.wa_file_enc_sha256.clone());
            m.file_sha256 = Some(row.wa_file_sha256.clone());
            m.file_length = Some(row.size.max(0) as u64);
            m.mimetype = opt(&row.mime);
            client.download(&m, DownloadLimits::default()).await
        }
        "sticker" => {
            let mut m = wa::message::StickerMessage::default();
            m.url = opt(&row.wa_url);
            m.direct_path = opt(&row.wa_direct_path);
            m.media_key = Some(row.wa_media_key.clone());
            m.file_enc_sha256 = Some(row.wa_file_enc_sha256.clone());
            m.file_sha256 = Some(row.wa_file_sha256.clone());
            m.file_length = Some(row.size.max(0) as u64);
            m.mimetype = opt(&row.mime);
            client.download(&m, DownloadLimits::default()).await
        }
        other => return Err(anyhow::anyhow!("unknown deferred kind {other}")),
    }
    .map_err(|e| anyhow::anyhow!("whatsapp download failed: {e:?}"))?;
    let path = stored_file(state, row);
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }
    tokio::fs::write(&path, &bytes).await?;
    let _ = state.db.set_materialized(row.id);
    Ok(())
}

/// Public download endpoint: /d/<token>[?inline=1]
async fn download(State(state): State<AppState>, Path(token): Path<String>, Query(q): Query<HashMap<String, String>>, headers: HeaderMap) -> Response {
    let row = match state.db.media_by_token(&token) {
        Ok(Some(r)) => r,
        Ok(None) => return (StatusCode::NOT_FOUND, "link not found").into_response(),
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    };
    serve_media(state, row, q, headers).await
}

/// Named download endpoint: /n/<name>[?inline=1] (sudo/owner-created slugs).
async fn download_named(State(state): State<AppState>, Path(name): Path<String>, Query(q): Query<HashMap<String, String>>, headers: HeaderMap) -> Response {
    let row = match state.db.media_by_name(&name) {
        Ok(Some(r)) => r,
        Ok(None) => return (StatusCode::NOT_FOUND, "link not found").into_response(),
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    };
    serve_media(state, row, q, headers).await
}

async fn serve_media(state: AppState, row: crate::db::MediaRow, q: HashMap<String, String>, headers: HeaderMap) -> Response {
    let now = now_ts();
    if row.revoked {
        return (StatusCode::GONE, "link revoked").into_response();
    }
    if row.expires_at != 0 && row.expires_at <= now {
        let _ = state.db.delete_media_row(row.id);
        let _ = std::fs::remove_file(stored_file(&state, &row));
        return (StatusCode::GONE, format!("link expired at {}", fmt_ts(row.expires_at))).into_response();
    }
    let inline = q.get("inline").map(|v| v == "1" || v == "true").unwrap_or(false);
    if row.deferred {
        match materialize(&state, &row).await {
            Ok(()) => {}
            Err(e) => {
                tracing::warn!("deferred materialize failed for token {}: {e:?}", row.token);
                return (StatusCode::BAD_GATEWAY, "media temporarily unavailable: fetching from WhatsApp failed (the source may have expired); try again shortly").into_response();
            }
        }
    }
    let file_path = stored_file(&state, &row);
    if !file_path.is_file() {
        return (StatusCode::NOT_FOUND, "file missing").into_response();
    }
    state.db.bump_download(row.id, now);

    // ServeFile gives Range support; rebuild a minimal request for it.
    let req = axum::http::Request::builder()
        .method("GET")
        .uri("/")
        .body(Body::empty())
        .unwrap();
    // Forward Range header if present by rebuilding with headers.
    let req = if let Some(range) = headers.get(header::RANGE) {
        let mut b = axum::http::Request::builder().method("GET").uri("/");
        if let Ok(v) = range.to_str() {
            b = b.header(header::RANGE, v);
        }
        b.body(Body::empty()).unwrap()
    } else {
        req
    };
    match tower_http::services::ServeFile::new(file_path).oneshot(req).await {
        Ok(resp) => {
            let mut resp = resp.map(Body::new);
            let disp = if inline { "inline" } else { "attachment" };
            let fname = row.file_name.replace('"', "'");
            resp.headers_mut().insert(
                header::CONTENT_DISPOSITION,
                format!("{disp}; filename=\"{fname}\"").parse().unwrap(),
            );
            if !row.mime.is_empty() {
                if let Ok(v) = row.mime.parse() {
                    resp.headers_mut().insert(header::CONTENT_TYPE, v);
                }
            }
            resp
        }
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, format!("file missing: {e}")).into_response(),
    }
}

async fn sudo_page() -> Response {
    let mut resp = axum::response::Html(include_str!("sudo.html")).into_response();
    resp.headers_mut().insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    resp
}

async fn panel() -> Response {
    let mut resp = axum::response::Html(include_str!("panel.html")).into_response();
    resp.headers_mut().insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    resp
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/", get(|| async { Redirect::permanent("/panel") }))
        .route("/panel", get(panel))
        .route("/healthz", get(healthz))
        .route("/api/profile", get(profile))
        .route("/api/sudo-profiles", get(sudo_profiles))
        .route("/d/{token}", get(download))
        .route("/n/{name}", get(download_named))
        .route("/sudo", get(sudo_page))
        .route("/api/login", post(login))
        .route("/api/otp/login", post(otp_login))
        .route("/api/otp/request", post(otp_request))
        .route("/api/logout", post(logout))
        .route("/api/stats", get(stats))
        .route("/api/media", get(list_media))
        .route("/api/media/{id}", axum::routing::delete(delete_media))
        .route("/api/media/{id}/revoke", post(|s, h, p| revoke_media(s, h, p, true)))
        .route("/api/media/{id}/unrevoke", post(|s, h, p| revoke_media(s, h, p, false)))
        .route("/api/media/{id}/extend", post(extend_media))
        .route("/api/bans", get(list_bans).post(add_ban))
        .route("/api/bans/{user}", axum::routing::delete(remove_ban))
        .route("/api/sudo", get(list_sudo))
        .route("/api/users", get(users))
        .with_state(state)
}
