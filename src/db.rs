use rusqlite::{params, Connection};
use std::path::Path;
use std::sync::Mutex;

#[derive(Debug, Clone)]
pub struct MediaRow {
    pub id: i64,
    pub token: String,
    pub file_name: String,
    pub stored_path: String,
    pub mime: String,
    pub size: i64,
    pub chat_jid: String,
    pub sender_jid: String,
    pub sender_pn: String,
    pub sender_lid: String,
    pub wa_msg_id: String,
    pub caption: String,
    pub created_at: i64,
    pub expires_at: i64, // 0 = never
    pub revoked: bool,
    pub downloads: i64,
    pub last_downloaded_at: i64,
    /// Bytes not saved yet: only WhatsApp CDN refs are stored and the file is
    /// fetched from WhatsApp on first download (see LINK_DEFER_BELOW).
    pub deferred: bool,
    pub wa_kind: String,
    pub wa_direct_path: String,
    pub wa_url: String,
    pub wa_media_key: Vec<u8>,
    pub wa_file_enc_sha256: Vec<u8>,
    pub wa_file_sha256: Vec<u8>,
    /// Custom slug for named links (`/n/<link_name>`); empty = unnamed token link.
    pub link_name: String,
}

#[derive(Debug, Clone)]
pub struct SudoRow {
    pub user_key: String,
    pub added_by: String,
    pub created_at: i64,
}

/// Aggregate link activity for one media creator (sender pn/lid pair).
#[derive(Debug, Clone)]
pub struct SenderStats {
    pub pn: String,
    pub lid: String,
    pub links: i64,
    pub active_links: i64,
    pub downloads: i64,
    pub bytes: i64,
    pub last_created_at: i64,
}

#[derive(Debug, Clone)]
pub struct BanRow {
    pub user_key: String,
    pub by_owner: bool,
    pub banned_by: String,
    pub reason: String,
    pub created_at: i64,
}

pub struct Db {
    conn: Mutex<Connection>,
}

const MEDIA_COLS: &str = "id, token, file_name, stored_path, mime, size, chat_jid, sender_jid, sender_pn, sender_lid, wa_msg_id, caption, created_at, expires_at, revoked, downloads, last_downloaded_at, deferred, wa_kind, wa_direct_path, wa_url, wa_media_key, wa_file_enc_sha256, wa_file_sha256, link_name";

fn media_from(row: &rusqlite::Row) -> rusqlite::Result<MediaRow> {
    Ok(MediaRow {
        id: row.get(0)?,
        token: row.get(1)?,
        file_name: row.get(2)?,
        stored_path: row.get(3)?,
        mime: row.get(4)?,
        size: row.get(5)?,
        chat_jid: row.get(6)?,
        sender_jid: row.get(7)?,
        sender_pn: row.get(8)?,
        sender_lid: row.get(9)?,
        wa_msg_id: row.get(10)?,
        caption: row.get(11)?,
        created_at: row.get(12)?,
        expires_at: row.get(13)?,
        revoked: row.get::<_, i64>(14)? != 0,
        downloads: row.get(15)?,
        last_downloaded_at: row.get(16)?,
        deferred: row.get::<_, i64>(17).unwrap_or(0) != 0,
        wa_kind: row.get(18).unwrap_or_default(),
        wa_direct_path: row.get(19).unwrap_or_default(),
        wa_url: row.get(20).unwrap_or_default(),
        wa_media_key: row.get::<_, Option<Vec<u8>>>(21).ok().flatten().unwrap_or_default(),
        wa_file_enc_sha256: row.get::<_, Option<Vec<u8>>>(22).ok().flatten().unwrap_or_default(),
        wa_file_sha256: row.get::<_, Option<Vec<u8>>>(23).ok().flatten().unwrap_or_default(),
        link_name: row.get(24).unwrap_or_default(),
    })
}

impl Db {
    pub fn open(path: &Path) -> anyhow::Result<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let conn = Connection::open(path)?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS media (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                token TEXT NOT NULL UNIQUE,
                file_name TEXT NOT NULL,
                stored_path TEXT NOT NULL,
                mime TEXT NOT NULL DEFAULT '',
                size INTEGER NOT NULL DEFAULT 0,
                chat_jid TEXT NOT NULL DEFAULT '',
                sender_jid TEXT NOT NULL DEFAULT '',
                sender_pn TEXT NOT NULL DEFAULT '',
                sender_lid TEXT NOT NULL DEFAULT '',
                wa_msg_id TEXT NOT NULL DEFAULT '',
                caption TEXT NOT NULL DEFAULT '',
                created_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL DEFAULT 0,
                revoked INTEGER NOT NULL DEFAULT 0,
                downloads INTEGER NOT NULL DEFAULT 0,
                last_downloaded_at INTEGER NOT NULL DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS idx_media_token ON media(token);
            CREATE INDEX IF NOT EXISTS idx_media_sender ON media(sender_pn, sender_lid);
            CREATE TABLE IF NOT EXISTS bans (
                user_key TEXT PRIMARY KEY,
                by_owner INTEGER NOT NULL DEFAULT 0,
                banned_by TEXT NOT NULL DEFAULT '',
                reason TEXT NOT NULL DEFAULT '',
                created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS sudoers (
                user_key TEXT PRIMARY KEY,
                added_by TEXT NOT NULL DEFAULT '',
                created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS disabled_chats (
                chat_key TEXT PRIMARY KEY,
                created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS seen_users (
                user_key TEXT PRIMARY KEY,
                pushname TEXT NOT NULL DEFAULT '',
                updated_at INTEGER NOT NULL DEFAULT 0
            );",
        )?;
        // Migration: deferred-download columns (added after first release).
        {
            let mut cols: Vec<String> = Vec::new();
            {
                let mut stmt = conn.prepare("PRAGMA table_info(media)")?;
                let rows = stmt.query_map([], |r| r.get::<_, String>(1))?;
                for r in rows {
                    cols.push(r?);
                }
            }
            for (col, ty) in [
                ("deferred", "INTEGER NOT NULL DEFAULT 0"),
                ("wa_kind", "TEXT NOT NULL DEFAULT ''"),
                ("wa_direct_path", "TEXT NOT NULL DEFAULT ''"),
                ("wa_url", "TEXT NOT NULL DEFAULT ''"),
                ("wa_media_key", "BLOB"),
                ("wa_file_enc_sha256", "BLOB"),
                ("wa_file_sha256", "BLOB"),
                ("link_name", "TEXT NOT NULL DEFAULT ''"),
            ] {
                if !cols.contains(&col.to_string()) {
                    conn.execute(&format!("ALTER TABLE media ADD COLUMN {col} {ty}"), [])?;
                }
            }
        }
        conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_media_link_name ON media(link_name) WHERE link_name != ''", [])?;
        Ok(Self { conn: Mutex::new(conn) })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }

    // ---- media ----

    #[allow(clippy::too_many_arguments)]
    pub fn insert_media(
        &self,
        token: &str,
        file_name: &str,
        stored_path: &str,
        mime: &str,
        size: i64,
        chat_jid: &str,
        sender_jid: &str,
        sender_pn: &str,
        sender_lid: &str,
        wa_msg_id: &str,
        caption: &str,
        created_at: i64,
        expires_at: i64,
        link_name: &str,
    ) -> anyhow::Result<i64> {
        let conn = self.lock();
        conn.execute(
            "INSERT INTO media (token, file_name, stored_path, mime, size, chat_jid, sender_jid, sender_pn, sender_lid, wa_msg_id, caption, created_at, expires_at, link_name) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)",
            params![token, file_name, stored_path, mime, size, chat_jid, sender_jid, sender_pn, sender_lid, wa_msg_id, caption, created_at, expires_at, link_name],
        )?;
        Ok(conn.last_insert_rowid())
    }

    /// Insert a deferred row: no local file yet, only WhatsApp CDN refs.
    #[allow(clippy::too_many_arguments)]
    pub fn insert_media_deferred(
        &self,
        token: &str,
        file_name: &str,
        stored_path: &str,
        mime: &str,
        size: i64,
        chat_jid: &str,
        sender_jid: &str,
        sender_pn: &str,
        sender_lid: &str,
        wa_msg_id: &str,
        caption: &str,
        created_at: i64,
        expires_at: i64,
        wa_kind: &str,
        wa_direct_path: &str,
        wa_url: &str,
        wa_media_key: &[u8],
        wa_file_enc_sha256: &[u8],
        wa_file_sha256: &[u8],
        link_name: &str,
    ) -> anyhow::Result<i64> {
        let conn = self.lock();
        conn.execute(
            "INSERT INTO media (token, file_name, stored_path, mime, size, chat_jid, sender_jid, sender_pn, sender_lid, wa_msg_id, caption, created_at, expires_at, deferred, wa_kind, wa_direct_path, wa_url, wa_media_key, wa_file_enc_sha256, wa_file_sha256, link_name) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,1,?14,?15,?16,?17,?18,?19,?20)",
            params![token, file_name, stored_path, mime, size, chat_jid, sender_jid, sender_pn, sender_lid, wa_msg_id, caption, created_at, expires_at, wa_kind, wa_direct_path, wa_url, wa_media_key, wa_file_enc_sha256, wa_file_sha256, link_name],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn media_by_name(&self, name: &str) -> anyhow::Result<Option<MediaRow>> {
        if name.is_empty() {
            return Ok(None);
        }
        let conn = self.lock();
        let mut stmt = conn.prepare(&format!("SELECT {MEDIA_COLS} FROM media WHERE link_name = ?1"))?;
        let mut rows = stmt.query_map(params![name], media_from)?;
        Ok(rows.next().transpose()?)
    }

    pub fn set_materialized(&self, id: i64) -> anyhow::Result<()> {
        let conn = self.lock();
        conn.execute("UPDATE media SET deferred = 0 WHERE id = ?1", params![id])?;
        Ok(())
    }

    pub fn media_by_token(&self, token: &str) -> anyhow::Result<Option<MediaRow>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(&format!("SELECT {MEDIA_COLS} FROM media WHERE token = ?1"))?;
        let mut rows = stmt.query_map(params![token], media_from)?;
        Ok(rows.next().transpose()?)
    }

    pub fn media_by_id(&self, id: i64) -> anyhow::Result<Option<MediaRow>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(&format!("SELECT {MEDIA_COLS} FROM media WHERE id = ?1"))?;
        let mut rows = stmt.query_map(params![id], media_from)?;
        Ok(rows.next().transpose()?)
    }

    pub fn list_media(&self, limit: i64, offset: i64, query: &str) -> anyhow::Result<Vec<MediaRow>> {
        let conn = self.lock();
        let like = format!("%{}%", query.replace('%', "\\%").replace('_', "\\_"));
        let mut stmt = conn.prepare(&format!(
            "SELECT {MEDIA_COLS} FROM media WHERE file_name LIKE ?1 ESCAPE '\\' OR token LIKE ?1 ESCAPE '\\' OR sender_pn LIKE ?1 ESCAPE '\\' OR sender_lid LIKE ?1 ESCAPE '\\' OR chat_jid LIKE ?1 ESCAPE '\\' ORDER BY id DESC LIMIT ?2 OFFSET ?3"
        ))?;
        let rows = stmt.query_map(params![like, limit, offset], media_from)?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    pub fn list_media_by_sender(&self, pn: &str, lid: &str, limit: i64) -> anyhow::Result<Vec<MediaRow>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(&format!(
            "SELECT {MEDIA_COLS} FROM media WHERE (sender_pn = ?1 AND ?1 != '') OR (sender_lid = ?2 AND ?2 != '') ORDER BY id DESC LIMIT ?3"
        ))?;
        let rows = stmt.query_map(params![pn, lid, limit], media_from)?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    /// Per-creator aggregates. Rows are grouped by sender PN when present,
    /// else LID; MAX() recovers the paired id from rows that carry both.
    pub fn media_stats_by_sender(&self, now: i64) -> anyhow::Result<Vec<SenderStats>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT MAX(sender_pn), MAX(sender_lid), COUNT(*), \
             SUM(CASE WHEN revoked = 0 AND (expires_at = 0 OR expires_at > ?1) THEN 1 ELSE 0 END), \
             COALESCE(SUM(downloads), 0), COALESCE(SUM(size), 0), MAX(created_at) \
             FROM media GROUP BY CASE WHEN sender_pn != '' THEN sender_pn ELSE sender_lid END",
        )?;
        let rows = stmt.query_map(params![now], |r| Ok(SenderStats {
            pn: r.get(0)?,
            lid: r.get(1)?,
            links: r.get(2)?,
            active_links: r.get(3)?,
            downloads: r.get(4)?,
            bytes: r.get(5)?,
            last_created_at: r.get(6)?,
        }))?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    pub fn count_media(&self) -> anyhow::Result<i64> {
        let conn = self.lock();
        Ok(conn.query_row("SELECT COUNT(*) FROM media", [], |r| r.get(0))?)
    }

    pub fn total_bytes(&self) -> anyhow::Result<i64> {
        let conn = self.lock();
        Ok(conn.query_row("SELECT COALESCE(SUM(size),0) FROM media", [], |r| r.get::<_, i64>(0))?)
    }

    pub fn set_revoked(&self, id: i64, revoked: bool) -> anyhow::Result<bool> {
        let conn = self.lock();
        Ok(conn.execute("UPDATE media SET revoked = ?1 WHERE id = ?2", params![revoked as i64, id])? > 0)
    }

    pub fn delete_media_row(&self, id: i64) -> anyhow::Result<Option<MediaRow>> {
        let row = self.media_by_id(id)?;
        if row.is_some() {
            let conn = self.lock();
            conn.execute("DELETE FROM media WHERE id = ?1", params![id])?;
        }
        Ok(row)
    }

    pub fn bump_download(&self, id: i64, now: i64) {
        let conn = self.lock();
        let _ = conn.execute(
            "UPDATE media SET downloads = downloads + 1, last_downloaded_at = ?1 WHERE id = ?2",
            params![now, id],
        );
    }

    /// Delete expired rows; returns their stored paths (files to unlink).
    pub fn purge_expired(&self, now: i64) -> anyhow::Result<Vec<String>> {
        let conn = self.lock();
        let mut stmt = conn.prepare("SELECT id, stored_path FROM media WHERE expires_at != 0 AND expires_at <= ?1")?;
        let rows = stmt.query_map(params![now], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))?;
        let items: Vec<(i64, String)> = rows.collect::<Result<Vec<_>, _>>()?;
        drop(stmt);
        for (id, _) in &items {
            conn.execute("DELETE FROM media WHERE id = ?1", params![id])?;
        }
        Ok(items.into_iter().map(|(_, p)| p).collect())
    }

    pub fn extend_media(&self, id: i64, expires_at: i64) -> anyhow::Result<bool> {
        let conn = self.lock();
        Ok(conn.execute("UPDATE media SET expires_at = ?1, revoked = 0 WHERE id = ?2", params![expires_at, id])? > 0)
    }

    // ---- bans / sudoers / disabled chats ----
    // user keys are bare numeric user parts (PN or LID); a ban/sudo row is
    // written for every known id of the user, mirroring neon_bot's PN+LID pairs.

    pub fn ban_user(&self, user_key: &str, by_owner: bool, banned_by: &str, reason: &str, now: i64) -> anyhow::Result<()> {
        let conn = self.lock();
        conn.execute(
            "INSERT INTO bans (user_key, by_owner, banned_by, reason, created_at) VALUES (?1,?2,?3,?4,?5) ON CONFLICT(user_key) DO UPDATE SET by_owner=excluded.by_owner, banned_by=excluded.banned_by, reason=excluded.reason",
            params![user_key, by_owner as i64, banned_by, reason, now],
        )?;
        Ok(())
    }

    pub fn unban_user(&self, user_key: &str) -> anyhow::Result<bool> {
        let conn = self.lock();
        Ok(conn.execute("DELETE FROM bans WHERE user_key = ?1", params![user_key])? > 0)
    }

    pub fn ban_row(&self, user_key: &str) -> anyhow::Result<Option<BanRow>> {
        let conn = self.lock();
        let mut stmt = conn.prepare("SELECT user_key, by_owner, banned_by, reason, created_at FROM bans WHERE user_key = ?1")?;
        let mut rows = stmt.query_map(params![user_key], |r| Ok(BanRow {
            user_key: r.get(0)?,
            by_owner: r.get::<_, i64>(1)? != 0,
            banned_by: r.get(2)?,
            reason: r.get(3)?,
            created_at: r.get(4)?,
        }))?;
        Ok(rows.next().transpose()?)
    }

    /// Any ban row matching one of the given ids -> (banned, owner_ban).
    pub fn ban_status(&self, ids: &[String]) -> (bool, bool) {
        let mut owner_ban = false;
        let mut any = false;
        for id in ids {
            if id.is_empty() { continue; }
            if let Ok(Some(row)) = self.ban_row(id) {
                any = true;
                if row.by_owner { owner_ban = true; }
            }
        }
        (any, owner_ban)
    }

    pub fn list_bans(&self) -> anyhow::Result<Vec<BanRow>> {
        let conn = self.lock();
        let mut stmt = conn.prepare("SELECT user_key, by_owner, banned_by, reason, created_at FROM bans ORDER BY created_at DESC")?;
        let rows = stmt.query_map([], |r| Ok(BanRow {
            user_key: r.get(0)?,
            by_owner: r.get::<_, i64>(1)? != 0,
            banned_by: r.get(2)?,
            reason: r.get(3)?,
            created_at: r.get(4)?,
        }))?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    pub fn add_sudo(&self, user_key: &str, added_by: &str, now: i64) -> anyhow::Result<()> {
        let conn = self.lock();
        conn.execute(
            "INSERT OR IGNORE INTO sudoers (user_key, added_by, created_at) VALUES (?1,?2,?3)",
            params![user_key, added_by, now],
        )?;
        Ok(())
    }

    pub fn remove_sudo(&self, user_key: &str) -> anyhow::Result<bool> {
        let conn = self.lock();
        Ok(conn.execute("DELETE FROM sudoers WHERE user_key = ?1", params![user_key])? > 0)
    }

    pub fn list_sudo(&self) -> anyhow::Result<Vec<String>> {
        let conn = self.lock();
        let mut stmt = conn.prepare("SELECT user_key FROM sudoers ORDER BY user_key")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    pub fn list_sudo_detailed(&self) -> anyhow::Result<Vec<SudoRow>> {
        let conn = self.lock();
        let mut stmt = conn.prepare("SELECT user_key, added_by, created_at FROM sudoers ORDER BY created_at, user_key")?;
        let rows = stmt.query_map([], |r| Ok(SudoRow {
            user_key: r.get(0)?,
            added_by: r.get(1)?,
            created_at: r.get(2)?,
        }))?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    pub fn clear_sudo(&self) -> anyhow::Result<()> {
        let conn = self.lock();
        conn.execute("DELETE FROM sudoers", [])?;
        Ok(())
    }

    pub fn is_sudo(&self, ids: &[String]) -> bool {
        let conn = self.lock();
        for id in ids {
            if id.is_empty() { continue; }
            let n: i64 = conn.query_row("SELECT COUNT(*) FROM sudoers WHERE user_key = ?1", params![id], |r| r.get(0)).unwrap_or(0);
            if n > 0 { return true; }
        }
        false
    }

    /// Persist a pushname seen on an incoming message (for sudoer display names).
    pub fn record_user_name(&self, user_key: &str, pushname: &str, now: i64) {
        if user_key.is_empty() || pushname.is_empty() {
            return;
        }
        let conn = self.lock();
        let _ = conn.execute(
            "INSERT INTO seen_users (user_key, pushname, updated_at) VALUES (?1,?2,?3) ON CONFLICT(user_key) DO UPDATE SET pushname=excluded.pushname, updated_at=excluded.updated_at",
            params![user_key, pushname, now],
        );
    }

    pub fn list_user_names(&self) -> anyhow::Result<std::collections::HashMap<String, String>> {
        let conn = self.lock();
        let mut stmt = conn.prepare("SELECT user_key, pushname FROM seen_users")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        let mut out = std::collections::HashMap::new();
        for r in rows {
            let (k, v) = r?;
            out.insert(k, v);
        }
        Ok(out)
    }

    pub fn set_chat_disabled(&self, chat_key: &str, disabled: bool) -> anyhow::Result<()> {
        let conn = self.lock();
        if disabled {
            conn.execute("INSERT OR IGNORE INTO disabled_chats (chat_key, created_at) VALUES (?1, ?2)", params![chat_key, crate::util::now_ts()])?;
        } else {
            conn.execute("DELETE FROM disabled_chats WHERE chat_key = ?1", params![chat_key])?;
        }
        Ok(())
    }

    pub fn chat_disabled(&self, chat_key: &str) -> bool {
        let conn = self.lock();
        conn.query_row("SELECT COUNT(*) FROM disabled_chats WHERE chat_key = ?1", params![chat_key], |r| r.get::<_, i64>(0)).unwrap_or(0) > 0
    }
}
