use crate::db::{BanRow, Db, SudoRow};
use anyhow::Context as _;
use futures::StreamExt as _;
use mongodb::bson::{doc, Document};
use mongodb::Collection;
use std::sync::Arc;
use std::time::Duration;

/// MongoDB-backed bans + sudoers (collections `bans`, `sudoers`).
/// Falls back to the rusqlite copies when DATABASE_URL is unset/unreachable,
/// mirroring neon_bot's DATABASE_URL handling.
pub struct UsersStore {
    mongo: Option<MongoUsers>,
    fallback: Arc<Db>,
}

struct MongoUsers {
    bans: Collection<Document>,
    sudoers: Collection<Document>,
}

fn ban_doc(row: &Document) -> Option<BanRow> {
    Some(BanRow {
        user_key: row.get_str("_id").ok()?.to_string(),
        by_owner: row.get_bool("by_owner").unwrap_or(false),
        banned_by: row.get_str("banned_by").unwrap_or("").to_string(),
        reason: row.get_str("reason").unwrap_or("").to_string(),
        created_at: row.get_i64("created_at").unwrap_or(0),
    })
}

impl MongoUsers {
    async fn connect(uri: &str, db_name: Option<&str>) -> anyhow::Result<Self> {
        let mut opts = mongodb::options::ClientOptions::parse(uri)
            .await
            .context("parse DATABASE_URL")?;
        let dbname = db_name
            .map(|s| s.to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| opts.default_database.clone())
            .unwrap_or_else(|| "raven".to_string());
        opts.default_database = Some(dbname.clone());
        opts.app_name = Some("raven".to_string());
        let client = mongodb::Client::with_options(opts).context("mongodb client")?;
        let db = client.database(&dbname);
        tokio::time::timeout(Duration::from_secs(15), db.run_command(doc! { "ping": 1 }))
            .await
            .context("mongodb ping timed out")?
            .context("mongodb ping failed")?;
        // Fast-fail individual operations instead of hanging on a dead server.
        Ok(Self {
            bans: db.collection("bans"),
            sudoers: db.collection("sudoers"),
        })
    }
}

impl UsersStore {
    pub fn sqlite_only(fallback: Arc<Db>) -> Self {
        Self { mongo: None, fallback }
    }

    /// Connect to Mongo (DATABASE_URL) and seed it from any existing SQLite
    /// ban/sudo rows (idempotent upserts), so no state is lost in the move.
    pub async fn connect_mongo(uri: &str, db_name: Option<&str>, fallback: Arc<Db>) -> anyhow::Result<Self> {
        let mongo = MongoUsers::connect(uri, db_name).await?;
        let store = Self { mongo: Some(mongo), fallback: fallback.clone() };
        store.seed_from_sqlite().await;
        Ok(store)
    }

    async fn seed_from_sqlite(&self) {
        if let Some(m) = &self.mongo {
            if let (Ok(bans), Ok(sudos)) = (self.fallback.list_bans(), self.fallback.list_sudo()) {
                for b in &bans {
                    let _ = m
                        .bans
                        .update_one(
                            doc! { "_id": &b.user_key },
                            doc! { "$set": doc! {"by_owner": b.by_owner, "banned_by": &b.banned_by, "reason": &b.reason, "created_at": b.created_at} }).upsert(true)
                        .await;
                }
                for key in &sudos {
                    let _ = m
                        .sudoers
                        .update_one(
                            doc! { "_id": key },
                            doc! { "$setOnInsert": doc! {"added_by": "", "created_at": 0i64} }).upsert(true)
                        .await;
                }
                if !bans.is_empty() || !sudos.is_empty() {
                    tracing::info!("seeded mongodb from sqlite: {} ban(s), {} sudoer(s)", bans.len(), sudos.len());
                }
            }
        }
    }

    pub async fn ban_user(&self, user_key: &str, by_owner: bool, banned_by: &str, reason: &str, now: i64) -> anyhow::Result<()> {
        if let Some(m) = &self.mongo {
            m.bans
                .update_one(
                    doc! { "_id": user_key },
                    doc! { "$set": doc! {"by_owner": by_owner, "banned_by": banned_by, "reason": reason, "created_at": now} }).upsert(true)
                .await?;
            Ok(())
        } else {
            self.fallback.ban_user(user_key, by_owner, banned_by, reason, now)
        }
    }

    pub async fn unban_user(&self, user_key: &str) -> anyhow::Result<bool> {
        if let Some(m) = &self.mongo {
            let r = m.bans.delete_one(doc! { "_id": user_key }).await?;
            Ok(r.deleted_count > 0)
        } else {
            self.fallback.unban_user(user_key)
        }
    }

    pub async fn ban_row(&self, user_key: &str) -> anyhow::Result<Option<BanRow>> {
        if let Some(m) = &self.mongo {
            let doc = m.bans.find_one(doc! { "_id": user_key }).await?;
            Ok(doc.as_ref().and_then(ban_doc))
        } else {
            self.fallback.ban_row(user_key)
        }
    }

    pub async fn ban_status(&self, ids: &[String]) -> (bool, bool) {
        let mut any = false;
        let mut owner_ban = false;
        for id in ids {
            if id.is_empty() {
                continue;
            }
            if let Ok(Some(row)) = self.ban_row(id).await {
                any = true;
                if row.by_owner {
                    owner_ban = true;
                }
            }
        }
        (any, owner_ban)
    }

    pub async fn list_bans(&self) -> anyhow::Result<Vec<BanRow>> {
        if let Some(m) = &self.mongo {
            let mut cursor = m.bans.find(doc! {}).await?;
            let mut out = Vec::new();
            while let Some(doc) = cursor.next().await {
                if let Ok(doc) = doc {
                    if let Some(b) = ban_doc(&doc) {
                        out.push(b);
                    }
                }
            }
            out.sort_by(|a, b| b.created_at.cmp(&a.created_at));
            Ok(out)
        } else {
            self.fallback.list_bans()
        }
    }

    pub async fn add_sudo(&self, user_key: &str, added_by: &str, now: i64) -> anyhow::Result<()> {
        if let Some(m) = &self.mongo {
            m.sudoers
                .update_one(
                    doc! { "_id": user_key },
                    doc! { "$setOnInsert": doc! {"added_by": added_by, "created_at": now} }).upsert(true)
                .await?;
            Ok(())
        } else {
            self.fallback.add_sudo(user_key, added_by, now)
        }
    }

    pub async fn remove_sudo(&self, user_key: &str) -> anyhow::Result<bool> {
        if let Some(m) = &self.mongo {
            let r = m.sudoers.delete_one(doc! { "_id": user_key }).await?;
            Ok(r.deleted_count > 0)
        } else {
            self.fallback.remove_sudo(user_key)
        }
    }

    pub async fn list_sudo(&self) -> anyhow::Result<Vec<String>> {
        if let Some(m) = &self.mongo {
            let mut cursor = m.sudoers.find(doc! {}).await?;
            let mut out = Vec::new();
            while let Some(doc) = cursor.next().await {
                if let Ok(doc) = doc {
                    if let Ok(id) = doc.get_str("_id") {
                        out.push(id.to_string());
                    }
                }
            }
            out.sort();
            Ok(out)
        } else {
            self.fallback.list_sudo()
        }
    }

    pub async fn list_sudo_detailed(&self) -> anyhow::Result<Vec<SudoRow>> {
        if let Some(m) = &self.mongo {
            let mut cursor = m.sudoers.find(doc! {}).await?;
            let mut out = Vec::new();
            while let Some(doc) = cursor.next().await {
                if let Ok(doc) = doc {
                    if let Ok(id) = doc.get_str("_id") {
                        out.push(SudoRow {
                            user_key: id.to_string(),
                            added_by: doc.get_str("added_by").unwrap_or("").to_string(),
                            created_at: doc.get_i64("created_at").unwrap_or(0),
                        });
                    }
                }
            }
            out.sort_by(|a, b| a.created_at.cmp(&b.created_at).then_with(|| a.user_key.cmp(&b.user_key)));
            Ok(out)
        } else {
            self.fallback.list_sudo_detailed()
        }
    }

    pub async fn clear_sudo(&self) -> anyhow::Result<()> {
        if let Some(m) = &self.mongo {
            m.sudoers.delete_many(doc! {}).await?;
            Ok(())
        } else {
            self.fallback.clear_sudo()
        }
    }

    pub async fn is_sudo(&self, ids: &[String]) -> bool {
        if let Some(m) = &self.mongo {
            for id in ids {
                if id.is_empty() {
                    continue;
                }
                if let Ok(Some(_)) = m.sudoers.find_one(doc! { "_id": id }).await {
                    return true;
                }
            }
            false
        } else {
            self.fallback.is_sudo(ids)
        }
    }
}
