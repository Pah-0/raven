use std::collections::HashSet;
use std::path::PathBuf;

/// Load a simple KEY=VALUE `.env` file (no quotes handling beyond trimming
/// one pair of matching quotes). Real environment variables always win.
pub fn load_dotenv(path: &str) {
    let Ok(content) = std::fs::read_to_string(path) else {
        return;
    };
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let (k, mut v) = (k.trim(), v.trim().to_string());
        if v.len() >= 2
            && ((v.starts_with('"') && v.ends_with('"')) || (v.starts_with('\'') && v.ends_with('\'')))
        {
            v = v[1..v.len() - 1].to_string();
        }
        if std::env::var(k).is_err() {
            // SAFETY: called before any threads are spawned in main().
            unsafe { std::env::set_var(k, v) };
        }
    }
}

fn get(key: &str, default: &str) -> String {
    std::env::var(key).ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty()).unwrap_or_else(|| default.to_string())
}

fn get_set(key: &str) -> HashSet<String> {
    std::env::var(key).unwrap_or_default()
        .split_whitespace()
        .map(|s| s.trim().trim_start_matches('+').to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn get_bool(key: &str, default: bool) -> bool {
    match std::env::var(key) {
        Ok(v) => matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"),
        Err(_) => default,
    }
}

/// Parse a duration like `5h`, `30m`, `1h30m`, `2d`, `45s`, `1w`, or a bare
/// number (hours, matching LINK_TTL_HOURS). Returns seconds; `0` means
/// infinity (returned as -1 sentinel handled by caller via parse_ttl).
/// Returns None on parse failure.
pub fn parse_duration(s: &str) -> Option<i64> {
    let s = s.trim().to_ascii_lowercase();
    if s.is_empty() {
        return None;
    }
    if let Ok(n) = s.parse::<f64>() {
        if n == 0.0 {
            return Some(-1); // infinity sentinel
        }
        return Some((n * 3600.0) as i64); // bare number = hours
    }
    let mut total: i64 = 0;
    let mut num = String::new();
    let mut any = false;
    for ch in s.chars() {
        if ch.is_ascii_digit() || ch == '.' {
            num.push(ch);
        } else if matches!(ch, 's' | 'm' | 'h' | 'd' | 'w') {
            let n: f64 = num.parse().ok()?;
            let mult = match ch { 's' => 1, 'm' => 60, 'h' => 3600, 'd' => 86400, 'w' => 604800, _ => unreachable!() };
            total += (n * mult as f64) as i64;
            num.clear();
            any = true;
        } else {
            return None;
        }
    }
    if !any || !num.is_empty() {
        return None;
    }
    Some(total)
}

/// Resolve the default link TTL in seconds (-1 = never expires).
/// LINK_TTL (duration string) wins over LINK_TTL_HOURS (float hours, default 5, 0 = infinity).
fn default_ttl_secs() -> i64 {
    if let Ok(v) = std::env::var("LINK_TTL") {
        let v = v.trim();
        if !v.is_empty() {
            return parse_duration(v).unwrap_or(5 * 3600);
        }
    }
    let h: f64 = get("LINK_TTL_HOURS", "5").parse().unwrap_or(5.0);
    if h == 0.0 {
        -1
    } else {
        (h * 3600.0) as i64
    }
}

#[derive(Debug, Clone)]
pub struct Config {
    pub cmd_prefix: String,
    pub owners: HashSet<String>,
    pub devs: HashSet<String>,
    pub banned_users_env: HashSet<String>,
    pub allowed_chats: HashSet<String>,
    pub ignore_pm: bool,
    pub panel_password: String,
    /// Public base URL for download links, e.g. `https://files.example.com`.
    /// Trailing slash is trimmed. Built from BASE_URL env; falls back to
    /// http://<HTTP_HOST>:<HTTP_PORT> with a warning if unset.
    pub base_url: String,
    /// Default link lifetime in seconds; -1 = never expires.
    pub link_ttl_secs: i64,
    pub http_host: String,
    pub http_port: u16,
    pub media_dir: PathBuf,
    pub app_db_path: PathBuf,
    pub wa_db_path: PathBuf,
    pub phone_number: String,
    pub shell_bin: String,
    /// Seconds to cache the bot name/picture for /api/profile (neon_bot's
    /// PROFILE_CACHE_TTL; accepts a duration like `5m` or plain seconds).
    pub profile_cache_ttl_secs: i64,
    /// Max link lifetime for non-privileged users, in seconds (-1 = no cap).
    /// From LINK_TTL_MAX_PUBLIC_HOURS (default 24h; 0 = unlimited).
    pub link_max_public_secs: i64,
    /// Links with a TTL at/below this many seconds are not downloaded upfront:
    /// only WhatsApp CDN refs are stored and the bytes are fetched on first
    /// download. From LINK_DEFER_BELOW (e.g. `30m`, `1h`; default `1h`; `0` disables).
    pub defer_below_secs: i64,
    /// MongoDB connection string for bans + sudoers (DATABASE_URL). Empty = SQLite.
    pub database_url: String,
    /// Mongo database name override (MONGO_DB); falls back to the URI's db, then `raven`.
    pub mongo_db_name: Option<String>,
    /// Bracket text in WhatsApp's Linked devices list: "Android (<DEVICE_OS>)",
    /// from the registered DeviceProps os (Android-phone platform supplies the
    /// icon). Default "Raven". Applied at pairing time; changing it needs a
    /// re-pair. (The pair-code hello display is canonicalized separately.)
    pub device_os: String,
}

impl Config {
    pub fn from_env() -> Self {
        load_dotenv(".env");
        let http_host = get("HTTP_HOST", "0.0.0.0");
        let http_port: u16 = get("HTTP_PORT", "8080").parse().unwrap_or(8080);
        let base_env = get("BASE_URL", "");
        let base_url = if base_env.is_empty() {
            let host = if http_host == "0.0.0.0" || http_host == "::" { "127.0.0.1" } else { http_host.as_str() };
            eprintln!("warning: BASE_URL is not set; download links will use http://{host}:{http_port} (set BASE_URL to your public URL)");
            format!("http://{host}:{http_port}")
        } else {
            base_env.trim_end_matches('/').to_string()
        };
        let owners = get_set("OWNER");
        if owners.is_empty() {
            eprintln!("warning: OWNER is not set; nobody will be able to use privileged commands (.ban, .bash, panel-equivalent WA cmds)");
        }
        Self {
            cmd_prefix: get("CMD_PREFIX", "."),
            owners,
            devs: get_set("DEV"),
            banned_users_env: get_set("BANNED_USERS"),
            allowed_chats: get_set("ALLOWED_CHATS"),
            ignore_pm: get_bool("IGNORE_PM", false),
            panel_password: get("PANEL_PASSWORD", ""),
            base_url,
            link_ttl_secs: default_ttl_secs(),
            http_host,
            http_port,
            media_dir: PathBuf::from(get("MEDIA_DIR", "./media")),
            app_db_path: PathBuf::from(get("APP_DB_PATH", "./bot.db")),
            wa_db_path: PathBuf::from(get("WA_DB_PATH", "./whatsapp.db")),
            phone_number: std::env::var("PH_NUMBER").unwrap_or_default().trim().trim_start_matches('+').to_string(),
            shell_bin: get("SHELL_BIN", if cfg!(windows) { "cmd" } else { "sh" }),
            link_max_public_secs: {
                let h: f64 = get("LINK_TTL_MAX_PUBLIC_HOURS", "24").parse().unwrap_or(24.0);
                if h == 0.0 { -1 } else { (h * 3600.0) as i64 }
            },
            device_os: get("DEVICE_OS", "Raven"),
            database_url: std::env::var("DATABASE_URL").unwrap_or_default().trim().to_string(),
            mongo_db_name: std::env::var("MONGO_DB").ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty()),
            defer_below_secs: {
                let v = get("LINK_DEFER_BELOW", "1h");
                if v == "0" {
                    0
                } else {
                    parse_duration(&v).filter(|s| *s > 0).unwrap_or(3600)
                }
            },
            profile_cache_ttl_secs: {
                if let Ok(v) = std::env::var("PROFILE_CACHE_TTL") {
                    let v = v.trim();
                    if !v.is_empty() {
                        if let Ok(secs) = v.parse::<i64>() {
                            secs
                        } else {
                            parse_duration(v).filter(|s| *s > 0).unwrap_or(300)
                        }
                    } else {
                        300
                    }
                } else {
                    get("PROFILE_CACHE_TTL_SECS", "300").parse().unwrap_or(300)
                }
            },
        }
    }

    pub fn link_url(&self, token: &str) -> String {
        format!("{}/d/{}", self.base_url, token)
    }

    pub fn named_url(&self, name: &str) -> String {
        format!("{}/n/{}", self.base_url, name)
    }

    /// Public URL for a media row: named URL if it has a slug, else token URL.
    pub fn media_url(&self, token: &str, link_name: &str) -> String {
        if link_name.is_empty() {
            self.link_url(token)
        } else {
            self.named_url(link_name)
        }
    }

    pub fn is_owner(&self, ids: &[String]) -> bool {
        ids.iter().any(|i| self.owners.contains(i))
    }
    pub fn is_dev(&self, ids: &[String]) -> bool {
        ids.iter().any(|i| self.devs.contains(i))
    }
    pub fn env_banned(&self, ids: &[String]) -> bool {
        ids.iter().any(|i| self.banned_users_env.contains(i))
    }
}
