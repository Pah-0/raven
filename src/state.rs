use crate::config::Config;
use crate::db::Db;
use std::collections::{HashMap, VecDeque};
use std::io::{self, Write as IoWrite};
use std::sync::{Arc, Mutex};

pub const LOG_LINES_CAP: usize = 2000;

#[derive(Clone)]
pub struct LogBuffer {
    inner: Arc<Mutex<VecDeque<String>>>,
    partial: Arc<Mutex<String>>,
}

impl LogBuffer {
    pub fn new() -> Self {
        Self { inner: Arc::new(Mutex::new(VecDeque::new())), partial: Arc::new(Mutex::new(String::new())) }
    }
    pub fn push_text(&self, text: &str) {
        let mut partial = self.partial.lock().unwrap();
        partial.push_str(text);
        let mut buf = self.inner.lock().unwrap();
        while let Some(pos) = partial.find('\n') {
            let line: String = partial.drain(..=pos).collect();
            buf.push_back(line.trim_end_matches(['\n', '\r']).to_string());
            while buf.len() > LOG_LINES_CAP {
                buf.pop_front();
            }
        }
        if partial.len() > 8192 {
            // drop an over-long unterminated line chunk
            let tail: String = partial.drain(..).collect();
            for chunk in tail.as_bytes().chunks(8192) {
                buf.push_back(String::from_utf8_lossy(chunk).to_string());
            }
            while buf.len() > LOG_LINES_CAP {
                buf.pop_front();
            }
        }
    }
    pub fn lines(&self) -> Vec<String> {
        self.inner.lock().unwrap().iter().cloned().collect()
    }
    pub fn last_n(&self, n: usize) -> Vec<String> {
        let buf = self.inner.lock().unwrap();
        let skip = buf.len().saturating_sub(n);
        buf.iter().skip(skip).cloned().collect()
    }
    pub fn len(&self) -> usize {
        self.inner.lock().unwrap().len()
    }
}

/// tracing-subscriber writer: tees every line to stdout and the ring buffer.
#[derive(Clone)]
pub struct TeeWriter {
    pub buffer: LogBuffer,
}

impl IoWrite for TeeWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let _ = io::stdout().write_all(data);
        let _ = io::stdout().flush();
        self.buffer.push_text(&String::from_utf8_lossy(data));
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        io::stdout().flush()
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for TeeWriter {
    type Writer = TeeWriter;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

#[derive(Clone)]
pub struct AppState {
    pub cfg: Arc<Config>,
    pub db: Arc<Db>,
    pub started_at: i64,
    pub paused: Arc<std::sync::atomic::AtomicBool>,
    pub sessions: Arc<Mutex<HashMap<String, PanelSession>>>,
    /// One-time panel login codes issued by the `.panel` WhatsApp command,
    /// keyed by the sudoer's primary id (phone number or LID).
    pub otps: Arc<Mutex<HashMap<String, OtpEntry>>>,
    /// ids of messages this process sent (loop guard for self-sent commands)
    pub sent_ids: Arc<Mutex<VecDeque<String>>>,
    /// recently seen incoming (chat, sender, id) triples
    pub seen: Arc<Mutex<VecDeque<String>>>,
    pub log_buffer: LogBuffer,
    pub connected: Arc<std::sync::atomic::AtomicBool>,
    /// WhatsApp client handle (set once the bot is built) for /api/profile.
    pub wa_client: Arc<Mutex<Option<Arc<whatsapp_rust::Client>>>>,
    /// Cached bot identity (pushname + picture URL) for the panel/login page.
    pub profile_cache: Arc<Mutex<Option<ProfileCache>>>,
    /// Cached sudoer identities (keyed by sudoer user_key) for the sudo login page.
    pub sudo_profiles: Arc<Mutex<HashMap<String, ProfileCache>>>,
    /// Pushnames seen on incoming messages, keyed by every sender id (PN and LID).
    pub user_names: Arc<Mutex<HashMap<String, String>>>,
    /// Bans + sudoers store (MongoDB when DATABASE_URL set, else SQLite).
    pub users: Arc<crate::mongo::UsersStore>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PanelRole {
    /// Full access (PANEL_PASSWORD login).
    Owner,
    /// Limited access (WhatsApp OTP login): media/bans minus owner targets.
    Sudo,
}

#[derive(Debug, Clone)]
pub struct PanelSession {
    pub role: PanelRole,
    /// WhatsApp ids (PN+LID) this session belongs to (empty for password login).
    pub ids: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct OtpEntry {
    /// SHA-256 of the 6-digit code.
    pub hash: Vec<u8>,
    pub expires_at: i64,
    pub attempts: u32,
    pub created_at: i64,
    /// All WhatsApp ids for this sudoer (PN and/or LID).
    pub ids: Vec<String>,
}

#[derive(Clone)]
pub struct ProfileCache {
    pub name: String,
    pub picture_url: Option<String>,
    pub fetched_at: i64,
}

impl AppState {
    pub fn new(cfg: Config, db: Arc<Db>, users: crate::mongo::UsersStore) -> Self {
        Self {
            cfg: Arc::new(cfg),
            db,
            users: Arc::new(users),
            started_at: crate::util::now_ts(),
            paused: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            sessions: Arc::new(Mutex::new(HashMap::new())),
            otps: Arc::new(Mutex::new(HashMap::new())),
            sent_ids: Arc::new(Mutex::new(VecDeque::new())),
            seen: Arc::new(Mutex::new(VecDeque::new())),
            log_buffer: LogBuffer::new(),
            connected: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            wa_client: Arc::new(Mutex::new(None)),
            profile_cache: Arc::new(Mutex::new(None)),
            sudo_profiles: Arc::new(Mutex::new(HashMap::new())),
            user_names: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn remember_sent(&self, id: &str) {
        let mut v = self.sent_ids.lock().unwrap();
        v.push_back(id.to_string());
        while v.len() > 2000 {
            v.pop_front();
        }
    }
    pub fn was_sent(&self, id: &str) -> bool {
        self.sent_ids.lock().unwrap().iter().any(|x| x == id)
    }
    pub fn mark_seen(&self, key: &str) -> bool {
        let mut v = self.seen.lock().unwrap();
        if v.iter().any(|x| x == key) {
            return true;
        }
        v.push_back(key.to_string());
        while v.len() > 10000 {
            v.pop_front();
        }
        false
    }
}
