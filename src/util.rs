use chrono::TimeZone;

pub fn now_ts() -> i64 {
    chrono::Utc::now().timestamp()
}

/// 24 random bytes from /dev/urandom (fall back to time+pid mix), hex-encoded (48 chars).
pub fn random_token() -> String {
    let mut buf = [0u8; 24];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        use std::io::Read;
        let _ = f.read_exact(&mut buf);
    } else {
        let seed = (now_ts() as u64) ^ (std::process::id() as u64).wrapping_mul(0x9e3779b97f4a7c15);
        for (i, b) in buf.iter_mut().enumerate() {
            *b = ((seed >> ((i % 8) * 8)) ^ (i as u64).wrapping_mul(31)) as u8;
        }
    }
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

/// Uniform-ish 6-digit one-time code from /dev/urandom.
pub fn random_code_6() -> Option<String> {
    use std::io::Read;
    let mut buf = [0u8; 4];
    std::fs::File::open("/dev/urandom").ok()?.read_exact(&mut buf).ok()?;
    Some(format!("{:06}", u32::from_le_bytes(buf) % 1_000_000))
}

pub fn fmt_ts(ts: i64) -> String {
    if ts == 0 {
        return "never".to_string();
    }
    chrono::Utc.timestamp_opt(ts, 0)
        .single()
        .map(|d| d.format("%Y-%m-%d %H:%M UTC").to_string())
        .unwrap_or_else(|| ts.to_string())
}

/// Human TTL: -1/0-expiry handled by caller; here secs remaining.
pub fn human_duration(mut secs: i64) -> String {
    if secs < 0 {
        return "never expires".to_string();
    }
    if secs == 0 {
        return "0s".to_string();
    }
    let mut out = String::new();
    for (label, unit) in [("d", 86400i64), ("h", 3600), ("m", 60), ("s", 1)] {
        if secs >= unit {
            let v = secs / unit;
            out.push_str(&format!("{}{} ", v, label));
            secs -= v * unit;
        }
    }
    out.trim().to_string()
}

pub fn expiry_line(now: i64, expires_at: i64) -> String {
    if expires_at == 0 {
        "Never expires".to_string()
    } else {
        format!("Expires {} (in {})", fmt_ts(expires_at), human_duration(expires_at - now))
    }
}

pub fn human_size(mut n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut i = 0;
    let mut v = n as f64;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
        n = n / 1024;
        let _ = n;
    }
    if i == 0 {
        format!("{} B", n)
    } else {
        format!("{:.1} {}", v, UNITS[i])
    }
}

pub fn ext_for_mime(mime: &str) -> &'static str {
    match mime.split(';').next().unwrap_or("").trim() {
        "image/jpeg" => "jpg",
        "image/png" => "png",
        "image/webp" => "webp",
        "image/gif" => "gif",
        "video/mp4" => "mp4",
        "video/3gpp" => "3gp",
        "audio/ogg" => "ogg",
        "audio/mpeg" => "mp3",
        "audio/mp4" => "m4a",
        "audio/amr" => "amr",
        "application/pdf" => "pdf",
        "text/plain" => "txt",
        _ => "bin",
    }
}

pub fn sanitize_filename(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
    let mut out: String = base
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') { c } else { '_' })
        .collect();
    while out.starts_with('.') {
        out.remove(0);
    }
    if out.is_empty() || out == ".." {
        return "file".to_string();
    }
    if out.len() > 120 {
        // keep extension if present in last 10 chars
        if let Some(pos) = out[..120].rfind('.') {
            let ext = out[pos..].to_string();
            out.truncate(pos);
            out.push_str(&ext);
        } else {
            out.truncate(120);
        }
    }
    out
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        // still compare against a dummy length to avoid early exit on length? lengths are not secret here (password len may leak, acceptable)
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Split long text into chunks <= limit, preferring newline breaks.
pub fn split_text(text: &str, limit: usize) -> Vec<String> {
    let mut chunks = Vec::new();
    let mut cur = String::new();
    for line in text.split_inclusive('\n') {
        if line.chars().count() > limit {
            if !cur.is_empty() { chunks.push(std::mem::take(&mut cur)); }
            let mut rest = line;
            while rest.chars().count() > limit {
                let cut = rest.char_indices().nth(limit).map(|(i, _)| i).unwrap_or(rest.len());
                chunks.push(rest[..cut].to_string());
                rest = &rest[cut..];
            }
            cur = rest.to_string();
            continue;
        }
        if cur.chars().count() + line.chars().count() > limit && !cur.is_empty() {
            chunks.push(std::mem::take(&mut cur));
        }
        cur.push_str(line);
    }
    if !cur.is_empty() || chunks.is_empty() {
        chunks.push(cur);
    }
    chunks
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn durations() {
        use crate::config::parse_duration;
        assert_eq!(parse_duration("5h"), Some(18000));
        assert_eq!(parse_duration("30m"), Some(1800));
        assert_eq!(parse_duration("1h30m"), Some(5400));
        assert_eq!(parse_duration("0"), Some(-1));
        assert_eq!(parse_duration("2"), Some(7200));
        assert_eq!(parse_duration("xyz"), None);
    }
    #[test]
    fn names() {
        assert_eq!(sanitize_filename("../../etc/passwd"), "passwd");
        assert_eq!(sanitize_filename(""), "file");
    }
}
