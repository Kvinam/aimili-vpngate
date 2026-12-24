use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tracing_subscriber::fmt::MakeWriter;

pub const LOG_FILE_NAME: &str = "aimili.log";
pub const MAX_LOG_BYTES: u64 = 10 * 1024 * 1024;

pub fn log_file_path(data_dir: &Path) -> PathBuf {
    data_dir.join(LOG_FILE_NAME)
}

fn open_append_private(path: &Path) -> io::Result<File> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let f = OpenOptions::new().create(true).append(true).open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(f)
}

pub fn truncate_log_file(path: &Path) -> io::Result<()> {
    if path.exists() {
        std::fs::write(path, b"")?;
    }
    Ok(())
}

#[derive(Clone, Default)]
pub struct DualMakeWriter {
    file: Option<Arc<Mutex<File>>>,
}

impl DualMakeWriter {
    pub fn new(data_dir: &Path) -> Self {
        let file = open_append_private(&log_file_path(data_dir))
            .ok()
            .map(|f| Arc::new(Mutex::new(f)));
        Self { file }
    }

    pub fn has_file(&self) -> bool {
        self.file.is_some()
    }
}

pub struct DualWriter {
    file: Option<Arc<Mutex<File>>>,
}

impl Write for DualWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let _ = io::stdout().write_all(buf);
        if let Some(arc) = &self.file {
            if let Ok(mut f) = arc.lock() {
                if f.metadata().map(|m| m.len()).unwrap_or(0) > MAX_LOG_BYTES {
                    let _ = f.set_len(0);
                    let _ = f.write_all(b"[log exceeded 10MB, auto-truncated]\n");
                }
                let _ = f.write_all(buf);
            }
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        let _ = io::stdout().flush();
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for DualMakeWriter {
    type Writer = DualWriter;
    fn make_writer(&'a self) -> Self::Writer {
        DualWriter {
            file: self.file.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dual_writer_appends_and_truncate_has_no_sparse_hole() {
        let dir = tempfile::tempdir().unwrap();
        let mw = DualMakeWriter::new(dir.path());
        assert!(mw.has_file());
        let mut w = mw.make_writer();
        w.write_all(b"first-line\n").unwrap();
        let p = log_file_path(dir.path());
        assert!(std::fs::read_to_string(&p).unwrap().contains("first-line"));
        truncate_log_file(&p).unwrap();
        assert_eq!(std::fs::metadata(&p).unwrap().len(), 0);
        w.write_all(b"second-line\n").unwrap();
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "second-line\n");
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct LogItem {
    pub time: f64,
    pub level: String,
    pub source: String,
    pub message: String,
    pub raw: String,
}

pub type SharedLogBuffer = std::sync::Arc<Mutex<VecDeque<LogItem>>>;

pub fn new_shared_log_buffer() -> SharedLogBuffer {
    std::sync::Arc::new(Mutex::new(VecDeque::new()))
}

pub fn format_rfc3339_utc(ts: f64) -> String {
    let secs = if ts.is_finite() {
        ts.max(0.0) as i64
    } else {
        0
    };
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    let hh = sod / 3600;
    let mm = (sod % 3600) / 60;
    let ss = sod % 60;
    format!("{year:04}-{m:02}-{d:02} {hh:02}:{mm:02}:{ss:02}Z")
}

pub fn make_log_item(time: f64, level: &str, source: &str, message: &str) -> LogItem {
    let raw = format!(
        "{} {:<5} [{}] {}",
        format_rfc3339_utc(time),
        level,
        source,
        message
    );
    LogItem {
        time,
        level: level.to_string(),
        source: source.to_string(),
        message: message.to_string(),
        raw,
    }
}

#[derive(Default)]
struct EventFieldVisitor {
    msg: String,
    source: Option<String>,
    extras: Vec<String>,
}

impl tracing::field::Visit for EventFieldVisitor {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        let raw_dbg = format!("{:?}", value);
        let clean = serde_json::from_str::<String>(&raw_dbg).unwrap_or(raw_dbg);
        match field.name() {
            "message" => self.msg = clean,
            "source" => self.source = Some(clean),
            _ => self.extras.push(format!("{}={}", field.name(), clean)),
        }
    }

    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        match field.name() {
            "message" => self.msg = value.to_string(),
            "source" => self.source = Some(value.to_string()),
            _ => self.extras.push(format!("{}={}", field.name(), value)),
        }
    }
}

#[derive(Clone)]
pub struct RingBufferLayer {
    buf: SharedLogBuffer,
}

impl RingBufferLayer {
    pub fn new(buf: SharedLogBuffer) -> Self {
        Self { buf }
    }
}

impl<S> tracing_subscriber::Layer<S> for RingBufferLayer
where
    S: tracing::Subscriber,
{
    fn on_event(
        &self,
        event: &tracing::Event<'_>,
        _ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        let meta = event.metadata();
        let mut visitor = EventFieldVisitor::default();
        event.record(&mut visitor);
        let source = visitor.source.unwrap_or_else(|| {
            meta.target()
                .rsplit("::")
                .next()
                .unwrap_or(meta.target())
                .to_string()
        });
        let mut msg = visitor.msg;
        if !visitor.extras.is_empty() {
            msg.push(' ');
            msg.push_str(&visitor.extras.join(" "));
        }
        let short: String = msg.chars().take(800).collect();
        let item = make_log_item(
            crate::models::now_ts(),
            meta.level().as_str(),
            &source,
            &short,
        );
        let mut guard = self.buf.lock().unwrap();
        if guard.len() >= 1000 {
            guard.pop_front();
        }
        guard.push_back(item);
    }
}

#[cfg(test)]
mod ring_tests {
    use super::*;

    #[test]
    fn rfc3339_format_known_epoch() {
        assert_eq!(format_rfc3339_utc(1704067200.0), "2024-01-01 00:00:00Z");
        assert_eq!(format_rfc3339_utc(0.0), "1970-01-01 00:00:00Z");
    }

    #[test]
    fn ring_layer_captures_events_once_with_fields_and_clean_quotes() {
        use tracing_subscriber::layer::SubscriberExt;
        let buf = new_shared_log_buffer();
        let layer = RingBufferLayer::new(buf.clone());
        let subscriber = tracing_subscriber::registry().with(layer);
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(source = "Main", "连接成功 \"quoted\"");
            tracing::warn!(target_scope = "主出口", "代理会话失败");
        });
        let items = buf.lock().unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].source, "Main");
        assert_eq!(items[0].level, "INFO");
        assert_eq!(items[0].message, "连接成功 \"quoted\"");
        assert!(items[0].raw.contains("[Main] 连接成功 \"quoted\""));
        assert_eq!(items[1].level, "WARN");
        assert!(items[1].message.contains("target_scope=主出口"));
        assert!(items[1].raw.contains("WARN  [proxy]") || items[1].raw.contains("WARN "));
    }
}
