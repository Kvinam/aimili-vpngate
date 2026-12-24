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
