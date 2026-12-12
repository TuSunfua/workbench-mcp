//! Append-only JSON-lines audit log in `data_dir/audit.log` (rotated at 10 MiB).
//! It records who called which tool on which path/command and the outcome,
//! never file contents or tokens.

use std::io::Write;
use std::path::PathBuf;
use std::sync::Mutex;

use serde_json::{json, Value};

const MAX_BYTES: u64 = 10 * 1024 * 1024;

pub struct Audit {
    path: PathBuf,
    lock: Mutex<()>,
}

impl Audit {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            lock: Mutex::new(()),
        }
    }

    pub fn log(&self, event: &str, fields: Value) {
        let mut line = json!({ "ts": crate::util::now_secs(), "event": event });
        if let (Some(obj), Value::Object(extra)) = (line.as_object_mut(), fields) {
            obj.extend(extra);
        }
        let _g = crate::util::lock(&self.lock);
        if let Ok(meta) = std::fs::metadata(&self.path) {
            if meta.len() > MAX_BYTES {
                let _ = std::fs::rename(&self.path, self.path.with_extension("log.1"));
            }
        }
        use std::os::unix::fs::OpenOptionsExt;
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(&self.path)
        {
            let _ = writeln!(f, "{line}");
        }
    }
}
