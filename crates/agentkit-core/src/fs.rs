//! Safe filesystem helpers: atomic writes with optional Unix mode (`0600` on creation),
//! bounded regular-file reads (no symlinks/FIFOs), lexical path normalization, and owner-only perms.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

pub fn home_dir() -> PathBuf {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/root"))
}

pub fn config_dir_for(app: &str, home: &Path) -> PathBuf {
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME") {
        let p = PathBuf::from(xdg);
        if p.is_absolute() {
            return p.join(app);
        }
    }
    home.join(".config").join(app)
}

/// Lexically normalize `.` and `..` without touching the filesystem.
/// Preserves leading `..` segments on relative paths (`../../etc` stays `../../etc`, never collapses!).
pub fn normalize_lexical_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push("/"),
            Component::CurDir => {}
            Component::ParentDir => {
                let can_pop_normal =
                    matches!(out.components().next_back(), Some(Component::Normal(_)));
                if can_pop_normal {
                    out.pop();
                } else if !path.is_absolute() {
                    out.push("..");
                }
            }
            Component::Normal(seg) => out.push(seg),
        }
    }
    if out.as_os_str().is_empty() {
        if path.is_absolute() {
            PathBuf::from("/")
        } else {
            PathBuf::from(".")
        }
    } else {
        out
    }
}

/// Read only a regular file (rejects symlinks, FIFOs, sockets, devices) with a hard byte cap.
pub fn read_regular_bounded(path: &Path, max_bytes: usize) -> Result<String, String> {
    let meta =
        fs::symlink_metadata(path).map_err(|e| format!("cannot stat '{}': {e}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!(
            "refusing non-regular file '{}' (symlink, FIFO, directory, or device)",
            path.display()
        ));
    }
    if meta.len() > max_bytes as u64 {
        return Err(format!(
            "file '{}' ({} bytes) exceeds maximum {} bytes",
            path.display(),
            meta.len(),
            max_bytes
        ));
    }
    let f = File::open(path).map_err(|e| format!("cannot open '{}': {e}", path.display()))?;
    let fd_meta = f
        .metadata()
        .map_err(|e| format!("cannot fstat '{}': {e}", path.display()))?;
    if !fd_meta.file_type().is_file() {
        return Err(format!(
            "refusing non-regular open file '{}' (symlink/FIFO race detected)",
            path.display()
        ));
    }
    let mut buf = String::new();
    f.take((max_bytes as u64).saturating_add(1))
        .read_to_string(&mut buf)
        .map_err(|e| format!("cannot read '{}': {e}", path.display()))?;
    if buf.len() > max_bytes {
        return Err(format!(
            "file '{}' exceeded {} byte limit while reading",
            path.display(),
            max_bytes
        ));
    }
    Ok(buf)
}

/// Atomically write bytes to `path` via a same-directory `O_CREAT | O_EXCL` temp file + rename.
pub fn write_atomic(path: &Path, content: &[u8]) -> io::Result<()> {
    write_atomic_mode(path, content, None)
}

/// Atomically write bytes to `path` with an optional Unix creation mode (e.g. `Some(0o600)`)
/// set at `open()` time so sensitive files NEVER exist transiently at `0644`.
pub fn write_atomic_mode(path: &Path, content: &[u8], unix_mode: Option<u32>) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let tmp = path.with_file_name(format!(
        ".{file_name}.{}.{nanos}.{seq}.tmp",
        std::process::id()
    ));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    if let Some(mode) = unix_mode {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = unix_mode;

    let write_res = (|| -> io::Result<()> {
        let mut f = opts.open(&tmp)?;
        f.write_all(content)?;
        f.sync_all().ok();
        Ok(())
    })();

    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }

    #[cfg(unix)]
    if let Some(mode) = unix_mode {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) = fs::set_permissions(&tmp, fs::Permissions::from_mode(mode)) {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
    }

    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

/// Restrict a file to owner-read/write (`0600`) on Unix systems.
pub fn set_owner_only_permissions(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}
