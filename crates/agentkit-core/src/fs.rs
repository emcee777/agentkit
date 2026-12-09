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

/// Resolve a discovery/scan root directory with `$HOME`-contained symlink support.
///
/// Security contract:
/// - Regular existing directories with no user symlinks and no `..` traversal pass through
///   cleanly, including temporary directories outside `$HOME` (such as `/tmp` or macOS
///   `/var/folders`, where `/tmp` and `/var` are OS-owned system root symlinks).
/// - Symlinked root directories or symlinked ancestor directories (for GNU Stow / dotfiles
///   setups like `~/.claude -> ~/personal-os/infrastructure`) are allowed ONLY when `home`
///   resolves to an existing directory, every user symlink resides inside `$HOME` (or is a
///   direct ancestor of `home` itself), and BOTH every intermediate symlink target and the
///   final canonical target resolve cleanly inside `canonicalize(home)`.
/// - Strictly rejects symlinks escaping `$HOME` (including prefix collisions such as
///   `/Users/foo` vs `/Users/foobar`), `..` traversals escaping `$HOME`, symlinks outside
///   `$HOME`, broken symlinks, non-existent paths, and non-directory targets.
pub fn resolve_home_contained_root(path: &Path, home: &Path) -> Result<PathBuf, String> {
    if path.as_os_str().is_empty() {
        return Err("root path is empty".to_string());
    }

    let abs_path = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| format!("cannot determine current directory: {e}"))?
            .join(path)
    };

    let mut cur = PathBuf::new();
    let mut saw_user_symlink = false;
    let mut saw_parent_dir = false;
    let mut cached_home: Option<(PathBuf, PathBuf)> = None;

    for comp in abs_path.components() {
        match comp {
            Component::Prefix(p) => cur.push(p.as_os_str()),
            Component::RootDir => cur.push(Path::new("/")),
            Component::CurDir => {}
            Component::ParentDir => {
                saw_parent_dir = true;
                cur.push("..");
            }
            Component::Normal(seg) => {
                let parent_before = cur.clone();
                cur.push(seg);
                let meta = fs::symlink_metadata(&cur)
                    .map_err(|e| format!("cannot stat '{}': {e}", cur.display()))?;
                if meta.file_type().is_symlink() {
                    if is_macos_system_root_symlink(&cur) {
                        continue;
                    }
                    let (abs_home, canon_home) = canonicalize_home_dir(&mut cached_home, home)?;
                    let link_canon = fs::canonicalize(&cur)
                        .map_err(|e| format!("cannot resolve symlink '{}': {e}", cur.display()))?;
                    let is_home_ancestor = !saw_parent_dir
                        && abs_home.starts_with(&cur)
                        && canon_home.starts_with(&link_canon);
                    if is_home_ancestor {
                        saw_user_symlink = true;
                        continue;
                    }
                    let parent_inside_home = if parent_before.as_os_str().is_empty() {
                        false
                    } else {
                        fs::canonicalize(&parent_before)
                            .map(|p| p.starts_with(&canon_home))
                            .unwrap_or(false)
                    };
                    if !parent_inside_home || !link_canon.starts_with(&canon_home) {
                        return Err(format!(
                            "refusing symlink '{}' resolving outside home '{}'",
                            cur.display(),
                            canon_home.display()
                        ));
                    }
                    saw_user_symlink = true;
                }
            }
        }
    }

    if saw_user_symlink || saw_parent_dir {
        let (_, canon_home) = canonicalize_home_dir(&mut cached_home, home)?;
        let canon_target = fs::canonicalize(&cur)
            .map_err(|e| format!("cannot resolve root '{}': {e}", path.display()))?;
        if !canon_target.starts_with(&canon_home) {
            return Err(format!(
                "refusing root '{}' resolving outside home '{}'",
                path.display(),
                canon_home.display()
            ));
        }
        let target_meta = fs::metadata(&canon_target)
            .map_err(|e| format!("cannot stat '{}': {e}", canon_target.display()))?;
        if !target_meta.is_dir() {
            return Err(format!(
                "root '{}' is not a directory",
                canon_target.display()
            ));
        }
        return Ok(canon_target);
    }

    let meta =
        fs::symlink_metadata(&cur).map_err(|e| format!("cannot stat '{}': {e}", cur.display()))?;
    if meta.file_type().is_symlink() && is_macos_system_root_symlink(&cur) {
        let canon = fs::canonicalize(&cur)
            .map_err(|e| format!("cannot resolve '{}': {e}", cur.display()))?;
        let target_meta =
            fs::metadata(&canon).map_err(|e| format!("cannot stat '{}': {e}", canon.display()))?;
        if !target_meta.is_dir() {
            return Err(format!("root '{}' is not a directory", canon.display()));
        }
        return Ok(canon);
    }
    if !meta.file_type().is_dir() {
        return Err(format!("root '{}' is not a directory", cur.display()));
    }
    Ok(cur)
}

fn canonicalize_home_dir(
    cached: &mut Option<(PathBuf, PathBuf)>,
    home: &Path,
) -> Result<(PathBuf, PathBuf), String> {
    if let Some(pair) = cached {
        return Ok(pair.clone());
    }
    if home.as_os_str().is_empty() {
        return Err("home directory path is empty".to_string());
    }
    let abs_home = if home.is_absolute() {
        home.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| format!("cannot determine current directory: {e}"))?
            .join(home)
    };
    let canon_home = fs::canonicalize(&abs_home)
        .map_err(|e| format!("cannot resolve home directory '{}': {e}", home.display()))?;
    let home_meta = fs::metadata(&canon_home)
        .map_err(|e| format!("cannot stat home directory '{}': {e}", canon_home.display()))?;
    if !home_meta.is_dir() {
        return Err(format!(
            "home path '{}' is not a directory",
            canon_home.display()
        ));
    }
    let pair = (normalize_lexical_path(&abs_home), canon_home);
    *cached = Some(pair.clone());
    Ok(pair)
}

fn is_macos_system_root_symlink(path: &Path) -> bool {
    #[cfg(target_os = "macos")]
    {
        if matches!(path.to_str(), Some("/tmp" | "/var"))
            && let Ok(target) = fs::read_link(path)
        {
            return matches!(target.to_str(), Some("private/tmp" | "private/var"));
        }
        false
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = path;
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unique_test_dir(tag: &str) -> PathBuf {
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "agentkit-core-fs-{tag}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn regular_temp_dir_outside_home_is_accepted() {
        let base = unique_test_dir("regular-outside");
        let home = base.join("home");
        let outside = base.join("outside_regular");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&outside).unwrap();

        let resolved = resolve_home_contained_root(&outside, &home).unwrap();
        assert_eq!(
            fs::canonicalize(&resolved).unwrap(),
            fs::canonicalize(&outside).unwrap()
        );
        assert_eq!(resolved, outside);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn regular_file_and_missing_path_are_rejected() {
        let base = unique_test_dir("non-dir");
        let home = base.join("home");
        fs::create_dir_all(&home).unwrap();
        let file = home.join("plain.txt");
        fs::write(&file, b"hello").unwrap();

        let err = resolve_home_contained_root(&file, &home).unwrap_err();
        assert!(err.contains("not a directory"), "unexpected err: {err}");

        let missing = home.join("does-not-exist");
        assert!(resolve_home_contained_root(&missing, &home).is_err());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn parent_dir_traversal_escaping_home_is_rejected() {
        let base = unique_test_dir("dotdot-escape");
        let home = base.join("home");
        let sub = home.join("sub");
        let outside = base.join("outside");
        fs::create_dir_all(&sub).unwrap();
        fs::create_dir_all(&outside).unwrap();

        let escaping = sub.join("..").join("..").join("outside");
        let err = resolve_home_contained_root(&escaping, &home).unwrap_err();
        assert!(err.contains("outside home"), "unexpected err: {err}");

        // Staying inside home via `..` resolves cleanly inside home.
        let inside = sub.join("..").join("sub");
        let resolved = resolve_home_contained_root(&inside, &home).unwrap();
        assert_eq!(resolved, fs::canonicalize(&sub).unwrap());

        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn in_home_symlink_and_symlink_ancestor_are_accepted() {
        use std::os::unix::fs::symlink;

        let base = unique_test_dir("in-home-symlink");
        let home = base.join("home");
        let real_claude = home.join("personal-os").join("infra").join("claude");
        let real_projects = real_claude.join("projects");
        fs::create_dir_all(&real_projects).unwrap();

        let dot_claude = home.join(".claude");
        symlink(&real_claude, &dot_claude).unwrap();

        // Direct symlinked root inside $HOME
        let res_root = resolve_home_contained_root(&dot_claude, &home).unwrap();
        assert_eq!(res_root, fs::canonicalize(&real_claude).unwrap());

        // Directory beneath symlinked ancestor inside $HOME (GNU Stow layout)
        let res_child = resolve_home_contained_root(&dot_claude.join("projects"), &home).unwrap();
        assert_eq!(res_child, fs::canonicalize(&real_projects).unwrap());

        // Relative symlink staying inside $HOME
        let rel_link = home.join(".codex");
        symlink(Path::new("personal-os/infra/claude"), &rel_link).unwrap();
        let res_rel = resolve_home_contained_root(&rel_link, &home).unwrap();
        assert_eq!(res_rel, fs::canonicalize(&real_claude).unwrap());

        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn out_of_home_symlinks_prefix_collisions_and_broken_symlinks_are_rejected() {
        use std::os::unix::fs::symlink;

        let base = unique_test_dir("escape-symlink");
        let home = base.join("foo");
        let prefix_sibling = base.join("foobar");
        let outside = base.join("outside");
        let outside_sub = outside.join("sub");
        let in_home_dir = home.join("real");
        let in_home_file = home.join("note.txt");
        fs::create_dir_all(&in_home_dir).unwrap();
        fs::create_dir_all(&prefix_sibling).unwrap();
        fs::create_dir_all(&outside_sub).unwrap();
        fs::write(&in_home_file, b"not a dir").unwrap();

        // 1. Direct symlink escaping $HOME
        let escape_link = home.join("escape");
        symlink(&outside, &escape_link).unwrap();
        let err = resolve_home_contained_root(&escape_link, &home).unwrap_err();
        assert!(err.contains("outside home"), "unexpected err: {err}");

        // 2. Child dir beneath symlinked ancestor escaping $HOME
        let err = resolve_home_contained_root(&escape_link.join("sub"), &home).unwrap_err();
        assert!(err.contains("outside home"), "unexpected err: {err}");

        // 3. Prefix collision (/.../foo vs /.../foobar)
        let prefix_link = home.join("prefix_collision");
        symlink(&prefix_sibling, &prefix_link).unwrap();
        let err = resolve_home_contained_root(&prefix_link, &home).unwrap_err();
        assert!(err.contains("outside home"), "unexpected err: {err}");

        // 4. Relative symlink using `..` to escape $HOME
        let rel_escape = home.join("rel_escape");
        symlink(Path::new("../outside"), &rel_escape).unwrap();
        assert!(resolve_home_contained_root(&rel_escape, &home).is_err());

        // 5. In-home symlink followed by `..` traversal escaping $HOME
        let good_link = home.join("good_link");
        symlink(&in_home_dir, &good_link).unwrap();
        let combined = good_link.join("..").join("..").join("outside");
        assert!(resolve_home_contained_root(&combined, &home).is_err());

        // 6. Escaping intermediate symlink then `..` walking back into $HOME
        let boomerang = escape_link.join("..").join("foo").join("real");
        assert!(resolve_home_contained_root(&boomerang, &home).is_err());

        // 7. Broken symlink
        let broken = home.join("broken");
        symlink(home.join("missing-target"), &broken).unwrap();
        assert!(resolve_home_contained_root(&broken, &home).is_err());

        // 8. Symlink to a non-directory (regular file inside $HOME)
        let file_link = home.join("file_link");
        symlink(&in_home_file, &file_link).unwrap();
        let err = resolve_home_contained_root(&file_link, &home).unwrap_err();
        assert!(err.contains("not a directory"), "unexpected err: {err}");

        // 9. Symlink living outside $HOME pointing into $HOME
        let outside_link = outside.join("into_home");
        symlink(&in_home_dir, &outside_link).unwrap();
        assert!(resolve_home_contained_root(&outside_link, &home).is_err());

        let _ = fs::remove_dir_all(&base);
    }
}
