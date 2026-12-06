//! Atomic `.env` file persistence with strict permission hardening and symlink protection.

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write as _};
use std::path::{Component, Path, PathBuf};

use crate::error::CoreError;
use crate::limits::MAX_ENV_FILE_BYTES;
use crate::policy::AuthorizedPath;
use crate::secret::SecretString;

struct TempFileGuard {
    path: PathBuf,
    armed: bool,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Writes `content` to `dest` via a CSPRNG-named temporary file with restrictive permissions.
pub fn write_env_atomic(
    dest: &AuthorizedPath,
    content: &SecretString,
    allow_overwrite: bool,
) -> Result<(), CoreError> {
    let content_len = content.len() as u64;
    if content_len > MAX_ENV_FILE_BYTES {
        return Err(CoreError::FileTooLarge {
            size: content_len,
            max: MAX_ENV_FILE_BYTES,
        });
    }

    let dest_path = dest.as_path();
    if dest_path
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(CoreError::PathTraversalRejected);
    }

    let parent = dest_path
        .parent()
        .ok_or(CoreError::NonRegularFileRejected)?;
    let parent_meta = fs::symlink_metadata(parent)?;
    if parent_meta.file_type().is_symlink() {
        return Err(CoreError::SymlinkRejected);
    }
    if !parent_meta.is_dir() {
        return Err(CoreError::NonRegularFileRejected);
    }

    verify_destination_preconditions(dest_path, allow_overwrite)?;

    let temp_path = generate_temp_path(parent)?;
    let mut initial_opts = OpenOptions::new();
    initial_opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        initial_opts.mode(0o600);
    }

    let initial_file = initial_opts.open(&temp_path)?;
    let mut guard = TempFileGuard::new(temp_path.clone());

    let mut file = harden_temp_file_permissions(&temp_path, initial_file)?;
    file.write_all(content.expose_secret().as_bytes())?;
    file.sync_all()?;
    drop(file);

    verify_destination_preconditions(dest_path, allow_overwrite)?;

    if !allow_overwrite {
        match fs::hard_link(&temp_path, dest_path) {
            Ok(()) => {
                let remove_res = fs::remove_file(&temp_path);
                guard.disarm();
                remove_res?;
                return Ok(());
            }
            Err(err) if err.kind() == ErrorKind::AlreadyExists => {
                return Err(CoreError::DestinationAlreadyExists);
            }
            Err(err) if err.kind() == ErrorKind::Unsupported => {
                verify_destination_preconditions(dest_path, false)?;
                fs::rename(&temp_path, dest_path)?;
                guard.disarm();
                return Ok(());
            }
            Err(err) => return Err(CoreError::Io(err)),
        }
    }

    fs::rename(&temp_path, dest_path)?;
    guard.disarm();
    Ok(())
}

fn verify_destination_preconditions(
    dest_path: &Path,
    allow_overwrite: bool,
) -> Result<(), CoreError> {
    match fs::symlink_metadata(dest_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CoreError::SymlinkRejected);
            }
            if !meta.is_file() {
                return Err(CoreError::NonRegularFileRejected);
            }
            if !allow_overwrite {
                return Err(CoreError::DestinationAlreadyExists);
            }
            Ok(())
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(CoreError::Io(err)),
    }
}

fn generate_temp_path(parent: &Path) -> Result<PathBuf, CoreError> {
    let mut random_bytes = [0u8; 16];
    getrandom::fill(&mut random_bytes).map_err(|_| CoreError::RandomnessUnavailable)?;
    let mut hex = String::with_capacity(32);
    for byte in random_bytes {
        use std::fmt::Write as _;
        let _ = write!(hex, "{byte:02x}");
    }
    Ok(parent.join(format!(".envdrop-tmp-{hex}.tmp")))
}

#[cfg(unix)]
fn harden_temp_file_permissions(_temp_path: &Path, file: File) -> Result<File, CoreError> {
    use std::os::unix::fs::PermissionsExt as _;
    file.set_permissions(fs::Permissions::from_mode(0o600))
        .map_err(|_| CoreError::PermissionHardeningFailed)?;
    Ok(file)
}

#[cfg(windows)]
fn harden_temp_file_permissions(temp_path: &Path, file: File) -> Result<File, CoreError> {
    use std::os::windows::process::CommandExt as _;
    use std::process::{Command, Stdio};

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    drop(file);

    let system_root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
    let system32 = PathBuf::from(system_root).join("System32");

    let whoami_out = Command::new(system32.join("whoami.exe"))
        .args(["/user", "/fo", "csv", "/nh"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|_| CoreError::PermissionHardeningFailed)?;
    if !whoami_out.status.success() {
        return Err(CoreError::PermissionHardeningFailed);
    }

    let whoami_stdout = std::str::from_utf8(&whoami_out.stdout)
        .map_err(|_| CoreError::PermissionHardeningFailed)?;
    let sid = parse_windows_user_sid(whoami_stdout).ok_or(CoreError::PermissionHardeningFailed)?;

    let stripped_path = strip_windows_verbatim_prefix(temp_path);
    let grant_arg = format!("*{sid}:(F)");
    let icacls_out = Command::new(system32.join("icacls.exe"))
        .arg(&stripped_path)
        .arg("/inheritance:r")
        .arg("/grant:r")
        .arg(&grant_arg)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|_| CoreError::PermissionHardeningFailed)?;
    if !icacls_out.status.success() {
        return Err(CoreError::PermissionHardeningFailed);
    }

    let meta = fs::symlink_metadata(temp_path)?;
    if meta.file_type().is_symlink() {
        return Err(CoreError::SymlinkRejected);
    }
    if !meta.is_file() {
        return Err(CoreError::NonRegularFileRejected);
    }

    let reopened = OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(temp_path)?;
    Ok(reopened)
}

#[cfg(not(any(unix, windows)))]
fn harden_temp_file_permissions(_temp_path: &Path, _file: File) -> Result<File, CoreError> {
    Err(CoreError::PermissionHardeningFailed)
}

#[cfg(windows)]
fn parse_windows_user_sid(csv_output: &str) -> Option<&str> {
    let line = csv_output
        .lines()
        .find(|line| !line.trim().is_empty())?
        .trim();
    let (_, raw_sid) = line.rsplit_once(',')?;
    let sid = raw_sid.trim().trim_matches('"');
    if is_valid_sid(sid) { Some(sid) } else { None }
}

#[cfg(windows)]
fn is_valid_sid(sid: &str) -> bool {
    let Some(rest) = sid.strip_prefix("S-1-") else {
        return false;
    };
    !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit() || b == b'-')
}

#[cfg(windows)]
fn strip_windows_verbatim_prefix(path: &Path) -> PathBuf {
    if let Some(raw) = path.to_str() {
        if let Some(unc_tail) = raw.strip_prefix(r"\\?\UNC\") {
            return PathBuf::from(format!(r"\\{unc_tail}"));
        }
        if let Some(plain) = raw.strip_prefix(r"\\?\") {
            return PathBuf::from(plain);
        }
    }
    path.to_path_buf()
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::ErrorKind;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::write_env_atomic;
    use crate::error::CoreError;
    use crate::policy::AuthorizedPath;
    use crate::secret::SecretString;

    static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempDirGuard {
        path: PathBuf,
    }

    impl TempDirGuard {
        fn new(label: &str) -> Self {
            let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let dir = std::env::temp_dir().join(format!(
                "envdrop_safe_write_{label}_{}_{}_{}",
                std::process::id(),
                nanos,
                seq
            ));
            fs::create_dir_all(&dir).expect("create temp test directory");
            Self { path: dir }
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn count_temp_files(dir: &Path) -> usize {
        fs::read_dir(dir)
            .expect("read temp dir")
            .filter_map(Result::ok)
            .filter(|entry| {
                entry
                    .file_name()
                    .to_str()
                    .is_some_and(|name| name.starts_with(".envdrop-tmp-"))
            })
            .count()
    }

    #[test]
    fn creates_new_env_and_applies_restrictive_permissions() {
        let dir = TempDirGuard::new("create_new");
        let dest_path = dir.path.join(".env.local");
        let auth = AuthorizedPath::authorize_destination_file(dest_path.clone())
            .expect("authorize new destination");
        let secret = SecretString::new("DEMO_KEY=placeholder-value\n");

        write_env_atomic(&auth, &secret, false).expect("write atomic new file");
        assert_eq!(
            fs::read_to_string(&dest_path).expect("read written file"),
            "DEMO_KEY=placeholder-value\n"
        );
        assert_eq!(count_temp_files(&dir.path), 0);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(&dest_path)
                .expect("read metadata")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }

        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt as _;
            use std::process::{Command, Stdio};

            let system_root =
                std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
            let icacls_bin = PathBuf::from(system_root)
                .join("System32")
                .join("icacls.exe");
            let stripped = super::strip_windows_verbatim_prefix(auth.as_path());
            let out = Command::new(icacls_bin)
                .arg(&stripped)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .creation_flags(0x0800_0000)
                .output()
                .expect("run icacls inspection");
            assert!(out.status.success(), "icacls inspection failed");
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(
                !stdout.contains("(I)"),
                "unexpected inherited ACE in icacls output: {stdout}"
            );
            assert!(
                !stdout.contains("Everyone"),
                "unexpected Everyone ACE in icacls output: {stdout}"
            );
            assert!(
                !stdout.contains("BUILTIN\\Users"),
                "unexpected BUILTIN\\Users ACE in icacls output: {stdout}"
            );
        }
    }

    #[test]
    fn rejects_overwrite_when_disallowed_and_allows_atomic_overwrite() {
        let dir = TempDirGuard::new("overwrite");
        let dest_path = dir.path.join(".env");
        fs::write(&dest_path, "ORIGINAL=1\n").expect("seed existing file");

        let auth = AuthorizedPath::authorize_destination_file(dest_path.clone())
            .expect("authorize existing destination");

        let err = write_env_atomic(&auth, &SecretString::new("NEW=2\n"), false)
            .expect_err("must reject overwrite when disallowed");
        assert!(matches!(err, CoreError::DestinationAlreadyExists));
        assert_eq!(
            fs::read_to_string(&dest_path).expect("read original file"),
            "ORIGINAL=1\n"
        );
        assert_eq!(count_temp_files(&dir.path), 0);

        write_env_atomic(&auth, &SecretString::new("UPDATED=3\n"), true)
            .expect("atomic overwrite succeeds when allowed");
        assert_eq!(
            fs::read_to_string(&dest_path).expect("read updated file"),
            "UPDATED=3\n"
        );
        assert_eq!(count_temp_files(&dir.path), 0);
    }

    #[test]
    fn rejects_symlink_destination_if_replaced_before_write() {
        let dir = TempDirGuard::new("symlink");
        let real_file = dir.path.join("real.env");
        let link_file = dir.path.join("target.env");
        fs::write(&real_file, "REAL=1\n").expect("write real file");

        let auth = AuthorizedPath::authorize_destination_file(link_file.clone())
            .expect("authorize initially absent target");

        #[cfg(unix)]
        let link_result = std::os::unix::fs::symlink(&real_file, &link_file);
        #[cfg(windows)]
        let link_result = std::os::windows::fs::symlink_file(&real_file, &link_file);

        match link_result {
            Ok(()) => {
                let err = write_env_atomic(&auth, &SecretString::new("HIJACK=1\n"), true)
                    .expect_err("must reject symlink destination");
                assert!(matches!(err, CoreError::SymlinkRejected));
                assert_eq!(
                    fs::read_to_string(&real_file).expect("real file untouched"),
                    "REAL=1\n"
                );
                assert_eq!(count_temp_files(&dir.path), 0);
            }
            Err(err)
                if err.kind() == ErrorKind::PermissionDenied
                    || err.raw_os_error() == Some(1314) =>
            {
                // Symlink creation privileges are unavailable in unprivileged Windows shells.
            }
            Err(err) => panic!("unexpected symlink setup failure: {err}"),
        }
    }
}
