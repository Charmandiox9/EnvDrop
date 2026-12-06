//! Filesystem authorization policies preventing path traversal, symlinks, and oversized files.

use std::ffi::OsString;
use std::fmt;
use std::io::Read as _;
use std::path::{Component, Path, PathBuf};

use zeroize::Zeroize as _;

use crate::error::CoreError;
use crate::limits::MAX_ENV_FILE_BYTES;

/// A canonicalized filesystem path vetted against traversal, symlink, and size policies.
#[derive(Clone, PartialEq, Eq)]
pub struct AuthorizedPath {
    path: PathBuf,
}

impl fmt::Debug for AuthorizedPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("AuthorizedPath")
            .field(&self.display_name())
            .finish()
    }
}

impl AuthorizedPath {
    /// Authorizes an existing regular file for reading.
    ///
    /// Rejects parent traversal (`..`), symlinks, non-regular files, and files exceeding
    /// [`MAX_ENV_FILE_BYTES`].
    pub fn authorize_existing_file(path: PathBuf) -> Result<Self, CoreError> {
        reject_parent_traversal(&path)?;

        let meta = std::fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            return Err(CoreError::SymlinkRejected);
        }
        if !meta.is_file() {
            return Err(CoreError::NonRegularFileRejected);
        }
        if meta.len() > MAX_ENV_FILE_BYTES {
            return Err(CoreError::FileTooLarge {
                size: meta.len(),
                max: MAX_ENV_FILE_BYTES,
            });
        }

        let canonical = std::fs::canonicalize(&path)?;
        Ok(Self { path: canonical })
    }

    /// Authorizes a destination file path for writing or exporting.
    ///
    /// Rejects parent traversal (`..`), missing/symlink/non-directory parent paths, and
    /// existing targets that are symlinks or non-regular files.
    pub fn authorize_destination_file(path: PathBuf) -> Result<Self, CoreError> {
        reject_parent_traversal(&path)?;

        let file_name: OsString = path
            .file_name()
            .ok_or(CoreError::NonRegularFileRejected)?
            .to_os_string();

        let parent = match path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent,
            _ => Path::new("."),
        };

        let parent_meta = std::fs::symlink_metadata(parent)?;
        if parent_meta.file_type().is_symlink() {
            return Err(CoreError::SymlinkRejected);
        }
        if !parent_meta.is_dir() {
            return Err(CoreError::NonRegularFileRejected);
        }

        match std::fs::symlink_metadata(&path) {
            Ok(target_meta) => {
                if target_meta.file_type().is_symlink() {
                    return Err(CoreError::SymlinkRejected);
                }
                if !target_meta.is_file() {
                    return Err(CoreError::NonRegularFileRejected);
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(CoreError::Io(err)),
        }

        let canonical_parent = std::fs::canonicalize(parent)?;
        Ok(Self {
            path: canonical_parent.join(file_name),
        })
    }

    /// Returns the authorized canonical path.
    pub fn as_path(&self) -> &Path {
        &self.path
    }

    /// Returns only the terminal file name without exposing local directory hierarchy.
    pub fn display_name(&self) -> String {
        self.path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| String::from("<unknown>"))
    }

    /// Re-verifies symlink, file-type, and size policies, then reads the file into a UTF-8 `String`.
    pub fn read_to_string_bounded(&self) -> Result<String, CoreError> {
        let meta = std::fs::symlink_metadata(self.as_path())?;
        if meta.file_type().is_symlink() {
            return Err(CoreError::SymlinkRejected);
        }
        if !meta.is_file() {
            return Err(CoreError::NonRegularFileRejected);
        }
        if meta.len() > MAX_ENV_FILE_BYTES {
            return Err(CoreError::FileTooLarge {
                size: meta.len(),
                max: MAX_ENV_FILE_BYTES,
            });
        }

        let file = std::fs::File::open(self.as_path())?;
        let mut bytes = Vec::new();
        file.take(MAX_ENV_FILE_BYTES + 1).read_to_end(&mut bytes)?;

        if bytes.len() as u64 > MAX_ENV_FILE_BYTES {
            let size = bytes.len() as u64;
            bytes.zeroize();
            return Err(CoreError::FileTooLarge {
                size,
                max: MAX_ENV_FILE_BYTES,
            });
        }

        String::from_utf8(bytes).map_err(|err| {
            let mut raw = err.into_bytes();
            raw.zeroize();
            CoreError::EnvParseError {
                line: 1,
                reason: "file is not valid UTF-8",
            }
        })
    }
}

fn reject_parent_traversal(path: &Path) -> Result<(), CoreError> {
    if path
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(CoreError::PathTraversalRejected);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs::{self, File};
    use std::io::{ErrorKind, Write};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::AuthorizedPath;
    use crate::error::CoreError;
    use crate::limits::MAX_ENV_FILE_BYTES;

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
                "envdrop_policy_{label}_{}_{}_{}",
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

    #[test]
    fn existing_file_valid_and_display_name_hides_parent() {
        let dir = TempDirGuard::new("existing");
        let file_path = dir.path.join("sample.env");
        fs::write(&file_path, b"API_KEY=demo\n").expect("write sample file");

        let authorized =
            AuthorizedPath::authorize_existing_file(file_path).expect("authorize existing file");
        assert_eq!(authorized.display_name(), "sample.env");
        assert!(
            !authorized
                .display_name()
                .contains("envdrop_policy_existing")
        );
        assert!(authorized.as_path().ends_with("sample.env"));
    }

    #[test]
    fn existing_file_rejects_parent_traversal() {
        let dir = TempDirGuard::new("traversal");
        let bad_path = dir.path.join("..").join("secret.env");
        let err = AuthorizedPath::authorize_existing_file(bad_path)
            .expect_err("must reject parent traversal");
        assert!(matches!(err, CoreError::PathTraversalRejected));
    }

    #[test]
    fn existing_file_rejects_directory() {
        let dir = TempDirGuard::new("dir");
        let err = AuthorizedPath::authorize_existing_file(dir.path.clone())
            .expect_err("must reject directory");
        assert!(matches!(err, CoreError::NonRegularFileRejected));
    }

    #[test]
    fn existing_file_rejects_oversized_file() {
        let dir = TempDirGuard::new("oversized");
        let file_path = dir.path.join("huge.env");
        let mut file = File::create(&file_path).expect("create huge file");
        file.set_len(MAX_ENV_FILE_BYTES + 1)
            .expect("extend file length");
        file.flush().expect("flush huge file");

        let err =
            AuthorizedPath::authorize_existing_file(file_path).expect_err("must reject oversized");
        assert!(matches!(
            err,
            CoreError::FileTooLarge { size, max }
                if size == MAX_ENV_FILE_BYTES + 1 && max == MAX_ENV_FILE_BYTES
        ));
    }

    #[test]
    fn destination_file_validates_new_and_existing_and_rejects_invalid() {
        let dir = TempDirGuard::new("dest");

        let new_dest = dir.path.join("exported.env");
        let auth_new =
            AuthorizedPath::authorize_destination_file(new_dest.clone()).expect("new destination");
        assert_eq!(auth_new.display_name(), "exported.env");

        fs::write(&new_dest, b"EXISTING=1\n").expect("create existing dest");
        let auth_existing =
            AuthorizedPath::authorize_destination_file(new_dest).expect("existing destination");
        assert_eq!(auth_existing.display_name(), "exported.env");

        let missing_parent = dir.path.join("missing_subdir").join("out.env");
        let err_missing = AuthorizedPath::authorize_destination_file(missing_parent)
            .expect_err("missing parent must fail");
        assert!(matches!(err_missing, CoreError::Io(_)));

        let traversal = dir.path.join("..").join("out.env");
        let err_traversal =
            AuthorizedPath::authorize_destination_file(traversal).expect_err("traversal must fail");
        assert!(matches!(err_traversal, CoreError::PathTraversalRejected));

        let dir_target = AuthorizedPath::authorize_destination_file(dir.path.clone())
            .expect_err("directory target must fail");
        assert!(matches!(dir_target, CoreError::NonRegularFileRejected));
    }

    #[test]
    fn rejects_symlink_when_supported() {
        let dir = TempDirGuard::new("symlink");
        let real_file = dir.path.join("real.env");
        let link_file = dir.path.join("link.env");
        fs::write(&real_file, b"KEY=value\n").expect("write real file");

        #[cfg(unix)]
        let link_result = std::os::unix::fs::symlink(&real_file, &link_file);
        #[cfg(windows)]
        let link_result = std::os::windows::fs::symlink_file(&real_file, &link_file);

        match link_result {
            Ok(()) => {
                let err_existing = AuthorizedPath::authorize_existing_file(link_file.clone())
                    .expect_err("symlink existing file must fail");
                assert!(matches!(err_existing, CoreError::SymlinkRejected));

                let err_dest = AuthorizedPath::authorize_destination_file(link_file)
                    .expect_err("symlink destination file must fail");
                assert!(matches!(err_dest, CoreError::SymlinkRejected));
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

    #[test]
    fn debug_format_hides_parent_directory() {
        let dir = TempDirGuard::new("debug_redacted");
        let file_path = dir.path.join("secret.env");
        fs::write(&file_path, b"KEY=value\n").expect("write file");

        let authorized =
            AuthorizedPath::authorize_existing_file(file_path).expect("authorize existing file");
        let debug_output = format!("{authorized:?}");
        assert_eq!(debug_output, "AuthorizedPath(\"secret.env\")");
        assert!(!debug_output.contains("envdrop_policy_debug_redacted"));
    }

    #[test]
    fn read_to_string_bounded_reads_valid_file() {
        let dir = TempDirGuard::new("read_valid");
        let file_path = dir.path.join("valid.env");
        fs::write(&file_path, b"FOO=bar\nBAZ=qux\n").expect("write valid file");

        let authorized =
            AuthorizedPath::authorize_existing_file(file_path).expect("authorize valid file");
        let content = authorized
            .read_to_string_bounded()
            .expect("read bounded file");
        assert_eq!(content, "FOO=bar\nBAZ=qux\n");
    }

    #[test]
    fn read_to_string_bounded_rejects_invalid_utf8() {
        let dir = TempDirGuard::new("invalid_utf8");
        let file_path = dir.path.join("bad.env");
        fs::write(&file_path, b"KEY=\xff\xfe\xfd\n").expect("write invalid utf8 file");

        let authorized =
            AuthorizedPath::authorize_existing_file(file_path).expect("authorize file");
        let err = authorized
            .read_to_string_bounded()
            .expect_err("invalid UTF-8 must be rejected");
        assert!(matches!(
            err,
            CoreError::EnvParseError {
                line: 1,
                reason: "file is not valid UTF-8"
            }
        ));
    }

    #[test]
    fn read_to_string_bounded_rejects_oversized_file() {
        let dir = TempDirGuard::new("read_oversized");
        let file_path = dir.path.join("small_then_huge.env");
        fs::write(&file_path, b"KEY=1\n").expect("write small file");

        let authorized =
            AuthorizedPath::authorize_existing_file(file_path.clone()).expect("authorize file");

        let mut file = File::create(&file_path).expect("reopen file");
        file.set_len(MAX_ENV_FILE_BYTES + 1)
            .expect("extend file beyond limit");
        file.flush().expect("flush extended file");

        let err = authorized
            .read_to_string_bounded()
            .expect_err("oversized file must be rejected on bounded read");
        assert!(matches!(
            err,
            CoreError::FileTooLarge { size, max }
                if size == MAX_ENV_FILE_BYTES + 1 && max == MAX_ENV_FILE_BYTES
        ));
    }
}
