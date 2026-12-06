//! Git repository protection checks for destination `.env` paths.

use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Output, Stdio};

use crate::policy::AuthorizedPath;

/// Git tracking and `.gitignore` protection classification for a destination path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GitProtectionStatus {
    /// Destination path is outside any Git working tree.
    NotInGitRepo,
    /// Destination path is inside a Git repository, untracked, and matched by `.gitignore`.
    IgnoredByGit,
    /// Destination path is inside a Git repository and not covered by `.gitignore`.
    UntrackedAndNotIgnored,
    /// Destination path is currently tracked in the Git index.
    TrackedByGit,
    /// Git status could not be determined reliably (for example, `git` binary unavailable).
    CheckUnavailable,
}

/// Summary report returned by [`inspect_git_protection`] without exposing local paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitProtectionReport {
    /// Determined Git protection status.
    pub status: GitProtectionStatus,
    /// User-facing status description without filesystem paths or secret values.
    pub message: &'static str,
}

impl GitProtectionReport {
    /// Returns `true` when the destination carries a Git exposure risk or unknown status.
    pub fn is_warning(&self) -> bool {
        matches!(
            self.status,
            GitProtectionStatus::UntrackedAndNotIgnored
                | GitProtectionStatus::TrackedByGit
                | GitProtectionStatus::CheckUnavailable
        )
    }

    /// Returns `true` when the destination file is actively tracked by Git.
    pub fn is_high_risk(&self) -> bool {
        matches!(self.status, GitProtectionStatus::TrackedByGit)
    }
}

/// Inspects whether an authorized destination file is outside Git, ignored, untracked, or tracked.
pub fn inspect_git_protection(dest: &AuthorizedPath) -> GitProtectionReport {
    let Some(parent) = dest.as_path().parent() else {
        return check_unavailable_report();
    };

    let rev_parse = match run_git(parent, &["rev-parse", "--show-toplevel"]) {
        Ok(output) => output,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            if has_dot_git_ancestor(parent) {
                return check_unavailable_report();
            }
            return not_in_repo_report();
        }
        Err(_) => return check_unavailable_report(),
    };

    if !rev_parse.status.success() {
        if has_dot_git_ancestor(parent) {
            return check_unavailable_report();
        }
        return not_in_repo_report();
    }

    let Ok(raw_root) = std::str::from_utf8(&rev_parse.stdout) else {
        return check_unavailable_report();
    };
    let trimmed_root = raw_root.trim_end_matches(['\r', '\n']);
    if trimmed_root.is_empty() {
        return check_unavailable_report();
    }

    let Ok(canonical_root) = std::fs::canonicalize(Path::new(trimmed_root)) else {
        return check_unavailable_report();
    };

    let Some(rel_slash) = compute_git_relative_path(dest.as_path(), &canonical_root) else {
        return check_unavailable_report();
    };

    let tracked_out = match run_git(
        &canonical_root,
        &["ls-files", "--error-unmatch", "--", &rel_slash],
    ) {
        Ok(output) => output,
        Err(_) => return check_unavailable_report(),
    };

    if tracked_out.status.success() {
        return GitProtectionReport {
            status: GitProtectionStatus::TrackedByGit,
            message: "Advertencia crítica: el archivo destino está rastreado por Git. Ignorarlo después en .gitignore no elimina secretos ya confirmados en el historial.",
        };
    }

    if tracked_out.status.code() != Some(1) {
        return check_unavailable_report();
    }

    let ignore_out = match run_git(&canonical_root, &["check-ignore", "-q", "--", &rel_slash]) {
        Ok(output) => output,
        Err(_) => return check_unavailable_report(),
    };

    match ignore_out.status.code() {
        Some(0) => GitProtectionReport {
            status: GitProtectionStatus::IgnoredByGit,
            message: "Protegido por Git: el archivo destino está cubierto por .gitignore y no está rastreado.",
        },
        Some(1) => GitProtectionReport {
            status: GitProtectionStatus::UntrackedAndNotIgnored,
            message: "Advertencia: la ruta destino está dentro de un repositorio Git pero no está cubierta por .gitignore.",
        },
        _ => check_unavailable_report(),
    }
}

/// Strips Windows verbatim (`\\?\` / `\\?\UNC\`) prefixes before invoking external CLI tools.
pub(crate) fn normalize_path_for_external_tool(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(raw) = path.to_str() {
            if let Some(unc_tail) = raw.strip_prefix(r"\\?\UNC\") {
                return PathBuf::from(format!(r"\\{unc_tail}"));
            }
            if let Some(plain) = raw.strip_prefix(r"\\?\") {
                return PathBuf::from(plain);
            }
        }
    }
    path.to_path_buf()
}

fn run_git(cwd: &Path, args: &[&str]) -> std::io::Result<Output> {
    let mut cmd = Command::new("git");
    cmd.arg("-C")
        .arg(normalize_path_for_external_tool(cwd))
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env("GIT_TERMINAL_PROMPT", "0");

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt as _;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    cmd.output()
}

fn has_dot_git_ancestor(start: &Path) -> bool {
    start
        .ancestors()
        .any(|ancestor| std::fs::symlink_metadata(ancestor.join(".git")).is_ok())
}

fn compute_git_relative_path(dest: &Path, canonical_root: &Path) -> Option<String> {
    let rel = if let Ok(stripped) = dest.strip_prefix(canonical_root) {
        stripped.to_path_buf()
    } else {
        let norm_dest = normalize_path_for_external_tool(dest);
        let norm_root = normalize_path_for_external_tool(canonical_root);
        if let Ok(stripped) = norm_dest.strip_prefix(&norm_root) {
            stripped.to_path_buf()
        } else {
            strip_prefix_case_insensitive(&norm_dest, &norm_root)?
        }
    };

    let mut parts = Vec::new();
    for component in rel.components() {
        match component {
            Component::Normal(seg) => parts.push(seg.to_str()?),
            _ => return None,
        }
    }

    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

fn strip_prefix_case_insensitive(dest: &Path, root: &Path) -> Option<PathBuf> {
    #[cfg(windows)]
    {
        let dest_comps: Vec<Component<'_>> = dest.components().collect();
        let root_comps: Vec<Component<'_>> = root.components().collect();
        if dest_comps.len() <= root_comps.len() {
            return None;
        }

        for (d, r) in dest_comps.iter().zip(root_comps.iter()) {
            let d_str = d.as_os_str().to_str()?;
            let r_str = r.as_os_str().to_str()?;
            if !d_str.eq_ignore_ascii_case(r_str) {
                return None;
            }
        }

        let mut rel = PathBuf::new();
        for comp in &dest_comps[root_comps.len()..] {
            rel.push(comp.as_os_str());
        }
        Some(rel)
    }

    #[cfg(not(windows))]
    {
        let _ = (dest, root);
        None
    }
}

fn not_in_repo_report() -> GitProtectionReport {
    GitProtectionReport {
        status: GitProtectionStatus::NotInGitRepo,
        message: "La ruta destino no pertenece a un repositorio Git.",
    }
}

fn check_unavailable_report() -> GitProtectionReport {
    GitProtectionReport {
        status: GitProtectionStatus::CheckUnavailable,
        message: "No se pudo verificar el estado de Git para la ruta destino.",
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::{GitProtectionStatus, inspect_git_protection};
    use crate::policy::AuthorizedPath;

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
                "envdrop_git_{label}_{}_{}_{}",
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

    fn git_ok(repo: &Path, args: &[&str]) {
        let mut cmd = Command::new("git");
        cmd.arg("-C")
            .arg(repo)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .env("GIT_TERMINAL_PROMPT", "0");

        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt as _;
            cmd.creation_flags(0x0800_0000);
        }

        let out = cmd.output().expect("execute git in test");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn detects_not_in_git_repo() {
        let dir = TempDirGuard::new("non_git");
        let dest = AuthorizedPath::authorize_destination_file(dir.path.join(".env.local"))
            .expect("authorize destination");

        let report = inspect_git_protection(&dest);
        assert_eq!(report.status, GitProtectionStatus::NotInGitRepo);
        assert!(!report.is_warning());
        assert!(!report.is_high_risk());
        assert!(!report.message.contains("envdrop_git_non_git"));
    }

    #[test]
    fn detects_untracked_ignored_and_tracked_states_in_git_repo() {
        let dir = TempDirGuard::new("repo_states");
        git_ok(&dir.path, &["init"]);
        git_ok(&dir.path, &["config", "user.name", "EnvDrop Test"]);
        git_ok(&dir.path, &["config", "user.email", "test@envdrop.local"]);

        let env_path = dir.path.join(".env.local");
        let auth_dest = AuthorizedPath::authorize_destination_file(env_path.clone())
            .expect("authorize destination");

        let untracked_report = inspect_git_protection(&auth_dest);
        assert_eq!(
            untracked_report.status,
            GitProtectionStatus::UntrackedAndNotIgnored
        );
        assert!(untracked_report.is_warning());
        assert!(!untracked_report.is_high_risk());

        fs::write(dir.path.join(".gitignore"), ".env.local\n").expect("write .gitignore");
        let ignored_report = inspect_git_protection(&auth_dest);
        assert_eq!(ignored_report.status, GitProtectionStatus::IgnoredByGit);
        assert!(!ignored_report.is_warning());
        assert!(!ignored_report.is_high_risk());

        fs::write(&env_path, "DEMO_KEY=placeholder\n").expect("write .env.local");
        git_ok(&dir.path, &["add", "-f", ".env.local"]);
        git_ok(&dir.path, &["commit", "-m", "track env for test"]);

        let tracked_report = inspect_git_protection(&auth_dest);
        assert_eq!(tracked_report.status, GitProtectionStatus::TrackedByGit);
        assert!(tracked_report.is_warning());
        assert!(tracked_report.is_high_risk());
        assert!(!tracked_report.message.contains("envdrop_git_repo_states"));
    }

    #[test]
    fn detects_corrupt_dot_git_dir_as_check_unavailable() {
        let dir = TempDirGuard::new("corrupt_git");
        fs::create_dir_all(dir.path.join(".git")).expect("create fake .git dir");
        let dest = AuthorizedPath::authorize_destination_file(dir.path.join(".env.local"))
            .expect("authorize destination");

        let report = inspect_git_protection(&dest);
        assert_eq!(report.status, GitProtectionStatus::CheckUnavailable);
        assert!(report.is_warning());
        assert!(!report.is_high_risk());
        assert!(!report.message.contains("envdrop_git_corrupt_git"));
    }
}
