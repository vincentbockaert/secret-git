//! Thin wrappers around the `git` CLI (avoids `libgit2` C build dependencies and respects user config).

use anyhow::{bail, Context, Result};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

pub fn git_output(cwd: Option<&Path>, args: &[&str]) -> Result<Vec<u8>> {
    let mut cmd = Command::new("git");
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    let out = cmd
        .args(args)
        .output()
        .with_context(|| format!("failed to invoke git {:?}", args))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        bail!("git {:?} failed: {}", args, stderr.trim());
    }
    Ok(out.stdout)
}

pub fn git_stdout_trimmed(cwd: Option<&Path>, args: &[&str]) -> Result<String> {
    let out = git_output(cwd, args)?;
    Ok(String::from_utf8_lossy(&out).trim().to_string())
}

pub fn repo_root() -> Result<PathBuf> {
    let root = git_stdout_trimmed(None, &["rev-parse", "--show-toplevel"])?;
    Ok(PathBuf::from(root))
}

pub fn git_dir() -> Result<PathBuf> {
    let dir = git_stdout_trimmed(None, &["rev-parse", "--git-dir"])?;
    let path = PathBuf::from(&dir);
    if path.is_absolute() {
        Ok(path)
    } else {
        Ok(std::env::current_dir()?.join(path))
    }
}

pub fn configure_filters(repo_root: &Path, binary_cmd: &str) -> Result<()> {
    let process_cmd = format!("{binary_cmd} filter-process");
    let textconv_cmd = format!("{binary_cmd} textconv");

    git_output(
        Some(repo_root),
        &[
            "config",
            "--local",
            "filter.secret-git.process",
            &process_cmd,
        ],
    )?;
    git_output(
        Some(repo_root),
        &["config", "--local", "filter.secret-git.required", "true"],
    )?;
    git_output(
        Some(repo_root),
        &[
            "config",
            "--local",
            "diff.secret-git.textconv",
            &textconv_cmd,
        ],
    )?;
    git_output(
        Some(repo_root),
        &[
            "config",
            "--local",
            "diff.secret-git.cachetextconv",
            "false",
        ],
    )?;
    Ok(())
}

pub fn unconfigure_filters(repo_root: &Path) -> Result<()> {
    let _ = git_output(
        Some(repo_root),
        &["config", "--local", "--remove-section", "filter.secret-git"],
    );
    let _ = git_output(
        Some(repo_root),
        &["config", "--local", "--remove-section", "diff.secret-git"],
    );
    Ok(())
}

/// Refuse destructive worktree refreshes when tracked files have uncommitted edits unless `--force` is given.
pub fn ensure_clean_tracked_worktree(repo_root: &Path, force: bool, action: &str) -> Result<()> {
    if force {
        return Ok(());
    }
    let dirty = git_stdout_trimmed(Some(repo_root), &["status", "--porcelain", "--untracked-files=no"])?;
    if !dirty.is_empty() {
        bail!(
            "refusing to {action} with uncommitted changes to tracked files (commit/stash them first, or re-run with --force):\n{dirty}"
        );
    }
    Ok(())
}

/// Force Git to re-smudge/re-checkout tracked files in the working tree.
pub fn refresh_worktree(repo_root: &Path, force: bool) -> Result<()> {
    ensure_clean_tracked_worktree(repo_root, force, "refresh worktree")?;
    // Only re-checkout if HEAD exists (repo has at least one commit).
    if git_output(Some(repo_root), &["rev-parse", "--verify", "HEAD"]).is_ok() {
        // Clear cached index stat entries so Git re-runs smudge filters on all tracked files.
        git_output(Some(repo_root), &["rm", "--cached", "-q", "-r", "."])?;
        git_output(Some(repo_root), &["reset", "--hard", "-q", "HEAD"])?;
    }
    Ok(())
}

/// Install an anti-leak `pre-push` hook that verifies all outgoing encrypted-path blobs start with `SGIT`.
pub fn install_pre_push_hook(git_dir: &Path, binary_cmd: &str) -> Result<()> {
    let hooks_dir = git_dir.join("hooks");
    fs::create_dir_all(&hooks_dir)?;
    let hook_path = hooks_dir.join("pre-push");
    let script = format!(
        "#!/bin/sh\n# Installed by secret-git to prevent accidental plaintext pushes\nexec {binary_cmd} verify\n"
    );
    fs::write(&hook_path, script)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(&hook_path)?.permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&hook_path, perms)?;
    }
    Ok(())
}

/// Returns true if `.gitattributes` assigns `filter=secret-git` to `path`.
pub fn is_path_encrypted(repo_root: &Path, path: &str) -> Result<bool> {
    let out = git_stdout_trimmed(Some(repo_root), &["check-attr", "filter", "--", path])?;
    Ok(out.ends_with(": filter: secret-git"))
}

/// List `(oid, path)` pairs from the Git index (`--staged`) or HEAD tree.
pub fn list_blobs(repo_root: &Path, staged: bool) -> Result<Vec<(String, String)>> {
    let stdout = if staged {
        git_stdout_trimmed(Some(repo_root), &["ls-files", "--stage"])?
    } else if git_output(Some(repo_root), &["rev-parse", "--verify", "HEAD"]).is_ok() {
        git_stdout_trimmed(Some(repo_root), &["ls-tree", "-r", "HEAD"])?
    } else {
        return Ok(Vec::new());
    };

    let mut result = Vec::new();
    for line in stdout.lines() {
        if line.trim().is_empty() {
            continue;
        }
        // Both `ls-files --stage` ("100644 <oid> <stage>\t<path>") and `ls-tree -r` ("100644 blob <oid>\t<path>")
        // separate metadata from path with a TAB.
        let Some((meta, path)) = line.split_once('\t') else {
            continue;
        };
        let parts: Vec<&str> = meta.split_whitespace().collect();
        let oid = if staged {
            parts.get(1).copied()
        } else {
            if parts.get(1).copied() != Some("blob") {
                continue;
            }
            parts.get(2).copied()
        };
        if let Some(oid) = oid {
            result.push((oid.to_string(), path.to_string()));
        }
    }
    Ok(result)
}

/// List unique `(oid, path)` blob pairs reachable from all local branches, tags, and HEAD.
pub fn list_all_ref_blobs(repo_root: &Path) -> Result<Vec<(String, String)>> {
    use std::collections::HashSet;

    let commits = git_stdout_trimmed(Some(repo_root), &["rev-list", "--branches", "--tags", "HEAD"])?;
    let mut seen = HashSet::new();
    let mut result = Vec::new();
    for commit in commits.lines() {
        let c = commit.trim();
        if c.is_empty() {
            continue;
        }
        let stdout = git_stdout_trimmed(Some(repo_root), &["ls-tree", "-r", c])?;
        for line in stdout.lines() {
            if line.trim().is_empty() {
                continue;
            }
            let Some((meta, path)) = line.split_once('\t') else {
                continue;
            };
            let parts: Vec<&str> = meta.split_whitespace().collect();
            if parts.get(1).copied() != Some("blob") {
                continue;
            }
            if let Some(oid) = parts.get(2).copied() {
                let pair = (oid.to_string(), path.to_string());
                if seen.insert(pair.clone()) {
                    result.push(pair);
                }
            }
        }
    }
    Ok(result)
}

pub fn cat_blob(repo_root: &Path, oid: &str) -> Result<Vec<u8>> {
    git_output(Some(repo_root), &["cat-file", "blob", oid])
}
