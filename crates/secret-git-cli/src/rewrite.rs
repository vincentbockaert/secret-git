//! Retroactive full-history encryption using a public key only (no private key or passphrase needed).

use crate::git;
use anyhow::{anyhow, bail, Context, Result};
use secret_git_core::{encrypt_blob, is_encrypted, KeyEnvelope, PublicIdentity, RepoConfig, RepoKey};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

fn git_stdin(repo_root: &Path, args: &[&str], stdin_bytes: &[u8], envs: &[(&str, &str)]) -> Result<Vec<u8>> {
    let mut cmd = Command::new("git");
    cmd.current_dir(repo_root)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let mut child = cmd
        .spawn()
        .with_context(|| format!("failed to spawn git {:?}", args))?;
    if let Some(mut sin) = child.stdin.take() {
        sin.write_all(stdin_bytes)?;
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        bail!(
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(out.stdout)
}

fn hash_blob(repo_root: &Path, bytes: &[u8]) -> Result<String> {
    let out = git_stdin(repo_root, &["hash-object", "-w", "--stdin"], bytes, &[])?;
    Ok(String::from_utf8_lossy(&out).trim().to_string())
}

#[derive(Clone)]
struct TreeEntry {
    mode: String,
    kind: String,
    oid: String,
}

#[derive(Default)]
struct DirNode {
    files: BTreeMap<String, TreeEntry>,
    dirs: BTreeMap<String, DirNode>,
}

impl DirNode {
    fn insert_path(&mut self, path: &str, entry: TreeEntry) {
        let parts: Vec<&str> = path.split('/').collect();
        let Some((name, parents)) = parts.split_last() else {
            return;
        };
        let mut cur = self;
        for p in parents {
            cur = cur.dirs.entry((*p).to_string()).or_default();
        }
        cur.files.insert((*name).to_string(), entry);
    }

    fn write_tree(&self, repo_root: &Path) -> Result<String> {
        let mut buf = Vec::new();
        for (name, entry) in &self.files {
            buf.extend_from_slice(format!("{} {} {}\t{}\0", entry.mode, entry.kind, entry.oid, name).as_bytes());
        }
        for (name, sub) in &self.dirs {
            let sub_oid = sub.write_tree(repo_root)?;
            buf.extend_from_slice(format!("040000 tree {}\t{}\0", sub_oid, name).as_bytes());
        }
        let out = git_stdin(repo_root, &["mktree", "-z"], &buf, &[])?;
        Ok(String::from_utf8_lossy(&out).trim().to_string())
    }
}

struct CommitMeta {
    parents: Vec<String>,
    author_name: String,
    author_email: String,
    author_date: String,
    committer_name: String,
    committer_email: String,
    committer_date: String,
    message: Vec<u8>,
}

fn parse_ident(raw: &str) -> Result<(String, String, String)> {
    // Format: "Name With Spaces <email@example.com> 1700000000 +0000"
    let lt = raw.rfind('<').ok_or_else(|| anyhow!("invalid git ident: {raw}"))?;
    let gt = raw[lt..]
        .find('>')
        .map(|i| lt + i)
        .ok_or_else(|| anyhow!("invalid git ident: {raw}"))?;
    let name = raw[..lt].trim().to_string();
    let email = raw[lt + 1..gt].trim().to_string();
    let date = raw[gt + 1..].trim().to_string();
    Ok((name, email, date))
}

fn parse_commit(raw: &[u8]) -> Result<CommitMeta> {
    // Split header from body at first "\n\n"
    let sep = raw
        .windows(2)
        .position(|w| w == b"\n\n")
        .ok_or_else(|| anyhow!("malformed commit object (missing header separator)"))?;
    let header = String::from_utf8_lossy(&raw[..sep]);
    let message = raw[sep + 2..].to_vec();

    let mut parents = Vec::new();
    let mut author = None;
    let mut committer = None;
    let mut in_multiline = false;

    for line in header.lines() {
        if in_multiline {
            if line.starts_with(' ') {
                continue;
            }
            in_multiline = false;
        }
        if let Some(p) = line.strip_prefix("parent ") {
            parents.push(p.trim().to_string());
        } else if let Some(a) = line.strip_prefix("author ") {
            author = Some(parse_ident(a)?);
        } else if let Some(c) = line.strip_prefix("committer ") {
            committer = Some(parse_ident(c)?);
        } else if line.starts_with("gpgsig ") || line.starts_with("gpgsig-sha256 ") || line.starts_with("mergetag ") {
            // Rewritten commits cannot preserve original signatures.
            in_multiline = true;
        }
    }

    let (author_name, author_email, author_date) =
        author.ok_or_else(|| anyhow!("commit missing author header"))?;
    let (committer_name, committer_email, committer_date) =
        committer.ok_or_else(|| anyhow!("commit missing committer header"))?;

    Ok(CommitMeta {
        parents,
        author_name,
        author_email,
        author_date,
        committer_name,
        committer_email,
        committer_date,
        message,
    })
}

pub fn encrypt_history(pubkey_arg: &str, force: bool, gitattributes_bytes: fn(Option<&str>) -> String) -> Result<()> {
    let root = git::repo_root()?;
    let sgit_dir = root.join(".secret-git");
    if sgit_dir.join("config.toml").exists() {
        bail!("repository is already initialized with secret-git");
    }
    git::ensure_clean_tracked_worktree(&root, force, "encrypt-history")?;

    let pub_content = if Path::new(pubkey_arg).exists() {
        fs::read_to_string(pubkey_arg)?
    } else {
        pubkey_arg.to_string()
    };
    let pub_id = PublicIdentity::from_public_string(&pub_content)?;
    let fp = pub_id.fingerprint();

    let config = RepoConfig::default();
    let repo_key = RepoKey::generate(config.active_epoch)?;
    let envelope = KeyEnvelope::wrap(&pub_id, &repo_key)?;

    // Build metadata blobs to commit into rewritten history.
    let existing_gitattr = fs::read_to_string(root.join(".gitattributes")).ok();
    let gitattr_content = gitattributes_bytes(existing_gitattr.as_deref());
    let config_toml = config.to_toml()?;
    let env_json = envelope.to_json()?;
    let pub_str = pub_id.to_public_string();

    // Write .gitattributes temporarily so `git check-attr` evaluates exact Git rules.
    let gitattr_path = root.join(".gitattributes");
    fs::write(&gitattr_path, &gitattr_content)?;

    let meta_blobs: Vec<(String, String)> = vec![
        (".gitattributes".to_string(), hash_blob(&root, gitattr_content.as_bytes())?),
        (".secret-git/config.toml".to_string(), hash_blob(&root, config_toml.as_bytes())?),
        (format!(".secret-git/pubkeys/{fp}.pub"), hash_blob(&root, pub_str.as_bytes())?),
        (
            format!(".secret-git/keys/epoch-{}/{fp}.env", config.active_epoch),
            hash_blob(&root, env_json.as_bytes())?,
        ),
    ];

    // Collect local branches and tags before rewriting.
    let branch_refs_raw = git::git_stdout_trimmed(
        Some(&root),
        &["for-each-ref", "--format=%(refname) %(objectname)", "refs/heads"],
    )?;
    let branches: Vec<(String, String)> = branch_refs_raw
        .lines()
        .filter_map(|l| {
            let (r, o) = l.trim().split_once(' ')?;
            Some((r.to_string(), o.to_string()))
        })
        .collect();

    let tag_refs_raw = git::git_stdout_trimmed(
        Some(&root),
        &["for-each-ref", "--format=%(refname) %(objecttype) %(objectname) %(*objectname)", "refs/tags"],
    )?;
    let tags: Vec<(String, String, String, String)> = tag_refs_raw
        .lines()
        .filter_map(|l| {
            let parts: Vec<&str> = l.split(' ').collect();
            if parts.len() >= 3 {
                Some((
                    parts[0].to_string(),
                    parts[1].to_string(),
                    parts[2].to_string(),
                    parts.get(3).copied().unwrap_or("").to_string(),
                ))
            } else {
                None
            }
        })
        .collect();

    let head_symref = git::git_stdout_trimmed(Some(&root), &["symbolic-ref", "-q", "HEAD"]).ok();

    let commits_raw = git::git_stdout_trimmed(
        Some(&root),
        &["rev-list", "--topo-order", "--reverse", "--branches", "--tags", "HEAD"],
    )?;
    let commits: Vec<&str> = commits_raw.lines().filter(|l| !l.trim().is_empty()).collect();

    let mut commit_map: HashMap<String, String> = HashMap::new();
    let mut enc_blob_cache: HashMap<String, String> = HashMap::new();
    let mut attr_cache: HashMap<String, bool> = HashMap::new();

    for old_commit in &commits {
        let raw_commit = git::git_output(Some(&root), &["cat-file", "commit", old_commit])?;
        let meta = parse_commit(&raw_commit)?;

        let tree_raw = git::git_output(Some(&root), &["ls-tree", "-r", "-z", old_commit])?;
        let mut root_node = DirNode::default();

        for rec in tree_raw.split(|&b| b == 0) {
            if rec.is_empty() {
                continue;
            }
            let rec_str = String::from_utf8_lossy(rec);
            let Some((left, path)) = rec_str.split_once('\t') else {
                continue;
            };
            let parts: Vec<&str> = left.split_whitespace().collect();
            if parts.len() != 3 {
                continue;
            }
            let mode = parts[0];
            let kind = parts[1];
            let oid = parts[2];

            // Skip metadata files we replace directly below.
            if path == ".gitattributes" || path.starts_with(".secret-git/") {
                continue;
            }

            let new_oid = if kind != "blob" || mode == "120000" {
                // Keep gitlinks (submodules) and symlinks untouched.
                oid.to_string()
            } else {
                let should_encrypt = match attr_cache.get(path) {
                    Some(&v) => v,
                    None => {
                        let v = git::is_path_encrypted(&root, path)?;
                        attr_cache.insert(path.to_string(), v);
                        v
                    }
                };
                if !should_encrypt {
                    oid.to_string()
                } else if let Some(cached) = enc_blob_cache.get(oid) {
                    cached.clone()
                } else {
                    let raw = git::cat_blob(&root, oid)?;
                    let out_oid = if is_encrypted(&raw) {
                        oid.to_string()
                    } else {
                        let ct = encrypt_blob(&repo_key, &raw)?;
                        hash_blob(&root, &ct)?
                    };
                    enc_blob_cache.insert(oid.to_string(), out_oid.clone());
                    out_oid
                }
            };

            root_node.insert_path(
                path,
                TreeEntry {
                    mode: mode.to_string(),
                    kind: kind.to_string(),
                    oid: new_oid,
                },
            );
        }

        // Inject .gitattributes and .secret-git/** metadata into every rewritten commit.
        for (mpath, moid) in &meta_blobs {
            root_node.insert_path(
                mpath,
                TreeEntry {
                    mode: "100644".to_string(),
                    kind: "blob".to_string(),
                    oid: moid.clone(),
                },
            );
        }

        let new_tree = root_node.write_tree(&root)?;

        let mut args: Vec<String> = vec!["commit-tree".to_string(), new_tree];
        for p in &meta.parents {
            let mapped = commit_map
                .get(p)
                .ok_or_else(|| anyhow!("missing rewritten parent {p} for commit {old_commit}"))?;
            args.push("-p".to_string());
            args.push(mapped.clone());
        }
        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let envs = [
            ("GIT_AUTHOR_NAME", meta.author_name.as_str()),
            ("GIT_AUTHOR_EMAIL", meta.author_email.as_str()),
            ("GIT_AUTHOR_DATE", meta.author_date.as_str()),
            ("GIT_COMMITTER_NAME", meta.committer_name.as_str()),
            ("GIT_COMMITTER_EMAIL", meta.committer_email.as_str()),
            ("GIT_COMMITTER_DATE", meta.committer_date.as_str()),
        ];
        let new_commit_bytes = git_stdin(&root, &arg_refs, &meta.message, &envs)?;
        let new_commit = String::from_utf8_lossy(&new_commit_bytes).trim().to_string();
        commit_map.insert((*old_commit).to_string(), new_commit);
    }

    // Update all local branch refs.
    for (refname, old_oid) in &branches {
        if let Some(new_oid) = commit_map.get(old_oid) {
            git::git_output(Some(&root), &["update-ref", refname, new_oid, old_oid])?;
        }
    }

    // Update lightweight & annotated tags (dropping old signatures on annotated tags).
    for (refname, objtype, old_oid, peeled_oid) in &tags {
        if objtype == "commit" {
            if let Some(new_oid) = commit_map.get(old_oid) {
                git::git_output(Some(&root), &["update-ref", refname, new_oid, old_oid])?;
            }
        } else if objtype == "tag" && !peeled_oid.is_empty() {
            if let Some(new_target) = commit_map.get(peeled_oid) {
                let raw_tag = git::git_output(Some(&root), &["cat-file", "tag", old_oid])?;
                let tag_str = String::from_utf8_lossy(&raw_tag);
                let mut rebuilt = String::new();
                let mut in_body = false;
                let mut in_sig = false;
                for line in tag_str.split_inclusive('\n') {
                    if !in_body {
                        if line == "\n" {
                            in_body = true;
                            rebuilt.push('\n');
                            continue;
                        }
                        if in_sig {
                            if line.starts_with("-----END ") {
                                in_sig = false;
                            }
                            continue;
                        }
                        if line.starts_with("object ") {
                            rebuilt.push_str(&format!("object {new_target}\n"));
                            continue;
                        }
                        if line.starts_with("-----BEGIN ") {
                            in_sig = true;
                            continue;
                        }
                        rebuilt.push_str(line);
                    } else {
                        if in_sig {
                            if line.starts_with("-----END ") {
                                in_sig = false;
                            }
                            continue;
                        }
                        if line.starts_with("-----BEGIN ") {
                            in_sig = true;
                            continue;
                        }
                        rebuilt.push_str(line);
                    }
                }
                let new_tag_bytes = git_stdin(&root, &["hash-object", "-t", "tag", "-w", "--stdin"], rebuilt.as_bytes(), &[])?;
                let new_tag_oid = String::from_utf8_lossy(&new_tag_bytes).trim().to_string();
                git::git_output(Some(&root), &["update-ref", refname, &new_tag_oid, old_oid])?;
            }
        }
    }

    // Check out rewritten HEAD (ciphertext in working tree until user runs `secret-git unlock`).
    if head_symref.is_some() {
        git::git_output(Some(&root), &["reset", "--hard", "-q", "HEAD"])?;
    }

    println!(
        "Encrypted {} commit(s), {} branch(es), and {} tag(s) for public key {fp} (epoch {}).",
        commit_map.len(),
        branches.len(),
        tags.len(),
        config.active_epoch
    );
    println!("Working tree is now locked (ciphertext). Run `secret-git unlock` to decrypt locally.");
    Ok(())
}
