mod filter;
mod git;
mod keystore;
mod pktline;
mod rewrite;

use anyhow::{anyhow, bail, Context, Result};
use clap::{Parser, Subcommand};
use secret_git_core::{
    decrypt_blob, is_encrypted, KeyEnvelope, KeyRing, PublicIdentity, RepoConfig, RepoKey,
    SecretIdentity,
};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

const DEFAULT_GITATTRIBUTES_HEADER: &str =
    "# Managed by secret-git — encrypt all repository files except Git/secret-git metadata";
const DEFAULT_GITATTRIBUTES_RULES: &[&str] = &[
    "* filter=secret-git diff=secret-git",
    ".gitattributes !filter !diff",
    ".gitignore !filter !diff",
    ".gitmodules !filter !diff",
    ".github/** !filter !diff",
    ".secret-git/** !filter !diff",
];

fn render_gitattributes(existing: Option<&str>) -> String {
    let Some(existing) = existing else {
        let mut content = format!("{DEFAULT_GITATTRIBUTES_HEADER}\n");
        for rule in DEFAULT_GITATTRIBUTES_RULES {
            content.push_str(rule);
            content.push('\n');
        }
        return content;
    };

    let existing_lines: Vec<&str> = existing.lines().map(str::trim).collect();
    let needs_header = !existing_lines.contains(&DEFAULT_GITATTRIBUTES_HEADER);
    let missing: Vec<&str> = DEFAULT_GITATTRIBUTES_RULES
        .iter()
        .copied()
        .filter(|rule| !existing_lines.contains(&rule.trim()))
        .collect();

    if missing.is_empty() {
        return existing.to_string();
    }

    let mut updated = existing.to_string();
    if !updated.is_empty() && !updated.ends_with('\n') {
        updated.push('\n');
    }
    if !updated.is_empty() {
        updated.push('\n');
    }
    if needs_header {
        updated.push_str(DEFAULT_GITATTRIBUTES_HEADER);
        updated.push('\n');
    }
    for rule in missing {
        updated.push_str(rule);
        updated.push('\n');
    }
    updated
}

fn ensure_gitattributes(path: &Path) -> Result<()> {
    let existing = if path.exists() {
        Some(fs::read_to_string(path)?)
    } else {
        None
    };
    let rendered = render_gitattributes(existing.as_deref());
    if existing.as_deref() != Some(rendered.as_str()) {
        fs::write(path, rendered)?;
    }
    Ok(())
}

#[derive(Parser)]
#[command(
    name = "secret-git",
    version,
    about = "Post-quantum E2EE (X25519MLKEM768 + ChaCha20-Poly1305) transparent Git encryption"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Generate a new post-quantum X25519MLKEM768 identity (passphrase-protected)
    Keygen {
        /// Output path for encrypted identity JSON (defaults to user config dir)
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Output path for shareable public key (.pub)
        #[arg(short = 'p', long)]
        pub_output: Option<PathBuf>,
    },
    /// Initialize secret-git E2EE in the current Git repository
    Init {
        /// Path to encrypted identity JSON
        #[arg(short, long)]
        identity: Option<PathBuf>,
    },
    /// Unlock this repository using your identity and decrypt the working tree
    Unlock {
        /// Path to encrypted identity JSON
        #[arg(short, long)]
        identity: Option<PathBuf>,
        /// Discard uncommitted changes to tracked files when refreshing the working tree
        #[arg(long)]
        force: bool,
    },
    /// Lock this repository (wipe local session DEK and re-lock working tree)
    Lock {
        /// Discard uncommitted changes to tracked files when re-locking the working tree
        #[arg(long)]
        force: bool,
    },
    /// Authorize a teammate by their public key file (.pub) or sgit-pub-v1 string
    AddUser {
        /// Path to a .pub file or raw sgit-pub-v1:... string
        pubkey: String,
    },
    /// List authorized user fingerprints in the active epoch
    ListUsers,
    /// Revoke a user fingerprint and rotate the repository to a new key epoch
    RevokeUser {
        /// 16-character hex fingerprint to revoke
        fingerprint: String,
    },
    /// Show repository encryption status and active cryptographic suite
    Status,
    /// Verify all tracked/staged blobs marked for encryption start with SGIT header
    Verify {
        /// Inspect staged index blobs instead of HEAD
        #[arg(long)]
        staged: bool,
        /// Inspect every reachable commit across all branches and tags
        #[arg(long, conflicts_with = "staged")]
        all_refs: bool,
    },
    /// Retroactively encrypt full Git history (commits, branches, tags) using a public key only
    EncryptHistory {
        /// Path to a .pub file or raw sgit-pub-v1:... string
        #[arg(short, long)]
        pubkey: String,
        /// Allow running even if tracked files have uncommitted edits
        #[arg(long)]
        force: bool,
    },
    /// Internal: long-running Git filter-process server (invoked by Git)
    FilterProcess,
    /// Internal: Git diff textconv driver (invoked by Git)
    Textconv { file: PathBuf },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Keygen { output, pub_output } => cmd_keygen(output, pub_output),
        Commands::Init { identity } => cmd_init(identity),
        Commands::Unlock { identity, force } => cmd_unlock(identity, force),
        Commands::Lock { force } => cmd_lock(force),
        Commands::AddUser { pubkey } => cmd_add_user(&pubkey),
        Commands::ListUsers => cmd_list_users(),
        Commands::RevokeUser { fingerprint } => cmd_revoke_user(&fingerprint),
        Commands::Status => cmd_status(),
        Commands::Verify { staged, all_refs } => cmd_verify(staged, all_refs),
        Commands::EncryptHistory { pubkey, force } => {
            rewrite::encrypt_history(&pubkey, force, render_gitattributes)
        }
        Commands::FilterProcess => cmd_filter_process(),
        Commands::Textconv { file } => cmd_textconv(&file),
    }
}

fn current_binary_cmd() -> String {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.to_str().map(|s| format!("\"{}\"", s.replace('\\', "/"))))
        .unwrap_or_else(|| "secret-git".to_string())
}

fn cmd_keygen(output: Option<PathBuf>, pub_output: Option<PathBuf>) -> Result<()> {
    let id_path = match output {
        Some(p) => p,
        None => keystore::default_identity_path()?,
    };
    if id_path.exists() {
        bail!(
            "identity file already exists at {} (remove it first or pass --output)",
            id_path.display()
        );
    }

    let pass = keystore::read_passphrase("New identity passphrase: ", true)?;
    let identity = SecretIdentity::generate()?;
    let encrypted = identity.encrypt_with_passphrase(&pass)?;
    keystore::write_private_file(&id_path, encrypted.to_json()?.as_bytes())?;

    let pub_id = identity.public_identity();
    let pub_path = pub_output.unwrap_or_else(|| id_path.with_extension("pub"));
    fs::write(&pub_path, pub_id.to_public_string())?;

    println!("Generated X25519MLKEM768 (X-Wing) identity:");
    println!("  Fingerprint : {}", pub_id.fingerprint());
    println!("  Private key : {}", id_path.display());
    println!("  Public key  : {}", pub_path.display());
    Ok(())
}

fn cmd_init(identity_path: Option<PathBuf>) -> Result<()> {
    let root = git::repo_root()?;
    let gdir = git::git_dir()?;
    let sgit_dir = root.join(".secret-git");
    if sgit_dir.join("config.toml").exists() {
        bail!("repository is already initialized with secret-git");
    }

    let id_path = match identity_path {
        Some(p) => p,
        None => keystore::default_identity_path()?,
    };
    let identity = keystore::load_identity(&id_path)?;
    let pub_id = identity.public_identity();
    let fp = pub_id.fingerprint();

    let config = RepoConfig::default();
    let repo_key = RepoKey::generate(config.active_epoch)?;
    let envelope = KeyEnvelope::wrap(&pub_id, &repo_key)?;

    // Write .secret-git metadata
    let epoch_dir = sgit_dir
        .join("keys")
        .join(format!("epoch-{}", config.active_epoch));
    let pubkeys_dir = sgit_dir.join("pubkeys");
    fs::create_dir_all(&epoch_dir)?;
    fs::create_dir_all(&pubkeys_dir)?;

    fs::write(sgit_dir.join("config.toml"), config.to_toml()?)?;
    fs::write(epoch_dir.join(format!("{fp}.env")), envelope.to_json()?)?;
    fs::write(
        pubkeys_dir.join(format!("{fp}.pub")),
        pub_id.to_public_string(),
    )?;

    // Write or append missing secret-git rules to .gitattributes
    let gitattr_path = root.join(".gitattributes");
    ensure_gitattributes(&gitattr_path)?;

    // Store unlocked keyring locally in .git/secret-git/
    let keyring = KeyRing::new(repo_key);
    keystore::save_repo_keyring(&gdir, &keyring)?;

    // Configure local Git filters & pre-push anti-leak hook
    let bin = current_binary_cmd();
    git::configure_filters(&root, &bin)?;
    git::install_pre_push_hook(&gdir, &bin)?;

    println!("Initialized secret-git (X25519MLKEM768 + ChaCha20-Poly1305-STREAM)");
    println!("  Active epoch    : {}", config.active_epoch);
    println!("  Authorized user : {fp}");
    println!("  Commit `.secret-git/` and `.gitattributes` to enable E2EE for this repository.");
    Ok(())
}

fn cmd_unlock(identity_path: Option<PathBuf>, force: bool) -> Result<()> {
    let root = git::repo_root()?;
    let gdir = git::git_dir()?;
    git::ensure_clean_tracked_worktree(&root, force, "unlock")?;
    let sgit_dir = root.join(".secret-git");
    let config = RepoConfig::from_toml(
        &fs::read_to_string(sgit_dir.join("config.toml"))
            .context("not a secret-git repository (missing .secret-git/config.toml)")?,
    )?;

    let id_path = match identity_path {
        Some(p) => p,
        None => keystore::default_identity_path()?,
    };
    let identity = keystore::load_identity(&id_path)?;
    let fp = identity.fingerprint();

    let mut keyring = KeyRing::default();
    let keys_dir = sgit_dir.join("keys");
    for entry in fs::read_dir(&keys_dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.starts_with("epoch-") {
            continue;
        }
        let env_path = entry.path().join(format!("{fp}.env"));
        if env_path.exists() {
            let env = KeyEnvelope::from_json(&fs::read_to_string(&env_path)?)?;
            let key = env
                .unwrap(&identity)
                .with_context(|| format!("failed to unwrap {}", env_path.display()))?;
            keyring.insert(key);
        }
    }

    if keyring.epochs().is_empty() {
        bail!(
            "no key envelope found for identity fingerprint {fp} in .secret-git/keys/. Ask a teammate to run `secret-git add-user`."
        );
    }

    // Verify we have the active epoch
    let _ = keyring.get(config.active_epoch).with_context(|| {
        format!(
            "identity {fp} does not have access to active epoch {}",
            config.active_epoch
        )
    })?;

    keystore::save_repo_keyring(&gdir, &keyring)?;
    let bin = current_binary_cmd();
    git::configure_filters(&root, &bin)?;
    git::install_pre_push_hook(&gdir, &bin)?;
    git::refresh_worktree(&root, force)?;

    println!(
        "Unlocked repository for identity {fp} (epochs: {:?}).",
        keyring.epochs()
    );
    Ok(())
}

fn cmd_lock(force: bool) -> Result<()> {
    let root = git::repo_root()?;
    let gdir = git::git_dir()?;
    git::ensure_clean_tracked_worktree(&root, force, "lock")?;
    keystore::remove_repo_keyring(&gdir)?;
    git::unconfigure_filters(&root)?;
    git::refresh_worktree(&root, force)?;
    println!("Locked repository (local DEK removed and working tree reset to ciphertext).");
    Ok(())
}

fn cmd_add_user(pubkey_arg: &str) -> Result<()> {
    let root = git::repo_root()?;
    let gdir = git::git_dir()?;
    let keyring = keystore::load_repo_keyring(&gdir)?;
    let sgit_dir = root.join(".secret-git");

    let pub_content = if Path::new(pubkey_arg).exists() {
        fs::read_to_string(pubkey_arg)?
    } else {
        pubkey_arg.to_string()
    };
    let pub_id = PublicIdentity::from_public_string(&pub_content)?;
    let fp = pub_id.fingerprint();

    let pubkeys_dir = sgit_dir.join("pubkeys");
    fs::create_dir_all(&pubkeys_dir)?;
    fs::write(
        pubkeys_dir.join(format!("{fp}.pub")),
        pub_id.to_public_string(),
    )?;

    // Wrap all known epochs so the new teammate can read repository history too.
    for epoch in keyring.epochs() {
        let key = keyring.get(epoch)?;
        let env = KeyEnvelope::wrap(&pub_id, key)?;
        let epoch_dir = sgit_dir.join("keys").join(format!("epoch-{epoch}"));
        fs::create_dir_all(&epoch_dir)?;
        fs::write(epoch_dir.join(format!("{fp}.env")), env.to_json()?)?;
    }

    println!("Added user {fp} (wrapped epochs: {:?}).", keyring.epochs());
    println!("Commit and push `.secret-git/` to grant access.");
    Ok(())
}

fn cmd_list_users() -> Result<()> {
    let root = git::repo_root()?;
    let sgit_dir = root.join(".secret-git");
    let config = RepoConfig::from_toml(&fs::read_to_string(sgit_dir.join("config.toml"))?)?;
    let epoch_dir = sgit_dir
        .join("keys")
        .join(format!("epoch-{}", config.active_epoch));

    println!(
        "Active epoch {} authorized fingerprints:",
        config.active_epoch
    );
    for entry in fs::read_dir(&epoch_dir)? {
        let entry = entry?;
        if let Some(stem) = entry.path().file_stem().and_then(|s| s.to_str()) {
            println!("  - {stem}");
        }
    }
    Ok(())
}

fn cmd_revoke_user(fingerprint: &str) -> Result<()> {
    let root = git::repo_root()?;
    let gdir = git::git_dir()?;
    let mut keyring = keystore::load_repo_keyring(&gdir)?;
    let sgit_dir = root.join(".secret-git");
    let mut config = RepoConfig::from_toml(&fs::read_to_string(sgit_dir.join("config.toml"))?)?;

    let pubkeys_dir = sgit_dir.join("pubkeys");
    let revoked_pub = pubkeys_dir.join(format!("{fingerprint}.pub"));
    if revoked_pub.exists() {
        fs::remove_file(&revoked_pub)?;
    }

    let mut remaining_pubs = Vec::new();
    for entry in fs::read_dir(&pubkeys_dir)? {
        let entry = entry?;
        if entry.path().extension().and_then(|s| s.to_str()) == Some("pub") {
            let pub_id = PublicIdentity::from_public_string(&fs::read_to_string(entry.path())?)?;
            if pub_id.fingerprint() != fingerprint {
                remaining_pubs.push(pub_id);
            }
        }
    }
    if remaining_pubs.is_empty() {
        bail!("refusing to revoke the last remaining authorized user");
    }

    let new_epoch = config.active_epoch + 1;
    let new_key = RepoKey::generate(new_epoch)?;
    let new_epoch_dir = sgit_dir.join("keys").join(format!("epoch-{new_epoch}"));
    fs::create_dir_all(&new_epoch_dir)?;

    for pub_id in &remaining_pubs {
        let env = KeyEnvelope::wrap(pub_id, &new_key)?;
        fs::write(
            new_epoch_dir.join(format!("{}.env", pub_id.fingerprint())),
            env.to_json()?,
        )?;
    }

    config.active_epoch = new_epoch;
    fs::write(sgit_dir.join("config.toml"), config.to_toml()?)?;

    keyring.insert(new_key);
    keystore::save_repo_keyring(&gdir, &keyring)?;

    println!(
        "Revoked {fingerprint} and rotated repository to epoch {new_epoch} ({} remaining users).",
        remaining_pubs.len()
    );
    Ok(())
}

fn cmd_status() -> Result<()> {
    let root = git::repo_root()?;
    let gdir = git::git_dir()?;
    let config_path = root.join(".secret-git").join("config.toml");
    if !config_path.exists() {
        println!("Not initialized with secret-git.");
        return Ok(());
    }
    let config = RepoConfig::from_toml(&fs::read_to_string(config_path)?)?;
    let unlocked = keystore::repo_keyring_path(&gdir).exists();

    println!("secret-git status:");
    println!(
        "  State        : {}",
        if unlocked { "UNLOCKED" } else { "LOCKED" }
    );
    println!("  KEM          : {}", config.kem);
    println!("  Cipher       : {}", config.cipher);
    println!("  Active epoch : {}", config.active_epoch);
    Ok(())
}

fn cmd_verify(staged: bool, all_refs: bool) -> Result<()> {
    use std::collections::{HashMap, HashSet};

    let root = git::repo_root()?;
    let blobs = if all_refs {
        git::list_all_ref_blobs(&root)?
    } else {
        git::list_blobs(&root, staged)?
    };
    let mut violations = Vec::new();
    let mut seen_violations = HashSet::new();
    let mut attr_cache: HashMap<String, bool> = HashMap::new();
    let mut oid_cache: HashMap<String, bool> = HashMap::new();

    for (oid, path) in blobs {
        let encrypted_path = match attr_cache.get(&path) {
            Some(&cached) => cached,
            None => {
                let enc = git::is_path_encrypted(&root, &path)?;
                attr_cache.insert(path.clone(), enc);
                enc
            }
        };
        if !encrypted_path {
            continue;
        }
        let ok = match oid_cache.get(&oid) {
            Some(&cached) => cached,
            None => {
                let data = git::cat_blob(&root, &oid)?;
                let enc = is_encrypted(&data);
                oid_cache.insert(oid.clone(), enc);
                enc
            }
        };
        if !ok && seen_violations.insert(path.clone()) {
            violations.push(path);
        }
    }

    if !violations.is_empty() {
        eprintln!("ERROR: secret-git detected unencrypted blobs on encrypted paths:");
        for p in &violations {
            eprintln!("  - {p}");
        }
        eprintln!("Push/verification aborted to prevent plaintext leak.");
        return Err(anyhow!("{} unencrypted file(s) detected", violations.len()));
    }

    Ok(())
}

fn cmd_filter_process() -> Result<()> {
    let gdir = git::git_dir()?;
    let keyring = keystore::load_repo_keyring(&gdir)?;
    let stdin = io::stdin().lock();
    let stdout = io::stdout().lock();
    filter::run_filter_process(stdin, stdout, &keyring)
}

fn cmd_textconv(file: &Path) -> Result<()> {
    let data = fs::read(file)?;
    let mut stdout = io::stdout().lock();
    if is_encrypted(&data) {
        let gdir = git::git_dir()?;
        let keyring = keystore::load_repo_keyring(&gdir)?;
        let pt = decrypt_blob(&keyring, &data)?;
        stdout.write_all(&pt)?;
    } else {
        stdout.write_all(&data)?;
    }
    Ok(())
}
