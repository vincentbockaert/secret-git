//! Local identity management and per-repository unlocked keyring storage (`.git/secret-git/keyring.json`).

use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use directories::ProjectDirs;
use secret_git_core::{EncryptedIdentity, KeyRing, RepoKey, SecretIdentity};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

pub fn default_identity_path() -> Result<PathBuf> {
    if let Ok(env_path) = std::env::var("SECRET_GIT_IDENTITY") {
        if !env_path.trim().is_empty() {
            return Ok(PathBuf::from(env_path));
        }
    }
    let dirs = ProjectDirs::from("org", "secret-git", "secret-git")
        .ok_or_else(|| anyhow!("could not determine user config directory"))?;
    Ok(dirs.config_dir().join("identity.json"))
}

pub fn read_passphrase(prompt: &str, confirm: bool) -> Result<String> {
    if let Ok(env_pass) = std::env::var("SECRET_GIT_PASSPHRASE") {
        return Ok(env_pass);
    }
    let p1 = rpassword::prompt_password(prompt)?;
    if confirm {
        let p2 = rpassword::prompt_password("Confirm passphrase: ")?;
        if p1 != p2 {
            bail!("passphrases do not match");
        }
    }
    Ok(p1)
}

pub fn load_identity(path: &Path) -> Result<SecretIdentity> {
    let raw = fs::read_to_string(path)
        .with_context(|| format!("failed to read identity file: {}", path.display()))?;
    let enc = EncryptedIdentity::from_json(&raw)?;
    let pass = read_passphrase("Identity passphrase: ", false)?;
    enc.decrypt(&pass)
        .context("failed to decrypt identity (wrong passphrase?)")
}

#[derive(Serialize, Deserialize)]
struct StoredKeyRing {
    active_epoch: u32,
    keys: BTreeMap<u32, String>,
}

pub fn repo_keyring_path(git_dir: &Path) -> PathBuf {
    git_dir.join("secret-git").join("keyring.json")
}

pub fn save_repo_keyring(git_dir: &Path, keyring: &KeyRing) -> Result<()> {
    let path = repo_keyring_path(git_dir);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }

    let active_epoch = keyring.active_key()?.epoch;
    let mut keys = BTreeMap::new();
    for epoch in keyring.epochs() {
        let k = keyring.get(epoch)?;
        keys.insert(epoch, B64.encode(k.as_bytes()));
    }
    let stored = StoredKeyRing { active_epoch, keys };
    let json = serde_json::to_string_pretty(&stored)?;
    write_private_file(&path, json.as_bytes())
}

pub fn load_repo_keyring(git_dir: &Path) -> Result<KeyRing> {
    let path = repo_keyring_path(git_dir);
    let raw = fs::read_to_string(&path).with_context(|| {
        format!(
            "repository is locked (missing {}). Run `secret-git unlock` first.",
            path.display()
        )
    })?;
    let stored: StoredKeyRing = serde_json::from_str(&raw)?;
    let mut ring = KeyRing::default();
    for (epoch, b64) in stored.keys {
        let bytes = B64.decode(b64)?;
        let dek: [u8; 32] = bytes
            .try_into()
            .map_err(|_| anyhow!("invalid DEK length in keyring"))?;
        ring.insert(RepoKey::from_bytes(epoch, dek));
    }
    // Ensure active epoch exists
    let _ = ring.get(stored.active_epoch)?;
    Ok(ring)
}

pub fn remove_repo_keyring(git_dir: &Path) -> Result<()> {
    let path = repo_keyring_path(git_dir);
    if path.exists() {
        fs::remove_file(&path)?;
    }
    Ok(())
}

pub fn write_private_file(path: &Path, contents: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, contents)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(path)?.permissions();
        perms.set_mode(0o600);
        fs::set_permissions(path, perms)?;
    }
    Ok(())
}
