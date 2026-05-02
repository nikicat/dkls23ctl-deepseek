use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;

#[derive(Serialize, Deserialize, Clone)]
struct StoredPubkey {
    pub pubkey_hex: String,
}

pub fn secrets_dir() -> PathBuf {
    PathBuf::from(".secrets")
}

fn share_path(key_id: &str, peer_id: &str) -> PathBuf {
    secrets_dir().join(key_id).join(format!("{peer_id}.json"))
}

fn pubkey_path(key_id: &str) -> PathBuf {
    secrets_dir().join(key_id).join("pubkey.json")
}

pub fn save_party(key_id: &str, peer_id: &str, party_json: &str) -> Result<()> {
    let path = share_path(key_id, peer_id);
    fs::create_dir_all(path.parent().unwrap())?;
    fs::write(&path, party_json)?;
    Ok(())
}

pub fn load_party(key_id: &str, peer_id: &str) -> Result<String> {
    let path = share_path(key_id, peer_id);
    Ok(fs::read_to_string(&path)?)
}

pub fn save_pubkey(key_id: &str, pubkey_hex: &str) -> Result<()> {
    let path = pubkey_path(key_id);
    fs::create_dir_all(path.parent().unwrap())?;
    let stored = StoredPubkey {
        pubkey_hex: pubkey_hex.to_string(),
    };
    fs::write(&path, serde_json::to_string_pretty(&stored)?)?;
    Ok(())
}

pub fn load_pubkey(key_id: &str) -> Result<String> {
    let path = pubkey_path(key_id);
    let content = fs::read_to_string(&path)?;
    let stored: StoredPubkey = serde_json::from_str(&content)?;
    Ok(stored.pubkey_hex)
}
