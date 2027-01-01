//! Remembered credentials in the system keychain, one entry per profile.

use vpnsuite_protocol::Credentials;
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

pub async fn load(profile_id: &str) -> Result<Option<Credentials>> {
    let Some(secret) = system::load(profile_id).await? else { return Ok(None) };
    Ok(Some(serde_json::from_slice(&secret)?))
}

pub async fn save(profile_id: &str, credentials: &Credentials) -> Result<()> {
    system::save(profile_id, &kept(credentials)?).await
}

/// What is remembered: never an answer to a question, such as a one-time code.
fn kept(credentials: &Credentials) -> Result<Zeroizing<Vec<u8>>> {
    let kept = Credentials { response: None, ..credentials.clone() };
    Ok(Zeroizing::new(serde_json::to_vec(&kept)?))
}

pub async fn forget(profile_id: &str) -> Result<()> {
    system::forget(profile_id).await
}

/// The Secret Service (GNOME Keyring, KWallet, KeePassXC). `Dh` keeps the
/// password encrypted on the message bus.
#[cfg(target_os = "linux")]
#[cfg_attr(test, allow(dead_code))]
mod os {
    use super::{Result, Zeroizing};
    use secret_service::{EncryptionType, SecretService};
    use std::collections::HashMap;

    fn attributes(profile_id: &str) -> HashMap<&str, &str> {
        HashMap::from([("application", "vpnsuite"), ("profile", profile_id)])
    }

    pub async fn load(profile_id: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let service = SecretService::connect(EncryptionType::Dh).await?;
        let mut found = service.search_items(attributes(profile_id)).await?;
        let Some(item) = found.unlocked.pop().or(found.locked.pop()) else { return Ok(None) };
        item.ensure_unlocked().await?;
        Ok(Some(Zeroizing::new(item.get_secret().await?)))
    }

    pub async fn save(profile_id: &str, secret: &[u8]) -> Result<()> {
        let service = SecretService::connect(EncryptionType::Dh).await?;
        let collection = service.get_default_collection().await?;
        collection.ensure_unlocked().await?;
        let label = "VPN Suite sign-in";
        collection.create_item(label, attributes(profile_id), secret, true, "application/json").await?;
        Ok(())
    }

    pub async fn forget(profile_id: &str) -> Result<()> {
        let service = SecretService::connect(EncryptionType::Dh).await?;
        let found = service.search_items(attributes(profile_id)).await?;
        for item in found.unlocked.iter().chain(&found.locked) {
            item.delete().await?;
        }
        Ok(())
    }
}

/// Windows Credential Manager. Its calls return at once, so they may run here.
#[cfg(windows)]
#[cfg_attr(test, allow(dead_code))]
mod os {
    use super::{Result, Zeroizing};
    use keyring::{Entry, Error};

    pub async fn load(profile_id: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        match Entry::new("vpnsuite", profile_id)?.get_secret() {
            Ok(secret) => Ok(Some(Zeroizing::new(secret))),
            Err(Error::NoEntry) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    pub async fn save(profile_id: &str, secret: &[u8]) -> Result<()> {
        Ok(Entry::new("vpnsuite", profile_id)?.set_secret(secret)?)
    }

    pub async fn forget(profile_id: &str) -> Result<()> {
        match Entry::new("vpnsuite", profile_id)?.delete_credential() {
            Err(Error::NoEntry) => Ok(()),
            other => Ok(other?),
        }
    }
}

#[cfg(not(test))]
use os as system;

/// Stands in for the keychain in tests.
#[cfg(test)]
mod system {
    use super::{Result, Zeroizing};
    use std::collections::HashMap;
    use std::sync::{LazyLock, Mutex};

    static STORE: LazyLock<Mutex<HashMap<String, Vec<u8>>>> = LazyLock::new(Default::default);

    pub async fn load(profile_id: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        Ok(STORE.lock().unwrap().get(profile_id).cloned().map(Zeroizing::new))
    }

    pub async fn save(profile_id: &str, secret: &[u8]) -> Result<()> {
        STORE.lock().unwrap().insert(profile_id.into(), secret.to_vec());
        Ok(())
    }

    pub async fn forget(profile_id: &str) -> Result<()> {
        STORE.lock().unwrap().remove(profile_id);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vpnsuite_protocol::Secret;

    #[tokio::test]
    async fn saved_loaded_and_forgotten() {
        let credentials = Credentials { username: "me".into(), ..Default::default() };
        save("keychain-test", &credentials).await.unwrap();
        assert_eq!(load("keychain-test").await.unwrap().unwrap().username, "me");
        forget("keychain-test").await.unwrap();
        assert!(load("keychain-test").await.unwrap().is_none());
    }

    #[test]
    fn one_time_codes_are_not_remembered() {
        let credentials = Credentials {
            username: "u".into(),
            password: Secret("p".into()),
            response: Some(Secret("123456".into())),
            ..Default::default()
        };
        let stored = String::from_utf8(kept(&credentials).unwrap().to_vec()).unwrap();
        assert!(stored.contains(r#""password":"p""#) && !stored.contains("123456"), "{stored}");
        let back: Credentials = serde_json::from_str(&stored).unwrap();
        assert!(back.response.is_none());
    }
}
