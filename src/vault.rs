//! 账号模型与加密保险库。
//!
//! 主密钥是 32 字节随机数，保存在系统密钥链里（macOS Keychain / KDE 的 Secret Service）。
//! 保险库文件是 `MAGIC || nonce(12) || AES-256-GCM(JSON)`。

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use anyhow::{Context, Result, anyhow, bail};
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::totp;

pub const APP_ID: &str = "dev.otpbar.otp-bar";
const KEYCHAIN_USER: &str = "vault-master-key";
const MAGIC: &[u8; 6] = b"OTPBAR";
const AAD: &[u8] = b"dev.otpbar.otp-bar/vault/v1";
const NONCE_LEN: usize = 12;

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug, Default)]
#[serde(rename_all = "lowercase")]
pub enum OtpKind {
    #[default]
    Totp,
    Hotp,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Account {
    pub id: String,
    #[serde(default)]
    pub issuer: String,
    #[serde(default)]
    pub name: String,
    pub secret: String,
    #[serde(default = "default_algorithm")]
    pub algorithm: String,
    #[serde(default = "default_digits")]
    pub digits: u32,
    #[serde(default = "default_period")]
    pub period: u64,
    #[serde(default)]
    pub kind: OtpKind,
    #[serde(default)]
    pub counter: u64,
}

pub fn default_algorithm() -> String {
    "SHA1".into()
}

pub fn default_digits() -> u32 {
    6
}

pub fn default_period() -> u64 {
    30
}

impl Account {
    pub fn new_id() -> String {
        let mut bytes = [0u8; 8];
        OsRng.fill_bytes(&mut bytes);
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// 菜单和窗口里显示的主标题。
    pub fn title(&self) -> String {
        if !self.issuer.is_empty() {
            self.issuer.clone()
        } else if !self.name.is_empty() {
            self.name.clone()
        } else {
            "未命名账号".into()
        }
    }

    /// 副标题：通常是账号名；和标题重复时留空。
    pub fn subtitle(&self) -> String {
        if self.issuer.is_empty() || self.name.is_empty() || self.name == self.issuer {
            String::new()
        } else {
            self.name.clone()
        }
    }

    pub fn matches(&self, query: &str) -> bool {
        let q = query.trim().to_lowercase();
        if q.is_empty() {
            return true;
        }
        self.issuer.to_lowercase().contains(&q) || self.name.to_lowercase().contains(&q)
    }
}

#[derive(Serialize, Deserialize)]
struct VaultData {
    #[serde(default = "default_version")]
    version: u32,
    #[serde(default)]
    accounts: Vec<Account>,
}

fn default_version() -> u32 {
    1
}

pub struct Vault {
    path: PathBuf,
    key: Zeroizing<[u8; 32]>,
    accounts: Vec<Account>,
}

impl Vault {
    /// 打开默认位置的保险库：`<data dir>/dev.otpbar.otp-bar/vault.dat`，主密钥来自系统密钥链。
    pub fn open_default() -> Result<Vault> {
        let dir = dirs::data_dir()
            .context("找不到用户数据目录")?
            .join(APP_ID);
        fs::create_dir_all(&dir).with_context(|| format!("无法创建目录 {}", dir.display()))?;
        let path = dir.join("vault.dat");
        let key = load_or_create_key(path.exists())?;
        Vault::open_with_key(path, key)
    }

    /// 用给定的主密钥打开（或新建）保险库文件。测试用，也可用于以后的自定义存储。
    pub fn open_with_key(path: PathBuf, key: [u8; 32]) -> Result<Vault> {
        let accounts = if path.exists() {
            let bytes = fs::read(&path).with_context(|| format!("无法读取 {}", path.display()))?;
            let plain = decrypt(&key, &bytes)?;
            let data: VaultData = serde_json::from_slice(&plain).context("保险库内容已损坏")?;
            data.accounts
        } else {
            Vec::new()
        };
        Ok(Vault {
            path,
            key: Zeroizing::new(key),
            accounts,
        })
    }

    pub fn accounts(&self) -> &[Account] {
        &self.accounts
    }

    pub fn get(&self, id: &str) -> Option<&Account> {
        self.accounts.iter().find(|a| a.id == id)
    }

    #[allow(dead_code)]
    pub fn path(&self) -> &std::path::Path {
        &self.path
    }

    pub fn add(&mut self, account: Account) -> Result<()> {
        let backup = self.accounts.clone();
        self.accounts.push(account);
        if let Err(error) = self.save() {
            self.accounts = backup;
            return Err(error);
        }
        Ok(())
    }

    pub fn update(&mut self, account: Account) -> Result<()> {
        let backup = self.accounts.clone();
        let Some(slot) = self.accounts.iter_mut().find(|a| a.id == account.id) else {
            bail!("账号不存在");
        };
        *slot = account;
        if let Err(error) = self.save() {
            self.accounts = backup;
            return Err(error);
        }
        Ok(())
    }

    pub fn remove(&mut self, id: &str) -> Result<()> {
        let backup = self.accounts.clone();
        self.accounts.retain(|a| a.id != id);
        if let Err(error) = self.save() {
            self.accounts = backup;
            return Err(error);
        }
        Ok(())
    }

    /// HOTP 使用一次后计数器加一并立刻落盘。
    pub fn bump_counter(&mut self, id: &str) -> Result<()> {
        let backup = self.accounts.clone();
        let Some(slot) = self.accounts.iter_mut().find(|a| a.id == id) else {
            return Ok(());
        };
        slot.counter = slot.counter.saturating_add(1);
        if let Err(error) = self.save() {
            self.accounts = backup;
            return Err(error);
        }
        Ok(())
    }

    pub fn save(&self) -> Result<()> {
        let data = VaultData {
            version: 1,
            accounts: self.accounts.clone(),
        };
        let plain = serde_json::to_vec(&data)?;
        let sealed = encrypt(&self.key, &plain)?;
        let dir = self.path.parent().context("保险库路径无效")?;
        fs::create_dir_all(dir)?;
        let tmp = self.path.with_extension("dat.tmp");
        write_private(&tmp, &sealed)?;
        fs::rename(&tmp, &self.path)
            .with_context(|| format!("无法写入 {}", self.path.display()))?;
        Ok(())
    }
}

fn write_private(path: &std::path::Path, bytes: &[u8]) -> Result<()> {
    let mut options = OpenOptions::new();
    options.create(true).truncate(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .with_context(|| format!("无法写入 {}", path.display()))?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

/// 加密一段明文，返回 `MAGIC || nonce || ciphertext`。
pub fn encrypt(key: &[u8; 32], plain: &[u8]) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));
    let mut nonce_bytes = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(
            nonce,
            aes_gcm::aead::Payload {
                msg: plain,
                aad: AAD,
            },
        )
        .map_err(|_| anyhow!("加密失败"))?;
    let mut out = Vec::with_capacity(MAGIC.len() + NONCE_LEN + ciphertext.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// 解密 `encrypt` 的输出。
pub fn decrypt(key: &[u8; 32], bytes: &[u8]) -> Result<Vec<u8>> {
    if bytes.len() < MAGIC.len() + NONCE_LEN + 16 || &bytes[..MAGIC.len()] != MAGIC {
        bail!("不是 OTP Bar 的保险库文件");
    }
    let nonce = Nonce::from_slice(&bytes[MAGIC.len()..MAGIC.len() + NONCE_LEN]);
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));
    cipher
        .decrypt(
            nonce,
            aes_gcm::aead::Payload {
                msg: &bytes[MAGIC.len() + NONCE_LEN..],
                aad: AAD,
            },
        )
        .map_err(|_| anyhow!("解密失败：主密钥不匹配，或文件已损坏"))
}

fn load_or_create_key(vault_exists: bool) -> Result<[u8; 32]> {
    let entry = keyring::Entry::new(APP_ID, KEYCHAIN_USER).context("无法访问系统密钥链")?;
    match entry.get_secret() {
        Ok(bytes) if bytes.len() == 32 => {
            let mut key = [0u8; 32];
            key.copy_from_slice(&bytes);
            Ok(key)
        }
        Ok(_) => bail!("系统密钥链里的主密钥长度不对"),
        Err(keyring::Error::NoEntry) => {
            if vault_exists {
                bail!("保险库文件存在，但系统密钥链里没有主密钥");
            }
            let mut key = [0u8; 32];
            OsRng.fill_bytes(&mut key);
            entry
                .set_secret(&key)
                .context("无法把主密钥写入系统密钥链")?;
            Ok(key)
        }
        Err(error) => Err(anyhow!("读取系统密钥链失败：{error}")),
    }
}

/// 校验并规范化一组输入，生成保存用的账号。
pub fn validate_account(account: &Account) -> Result<()> {
    if account.name.trim().is_empty() && account.issuer.trim().is_empty() {
        bail!("请填写名称或签发方");
    }
    totp::normalize_secret(&account.secret)?;
    if !(6..=8).contains(&account.digits) {
        bail!("位数应为 6–8");
    }
    if account.period == 0 || account.period > 3600 {
        bail!("周期需在 1–3600 秒之间");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypt_round_trip_and_wrong_key() {
        let key = [7u8; 32];
        let plain = br#"{"hello":"world"}"#;
        let sealed = encrypt(&key, plain).unwrap();
        assert!(&sealed[..MAGIC.len()] == MAGIC);
        assert!(!sealed.windows(5).any(|w| w == b"hello"));
        assert_eq!(decrypt(&key, &sealed).unwrap(), plain);

        let wrong = [8u8; 32];
        assert!(decrypt(&wrong, &sealed).is_err());
        assert!(decrypt(&key, b"not a vault").is_err());
    }

    #[test]
    fn vault_round_trip() {
        let dir = std::env::temp_dir().join(format!("otp-bar-test-{}", Account::new_id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("vault.dat");
        let key = [42u8; 32];

        let mut vault = Vault::open_with_key(path.clone(), key).unwrap();
        assert!(vault.accounts().is_empty());
        let account = Account {
            id: Account::new_id(),
            issuer: "GitHub".into(),
            name: "me@example.com".into(),
            secret: "JBSWY3DPEHPK3PXP".into(),
            algorithm: "SHA1".into(),
            digits: 6,
            period: 30,
            kind: OtpKind::Totp,
            counter: 0,
        };
        vault.add(account.clone()).unwrap();

        // 文件里看不到明文。
        let raw = fs::read(&path).unwrap();
        assert!(!raw.windows(6).any(|w| w == b"GitHub"));

        let reopened = Vault::open_with_key(path.clone(), key).unwrap();
        assert_eq!(reopened.accounts().len(), 1);
        assert_eq!(reopened.accounts()[0].secret, account.secret);

        let mut vault = reopened;
        vault.update(Account {
            issuer: "GitLab".into(),
            ..account.clone()
        }).unwrap();
        assert_eq!(vault.accounts()[0].issuer, "GitLab");

        vault.remove(&account.id).unwrap();
        assert!(vault.accounts().is_empty());
        let reopened = Vault::open_with_key(path.clone(), key).unwrap();
        assert!(reopened.accounts().is_empty());

        // 错误的主密钥打不开。
        assert!(Vault::open_with_key(path, [1u8; 32]).is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}
