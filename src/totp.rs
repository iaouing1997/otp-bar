//! OTP 计算与 `otpauth://` URI 解析。

use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use data_encoding::BASE32_NOPAD;
use totp_rs::{Algorithm, Builder, Totp};
use url::Url;

use crate::vault::{Account, OtpKind};

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// 去掉空格、连字符和补位 `=`，转大写并校验是合法 Base32。
pub fn normalize_secret(raw: &str) -> Result<String> {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-' && *c != '=')
        .collect::<String>()
        .to_ascii_uppercase();
    if cleaned.is_empty() {
        bail!("密钥不能为空");
    }
    let bytes = BASE32_NOPAD
        .decode(cleaned.as_bytes())
        .map_err(|_| anyhow!("不是有效的 Base32 密钥"))?;
    if bytes.is_empty() {
        bail!("密钥不能为空");
    }
    Ok(cleaned)
}

pub fn secret_bytes(normalized: &str) -> Result<Vec<u8>> {
    BASE32_NOPAD
        .decode(normalized.as_bytes())
        .with_context(|| "不是有效的 Base32 密钥")
}

pub fn algorithm_from_name(name: &str) -> Algorithm {
    match name.trim().to_ascii_uppercase().as_str() {
        "SHA256" => Algorithm::SHA256,
        "SHA512" => Algorithm::SHA512,
        _ => Algorithm::SHA1,
    }
}

fn builder_for(account: &Account, step: u64) -> Result<Totp> {
    let bytes = secret_bytes(&account.secret)?;
    let issuer = if account.issuer.trim().is_empty() {
        None
    } else {
        Some(account.issuer.trim().to_string())
    };
    Builder::new()
        .with_algorithm(algorithm_from_name(&account.algorithm))
        .with_digits(account.digits as u8)
        .with_secret(bytes)
        .with_step_duration(step.max(1))
        .with_account_name(account.name.clone())
        .with_issuer(issuer)
        .build()
        .map_err(|error| anyhow!("{error}"))
}

/// 在给定 Unix 时间戳下计算验证码。
/// HOTP 用 `step = 1` 的 TOTP 计算：TOTP 的 HMAC 输入是 `time / step`，也就是计数器本身。
pub fn code_at(account: &Account, unix_time: u64) -> Result<String> {
    match account.kind {
        OtpKind::Totp => Ok(builder_for(account, account.period)?.generate(unix_time).to_string()),
        OtpKind::Hotp => Ok(builder_for(account, 1)?.generate(account.counter).to_string()),
    }
}

pub fn code_now(account: &Account) -> Result<String> {
    code_at(account, now_unix())
}

/// 当前验证码还剩多少秒。HOTP 没有倒计时，返回 0。
pub fn remaining(account: &Account, now: u64) -> u64 {
    match account.kind {
        OtpKind::Totp => {
            let period = account.period.max(1);
            period - now % period
        }
        OtpKind::Hotp => 0,
    }
}

/// 解析后的 `otpauth://` 内容。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedUri {
    pub issuer: String,
    pub name: String,
    pub secret: String,
    pub algorithm: String,
    pub digits: u32,
    pub period: u64,
    pub kind: OtpKind,
    pub counter: u64,
}

pub fn parse_uri(input: &str) -> Result<ParsedUri> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        bail!("链接是空的");
    }
    let url = Url::parse(trimmed).context("不是有效的链接")?;
    if url.scheme() != "otpauth" {
        bail!("不是 otpauth:// 链接");
    }
    let kind = match url.host_str().unwrap_or("").to_ascii_lowercase().as_str() {
        "totp" => OtpKind::Totp,
        "hotp" => OtpKind::Hotp,
        other => bail!("不支持的 OTP 类型：{other}"),
    };

    let label = percent_decode(url.path().trim_start_matches('/'));
    let (issuer_from_label, name) = match label.split_once(':') {
        Some((issuer, name)) => (issuer.trim().to_string(), name.trim().to_string()),
        None => (String::new(), label.trim().to_string()),
    };

    let params: HashMap<String, String> = url
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();

    let secret = normalize_secret(params.get("secret").context("链接里没有 secret 参数")?)?;
    let issuer = params
        .get("issuer")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or(issuer_from_label);

    let algorithm = params
        .get("algorithm")
        .map(|s| s.trim().to_ascii_uppercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "SHA1".into());
    if !matches!(algorithm.as_str(), "SHA1" | "SHA256" | "SHA512") {
        bail!("不支持的算法：{algorithm}");
    }

    let digits: u32 = match params.get("digits") {
        Some(text) => text.trim().parse().context("digits 参数不是数字")?,
        None => 6,
    };
    if !(6..=8).contains(&digits) {
        bail!("位数应为 6–8");
    }

    let period: u64 = match params.get("period") {
        Some(text) => text.trim().parse().context("period 参数不是数字")?,
        None => 30,
    };
    if period == 0 || period > 3600 {
        bail!("周期需在 1–3600 秒之间");
    }

    let counter: u64 = match params.get("counter") {
        Some(text) => text.trim().parse().context("counter 参数不是数字")?,
        None => 0,
    };

    Ok(ParsedUri {
        issuer,
        name,
        secret,
        algorithm,
        digits,
        period,
        kind,
        counter,
    })
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(value) = u8::from_str_radix(hex, 16) {
                    out.push(value);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// 从 `otpauth://` URI 生成一个新账号。
#[allow(dead_code)]
pub fn account_from_uri(uri: &str) -> Result<Account> {
    let parsed = parse_uri(uri)?;
    let name = if parsed.name.is_empty() {
        parsed.issuer.clone()
    } else {
        parsed.name
    };
    Ok(Account {
        id: Account::new_id(),
        issuer: parsed.issuer,
        name,
        secret: parsed.secret,
        algorithm: parsed.algorithm,
        digits: parsed.digits,
        period: parsed.period,
        kind: parsed.kind,
        counter: parsed.counter,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::Account;

    fn b32(bytes: &[u8]) -> String {
        BASE32_NOPAD.encode(bytes)
    }

    fn account(secret_ascii: &[u8], algorithm: &str, digits: u32) -> Account {
        Account {
            id: "test".into(),
            issuer: "Test".into(),
            name: "test@example.com".into(),
            secret: b32(secret_ascii),
            algorithm: algorithm.into(),
            digits,
            period: 30,
            kind: OtpKind::Totp,
            counter: 0,
        }
    }

    /// RFC 6238 附录 B 的测试向量（8 位）。
    #[test]
    fn rfc6238_vectors() {
        let sha1 = account(b"12345678901234567890", "SHA1", 8);
        let sha256 = account(b"12345678901234567890123456789012", "SHA256", 8);
        let sha512 = account(b"1234567890123456789012345678901234567890123456789012345678901234", "SHA512", 8);

        let cases: &[(u64, &str, &str, &str)] = &[
            (59, "94287082", "46119246", "90693936"),
            (1111111109, "07081804", "68084774", "25091201"),
            (1111111111, "14050471", "67062674", "99943326"),
            (1234567890, "89005924", "91819424", "93441116"),
            (2000000000, "69279037", "90698825", "38618901"),
            (20000000000, "65353130", "77737706", "47863826"),
        ];

        for (time, expect_sha1, expect_sha256, expect_sha512) in cases {
            assert_eq!(code_at(&sha1, *time).unwrap(), *expect_sha1, "SHA1 t={time}");
            assert_eq!(code_at(&sha256, *time).unwrap(), *expect_sha256, "SHA256 t={time}");
            assert_eq!(code_at(&sha512, *time).unwrap(), *expect_sha512, "SHA512 t={time}");
        }
    }

    #[test]
    fn six_digit_codes_are_padded() {
        let acc = account(b"12345678901234567890", "SHA1", 6);
        let code = code_at(&acc, 59).unwrap();
        assert_eq!(code.len(), 6);
        assert_eq!(code, "287082");
    }

    #[test]
    fn hotp_uses_counter() {
        // RFC 4226 附录 D 的测试值：计数器 0..9。
        let mut acc = account(b"12345678901234567890", "SHA1", 6);
        acc.kind = OtpKind::Hotp;
        let expected = ["755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489"];
        for (counter, want) in expected.iter().enumerate() {
            acc.counter = counter as u64;
            assert_eq!(code_at(&acc, 0).unwrap(), *want, "counter {counter}");
        }
    }

    #[test]
    fn remaining_counts_down_to_next_step() {
        let acc = account(b"12345678901234567890", "SHA1", 6);
        assert_eq!(remaining(&acc, 0), 30);
        assert_eq!(remaining(&acc, 1), 29);
        assert_eq!(remaining(&acc, 29), 1);
        assert_eq!(remaining(&acc, 30), 30);
        assert_eq!(remaining(&acc, 31), 29);
    }

    #[test]
    fn normalizes_secrets() {
        assert_eq!(normalize_secret("jbsw y3dp-ehpk3pxp").unwrap(), "JBSWY3DPEHPK3PXP");
        assert_eq!(normalize_secret("JBSWY3DPEHPK3PXP====").unwrap(), "JBSWY3DPEHPK3PXP");
        assert!(normalize_secret("").is_err());
        assert!(normalize_secret("not base32!!").is_err());
    }

    #[test]
    fn parses_otpauth_totp_uri() {
        let uri = "otpauth://totp/GitHub:me%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&algorithm=SHA256&digits=8&period=60";
        let parsed = parse_uri(uri).unwrap();
        assert_eq!(parsed.kind, OtpKind::Totp);
        assert_eq!(parsed.issuer, "GitHub");
        assert_eq!(parsed.name, "me@example.com");
        assert_eq!(parsed.secret, "JBSWY3DPEHPK3PXP");
        assert_eq!(parsed.algorithm, "SHA256");
        assert_eq!(parsed.digits, 8);
        assert_eq!(parsed.period, 60);
        assert_eq!(parsed.counter, 0);
    }

    #[test]
    fn parses_otpauth_hotp_uri_and_defaults() {
        let uri = "otpauth://hotp/ACME%20Co:john.doe@email.com?secret=HXDMVJECJJWSRB3HWIZR4IFUGFTMXBOZ&issuer=ACME%20Co&counter=42";
        let parsed = parse_uri(uri).unwrap();
        assert_eq!(parsed.kind, OtpKind::Hotp);
        assert_eq!(parsed.issuer, "ACME Co");
        assert_eq!(parsed.name, "john.doe@email.com");
        assert_eq!(parsed.algorithm, "SHA1");
        assert_eq!(parsed.digits, 6);
        assert_eq!(parsed.period, 30);
        assert_eq!(parsed.counter, 42);
    }

    #[test]
    fn rejects_bad_uris() {
        assert!(parse_uri("https://example.com").is_err());
        assert!(parse_uri("otpauth://totp/NoSecret?issuer=X").is_err());
        assert!(parse_uri("otpauth://totp/X:y?secret=JBSWY3DPEHPK3PXP&digits=12").is_err());
    }
}
