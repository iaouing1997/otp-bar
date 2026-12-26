//! 添加 / 编辑账号的对话框表单。

use anyhow::{Result, anyhow, bail};
use cpui::{IconName, Ui};

use crate::totp;
use crate::ui::import;
use crate::vault::{Account, OtpKind, validate_account};

const ALGORITHMS: [(&str, &str); 3] = [
    ("SHA1", "SHA1"),
    ("SHA256", "SHA256"),
    ("SHA512", "SHA512"),
];
const DIGITS: [(u32, &str); 3] = [(6, "6 位"), (7, "7 位"), (8, "8 位")];
const KINDS: [(OtpKind, &str); 2] = [(OtpKind::Totp, "TOTP（定时）"), (OtpKind::Hotp, "HOTP（计数器）")];

pub enum FormAction {
    Cancel,
    Save,
}

pub struct FormState {
    pub editing_id: Option<String>,
    pub issuer: String,
    pub name: String,
    pub secret: String,
    pub algorithm: &'static str,
    pub digits: u32,
    pub period: String,
    pub kind: OtpKind,
    pub counter: String,
    /// 粘贴 `otpauth://` 链接的输入框。
    pub uri: String,
    pub error: Option<String>,
}

impl FormState {
    pub fn new() -> Self {
        FormState {
            editing_id: None,
            issuer: String::new(),
            name: String::new(),
            secret: String::new(),
            algorithm: "SHA1",
            digits: 6,
            period: "30".into(),
            kind: OtpKind::Totp,
            counter: "0".into(),
            uri: String::new(),
            error: None,
        }
    }

    pub fn from_account(account: &Account) -> Self {
        FormState {
            editing_id: Some(account.id.clone()),
            issuer: account.issuer.clone(),
            name: account.name.clone(),
            secret: account.secret.clone(),
            algorithm: match account.algorithm.to_ascii_uppercase().as_str() {
                "SHA256" => "SHA256",
                "SHA512" => "SHA512",
                _ => "SHA1",
            },
            digits: if (6..=8).contains(&account.digits) {
                account.digits
            } else {
                6
            },
            period: account.period.max(1).to_string(),
            kind: account.kind,
            counter: account.counter.to_string(),
            uri: String::new(),
            error: None,
        }
    }

    /// 用一条 `otpauth://` 链接填充表单。
    pub fn apply_uri(&mut self, uri: &str) -> Result<()> {
        let parsed = totp::parse_uri(uri)?;
        self.issuer = parsed.issuer;
        self.name = parsed.name;
        self.secret = parsed.secret;
        self.algorithm = match parsed.algorithm.as_str() {
            "SHA256" => "SHA256",
            "SHA512" => "SHA512",
            _ => "SHA1",
        };
        self.digits = parsed.digits;
        self.period = parsed.period.to_string();
        self.kind = parsed.kind;
        self.counter = parsed.counter.to_string();
        self.error = None;
        Ok(())
    }

    /// 校验表单并生成账号（编辑时保留原来的 id）。
    pub fn to_account(&self) -> Result<Account> {
        let name = self.name.trim().to_string();
        let issuer = self.issuer.trim().to_string();
        if name.is_empty() && issuer.is_empty() {
            bail!("请填写名称或签发方");
        }
        let secret = totp::normalize_secret(&self.secret)?;
        let period: u64 = self
            .period
            .trim()
            .parse()
            .map_err(|_| anyhow!("周期必须是整数秒"))?;
        if period == 0 || period > 3600 {
            bail!("周期需在 1–3600 秒之间");
        }
        let counter: u64 = self
            .counter
            .trim()
            .parse()
            .map_err(|_| anyhow!("计数器必须是非负整数"))?;

        let account = Account {
            id: self
                .editing_id
                .clone()
                .unwrap_or_else(Account::new_id),
            issuer,
            name,
            secret,
            algorithm: self.algorithm.to_string(),
            digits: self.digits,
            period,
            kind: self.kind,
            counter,
        };
        validate_account(&account)?;
        Ok(account)
    }
}

/// 画出账号表单。返回用户按下的按钮（取消 / 保存），没有操作时返回 `None`。
pub fn account_form(ui: &mut Ui<'_>, form: &mut FormState) -> Option<FormAction> {
    let mut action = None;
    let danger = ui.theme().danger;

    ui.column().w_fill().gap(10).children(|ui| {
        // ── 1. 粘贴链接 / 二维码 ─────────────────────────────
        ui.text("粘贴 otpauth:// 链接").muted().text_sm();
        ui.row().w_fill().gap(6).items_center().children(|ui| {
            ui.text_input(&mut form.uri)
                .placeholder("otpauth://totp/...")
                .mono()
                .w_fill();
            if ui.button("解析").outline().clicked() {
                let uri = form.uri.trim().to_string();
                match form.apply_uri(&uri) {
                    Ok(()) => form.uri.clear(),
                    Err(error) => form.error = Some(format!("{error:#}")),
                }
            }
        });
        ui.row().w_fill().gap(6).items_center().children(|ui| {
            if ui
                .button("从剪贴板图片识别二维码")
                .outline()
                .icon(IconName::Clipboard)
                .clicked()
            {
                match import::from_clipboard(ui) {
                    Ok(uri) => {
                        if let Err(error) = form.apply_uri(&uri) {
                            form.error = Some(format!("识别到二维码，但不是 otpauth 链接：{error:#}"));
                        }
                    }
                    Err(error) => form.error = Some(format!("{error:#}")),
                }
            }
            ui.text("先截图（只框住二维码），再点这里").muted().text_sm();
        });

        ui.separator();

        // ── 2. 账号信息 ─────────────────────────────────────
        ui.text("名称").muted().text_sm();
        ui.text_input(&mut form.name)
            .placeholder("me@example.com")
            .w_fill();

        ui.text("签发方").muted().text_sm();
        ui.text_input(&mut form.issuer)
            .placeholder("GitHub")
            .w_fill();

        ui.text("密钥（Base32）").muted().text_sm();
        ui.text_input(&mut form.secret)
            .placeholder("JBSWY3DPEHPK3PXP")
            .mono()
            .w_fill();

        ui.row().w_fill().gap(8).children(|ui| {
            ui.column().gap(4).w_fill().children(|ui| {
                ui.text("类型").muted().text_sm();
                ui.select(&mut form.kind, &KINDS).w_fill();
            });
            ui.column().gap(4).w_fill().children(|ui| {
                ui.text("算法").muted().text_sm();
                ui.select(&mut form.algorithm, &ALGORITHMS).w_fill();
            });
        });

        ui.row().w_fill().gap(8).children(|ui| {
            ui.column().gap(4).w_fill().children(|ui| {
                ui.text("位数").muted().text_sm();
                ui.select(&mut form.digits, &DIGITS).w_fill();
            });
            ui.column().gap(4).w_fill().children(|ui| {
                ui.text("周期（秒）").muted().text_sm();
                ui.text_input(&mut form.period).w_fill();
            });
        });

        if form.kind == OtpKind::Hotp {
            ui.text("计数器").muted().text_sm();
            ui.text_input(&mut form.counter).w_fill();
        }

        if let Some(error) = &form.error {
            ui.text(error).text_color(danger).text_sm();
        }

        ui.row().w_fill().justify_end().gap(8).children(|ui| {
            if ui.button("取消").outline().clicked() {
                action = Some(FormAction::Cancel);
            }
            if ui.button("保存").primary().clicked() {
                action = Some(FormAction::Save);
            }
        });
    });

    action
}
