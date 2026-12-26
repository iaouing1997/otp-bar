//! 菜单栏/通知区域的图标与菜单。

use cpui::Bitmap;
use cpui_desktop::{TrayItem, TrayMenu};

use crate::totp;
use crate::vault::{Account, OtpKind};

/// 画一个 64×64 的托盘图标：圆环 + 三条“验证码”横线。
///
/// macOS 上只用黑色 + 透明像素，系统会把它当模板图，在深色菜单栏里自动画成白色。
pub fn tray_icon() -> Bitmap {
    const SIZE: u32 = 64;
    let mut rgba = vec![0u8; (SIZE * SIZE * 4) as usize];

    #[cfg(target_os = "macos")]
    let (r, g, b) = (0u8, 0u8, 0u8);
    #[cfg(not(target_os = "macos"))]
    let (r, g, b) = (236u8, 240u8, 246u8);

    let center = (SIZE as f32 - 1.0) / 2.0;
    for y in 0..SIZE {
        for x in 0..SIZE {
            let (fx, fy) = (x as f32, y as f32);
            let dist = ((fx - center).powi(2) + (fy - center).powi(2)).sqrt();
            // 圆环
            let ring = (2.6 - (dist - 25.0).abs()).clamp(0.0, 1.0);

            // 三条横线，像一串验证码
            let mut bars: f32 = 0.0;
            for (index, width) in [(0i32, 22.0f32), (1, 14.0), (2, 18.0)] {
                let left = center - width / 2.0;
                let top = center - 14.0 + index as f32 * 10.0;
                if fx >= left && fx <= left + width && fy >= top && fy <= top + 3.5 {
                    bars = 1.0;
                }
            }

            let alpha = ring.max(bars);
            if alpha > 0.0 {
                let i = ((y * SIZE + x) * 4) as usize;
                rgba[i] = r;
                rgba[i + 1] = g;
                rgba[i + 2] = b;
                rgba[i + 3] = (alpha.clamp(0.0, 1.0) * 255.0) as u8;
            }
        }
    }

    Bitmap::from_rgba(SIZE, SIZE, rgba).expect("64 × 64 像素")
}

/// 构建托盘菜单，同时返回一个签名：签名不变就不用重新 `set_menu`。
pub fn build_menu(accounts: &[Account], now: u64) -> (TrayMenu, String) {
    let mut menu = TrayMenu::new();
    let mut signature = String::new();

    for account in accounts.iter().take(24) {
        let label = match totp::code_at(account, now) {
            Ok(code) => {
                let title = account.title();
                let suffix = if account.kind == OtpKind::Hotp { "  (HOTP)" } else { "" };
                format!("{title}    {}{suffix}", group_code(&code))
            }
            Err(error) => format!("{}    ⚠ {error}", account.title()),
        };
        signature.push_str(&account.id);
        signature.push('|');
        signature.push_str(&label);
        signature.push('\n');
        menu = menu.item(TrayItem::new(format!("copy:{}", account.id), label));
    }

    if !accounts.is_empty() {
        menu = menu.separator();
    }
    menu = menu
        .item(TrayItem::new("open", "显示验证码…"))
        .item(TrayItem::new("add", "添加账号…"))
        .separator()
        .item(TrayItem::new("quit", "退出 OTP Bar"));

    signature.push_str("end");
    (menu, signature)
}

/// 保险库打不开时的菜单：只显示错误与出口。
pub fn error_menu(message: &str) -> (TrayMenu, String) {
    let first_line = message.lines().next().unwrap_or("无法打开保险库");
    let menu = TrayMenu::new()
        .item(TrayItem::new("error", format!("⚠ {first_line}")).disabled(true))
        .separator()
        .item(TrayItem::new("open", "显示窗口…"))
        .item(TrayItem::new("quit", "退出 OTP Bar"));
    (menu, format!("error|{message}\nend"))
}

/// 把 6 位码分成两组显示：`483 920`。不是 6 位就原样返回。
pub fn group_code(code: &str) -> String {
    if code.len() == 6 {
        format!("{} {}", &code[..3], &code[3..])
    } else if code.len() == 8 {
        format!("{} {}", &code[..4], &code[4..])
    } else {
        code.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn groups_six_and_eight_digit_codes() {
        assert_eq!(group_code("483920"), "483 920");
        assert_eq!(group_code("12345678"), "1234 5678");
        assert_eq!(group_code("12345"), "12345");
    }
}
