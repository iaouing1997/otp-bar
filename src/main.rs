//! OTP Bar：常驻 macOS 菜单栏（以及 Windows/Linux 托盘）的 OTP 验证码应用。

mod app;
mod qr;
mod totp;
mod tray;
mod ui;
mod vault;

use cpui::{Options, Shortcut};
use cpui_desktop::{Acquired, GlobalShortcuts, SingleInstance};

fn main() -> Result<(), cpui::Error> {
    let app_id = app::APP_ID;

    // 只允许一个实例：第二次启动把激活交给已经在跑的实例，然后直接退出。
    let instance = match SingleInstance::acquire(app_id) {
        Ok(Acquired::Held(instance)) => Some(instance),
        Ok(Acquired::Forwarded) => return Ok(()),
        Err(error) => {
            eprintln!("otp-bar: 单实例不可用：{error}");
            None
        }
    };

    // 全局快捷键：Cmd/Ctrl + Shift + O 呼出窗口。
    let shortcuts = match GlobalShortcuts::new(app_id) {
        Ok(shortcuts) => {
            if let Some(shortcut) = Shortcut::parse("mod-shift-o") {
                if let Err(error) = shortcuts.register(shortcut, "显示 OTP Bar") {
                    eprintln!("otp-bar: 无法注册全局快捷键：{error}");
                }
            } else {
                eprintln!("otp-bar: 无法解析快捷键 mod-shift-o");
            }
            Some(shortcuts)
        }
        Err(error) => {
            eprintln!("otp-bar: 全局快捷键不可用：{error}");
            None
        }
    };

    let app = app::OtpBar::new(instance, shortcuts);
    let mut options = Options::new(app::WINDOW_TITLE).app_id(app_id);
    // 窗口图标（Windows / Linux 标题栏用；macOS 显示应用图标）。
    if let Ok(icon) = cpui::Bitmap::from_png(include_bytes!("../assets/icons/64x64.png")) {
        options = options.icon(icon);
    }
    cpui::run_in_background(options, app)
}
