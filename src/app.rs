//! 应用状态、事件循环与托盘/快捷键/通知的接线。

use std::time::{Duration, Instant};

use cpui::{App, AppControl, Options, Ui, Waker, Window};
use cpui_desktop::{Event, GlobalShortcuts, SingleInstance, Tray, TrayEvent};
use cpui_notify::{Notification, Notifications, Permission};

use crate::tray as tray_ui;
use crate::totp;
use crate::ui::dialogs::FormState;
use crate::vault::{OtpKind, Vault};

pub const APP_ID: &str = "dev.otpbar.otp-bar";
pub const WINDOW_TITLE: &str = "OTP Bar";
/// 复制验证码后，过多久尝试清空剪贴板（前提是里面还是那个验证码）。
pub const CLIPBOARD_CLEAR_AFTER: Duration = Duration::from_secs(30);

pub struct OtpBar {
    /// 成功打开的保险库。
    pub vault: Option<Vault>,
    /// 打不开时的错误文本（显示在窗口与菜单里）。
    pub vault_error: Option<String>,

    // 托盘
    pub tray: Option<Tray>,
    pub tray_tried: bool,
    pub tray_unavailable: Option<String>,
    pub tray_signature: String,

    // 桌面集成
    pub instance: Option<SingleInstance>,
    pub shortcuts: Option<GlobalShortcuts>,
    pub shortcut_rejected: bool,
    pub notifications: Option<Notifications>,
    pub notify_error: Option<String>,

    // 界面状态
    pub query: String,
    pub form: Option<FormState>,
    pub pending_delete: Option<String>,
    pub pending_add: bool,

    // 剪贴板自动清空
    pub clipboard_guard: Option<ClipboardGuard>,
    pub clipboard_timer_for: Option<Instant>,

    /// 下一次需要刷新托盘的整秒边界；`Some` 表示已经为它排了一个唤醒线程。
    pub boundary_timer_for: Option<u64>,
}

pub struct ClipboardGuard {
    pub code: String,
    pub expires_at: Instant,
}

impl OtpBar {
    pub fn new(instance: Option<SingleInstance>, shortcuts: Option<GlobalShortcuts>) -> Self {
        let (vault, vault_error) = match Vault::open_default() {
            Ok(vault) => (Some(vault), None),
            Err(error) => (None, Some(format!("{error:#}"))),
        };
        OtpBar {
            vault,
            vault_error,
            tray: None,
            tray_tried: false,
            tray_unavailable: None,
            tray_signature: String::new(),
            instance,
            shortcuts,
            shortcut_rejected: false,
            notifications: None,
            notify_error: None,
            query: String::new(),
            form: None,
            pending_delete: None,
            pending_add: false,
            clipboard_guard: None,
            clipboard_timer_for: None,
            boundary_timer_for: None,
        }
    }

    pub fn open_main(&mut self, app: &mut AppControl<'_>) {
        app.open_window(Window::MAIN, window_options());
    }

    /// 复制某个账号的当前验证码到系统剪贴板，并安排过期清空。
    /// 返回 `true` 表示成功。
    pub fn copy_account(&mut self, account_id: &str, waker: Option<Waker>) -> bool {
        let Some(vault) = self.vault.as_ref() else {
            return false;
        };
        let Some(account) = vault.get(account_id) else {
            return false;
        };
        let Ok(code) = totp::code_now(account) else {
            return false;
        };
        if !write_clipboard(&code) {
            return false;
        }
        let label = account.title();

        // HOTP 用一次就推进计数器（TOTP 不用）。
        let mut bump = false;
        if account.kind == OtpKind::Hotp {
            bump = true;
        }
        if bump {
            if let Some(vault) = self.vault.as_mut() {
                let _ = vault.bump_counter(account_id);
            }
        }

        self.clipboard_guard = Some(ClipboardGuard {
            code: code.clone(),
            expires_at: Instant::now() + CLIPBOARD_CLEAR_AFTER,
        });
        if let Some(waker) = waker {
            self.schedule_clipboard_clear(waker);
        }
        if let Some(notifications) = &self.notifications {
            let _ = notifications.send(
                "copied",
                Notification::new(format!("已复制 {label} 验证码")).body(&code),
            );
        }
        true
    }

    pub(crate) fn schedule_clipboard_clear(&mut self, waker: Waker) {
        if self.clipboard_timer_for.is_some() {
            return;
        }
        let deadline = Instant::now() + CLIPBOARD_CLEAR_AFTER + Duration::from_millis(100);
        self.clipboard_timer_for = Some(deadline);
        std::thread::spawn(move || {
            if let Some(delay) = deadline.checked_duration_since(Instant::now()) {
                std::thread::sleep(delay);
            }
            waker.wake();
        });
    }

    /// 在下一个整步边界（验证码变化时）唤醒应用。
    fn schedule_boundary(&mut self, waker: Waker, now: u64) {
        let Some(vault) = &self.vault else {
            return;
        };
        let mut next: Option<u64> = None;
        for account in vault.accounts() {
            if account.kind == OtpKind::Totp {
                let period = account.period.max(1);
                let boundary = now + (period - now % period);
                next = Some(match next {
                    Some(current) => current.min(boundary),
                    None => boundary,
                });
            }
        }
        let Some(boundary) = next else {
            return;
        };
        if self.boundary_timer_for == Some(boundary) {
            return;
        }
        self.boundary_timer_for = Some(boundary);
        let delay = Duration::from_secs(boundary.saturating_sub(now)) + Duration::from_millis(80);
        std::thread::spawn(move || {
            std::thread::sleep(delay);
            waker.wake();
        });
    }

    /// 重建托盘菜单；只有内容变化时才真正调用 `set_menu`。
    pub fn refresh_tray(&mut self) {
        let Some(tray) = &self.tray else {
            return;
        };
        let now = totp::now_unix();
        let (menu, signature) = match &self.vault {
            Some(vault) => tray_ui::build_menu(vault.accounts(), now),
            None => tray_ui::error_menu(
                self.vault_error.as_deref().unwrap_or("无法打开保险库"),
            ),
        };
        if signature != self.tray_signature {
            tray.set_menu(&menu);
            self.tray_signature = signature;
        }
    }
}

pub fn window_options() -> Options {
    Options::new(WINDOW_TITLE)
        .size(380, 580)
        .min_size(340, 440)
        .resizable(true)
}

fn write_clipboard(text: &str) -> bool {
    match arboard::Clipboard::new() {
        Ok(mut clipboard) => clipboard.set_text(text.to_owned()).is_ok(),
        Err(_) => false,
    }
}

fn clear_clipboard_if(text: &str) {
    if let Ok(mut clipboard) = arboard::Clipboard::new() {
        if let Ok(current) = clipboard.get_text() {
            if current.trim() == text {
                let _ = clipboard.set_text(String::new());
            }
        }
    }
}

impl App for OtpBar {
    fn ui(&mut self, ui: &mut Ui<'_>) {
        crate::ui::window::main_ui(self, ui);
    }

    fn update(&mut self, app: &mut AppControl<'_>) {
        let now = totp::now_unix();

        // 1. 托盘图标只创建一次。
        if !self.tray_tried {
            self.tray_tried = true;
            match Tray::new(APP_ID, &tray_ui::tray_icon()) {
                Ok(tray) => {
                    tray.wake_with(app.waker());
                    tray.set_tooltip(WINDOW_TITLE);
                    self.tray = Some(tray);
                    self.refresh_tray();
                }
                Err(error) => {
                    self.tray_unavailable = Some(error.to_string());
                    // 没有托盘可用的地方，直接打开窗口，至少能用。
                    self.open_main(app);
                }
            }
        }

        // 2. 系统通知（macOS 上需要应用包 + 用户授权，失败就静默降级）。
        if self.notifications.is_none() && self.notify_error.is_none() {
            match Notifications::new(WINDOW_TITLE, app.waker()) {
                Ok(notifications) => {
                    if notifications.permission() == Permission::Undetermined {
                        notifications.request_permission();
                    }
                    self.notifications = Some(notifications);
                }
                Err(error) => self.notify_error = Some(error.to_string()),
            }
        }
        if let Some(notifications) = &self.notifications {
            for _key in notifications.clicked() {
                self.open_main(app);
            }
        }

        // 3. 再次启动：把已有应用叫到前台。
        if let Some(instance) = &self.instance {
            instance.wake_with(app.waker());
            let mut activated = false;
            for _activation in instance.activations() {
                activated = true;
            }
            if activated {
                self.open_main(app);
            }
        }
        if app.reopened() {
            self.open_main(app);
        }

        // 4. 全局快捷键。
        if let Some(shortcuts) = &self.shortcuts {
            shortcuts.wake_with(app.waker());
            for event in shortcuts.events() {
                match event {
                    Event::Pressed(_) => self.open_main(app),
                    Event::Rejected(_) => self.shortcut_rejected = true,
                    _ => {}
                }
            }
        }

        // 5. 托盘菜单。
        if let Some(tray) = &self.tray {
            let events: Vec<TrayEvent> = tray.events().collect();
            for event in events {
                match event {
                    TrayEvent::Clicked => self.open_main(app),
                    TrayEvent::Menu(id) => match id.as_str() {
                        "open" => self.open_main(app),
                        "add" => {
                            self.pending_add = true;
                            self.open_main(app);
                        }
                        "quit" => {
                            app.quit();
                            return;
                        }
                        other => {
                            if let Some(account_id) = other.strip_prefix("copy:") {
                                let waker = app.waker();
                                self.copy_account(account_id, Some(waker));
                            }
                        }
                    },
                    _ => {}
                }
            }
        }

        // 6. 剪贴板到点自动清空（只在内容还是那个验证码时）。
        if let Some(guard) = &self.clipboard_guard {
            if Instant::now() >= guard.expires_at {
                clear_clipboard_if(&guard.code);
                self.clipboard_guard = None;
                self.clipboard_timer_for = None;
            }
        }

        // 7. 刷新菜单，并安排下一次整步唤醒。
        self.refresh_tray();
        let waker = app.waker();
        self.schedule_boundary(waker, now);
    }
}
