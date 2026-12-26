//! 主窗口：搜索、账号列表、倒计时、点击复制。

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use cpui::{Align, CursorIcon, IconName, Style, Ui};

use crate::app::{CLIPBOARD_CLEAR_AFTER, ClipboardGuard, OtpBar};
use crate::totp;
use crate::ui::dialogs::{FormAction, FormState};
use crate::vault::OtpKind;

struct RowView {
    id: String,
    title: String,
    subtitle: String,
    code: String,
    remaining: u64,
    period: u64,
    error: Option<String>,
    hotp_counter: Option<u64>,
}

enum RowAction {
    Copy(String),
    Edit(String),
    Delete(String),
}

pub fn main_ui(app: &mut OtpBar, ui: &mut Ui<'_>) {
    let now = totp::now_unix();
    request_next_tick(ui);

    // 从托盘菜单的“添加账号…”进来时，直接打开表单。
    if app.pending_add {
        app.pending_add = false;
        app.form = Some(FormState::new());
        ui.open_dialog("account");
    }

    ui.column().w_fill().h_fill().p(16).gap(12).children(|ui| {
        // ── 顶栏 ────────────────────────────────────────────
        ui.row().w_fill().items_center().gap(8).children(|ui| {
            ui.heading("OTP Bar");
            ui.spacer();
            if ui.button("添加").icon(IconName::Plus).primary().clicked() {
                app.form = Some(FormState::new());
                ui.open_dialog("account");
            }
        });

        if let Some(error) = &app.vault_error {
            let message = error.clone();
            let hint = app
                .tray_unavailable
                .as_ref()
                .map(|reason| format!("（托盘不可用：{reason}）"))
                .unwrap_or_default();
            ui.empty("无法打开保险库")
                .icon(IconName::ShieldCheck)
                .description(format!("{message}{hint}"));
            return;
        }

        // ── 搜索框 ──────────────────────────────────────────
        ui.text_input(&mut app.query)
            .placeholder("搜索账号")
            .icon(IconName::Search)
            .clearable()
            .w_fill();

        // ── 快照列表数据（不长时间借用 app）─────────────────
        let rows: Vec<RowView> = match &app.vault {
            Some(vault) => vault
                .accounts()
                .iter()
                .filter(|account| account.matches(&app.query))
                .map(|account| {
                    let remaining = totp::remaining(account, now);
                    let code = totp::code_at(account, now);
                    RowView {
                        id: account.id.clone(),
                        title: account.title(),
                        subtitle: account.subtitle(),
                        code: match &code {
                            Ok(code) => code.clone(),
                            Err(_) => String::new(),
                        },
                        remaining,
                        period: account.period.max(1),
                        error: code.err().map(|error| format!("{error:#}")),
                        hotp_counter: (account.kind == OtpKind::Hotp).then_some(account.counter),
                    }
                })
                .collect(),
            None => Vec::new(),
        };

        // ── 列表 / 空状态 ───────────────────────────────────
        if rows.is_empty() {
            if app.query.trim().is_empty() {
                ui.empty("还没有账号")
                    .icon(IconName::ShieldCheck)
                    .description("点击右上角“添加”，粘贴 otpauth:// 链接，或从剪贴板里的二维码截图导入。");
            } else {
                ui.empty("没有匹配的账号")
                    .description(format!("没有找到包含“{}”的账号。", app.query.trim()));
            }
        } else {
            let mut actions: Vec<RowAction> = Vec::new();
            let count = rows.len();
            ui.list(count)
                .row_height(80)
                .fill()
                .row_key(|row| rows[row].id.clone())
                .show(|ui, row| {
                    draw_row(ui, &rows[row], &mut actions);
                });

            for action in actions {
                match action {
                    RowAction::Copy(id) => copy_from_ui(app, ui, &id),
                    RowAction::Edit(id) => {
                        let account = app.vault.as_ref().and_then(|v| v.get(&id)).cloned();
                        if let Some(account) = account {
                            app.form = Some(FormState::from_account(&account));
                            ui.open_dialog("account");
                        }
                    }
                    RowAction::Delete(id) => {
                        app.pending_delete = Some(id);
                        ui.open_dialog("delete");
                    }
                }
            }
        }

        // ── 底栏 ────────────────────────────────────────────
        ui.row().w_fill().items_center().gap(8).children(|ui| {
            let total = app.vault.as_ref().map(|v| v.accounts().len()).unwrap_or(0);
            ui.text(format_args!("{total} 个账号 · 点击账号复制验证码"))
                .muted()
                .text_sm();
            ui.spacer();
            if app.shortcut_rejected {
                ui.text("全局快捷键被系统拒绝").muted().text_sm();
            }
            if let Some(reason) = &app.tray_unavailable {
                ui.text(format!("托盘不可用：{reason}")).muted().text_sm();
            }
        });
    });

    // ── 添加 / 编辑对话框 ──────────────────────────────────
    if app.form.is_some() {
        ui.open_dialog("account");
        let editing = app
            .form
            .as_ref()
            .is_some_and(|form| form.editing_id.is_some());
        let title = if editing { "编辑账号" } else { "添加账号" };
        let action = {
            let form = app.form.as_mut().expect("刚刚检查过");
            ui.dialog("account")
                .title(title)
                .children(|ui| crate::ui::dialogs::account_form(ui, form))
        };
        match action.flatten() {
            Some(FormAction::Cancel) => {
                app.form = None;
                ui.close_dialog("account");
            }
            Some(FormAction::Save) => save_form(app, ui),
            None => {}
        }
        if ui.dialog_dismissed("account") {
            app.form = None;
        }
    }

    // ── 删除确认 ────────────────────────────────────────────
    if let Some(id) = app.pending_delete.clone() {
        ui.open_dialog("delete");
        let label = app
            .vault
            .as_ref()
            .and_then(|vault| vault.get(&id))
            .map(|account| account.title())
            .unwrap_or_else(|| "该账号".into());
        let confirmed = ui
            .alert_dialog("delete", format!("删除 “{label}”？"))
            .description("此操作无法撤销。")
            .confirm("删除")
            .danger()
            .confirmed();
        if confirmed {
            let result = app.vault.as_mut().map(|vault| vault.remove(&id));
            app.pending_delete = None;
            match result {
                Some(Ok(())) => {
                    ui.toast("已删除").success();
                    app.refresh_tray();
                }
                Some(Err(error)) => {
                    ui.toast(format!("删除失败：{error:#}")).danger();
                }
                None => {}
            }
        } else if ui.dialog_dismissed("delete") {
            app.pending_delete = None;
        }
    }
}

fn draw_row(ui: &mut Ui<'_>, row: &RowView, actions: &mut Vec<RowAction>) {
    let t = ui.theme();
    let hover_bg = t.background.mix(t.accent, 0.08);

    let ((), response) = ui
        .container(
            Style::row()
                .w_fill()
                .px(12)
                .py(10)
                .gap(12)
                .items_center()
                .rounded(10)
                .bg(t.surface)
                .border(1, t.border),
        )
        .hover(move |style| style.bg(hover_bg).border(1, t.accent))
        .children_with_response(|ui| {
            ui.column().gap(3).w_fill().children(|ui| {
                ui.text(&row.title).font_semibold();
                if !row.subtitle.is_empty() {
                    ui.text(&row.subtitle).muted().text_sm();
                }
                if let Some(counter) = row.hotp_counter {
                    ui.text(format_args!("HOTP · 计数器 {counter} · 点击复制并加一"))
                        .muted()
                        .text_sm();
                }
            });

            ui.column().gap(6).items_end().children(|ui| {
                match &row.error {
                    Some(error) => {
                        ui.text("——").mono().text_size(24).muted();
                        ui.text("密钥无效").text_sm().text_color(t.danger).tooltip(error);
                    }
                    None => {
                        ui.text(crate::tray::group_code(&row.code))
                            .mono()
                            .text_size(28)
                            .font_semibold();
                        if row.hotp_counter.is_none() {
                            ui.row().gap(6).items_center().children(|ui| {
                                ui.progress(row.remaining as f64 / row.period as f64)
                                    .w(84);
                                ui.text(format_args!("{}s", row.remaining))
                                    .muted()
                                    .text_sm()
                                    .w(30)
                                    .text_align(Align::End);
                            });
                        }
                    }
                }
            });
        });

    if response.hovered() {
        ui.set_cursor(CursorIcon::Pointer);
    }
    if response.clicked() {
        actions.push(RowAction::Copy(row.id.clone()));
    }

    ui.context_menu(&response).children(|ui| {
        if ui.menu_item("复制验证码").clicked() {
            actions.push(RowAction::Copy(row.id.clone()));
        }
        if ui.menu_item("编辑…").clicked() {
            actions.push(RowAction::Edit(row.id.clone()));
        }
        ui.menu_separator();
        if ui.menu_item("删除…").clicked() {
            actions.push(RowAction::Delete(row.id.clone()));
        }
    });
}

fn copy_from_ui(app: &mut OtpBar, ui: &mut Ui<'_>, id: &str) {
    let account = app.vault.as_ref().and_then(|vault| vault.get(id)).cloned();
    let Some(account) = account else {
        return;
    };
    let Ok(code) = totp::code_now(&account) else {
        ui.toast("无法生成验证码").danger();
        return;
    };
    if account.kind == OtpKind::Totp {
        ui.copy_text(&code);
        ui.toast(format!("已复制 {} 的验证码", account.title())).success();
        app.clipboard_guard = Some(ClipboardGuard {
            code: code.clone(),
            expires_at: Instant::now() + CLIPBOARD_CLEAR_AFTER,
        });
        app.schedule_clipboard_clear(ui.waker());
    } else {
        // HOTP 用一次推进计数器；直接用系统剪贴板写入，保证与计数器同步。
        if !app.copy_account(&account.id, None) {
            ui.toast("无法写入剪贴板").danger();
            return;
        }
        ui.toast(format!("已复制 {} 的验证码（计数器已加一）", account.title()))
            .success();
        app.clipboard_guard = Some(ClipboardGuard {
            code: code.clone(),
            expires_at: Instant::now() + CLIPBOARD_CLEAR_AFTER,
        });
        app.schedule_clipboard_clear(ui.waker());
    }
}

fn save_form(app: &mut OtpBar, ui: &mut Ui<'_>) {
    let Some(form) = app.form.as_ref() else {
        return;
    };
    let editing = form.editing_id.is_some();
    match form.to_account() {
        Ok(account) => {
            let result = match app.vault.as_mut() {
                Some(vault) => {
                    if editing {
                        vault.update(account)
                    } else {
                        vault.add(account)
                    }
                }
                None => return,
            };
            match result {
                Ok(()) => {
                    app.form = None;
                    ui.close_dialog("account");
                    ui.toast(if editing { "已更新" } else { "已添加" }).success();
                    app.refresh_tray();
                }
                Err(error) => {
                    if let Some(form) = app.form.as_mut() {
                        form.error = Some(format!("保存失败：{error:#}"));
                    }
                }
            }
        }
        Err(error) => {
            if let Some(form) = app.form.as_mut() {
                form.error = Some(format!("{error:#}"));
            }
        }
    }
}

/// 让窗口每秒重画一次，驱动倒计时。不显示时 CPUI 不会画帧。
fn request_next_tick(ui: &mut Ui<'_>) {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_millis())
        .unwrap_or(0);
    ui.request_repaint_after(Duration::from_millis(u64::from(1000 - millis.min(999))));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::OtpBar;
    use crate::vault::{Account, OtpKind, Vault};
    use cpui::{Context, Offscreen, Theme};

    fn sample_app() -> OtpBar {
        let dir = std::env::temp_dir().join(format!("otp-bar-ui-test-{}", Account::new_id()));
        let path = dir.join("vault.dat");
        let mut vault = Vault::open_with_key(path, [9u8; 32]).expect("temp vault");
        vault
            .add(Account {
                id: "github".into(),
                issuer: "GitHub".into(),
                name: "me@example.com".into(),
                secret: "JBSWY3DPEHPK3PXP".into(),
                algorithm: "SHA1".into(),
                digits: 6,
                period: 30,
                kind: OtpKind::Totp,
                counter: 0,
            })
            .unwrap();
        vault
            .add(Account {
                id: "broken".into(),
                issuer: "Broken".into(),
                name: "oops".into(),
                secret: "NOTBASE32!!".into(),
                algorithm: "SHA1".into(),
                digits: 6,
                period: 30,
                kind: OtpKind::Totp,
                counter: 0,
            })
            .unwrap();
        OtpBar {
            vault: Some(vault),
            vault_error: None,
            tray: None,
            tray_tried: true,
            tray_unavailable: None,
            tray_signature: String::new(),
            instance: None,
            shortcuts: None,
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

    fn render(app: &mut OtpBar, frames: usize) {
        let mut target = Offscreen::new(380.0, 580.0, 2.0).expect("offscreen");
        let mut ctx = Context::new(Theme::light());
        for _ in 0..frames {
            ctx.frame(&mut target, app);
        }
        let snapshot = target.snapshot();
        assert_eq!(snapshot.pixels.len(), 760 * 1160);
    }

    #[test]
    fn renders_list_and_search_and_forms_without_panicking() {
        let mut app = sample_app();

        // 列表（含一个坏账号）
        render(&mut app, 2);

        // 搜索
        app.query = "git".into();
        render(&mut app, 2);
        app.query = "没有这个账号".into();
        render(&mut app, 1);
        app.query.clear();

        // 添加表单
        app.form = Some(FormState::new());
        app.pending_add = true;
        render(&mut app, 3);
        app.form = None;

        // 编辑表单
        let account = app.vault.as_ref().unwrap().get("github").unwrap().clone();
        app.form = Some(FormState::from_account(&account));
        render(&mut app, 2);
        app.form = None;

        // 删除确认
        app.pending_delete = Some("github".into());
        render(&mut app, 3);
    }

    #[test]
    fn renders_vault_error_state() {
        let mut app = sample_app();
        app.vault = None;
        app.vault_error = Some("解密失败：主密钥不匹配".into());
        render(&mut app, 2);
    }
}
