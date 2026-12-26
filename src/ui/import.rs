//! 从剪贴板图片导入二维码。

use anyhow::{Context, Result};
use cpui::Ui;

/// 读取剪贴板里的图片并解码其中的二维码，返回文本（通常是 `otpauth://` 链接）。
pub fn from_clipboard(ui: &Ui<'_>) -> Result<String> {
    let image = ui
        .clipboard_image()
        .context("剪贴板里没有图片。先截图（只框住二维码）再试")?;
    crate::qr::decode_image(image.png())
}
