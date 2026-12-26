//! 从图片里解码二维码。只处理常见的截图场景：一张图里有一个二维码。

use anyhow::{Context, Result, bail};

/// 解码一张 PNG/JPEG 图片里的二维码，返回其中的文本。
pub fn decode_image(bytes: &[u8]) -> Result<String> {
    let image = image::load_from_memory(bytes).context("无法读取图片")?;
    let gray = image.to_luma8();
    let (width, height) = (gray.width() as usize, gray.height() as usize);
    if width == 0 || height == 0 {
        bail!("图片是空的");
    }

    let mut prepared = rqrr::PreparedImage::prepare_from_greyscale(width, height, |x, y| {
        gray.get_pixel(x as u32, y as u32).0[0]
    });

    for grid in prepared.detect_grids() {
        if let Ok((_meta, content)) = grid.decode() {
            let text = content.trim().to_string();
            if !text.is_empty() {
                return Ok(text);
            }
        }
    }
    bail!("图片里没有找到可以识别的二维码")
}
