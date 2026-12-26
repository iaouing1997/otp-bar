# OTP Bar

常驻菜单栏的 TOTP / HOTP 一次性验证码应用，用 [CPUI](https://cpui.io)（0.4.3，纯 CPU 渲染的 Rust 原生 UI 框架）写成。
目标平台是 macOS 13+（菜单栏应用，不显示 Dock 图标），同一份代码也能在 Linux 桌面和 Windows 上跑。

## 功能

- **菜单栏常驻**：点菜单栏图标打开菜单，每个账号一行「名称 + 验证码」，点一下即复制并弹系统通知。
- **管理窗口**：搜索、账号列表、6/8 位验证码大字显示、剩余秒数进度条、点击整行复制。
- **添加 / 编辑 / 删除**：
  - 手动填名称、签发方、Base32 密钥、算法（SHA1/256/512）、位数（6–8）、周期、TOTP/HOTP
  - 粘贴 `otpauth://` 链接一键解析
  - 从剪贴板里的二维码截图识别导入（`rqrr` 解码）
  - 右键菜单可编辑 / 删除（删除有确认弹窗）
- **加密存储**：主密钥是 32 字节随机数，存系统密钥链（macOS Keychain / Linux Secret Service）；账号列表整体用 AES-256-GCM 加密写入 `vault.dat`，原子替换、权限 0600。
- **安全细节**：复制后 30 秒如果剪贴板里还是那个验证码会自动清空；HOTP 复制后计数器加一；界面只显示必要信息，secret 不进日志。
- **桌面集成**：单实例、全局快捷键 `Cmd/Ctrl + Shift + O` 呼出窗口、关闭窗口后留在菜单栏、macOS 打包时通过 `background-app = true` 写入 `LSUIElement` 隐藏 Dock 图标。
- **托盘菜单只在验证码变化时刷新**（每个 TOTP 周期一次），避免频繁重设系统菜单；窗口里才有逐秒倒计时。

## 运行要求

| 平台 | 最低版本 | 说明 |
|---|---|---|
| macOS | 13 | 已验证目标（菜单栏、Keychain、通知、LSUIElement） |
| Linux | glibc 2.28 | 开发/验证用，X11 或 Wayland |
| Windows | 10 | 托盘实现可工作，未重点验证 |

需要 Rust 1.89+。调试构建已按 CPUI 的建议给依赖开了 `opt-level = 2`。

## 快速开始

```bash
cd otp-bar
cargo run            # 启动后没有窗口，去菜单栏/托盘里找图标
```

- 菜单栏图标 → 菜单：账号验证码列表 / 显示验证码… / 添加账号… / 退出 OTP Bar
- 菜单栏没有图标可放时（例如 GNOME 无 AppIndicator 扩展），程序会直接打开窗口
- 再次启动（`cargo run` 或双击应用）只会激活已有实例

测试：

```bash
cargo test           # 13 个测试：RFC 6238/4226 向量、otpauth 解析、加密往返、离屏 UI 渲染
```

## 数据与安全

- 保险库：`<data dir>/dev.otpbar.otp-bar/vault.dat`
  - macOS：`~/Library/Application Support/dev.otpbar.otp-bar/vault.dat`
  - Linux：`~/.local/share/dev.otpbar.otp-bar/vault.dat`
- 文件格式：`"OTPBAR" || nonce(12) || AES-256-GCM(JSON)`，AAD 为 `dev.otpbar.otp-bar/vault/v1`
- 主密钥条目：service `dev.otpbar.otp-bar`，username `vault-master-key`
- 首次启动自动生成主密钥并写入系统密钥链；如果 `vault.dat` 已存在但密钥链里取不到主密钥，程序会显示错误而不是重写覆盖
- 首次启动的清单（`vault.dat`）在第一次保存账号时才写入

> 开发时如果系统密钥链不可用（比如没有 Secret Service 的 Linux 会话），窗口会显示「无法打开保险库」和具体原因。

## 打包

图标已齐全：`assets/icons/` 里有 PNG（32/64/128/256/512/1024）、`icon.icns`（macOS）和 `icon.ico`（Windows）。
本地打包需要先装 `cargo install cargo-packager --locked`：

```bash
cargo packager --release --formats app,dmg       # macOS
cargo packager --release --formats deb           # Linux
cargo packager --release --formats nsis          # Windows
```

配置已写在 `Cargo.toml` 的 `[package.metadata.packager]`：

- `identifier = "dev.otpbar.otp-bar"`（macOS 按它保存权限与偏好，发布后不要改）
- `[package.metadata.packager.macos] minimum-system-version = "13.0"`、`background-app = true`（写入 `LSUIElement`，不显示 Dock 图标）
- 本机自用不签名即可；从网络分发的 `.app`/`.dmg` 需要 Apple 开发者账号签名 + 公证（`signing-identity` 与公证凭据，见 CPUI 分发指南）
- 在 Linux 上无法链接 macOS 产物，打包必须在 Mac 上进行；按 `aarch64-apple-darwin` / `x86_64-apple-darwin` 分别打包

## 自动发版（GitHub Actions）

`.github/workflows/release.yml` 在推送 `v*` 标签时自动构建并创建 GitHub Release：

| Runner | 产物 |
|---|---|
| ubuntu-22.04 | `.deb` + `.AppImage` + `otp-bar_<version>_linux_x86_64.tar.gz` |
| macos-14 (arm64) | `.dmg` + `.app.zip` |
| macos-13 (x86_64) | `.dmg` + `.app.zip` |
| windows-latest | NSIS 安装包 `.exe` |

- 也支持在 Actions 页面手动 `workflow_dispatch`（只上传 artifact，不创建 release）
- 发版：把 `Cargo.toml` 的 `version` 改好，提交后打标签推送：`git tag v0.1.0 && git push origin v0.1.0`
- macOS 产物默认**未签名**：首次打开需右键 → 打开，或 `xattr -dr com.apple.quarantine "/Applications/OTP Bar.app"`。如需正式分发，在 `Cargo.toml` 的 `[package.metadata.packager.macos]` 里配置 `signing-identity`，并在仓库 Secrets 里放 Apple 公证凭据。

## 目录结构

```
src/
├── main.rs          入口：单实例、全局快捷键、窗口图标、run_in_background
├── app.rs           应用状态与 App（update 处理托盘/快捷键/通知/定时）
├── tray.rs          托盘图标（模板图友好的黑+透明）、菜单构建与签名
├── totp.rs          TOTP/HOTP 计算、otpauth:// 解析、RFC 测试向量
├── qr.rs            图片 → rqrr → 二维码文本
├── vault.rs         账号模型、AES-256-GCM 保险库、系统密钥链主密钥
└── ui/
    ├── window.rs    主窗口：搜索/列表/倒计时/复制/删除确认/对话框接线 + 离屏 UI 测试
    ├── dialogs.rs   添加/编辑表单（URI 粘贴、剪贴板二维码、字段校验）
    └── import.rs    剪贴板图片 → 二维码
assets/
├── icon.svg         应用图标源文件
└── icons/           生成的各种尺寸 PNG
```

## 已知限制 / 待实机验证

- **菜单项不显示倒计时**：macOS 上重设正在打开的 `NSMenu` 可能导致菜单闪烁或关闭，所以菜单只在验证码变化（每个周期一次）时刷新，菜单里只写「名称 + 验证码」；逐秒倒计时在窗口里。
- **macOS 实机待验**：
  - 菜单项点击 → 剪贴板写入（`arboard`）与通知点击回调
  - 菜单栏模板图（黑 + 透明）在深色菜单栏下的显示
  - 通知权限：直接 `cargo run` 时没有应用包，可能收不到通知（打包成 `.app` 后正常）；失败会静默降级
  - `LSUIElement` / 无 Dock 图标（打包后）
- 全局快捷键在 Linux Wayland 依赖桌面的 portal，被拒绝时窗口底部会提示
- 不包含云同步、摄像头扫码、浏览器扩展
