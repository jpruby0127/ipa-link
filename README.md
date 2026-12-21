<div align="center">
  <img src="assets/icon_1024.png" width="128" alt="IPA Link">
  <h1>IPA Link</h1>
  <p><b>把本地 IPA 变成一条局域网安装链接</b><br>
  拖进去 → 起服务 → 复制链接/扫码 → 在 iPhone 上一键安装</p>
  <p>
    <img src="https://img.shields.io/badge/macOS-13%2B-blue" alt="macOS 13+">
    <img src="https://img.shields.io/badge/Swift-5.9%2B-orange" alt="Swift 5.9+">
    <img src="https://img.shields.io/badge/license-MIT-green" alt="MIT License">
    <img src="https://img.shields.io/badge/dependencies-0-brightgreen" alt="0 dependencies">
  </p>
  <p>
    <a href="../../releases/latest"><b>⬇️ 下载 DMG</b></a>
  </p>
</div>

---

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/dark.png">
  <img src="docs/screenshots/light.png" alt="IPA Link 界面预览" width="100%">
</picture>

一个极简的 macOS 小工具：**把 `.ipa` 拖进窗口，自动在局域网里起一个 HTTPS 服务（本地 CA 自签），生成安装链接**。配合 [LiveContainer](https://github.com/LiveContainer/LiveContainer)、SideStore、AltStore 等工具的 **Install from URL** 功能，iPhone 上不用数据线、不用文件传输，粘贴链接即可安装。

为什么做这个：用 `python3 -m http.server` 手动传 IPA 也能用，但每次都要敲命令、查 IP、拼 URL。这个 App 把这些步骤变成三次点击。

## ✨ 功能

- 🎯 **拖入即用**：把 `.ipa` 拖进窗口（甚至拖到 Dock 图标上），服务自动启动
- 🔗 **一键复制**：链接固定为 `https://<Mac 局域网 IP>:<端口>/app.ipa`，点「复制链接」直接粘贴到手机
- 📱 **二维码**：窗口内显示二维码，手机相机扫码也能拿到地址
- 🌗 **深色 / 浅色**：跟随系统外观自动切换
- 🔀 **端口自动避让**：默认 8765，被占用时自动顺延（8765–8769）
- 📊 **下载状态**：状态栏实时显示「正在下载 N」
- 🧹 **无后台残留**：关闭窗口 = 自动停止服务
- 📦 **零依赖**：纯 AppKit + Network.framework，无任何第三方库

## 🚀 安装

### 方式一：下载 DMG（推荐）

到 [Releases](../../releases/latest) 下载 `IPA-Link.dmg`，打开后把 **IPA 安装链接** 拖入「应用程序」。

> App 使用 ad-hoc 签名（未经过 Apple 公证）。首次打开如果被拦截：
> 在「应用程序」里 **右键 → 打开**，或到 系统设置 → 隐私与安全性 → 「仍要打开」。

### 方式二：自行构建

需要 macOS 13+ 和 Xcode Command Line Tools（`xcode-select --install`）：

```bash
git clone git@github.com:jpruby0127/ipa-link.git
cd ipa-link
./build.sh          # 产出 build/IPA 安装链接.app
./build.sh --dmg    # 顺便打一个 DMG
```

## 🔐 HTTPS 与证书信任（首次必做）

服务使用本机生成的本地 CA 签发证书（存放在 `~/Library/Application Support/IPA Link/tls/`，不上传、不进仓库）。iOS 默认不信任自签证书，首次使用前：

1. 点窗口里的「导出信任证书」，把 `ipa-link-ca.cer` 隔空投送到 iPhone
2. iPhone：设置 → 通用 → VPN与设备管理 → 安装该描述文件
3. 设置 → 通用 → 关于本机 → 证书信任设置 → 打开「IPA Link Local CA」的完全信任

之后链接即为可信 HTTPS。Mac 局域网 IP 变化时服务证书会自动按新 IP 重签，CA 不变，手机不用重复信任。TLS 初始化失败时会自动回退 HTTP 并在窗口状态栏明示。

## 📖 使用

1. 打开 **IPA 安装链接**
2. 把 `.ipa` **拖进窗口**（或点「选择 IPA…」）—— 服务自动启动
3. 点 **复制链接**（或扫窗口里的二维码）
4. 手机上打开 **LiveContainer → 右上角 ＋ → Install from URL → 粘贴链接**

装好后点 **Install / 安装** 等待下载完成即可。下载进度会在 Mac 的状态栏和手机的安装器里同步显示。

### 注意事项

- 📶 手机和 Mac 必须连**同一个 Wi-Fi**
- 🔥 首次启动如弹出「是否允许接受传入网络连接」，请点 **允许**（系统防火墙）
- 💡 开了「接力（Handoff）」的话，Mac 上复制的链接可以在手机上直接粘贴
- 📁 服务只对外提供**你选中的那一个 IPA**，关闭窗口立即停止

## 🛠 工作原理

```text
┌────────────┐   拖入 .ipa    ┌──────────────────┐
│  Mac App   │ ────────────▶ │ Network.framework │
│  (AppKit)  │  自动监听 8765 │  最小 HTTP 服务    │
└────────────┘               └────────┬─────────┘
                                      │  https://<Mac IP>:8765/app.ipa
                                      ▼
                             ┌──────────────────┐
                             │ iPhone（同一 Wi-Fi）│
                             │ LiveContainer     │
                             │ ＋ → Install from │
                             │     URL → 粘贴    │
                             └──────────────────┘
```

App 内置了一个约 150 行的最小 HTTP 文件服务器（基于 `NWListener`），对任意路径的 `GET/HEAD` 请求返回所选 IPA 文件（`application/octet-stream` + `Content-Length`）。iPhone 侧的安装器用普通下载请求即可完成安装，无需 Range 断点续传。

## ❓ 常见问题

**问：手机上提示无法连接？**
依次检查：① 两台设备是否同一 Wi-Fi（访达 → 网络可看 Mac IP）；② Mac 防火墙是否放行（系统设置 → 网络 → 防火墙）；③ 链接里的 IP 是否等于 Mac 当前 IP（切换网络后重新复制）。

**问：大文件（几百 MB / 1 GB+）能传吗？**
可以，实测 800 MB+ 的 IPA 安装正常。服务不支持断点续传，网络中断后重新安装即可。

**问：为什么链接文件名固定是 `app.ipa`？**
避免中文/空格文件名在 URL 编码上的各种坑，安装器对文件名不敏感。

**问：能同时提供多个 IPA 吗？**
当前一次只服务一个文件。换文件时直接拖入新的 IPA 即可（想加多文件支持欢迎提 PR）。

## 🧭 免责声明

本工具仅是**局域网文件传输工具**，不提供、不托管、不下载任何 IPA 文件。请仅用它安装**你自己拥有或已获得授权**的应用。

## 📄 License

[MIT](LICENSE) © 2026 [jpruby0127](https://github.com/jpruby0127)

---

<details>
<summary><b>English</b></summary>

**IPA Link** is a tiny macOS app that turns a local `.ipa` into a LAN install link. Drag an IPA into the window, and it serves it over HTTPS with a local CA (`https://<mac-ip>:8765/app.ipa`). Paste that URL into LiveContainer / SideStore / AltStore's *Install from URL* to install on your iPhone over Wi-Fi.

- Zero dependencies (AppKit + Network.framework), MIT licensed.
- Download the DMG from [Releases](../../releases/latest), or build with `./build.sh`.
- The app is ad-hoc signed; on first launch use *right-click → Open* if Gatekeeper blocks it.
- Phone and Mac must be on the same Wi-Fi; allow incoming connections if macOS Firewall asks.

</details>
