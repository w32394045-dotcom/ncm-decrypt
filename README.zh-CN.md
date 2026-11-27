<p align="right">
  <a href="README.md">🇬🇧 English</a>
</p>

<h1 align="center">🎵 NCM Decrypt</h1>

> ## ⚠️ 本项目已迁移，停止维护
>
> 后续所有工作都搬到了 **[NCM Studio](https://github.com/w32394045-dotcom/ncm-studio)**，
> 请到那边下载和使用。这个仓库只作为旧版（v2.x）的存档保留：不再修 bug、不再发版、
> npm 包也不再更新。
>
> All further work has moved to **[NCM Studio](https://github.com/w32394045-dotcom/ncm-studio)**.
> This repository is kept as an archive of the legacy build only.

---

## 👉 请使用 NCM Studio

**[github.com/w32394045-dotcom/ncm-studio](https://github.com/w32394045-dotcom/ncm-studio)**

仍然是「一个静态 Go 二进制 + 内嵌网页界面」，不用装运行库、不用安装、不用账号；
只是比这一版多做了一些事：解密的同时把歌词抓下来写进文件、能换封面、能用模型
翻译歌词，全都在同一个本地页面里。

```bash
# Linux / macOS / Termux
chmod +x ncm-studio-linux-amd64 && ./ncm-studio-linux-amd64

# Windows：解压一键包，双击 start-ncm-studio.bat
```

各平台的单文件二进制、Windows 一键包都在
[发布页](https://github.com/w32394045-dotcom/ncm-studio/releases)。

## 🔁 从 NCM Decrypt 迁过去

命令行参数基本能直接沿用，只有一件事要注意：**NCM Studio 没有服务端模式。**
它是一个本地单人工具，默认只绑 `127.0.0.1`，要让局域网里的手机访问必须显式指定。

| NCM Decrypt | NCM Studio | 说明 |
|---|---|---|
| `-dir` | `-dir` | 一样；默认从 `.` 改成用户主目录 |
| `-output` | `-output` | 一样；默认 `<dir>/ncm-output` |
| `-workers` | `-workers` | 一样；限制在 1–16 |
| `-port` | `-port` | 一样；端口被占用时会自动顺延到下一个空闲端口 |
| `-host`（默认 `0.0.0.0`） | `-host`（默认 `127.0.0.1`） | 要局域网访问就显式写 `-host 0.0.0.0` |
| `-mode server` | — | 没有对应项：新项目是纯本地工具，没有登录 |
| npm `ncm-decrypt-server` | — | 不再发布，请直接下载二进制 |

除了解密，新项目还多了这些：

- **歌词** — 解密时按歌曲 ID 抓歌词，写进文件标签（FLAC 的 Vorbis comment /
  MP3 的 ID3v2），也可以另外生成同名 `.lrc`。
- **封面编辑器** — 文件自带的原图一直留着，换过的图都存一份历史；
  能拉网易云官方大图，文件里没有歌曲 ID 时也能按标签/文件名搜索补全。
- **AI 翻译** — 用你选的模型翻译歌词，原文和译文一起写回文件。
- **文件管理与资讯页** — 重命名、删除、下载，以及每个文件的平台 ID、码率、时长、
  有没有歌词和封面。
- **五种界面语言** — 简体中文 / 繁體中文 / English / 日本語 / 한국어。
- **同样的承诺** — 没有第三方依赖、不上传任何东西、写文件一律先 `.part` 再改名、
  已解密过的文件按内容指纹自动跳过。

## 📜 旧版说明（v2.x，仅存档）

下面这段是本仓库旧版的内容，仍然照旧可用（历史二进制还能从
[本仓库的 releases](https://github.com/w32394045-dotcom/ncm-decrypt/releases) 下到），
但不会再有更新。

一键解密网易云音乐下载的加密 `.ncm` 文件，还原为通用的 `mp3` / `flac` / `m4a`
等格式。支持**本地模式**（单机拖拽）和**服务端模式**（多用户登录）。

### 特性

- **本地 & 服务端双模式** — 单机使用或部署为多用户服务端
- **Web UI 操作** — 浏览器打开即可操作
- **多语言界面** — English, 中文(简/繁), 한국어, 日本語
- **用户管理** — 服务端模式下创建/管理用户
- **配置持久化** — 重启后设置不丢失
- **批量并行解密** — 多 worker 并发处理
- **自动格式识别** — 自动识别 mp3 / flac / m4a / wav / ogg / aiff / ape
- **元数据与封面** — 自动写入 ID3v2 (mp3) 标签 / Vorbis Comment (flac) + 封面
- **去重跳过** — 已解密的文件自动跳过
- **跨平台** — Linux / macOS / Windows / Termux，支持 amd64 + arm64

### 快速开始

**npm（旧）：**

```bash
npm install -g ncm-decrypt-server
ncm-decrypt
```

**直接下载二进制：** 从 [releases](https://github.com/w32394045-dotcom/ncm-decrypt/releases)
下载 `ncm-decrypt-v2.0.0-*`。

```bash
# Linux / macOS
chmod +x ncm-decrypt-v2.0.0-linux-amd64
./ncm-decrypt-v2.0.0-linux-amd64

# Windows
ncm-decrypt-v2.0.0-windows-amd64.exe
```

**源码编译：**

```bash
git clone https://github.com/w32394045-dotcom/ncm-decrypt.git
cd ncm-decrypt
go build -ldflags="-s -w" -o ncm-decrypt .
./ncm-decrypt
```

### 使用说明

启动后浏览器打开 **http://localhost:8080** 即可。

| 模式 | 命令 | 说明 |
|------|------|------|
| **本地模式** (默认) | `ncm-decrypt` | 单机使用，无需登录 |
| **服务端模式** | `ncm-decrypt -mode server` | 多用户登录，Web 界面管理用户 |

| 参数 | 默认值 | 说明 |
|------|--------|------|
| `-port` | `8080` | Web 服务端口 |
| `-host` | `0.0.0.0` | 监听地址 |
| `-dir` | `.` | NCM 文件所在目录 |
| `-output` | `./output` | 输出目录 |
| `-workers` | `3` | 并行工作线程数 |
| `-mode` | `local` | 运行模式：`local` 或 `server` |

在 Termux 上运行后，同一 Wi-Fi 下的其他设备可以访问 `http://<手机IP>:8080`。

### 技术栈

- **语言**: Go 1.26
- **前端**: 内嵌单页 HTML（零外部依赖）
- **加密**: AES-128-ECB + RC4（逆向网易云音乐加密方案）
- **元数据**: ID3v2.3 (mp3) / Vorbis Comment + Picture Block (flac)

## 📄 License

MIT
