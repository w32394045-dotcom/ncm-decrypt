<p align="right">
  <a href="README.zh-CN.md">🇨🇳 中文</a>
</p>

<h1 align="center">🎵 NCM Decrypt</h1>

> ## ⚠️ This project has moved — it is no longer maintained
>
> All further work now lives in **[NCM Studio](https://github.com/w32394045-dotcom/ncm-studio)**.
> Download and use that instead. This repository stays online as an archive of the
> legacy (v2.x) build: no bug fixes, no new releases, no npm updates.
>
> 本项目已停止维护，后续所有工作都迁移到了 **[NCM Studio](https://github.com/w32394045-dotcom/ncm-studio)**，
> 请到那边下载使用。这个仓库只作为旧版本的存档保留，不再修 bug、不再发版。

---

## 👉 Use NCM Studio instead

**[github.com/w32394045-dotcom/ncm-studio](https://github.com/w32394045-dotcom/ncm-studio)**

Still a single static Go binary with the web UI embedded — no runtime, no
installer, no account. It just does more than this one did: it fetches and
embeds lyrics, edits cover art, and translates lyrics with an AI model, all
from the same local page.

```bash
# Linux / macOS / Termux
chmod +x ncm-studio-linux-amd64 && ./ncm-studio-linux-amd64

# Windows: unzip the one-click package and double-click start-ncm-studio.bat
```

Binaries for every platform, plus the Windows one-click zip, are on the
[releases page](https://github.com/w32394045-dotcom/ncm-studio/releases).

## 🔁 Migrating from NCM Decrypt

The CLI is close enough that a script usually only needs the binary path
changed, with one important exception: **NCM Studio has no server mode.** It is
a local, single-user tool that binds `127.0.0.1` by default, and it has to be
told explicitly before it will listen on anything else.

| NCM Decrypt | NCM Studio | Notes |
|---|---|---|
| `-dir` | `-dir` | same; defaults to the home directory instead of `.` |
| `-output` | `-output` | same; defaults to `<dir>/ncm-output` |
| `-workers` | `-workers` | same; clamped to 1–16 |
| `-port` | `-port` | same; if the port is busy it now moves to the next free one |
| `-host` (default `0.0.0.0`) | `-host` (default `127.0.0.1`) | pass `-host 0.0.0.0` to reach it from the LAN |
| `-mode server` | — | no equivalent: NCM Studio is local-only, with no login |
| npm `ncm-decrypt-server` | — | not published; download the binary instead |

What the new tool adds on top of decryption:

- **Lyrics** — fetched by song id while decrypting, written into the file's tags
  (FLAC Vorbis comment / MP3 ID3v2) and optionally as a `.lrc` sidecar.
- **Cover art editor** — keeps the original artwork, stores everything you have
  tried, fetches the official render, and can fill in missing covers by
  searching the catalogue when a file carries no song id.
- **AI translation** — translate lyrics with a model of your choice and write
  the result back next to the original.
- **File browser & info pages** — rename, delete, download, and see each file's
  platform id, bitrate, duration, and whether it has lyrics or artwork.
- **Five-language UI** — English, 简体中文, 繁體中文, 日本語, 한국어.
- **Same promises** — no third-party dependencies, nothing uploaded anywhere,
  `.part` files before every rename, and already-decrypted files skipped by
  content fingerprint.

## 📜 Legacy documentation (v2.x, archived)

The rest of this file describes the old build. It still works if you already
have it, and the previous binaries remain downloadable from
[this repo's releases](https://github.com/w32394045-dotcom/ncm-decrypt/releases),
but nothing here will be updated again.

Decrypt `.ncm` files from NetEase Cloud Music into standard `mp3` / `flac` /
`m4a` formats with automatic metadata. Supports **local mode** (single-user,
drag & drop) and **server mode** (multi-user, login, auth).

### Features

- **Local & Server modes** — Single-user desktop or multi-user server with login
- **Web UI** — Open in browser, drag & drop to decrypt
- **Multi-language UI** — English, 中文 (Simplified/Traditional), 한국어, 日本語
- **User management** — Create & manage users in server mode
- **Config persistence** — Settings survive restarts
- **Batch parallel** — Multi-worker concurrent processing
- **Auto format detect** — mp3 / flac / m4a / wav / ogg / aiff / ape
- **Metadata & cover art** — ID3v2 (mp3), Vorbis Comment (flac), cover art
- **Skip cache** — Already decrypted files are skipped automatically
- **Cross-platform** — Linux / macOS / Windows / Termux, amd64 + arm64

### Quick Start

**npm (legacy):**

```bash
npm install -g ncm-decrypt-server
ncm-decrypt
```

**Binary:** download a `ncm-decrypt-v2.0.0-*` file from
[releases](https://github.com/w32394045-dotcom/ncm-decrypt/releases).

```bash
# Linux / macOS
chmod +x ncm-decrypt-v2.0.0-linux-amd64
./ncm-decrypt-v2.0.0-linux-amd64

# Windows
ncm-decrypt-v2.0.0-windows-amd64.exe
```

**From source:**

```bash
git clone https://github.com/w32394045-dotcom/ncm-decrypt.git
cd ncm-decrypt
go build -ldflags="-s -w" -o ncm-decrypt .
./ncm-decrypt
```

### Usage

Open **http://localhost:8080** in your browser after starting.

| Mode | Command | Description |
|------|---------|-------------|
| **Local** (default) | `ncm-decrypt` | Single-user, no login required |
| **Server** | `ncm-decrypt -mode server` | Multi-user with login, user management in UI |

| Flag | Default | Description |
|------|---------|-------------|
| `-port` | `8080` | Web server port |
| `-host` | `0.0.0.0` | Bind address |
| `-dir` | `.` | NCM file directory |
| `-output` | `./output` | Output directory |
| `-workers` | `3` | Concurrent workers |
| `-mode` | `local` | Run mode: `local` or `server` |

Run on Termux, then other devices on the same Wi-Fi can access
`http://<phone-ip>:8080`.

### Tech Stack

- **Language**: Go 1.26
- **Frontend**: Embedded single-page HTML (zero external dependencies)
- **Crypto**: AES-128-ECB + RC4 (reverse-engineered NetEase scheme)
- **Metadata**: ID3v2.3 (mp3) / Vorbis Comment + Picture Block (flac)

## 📄 License

MIT
