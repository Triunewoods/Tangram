# Tangram

**English** | [简体中文](README.zh-CN.md)

> A Telegram-like instant messenger built with **Flutter** and **Rust**, based on **MTProto protocol v2** — with no code derived from Telegram.

Tangram is split into two independent codebases: the service runs on Rust, and the client is built with Flutter. This repository serves as the project's documentation front page.

## Architecture

| Layer | Technology | Repository |
| :--- | :--- | :--- |
| Server / service | Rust | [Tangram-server](https://github.com/Triunewoods/Tangram-server) |
| Client | Flutter | [Tangram-client](https://github.com/Triunewoods/Tangram-client) |
| Protocol | MTProto v2 (based on MTProto) | — |

> **Note:** MTProto v2 here is Triunewoods' improved version of the original MTProto protocol.

## About this repository

> [!IMPORTANT]
> This repository is for **documentation-only (non-code) updates**. It does not contain the application source code. To follow the project's latest development, please watch [Tangram-server](https://github.com/Triunewoods/Tangram-server) and/or [Tangram-client](https://github.com/Triunewoods/Tangram-client).

## Repository contents

| File | Purpose |
| :--- | :--- |
| `README.md` | English documentation (this file) |
| `README.zh-CN.md` | Simplified Chinese documentation |
| `LICENSE` | Code license |

## Contributing to the docs

Typo fixes, translations and structural improvements are welcome. Small changes can go straight to a PR — no need to open an issue first; please open one only for large-scale rewrites or major restructuring. For code, features or bug reports, head to the corresponding server or client repository instead.

## License

| Content | License |
| :--- | :--- |
| Documentation (READMEs, etc.) | CC BY-NC-SA, granted to all readers |
| Code snippets in the docs | Governed by the root [LICENSE](LICENSE) |
