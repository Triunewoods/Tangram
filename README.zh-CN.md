# Tangram

[English](README.md) | **简体中文**

> 基于 **MTProto 协议 v2**、采用 **Flutter** 与 **Rust** 构建的类 Telegram 即时通讯项目 —— 未使用 Telegram 的任何代码。

Tangram 由两个独立代码库组成：服务端使用 Rust，客户端使用 Flutter。本仓库是项目的文档入口。

## 架构

| 层级 | 技术 | 仓库 |
| :--- | :--- | :--- |
| 服务端 | Rust | [Tangram-server](https://github.com/Triunewoods/Tangram-server) |
| 客户端 | Flutter | [Tangram-client](https://github.com/Triunewoods/Tangram-client) |
| 通信协议 | MTProto v2（基于 MTProto） | — |

> **说明：** 此处的 MTProto v2 是 Triunewoods 在原有 MTProto 协议基础上改进的版本。

## 关于本仓库

> [!IMPORTANT]
> 本仓库仅用于**非代码类的文档更新**，不包含应用源码。想了解项目最新进展，请关注（Watch）[Tangram-server](https://github.com/Triunewoods/Tangram-server) 和/或 [Tangram-client](https://github.com/Triunewoods/Tangram-client)。

## 仓库内容

| 文件 | 说明 |
| :--- | :--- |
| `README.md` | 英文文档（GitHub 默认展示） |
| `README.zh-CN.md` | 简体中文文档（本文件） |
| `LICENSE` | 代码许可证 |

## 文档贡献

欢迎提交错字修正、翻译补全与文档结构调整。小改动直接提 PR 即可，无需先开 Issue；仅当涉及大范围重写或章节结构大幅调整时，建议先开 Issue 讨论。代码、功能需求与缺陷反馈请前往对应的服务端或客户端仓库。

## 许可证

| 内容 | 授权方式 |
| :--- | :--- |
| 文档内容（README 等） | 采用 CC BY-NC-SA 协议向所有读者授权 |
| 文档中出现的代码片段 | 以仓库根目录下的 [LICENSE](LICENSE) 为准 |
