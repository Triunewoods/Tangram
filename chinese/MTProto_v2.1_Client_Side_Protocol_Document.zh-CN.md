# MTProto_v2.1_客户端侧协议文档

# MTProto v2.1 客户端侧协议文档

> **文档定位**：本文是 MTProto v2.1 私有扩展的**客户端（Client，下称 C）独立实现文档**，与《MTProto_v2.1_服务端侧协议文档.md》配套，两端可各自独立阅读与实现。  
> **与官方/原文档的关系**：本文不修改也不替代《MTProto 协议详解.md》（官方 MTProto 2.0 参考）。v2.1 仅在外层混淆与代理控制面做增量，MTProto 2.0 内部（auth_key / DH 握手、AES-256-IGE、msg_key、TL 序列化、会话/msg_id/salt）与 80/443 原有 MTProxy 功能（legacy `16B` / `0xdd` / `0xee` secret）**一字未改**。  
> **版本**：v2.1 = v2.0 基线 + 一条 `proxy.file_control` 控制消息；固定 80/443 端口，不做端口池、端口轮换、客户端独立文件端口或额外握手令牌。

---

## 目录

1. [设计目标与边界](#1-设计目标与边界)
2. [总体架构与端口模型](#2-总体架构与端口模型)
3. [v2.0 基线：客户端握手](#3-v20-基线客户端握手)
4. [v2.0 基线：Profile 与端口映射](#4-v20-基线profile-与端口映射)
5. [v2.0 基线：记录层格式](#5-v20-基线记录层格式)
6. [流量整形：MSG 与 FILE](#6-流量整形msg-与-file)
7. [v2.1 唯一增量：proxy.file\_control](#7-v21-唯一增量proxyfile_control)
8. [客户端文件传输流程](#8-客户端文件传输流程)
9. [客户端状态机](#9-客户端状态机)
10. [安全与探测防护（客户端视角）](#10-安全与探测防护客户端视角)
11. [兼容矩阵与降级规则](#11-兼容矩阵与降级规则)
12. [客户端联调验收清单](#12-客户端联调验收清单)
13. [文档索引](#13-文档索引)

---

## 1. 设计目标与边界

### 1.1 目标

1. **弱化协议特征**：在 MTProto 之外弱化固定 64B init、56B 明文前缀、方向不对称、无 MAC 的高熵 CTR 流、静态 FakeTLS 指纹（JA3/JA3S/JA4 恒定）与固定握手长度序列；
2. **保留协议基础**：MTProto 2.0 加密、授权密钥生成、TL 序列化、服务消息与会话规则完全保留；
3. **文件与消息内容分离**：上传/下载时由 80/443 承担**控制面**，客户端仅多发送一条控制消息，文件数据由代理经后端 proto 端口转发并映射回同一会话，文件大流与消息小流的整形策略互不污染。

### 1.2 客户端侧改动清单

| 项    | v2.0 基线                                | v2.1 客户端                                     |
| ---- | -------------------------------------- | -------------------------------------------- |
| 连接端口 | 固定 80/443                              | **不变**                                       |
| 握手   | 随机长度 init + X25519 + HKDF + AEAD + MAC | **不变**                                       |
| 密钥派生 | `HKDF-SHA256(shared‖secret, ...)`      | **不变**                                       |
| 记录类型 | `MSG` / `FILE` / `COVER`               | \*\*新增 **`CTL`** 发送 \*\*`proxy.file_control` |
| 文件流程 | 与消息共用整形策略                              | **prepare → start → FILE 收发 → 释放**           |

> 客户端侧复杂度 = v2.0 基线 + 1 条控制消息；不增加端口、不增加握手往返、不增加令牌。

---

## 2. 总体架构与端口模型

```
                        固定 80 / 443（控制面）
  C ───────────────────────────────────────────────▶ P（代理）
      v2 握手 + 记录层（MSG / CTL / FILE / COVER）     │
      MTProto 2.0 消息、RPC、updates                   ├─ MSG ──▶ 后端 main DC
      proxy.file_control 控制面                       └─ CTL ──▶ 路由表
                                                          transfer_id → proto 端点
                                                     ◀── 文件数据经后端 proto 端口转发
```

| 规则          | 说明                                                                |
| ----------- | ----------------------------------------------------------------- |
| 固定端口        | C 只连接 80/443（或部署指定的其他固定端口），不轮换、不使用端口池                             |
| 80/443 功能保留 | legacy `16B` / `0xdd` / `0xee` 客户端照旧行为，v2 与之同端口共存                 |
| 控制面         | 80/443 的 v2 加密会话承载握手、鉴权、消息、updates 与 `file_control`               |
| 文件数据面       | `FILE` 记录及其在 P 与后端 proto 端口之间的转发路径；**proto 端口仅存在于 P 与后端之间，C 不直连** |

C 无法自行判断某条 MTProto 消息是否为文件请求（代理不解密 MTProto 层），因此**必须由 C 显式声明文件意图**，这就是 `file_control` 的作用。

---

## 3. v2.0 基线：客户端握手

### 3.1 首包构造

C 生成随机长度 `L ∈ [64, 256]` 字节的 init 载荷。**前 8 字节必须避开**以下保留首包标识，以免被 P 误判为 legacy 路径：

- `0xef`（Abridged）
- `0xeeeeeeee`（Intermediate）
- `0xdddddddd`（Padded Intermediate，`0xdd` secret）
- `POST` / `GET` / `HEAD` 等 HTTP 方法
- `0x16 0x03 0x01` 等 TLS ClientHello
- v2 profile 保留标记 `0xab`（用于分流识别）

```
pad_a (0..32B 随机)
X25519_pub_c (32B)                  // C 的临时 X25519 公钥
client_nonce (16B 随机)
AEAD_enc(profile, dc_id, auth_tag, pad_b)   // handshake_key 加密
MAC (16B)                           // HMAC-SHA256(handshake_mac_key, 前述全部字节)[0:16]
```

派生 handshake 密钥与认证标签：

```
secret_auth_key = HKDF-SHA256(secret, salt = client_nonce,
                              info = "mtproxy-v2-hs" || profile)
handshake_key     = secret_auth_key[0:32]
handshake_mac_key = secret_auth_key[32:64]
auth_tag          = HMAC-SHA256(secret,
                                X25519_pub_c || client_nonce || profile || dc_id)[0:16]
```

其中 `secret` 为预共享的 16 字节代理密钥（v2.1 沿用既有 secret 分发方式）。

### 3.2 服务端响应与会话密钥派生

P 的响应格式：

```
X25519_pub_p (32B) | server_nonce (16B) | AEAD_enc(accept_profile, pad) | MAC (16B)
```

C 校验响应 MAC 后，用 P 公钥计算共享秘密并派生会话密钥（方向互反：C 发送用 `enc_key`、接收用 `dec_key`；P 相反）：

```
shared = X25519(priv_c, X25519_pub_p)
key_material = HKDF-SHA256(
    ikm  = shared || secret,
    salt = client_nonce || server_nonce,
    info = "mtproxy-v2" || profile || dc_id,
    L    = 96
)
→ enc_key[0:32] | dec_key[32:64] | mac_key[64:96]
```

> `client_nonce` / `server_nonce` 参与 salt 保证每次握手密钥独立；`shared` 提供混淆层前向保密，secret 泄露无法回溯解密历史流量。

---

## 4. v2.0 基线：Profile 与端口映射

| `profile` | 名称                | 外层形态                                                                               | 默认端口         |
| --------- | ----------------- | ---------------------------------------------------------------------------------- | ------------ |
| `0x01`    | **P1 增强噪声流**      | 随机长度 init + X25519/HKDF + 每记录 AEAD                                                 | 80（或自定义固定端口） |
| `0x02`    | **P2 真实 TLS 1.3** | 真实 TLS 栈 + 合法证书/SNI/ALPN，ClientHello 从真实浏览器指纹库轮换；以 `TLS exporter` 绑定 secret 完成归属认证 | 443          |
| `0x03`    | **P3 HTTP/2**     | 标准 HTTP/2 帧交互，MTProto 字节流承载于 DATA 帧                                                | 80 / 自定义     |

**高端口伪装约束**：非 443 端口若提交标准浏览器 HTTPS ClientHello 会产生新矛盾，因此自定义固定端口优先 P1 或定制 HTTP/2 指纹；P2 仅用于配置了对应 SNI/ALPN 与回源语义的端口。C 应按端口选择合法 profile，若 `accept_profile` 与请求不一致则中止并按 §10 处理。

---

## 5. v2.0 基线：记录层格式

```
+------------------+------------------+-------------------+------------------+
| record_len (2B)  | record_type (1B) | payload (AEAD)    | tag (16B)        |
+------------------+------------------+-------------------+------------------+
```

- `record_len` / `record_type` / `record_seq` 为 little endian；
- AEAD nonce = `record_seq || record_salt`，`record_seq` 在会话内单调递增，重复序号必须丢弃；
- 认证范围覆盖 `record_len || record_type || record_seq || payload`（AAD），tag 16B；
- **外层记录长度与内层 MTProto 帧长度完全解耦**，由整形器决定分片、合并与 padding。

| `record_type` | 值      | 用途                                     | C 侧处理                     |
| ------------- | ------ | -------------------------------------- | ------------------------- |
| `MSG`         | `0x01` | 消息与 RPC 记录（含 MTProto auth_key 握手与加密消息） | 解出字节流交 MTProto 层          |
| `FILE`        | `0x02` | 文件数据记录，载荷前 8B 为 `transfer_id:int64`    | 按 `transfer_id` 重组到对应传输缓冲 |
| `CTL`         | `0x03` | 控制记录，承载 `proxy.file_control` 及其响应      | 解析 TL 构造器并更新传输状态          |
| `COVER`       | `0x04` | 填充/诱饵记录                                | 丢弃并维持连接                   |

---

## 6. 流量整形：MSG 与 FILE

| 维度      | `MSG` 记录（消息流）                                     | `FILE` 记录（文件流）            |
| ------- | ------------------------------------------------- | ------------------------- |
| 分片 / 合并 | 小包合并，多条 MTProto 消息打包进一个记录                         | 大块随机分片 **16–64KB**，不做小包合并 |
| Padding | **128 / 256 / 512B 固定档位**填充                       | 每片 **0–255B 随机 padding**  |
| 时序      | 随机微延迟 + 空闲 cover 心跳                               | 按后端令牌桶节奏平滑，避免恒定峰值         |
| 握手长度抹平  | `auth_key_id = 0` 的四个明文握手查询/响应填充至 128/256/512B 档位 | 不适用                       |
| 生命周期    | 随 80/443 会话长期保活                                   | 随 `transfer_id`，传完即释放     |

> 两类流量在同一端口上并存但长度/时序分布互不污染：消息流保持"小包 + 档位"轮廓，文件流保持"大块 + 随机 padding"轮廓；后端文件数据经独立 proto 端口进出，与消息后端路径分离。

---

## 7. v2.1 唯一增量：proxy.file_control

以 `record_type = CTL (0x03)` 承载以下 TL 构造器：

```
proxy.file_control#9e9c064e transfer_id:long op:int direction:int
  dc_id:int file_size:long proto_hint:int = Bool;
```

> 构造器编号 `0x9e9c064e` = `CRC32("proxy.file_control transfer_id:long op:int direction:int dc_id:int file_size:long proto_hint:int = Bool;")`，落在 TL 合法区间 `[0x01000000, 0xffffff00]`。全部字段按 TL little endian 编码，总载荷长度 = 4（构造器）+ 8 + 4 + 4 + 4 + 8 + 4 = **36 字节**。

| 字段            | 类型   | 含义                                                 |
| ------------- | ---- | -------------------------------------------------- |
| `transfer_id` | long | 本次文件传输唯一标识，C 用 CSPRNG 随机生成，会话内唯一                   |
| `op`          | int  | `0 = prepare`、`1 = start`、`2 = status`、`3 = abort` |
| `direction`   | int  | `0 = 下载（download）`、`1 = 上传（upload）`                |
| `dc_id`       | int  | 目标 DC，P 据此选择后端 proto 端点                            |
| `file_size`   | long | 文件总字节数；未知填 `0`                                     |
| `proto_hint`  | int  | 建议的后端 proto 端口/通道编号；`0` 表示由 P 按 `dc_id` 自动选择       |

**响应**：P 以 `record_type = CTL` 返回 `boolTrue#997275b5` 或 `boolFalse#bc799737`，并附 `transfer_id` 供关联；响应字节序与构造器和普通 TL Bool 一致。

> **与 MTProto 文件 API 的关系**：`file_control` 只是代理侧路由控制信号。C 与后端 DC 之间的 MTProto 文件 API（`upload.getFile` / `upload.saveFilePart` 等）仍封装在 `FILE` 记录内端到端传输，**P 不解密 MTProto 层**，不感知文件明文或 TL 方法名。

---

## 8. 客户端文件传输流程

### 8.1 下载（direction = 0）

1. 在 80/443 的 v2 会话内完成 v2 握手，随后完成 MTProto 2.0 的 auth_key 握手与常规消息交互；
2. 发送 `proxy.file_control(transfer_id, op=prepare, direction=0, dc_id, file_size, proto_hint)`；
3. 收到 `boolTrue#997275b5` 后发送 `op=start`；
4. 在同一会话接收 `record_type = FILE` 记录，读取载荷前 8 字节 `transfer_id`，仅重组匹配当前 `transfer_id` 的载荷（去掉该 8 字节前缀）；
5. 校验重组长度（若 `file_size != 0`）、逐记录 AEAD 与序号；完成后释放 `transfer_id`；
6. 异常中断发送 `op=abort`，并丢弃该 `transfer_id` 的缓冲。

### 8.2 上传（direction = 1）

1. 发送 `proxy.file_control(transfer_id, op=prepare, direction=1, dc_id, file_size, proto_hint)`；
2. 收到 `boolTrue` 后，按 §6 的 16–64KB 随机分片与 0–255B 随机 padding 策略，以 `FILE` 记录分块发送文件字节流（每块前附 `transfer_id:int64`）；
3. 发送完毕后发 `op=status` 查询后端确认，或等待 P 的完成状态；
4. 释放 `transfer_id`；中断时发 `op=abort`。

### 8.3 局部失败与超时

| 场景                              | C 的处理                                 |
| ------------------------------- | ------------------------------------- |
| `prepare` 返回 `boolFalse` 或超时无响应 | 判定后端 proto 端点不可用，回退 v2.0 单通道文件传输（§11） |
| `start` 后长时间无 `FILE` 数据         | 主动发 `op=abort`，释放本地缓冲并按策略回退           |
| `FILE` 记录 `transfer_id` 不匹配     | 丢弃该记录（不属于当前传输）；不得据此推断代理状态             |
| 记录 AEAD/MAC 失败或序号重复             | 立即关闭该 v2 会话并重新握手；不尝试恢复                |
| 会话断开                            | 清理全部未完成的 `transfer_id`，重连后重新 prepare  |

---

## 9. 客户端状态机

```
[INIT] ──connect(80/443)──▶ [HS_SENT]
                                │ 收 server 握手 + MAC 校验通过
                                ▼
                          [ESTABLISHED] ◀── MSG（MTProto 2.0 全部消息）
                                │ CTL: file_control(prepare) → boolTrue
                                ▼
                          [FILE_PREPARED]
                                │ CTL: file_control(start)
                                ▼
                          [FILE_ACTIVE] ◀──▶ FILE 记录收发（按 transfer_id）
                                │ 传完 / CTL: abort
                                ▼
                          [ESTABLISHED]（释放 transfer_id）
```

- 同一 v2 会话允许串行多个 `transfer_id`，是否并行由实现决定（建议单会话内串行，避免文件流并发叠加）；
- `ESTABLISHED` 与 `FILE_ACTIVE` 可共存：`MSG` 记录与 `FILE` 记录按 `record_type` 独立处理，互不阻塞。

---

## 10. 安全与探测防护（客户端视角）

1. **前向保密**：每次连接独立 X25519 临时密钥对；`secret` 泄露不解密历史会话；
2. **防篡改与防重放**：记录级 AEAD + 单调 `record_seq`，AAD 覆盖长度与类型；
3. **认证标签**：`auth_tag` 绑定 `secret`、客户端临时公钥、nonce、profile、`dc_id`，常量时间校验在 P 侧完成；
4. **传输隔离**：`transfer_id` 由 CSPRNG 生成并受 AEAD 保护，仅对所属会话有效，无法跨会话/跨传输重放；
5. **探测防护配合**：P 对认证失败、profile 不匹配、MAC 失败、非法 `file_control`、映射表满一律执行 cover 行为（转发真实 HTTPS 或静默丢弃 + 随机延迟，响应耗时归一化）。**C 不应从响应差异、错误文本或时延推断代理状态**，任何认证类失败均按网络故障统一处理并回退。

---

## 11. 兼容矩阵与降级规则

| 客户端类型                          | 行为                                                    |
| ------------------------------ | ----------------------------------------------------- |
| legacy `16B` / `0xdd` / `0xee` | 走原 MTProxy 路径，不受 v2.1 影响                              |
| v2.0                           | 完整 v2 握手与记录层，不发送 `proxy.file_control`，文件按 v2.0 统一策略传输 |
| v2.1                           | v2.0 基础上启用 `CTL` 控制消息与 `FILE`/`MSG` 分流                |

**降级规则**：

- P 不支持 `proxy.file_control`（忽略未知 `CTL` / 未知构造器）→ C 超时后回退 v2.0 单通道文件传输；
- P 的后端 proto 端点不可用 → `prepare` 返回 `boolFalse`，C 回退 v2.0 路径；
- 任何降级均不影响已建立的 MTProto 会话、auth_key 与 RPC 状态；
- 明确不启用：端口池/端口轮换、客户端独立文件端口、独立文件通道令牌与二次握手。

---


## 12. 客户端联调验收清单

- [ ] 80/443 固定端口握手成功，init 长度 64–256B 且前 8B 避开全部保留标识
- [ ] `secret_auth_key` / `auth_tag` 计算与 P 端一致，`enc_key/dec_key` 方向互反
- [ ] 记录级 AEAD 与 `record_seq` 校验通过，重复序号被丢弃
- [ ] `MSG` / `FILE` / `CTL` / `COVER` 按 `record_type` 正确分派
- [ ] `proxy.file_control#9e9c064e` 以 `CTL` 发送，36 字节 little endian 编码正确
- [ ] 下载：`prepare → start → FILE 重组 → 释放` 完整，长度与 AEAD 校验通过
- [ ] 上传：随机分片 16–64KB + 0–255B padding，`status` 确认后释放
- [ ] `MSG` 档位填充与 `FILE` 随机分片策略互不干扰
- [ ] `abort`、超时、`boolFalse`、会话断开均能正确清理并回退
- [ ] legacy 与 v2.0 兼容回归通过；认证失败无可区分错误暴露

---

## 13. 文档索引

| 文档 | 用途 |
| --- | --- |
| 《MTProto\_v2.1\_客户端侧协议文档.md》 | **本文**，客户端逐字节实现规格 |
| 《MTProto\_v2.1\_服务端侧协议文档.md》 | 代理端首包分流、握手解析、映射表与后端 proto 端口转发 |
| 《MTProto 协议详解.md》 | 官方 MTProto 2.0 加密数学、TL、服务消息、传输与混淆（未改动） |
| 《MTProto 服务端实现指南.md》 | 官方服务端状态机、可靠传输、PFS、DC 路由（未改动） |
| 《MTProxy\_v2.1\_两端协议规格说明书.md》 | v2.1 两端合订版规格（前序文档） |

**参考链接**：

- Telegram 传输混淆：https://core.telegram.org/mtproto/mtproto-transports#transport-obfuscation
- MTProxy 官方源码：https://github.com/TelegramMessenger/MTProxy

---

> **说明**：MTProto v2.1 为私有协议扩展设计，仅用于双端可控的代理系统实现与研究；MTProto 内部协议与 80/443 原有 MTProxy 功能均保持兼容不变。
