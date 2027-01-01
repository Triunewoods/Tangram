# MTProto\_v2.1\_服务端侧协议文档

# MTProto v2.1 服务端侧（代理端）协议文档

> **文档定位**：本文是 MTProto v2.1 私有扩展的**代理端（Proxy，下称 P）独立实现文档**，与《MTProto\_v2.1\_客户端侧协议文档.md》配套，两端可各自独立阅读与实现。
> **与官方/原文档的关系**：本文不修改也不替代《MTProto 服务端实现指南.md》（官方 MTProto 服务端工程参考）。v2.1 仅在代理的最外层混淆与控制面做增量，MTProto 2.0 内部语义与 80/443 原有 MTProxy 功能（legacy `16B` / `0xdd` / `0xee` secret）**一字未改**。
> **版本**：v2.1 = v2.0 基线 + `proxy.file_control#9e9c064e` 控制消息解析 + 代理侧 proto 端口转发映射；固定 80/443 端口，不做端口池或端口轮换。

---

## 目录

1. [设计目标与边界](#1-设计目标与边界)
2. [代理端职责与后端拓扑](#2-代理端职责与后端拓扑)
3. [固定端口与首包分流](#3-固定端口与首包分流)
4. [v2.0 基线：握手解析与密钥派生](#4-v20-基线握手解析与密钥派生)
5. [v2.0 基线：记录层解析与校验](#5-v20-基线记录层解析与校验)
6. [v2.1 增量：控制消息与 TransferEntry](#6-v21-增量控制消息与-transferentry)
7. [后端 proto 端口转发](#7-后端-proto-端口转发)
8. [差异化整形与资源回收](#8-差异化整形与资源回收)
9. [代理端状态机](#9-代理端状态机)
10. [探测防护与降级](#10-探测防护与降级)
11. [安全与运维要点](#11-安全与运维要点)
12. [代理端联调验收清单](#12-代理端联调验收清单)
13. [文档索引](#13-文档索引)

---

## 1. 设计目标与边界

### 1.1 目标

1. 在 80/443 固定端口上以 v2 外层握手与记录级 AEAD 弱化 MTProto / MTProxy 可识别特征（消除固定 64B init 与 56B 明文前缀、方向不对称、无 MAC 连续 CTR 流、静态 FakeTLS 指纹、固定握手长度序列）；
2. 保持 legacy `16B` / `0xdd` / `0xee` 路径完全不变，同端口自动分流；
3. 通过新增的一条 `proxy.file_control` 控制消息，将文件流路由到后端 **proto 端口**并映射回 80/443 会话，实现文件与消息的内容分离与差异化整形；
4. 所有认证失败与探测统一进入 **cover 行为**，不泄露代理存在性、通道类型或后端拓扑。

### 1.2 代理端改动清单

| 项 | v2.0 基线 | v2.1 代理端 |
| --- | --- | --- |
| 首包分流 | legacy 与 v2 共存 | **不变** |
| 握手与 HKDF | 不变 | **不变** |
| 记录类型 | `MSG` / `FILE` / `COVER` | **新增 **`CTL`** 解析与 **`TransferEntry`** 映射** |
| 文件后端路由 | 按 `dc_id` 统一转发 | **按 **`transfer_id`** 路由到后端 proto 端口并映射回控制会话** |
| 文件整形 | 与消息共用 | **独立大块随机分片 + 随机 padding + 限速** |

---

## 2. 代理端职责与后端拓扑

```
                          ┌─────────────────────────────────────────┐
  C ── 80/443 ──────────▶ │ P：首包分流 → v2 握手 → 记录层解密认证    │
      (控制面)             │    ├─ MSG ──────────────────▶ main DC   │
                          │    └─ CTL(prepare/start) → 路由表        │
                          │         transfer_id → (host, proto_port) │
                          │    ├─ FILE ──▶ 后端 proto 端口 ──▶ media DC│
                          │    └─ 后端回传 ◀── proto 端口 ──▶ FILE ──▶ C
                          └─────────────────────────────────────────┘
```

P 的核心职责：

1. 同一固定端口按首包特征区分 legacy 与 v2 路径；
2. 完成 v2 握手、密钥派生、记录层 AEAD 解密与序号防重放；
3. 解析 `proxy.file_control`，建立并维护 `transfer_id → 后端 proto 端点` 映射；
4. `MSG` 走 main DC 原路径；`FILE` 经后端 proto 端口转发，回传数据封装为 `FILE` 记录经 80/443 会话返回 C；
5. 对 MSG / FILE 分别应用差异化整形，对非法连接统一执行 cover 行为。

> **关键前提**：P 是密文中继，**不解密 MTProto 层**，无法自行识别 `upload.getFile` / `upload.saveFilePart`。分流由 C 在 v2 AEAD 加密的 `CTL` 记录中显式声明。

---

## 3. 固定端口与首包分流

### 3.1 端口规则

| 规则 | 说明 |
| --- | --- |
| 固定监听 | 80、443（或部署时指定的其他固定端口），**不轮换、不使用端口池** |
| 80/443 功能保留 | legacy `16B` / `0xdd` / `0xee` secret 行为完全不变 |
| Profile 约束 | 443：P2 真实 TLS 1.3（与标准 HTTPS 语义一致）；80：P1 增强噪声流或 HTTP/2 伪装；自定义固定端口按配置 |

### 3.2 首包分流表

| 首包特征 | 处理 |
| --- | --- |
| 首字节 `0xef` | Abridged（legacy 混淆路径） |
| 首 4 字节 `0xeeeeeeee` | Intermediate（legacy） |
| 首 4 字节 `0xdddddddd` | Padded Intermediate（legacy `0xdd` secret） |
| `POST` / `GET` / `HEAD` 等 HTTP 方法 | HTTP 路径 |
| `0x16 0x03 0x01` 等 TLS ClientHello（`0xee` secret） | FakeTLS 路径 |
| 随机长度 init（64–256B），避开上述保留标识，含 v2 profile 标记 `0xab` | **进入 v2 握手流程** |
| 其他不符合任何路径 | cover 行为（见 §10） |

> 首包长度随机化是弱化"固定 64B init"特征的关键；分流判定需对保留标识做前缀常量时间匹配，避免时序侧信道。

---

## 4. v2.0 基线：握手解析与密钥派生

### 4.1 客户端 init 解析

C 的 init 载荷：

```
pad_a (0..32B 随机)
X25519_pub_c (32B)
client_nonce (16B 随机)
AEAD_enc(profile, dc_id, auth_tag, pad_b)
MAC (16B)
```

P 解析步骤：

1. 按 §3.2 识别为 v2 后读取随机长度 init；
2. 解析 `pad_a`、`X25519_pub_c`、`client_nonce`；
3. 计算握手密钥并解密 AEAD 段：

```
secret_auth_key = HKDF-SHA256(secret, salt = client_nonce,
                              info = "mtproxy-v2-hs" || profile)
handshake_key     = secret_auth_key[0:32]
handshake_mac_key = secret_auth_key[32:64]
```

1. 校验 init 整体 MAC（HMAC-SHA256 截断 16B，常量时间比较）；
2. **常量时间**校验认证标签：

```
auth_tag = HMAC-SHA256(secret, X25519_pub_c || client_nonce || profile || dc_id)[0:16]
```

1. 校验 `profile` 是否被当前端口允许（443→P2、80→P1/P3 等）、`dc_id` 是否有效；任一失败进入 cover 行为。

### 4.2 响应构造与会话密钥派生

P 生成 X25519 临时密钥对与 `server_nonce`，构造响应：

```
X25519_pub_p (32B) | server_nonce (16B) | AEAD_enc(accept_profile, pad) | MAC (16B)
```

派生会话密钥（与 C 方向互反：P 接收用 `dec_key`、发送用 `enc_key`）：

```
shared = X25519(priv_p, X25519_pub_c)
key_material = HKDF-SHA256(
    ikm  = shared || secret,
    salt = client_nonce || server_nonce,
    info = "mtproxy-v2" || profile || dc_id,
    L    = 96
)
→ enc_key[0:32] | dec_key[32:64] | mac_key[64:96]
```

---

## 5. v2.0 基线：记录层解析与校验

```
+------------------+------------------+-------------------+------------------+
| record_len (2B)  | record_type (1B) | payload (AEAD)    | tag (16B)        |
+------------------+------------------+-------------------+------------------+
```

| 检查项 | 规则 |
| --- | --- |
| AEAD nonce | \`record\_seq |
| AAD | \`record\_len |
| 防重放 | `record_seq` 重复或回退直接丢弃该记录；严重违规进入 cover 行为 |
| 长度解耦 | 外层记录长度与内层 MTProto 帧长度无关，由整形器决定 |

`record_type` 分派：

| 值 | 名称 | P 侧动作 |
| --- | --- | --- |
| `0x01` | `MSG` | 按 v2.0 原路径解密内层字节流并转发到 main DC；回传数据按 MSG 整形封装 |
| `0x02` | `FILE` | 载荷前 8B 为 `transfer_id`（little endian int64），查映射表转发到对应后端 proto 连接 |
| `0x03` | `CTL` | 解析 `proxy.file_control#9e9c064e` 并更新 `TransferEntry` |
| `0x04` | `COVER` | 丢弃并维持连接（可选发送 cover 响应以平滑时序） |

---

## 6. v2.1 增量：控制消息与 TransferEntry

### 6.1 控制消息定义

```
proxy.file_control#9e9c064e transfer_id:long op:int direction:int
  dc_id:int file_size:long proto_hint:int = Bool;
```

> `0x9e9c064e` = `CRC32("proxy.file_control transfer_id:long op:int direction:int dc_id:int file_size:long proto_hint:int = Bool;")`，载荷 36 字节 little endian。

字段说明见《MTProto\_v2.1\_客户端侧协议文档.md》§7。响应以 `record_type = CTL` 返回 `boolTrue#997275b5` / `boolFalse#bc799737` 并附 `transfer_id`；失败不得泄露后端拓扑或限流原因。

### 6.2 TransferEntry 数据结构

```
TransferEntry {
    transfer_id  : int64                     // 会话内唯一，CSPRNG 生成
    session_keys : (enc_key, dec_key, mac_key) // 所属 v2 会话，用于回传封装
    session_id   : uint64                    // 会话标识，双重隔离
    direction    : int                       // 0=下载 1=上传
    dc_id        : int
    proto_ep     : (host, port, profile)     // 后端 proto 端点
    backend_conn : Conn?                     // 到后端 proto 端口的连接
    state        : PREPARED | ACTIVE | CLOSING | DONE
    bytes_seen   : int64
    expires_at   : int32
}
```

### 6.3 控制操作语义

| `op` | 值 | P 的动作 |
| --- | --- | --- |
| `prepare` | `0` | 校验 `transfer_id` 在会话内未占用、映射表未满；按 `dc_id`/`proto_hint` 选定后端 proto 端点；创建 `TransferEntry(state=PREPARED)`；返回 `boolTrue` |
| `start` | `1` | 建立或复用后端 proto 端口连接，状态置 `ACTIVE`，开始双向转发；失败则删除条目并按 cover 处理 |
| `status` | `2` | 仅向所属会话返回该 `transfer_id` 的进度/状态 |
| `abort` | `3` | 关闭后端连接，删除映射，释放全部资源 |

拒绝条件（映射表满、限流、参数非法、`dc_id` 无效、`proto_hint` 不可用、重复 `transfer_id`）**一律统一处理为 cover 行为或 **`boolFalse`**（不返回具体原因）**，不得产生可区分错误文本或时延差异。

---

## 7. 后端 proto 端口转发

### 7.1 数据转发路径

- `MSG`** 记录**：按 v2.0 原路径转发到 main DC；
- `FILE`** 记录（C → P）**：去掉载荷前 8 字节 `transfer_id`，用 `(session_id, transfer_id)` 查 `TransferEntry`，将剩余字节写入对应 `backend_conn`（后端 proto 端口）；
- **后端回传（P → C）**：从后端 proto 端口读取文件数据，按 §8 的 FILE 整形策略分片并附 0–255B 随机 padding，前置 `transfer_id:int64`，封装为 `record_type = FILE` 的记录经 80/443 会话返回 C；
- **隔离约束**：`FILE` 记录的 `transfer_id` 必须属于当前会话的 `ACTIVE` 条目，否则丢弃；映射按 `transfer_id` 与会话双重隔离，会话断开时清理该会话全部 `TransferEntry`。

### 7.2 后端连接管理

1. `proto_ep` 由 `(dc_id, proto_hint)` 映射确定，后端仅使用固定 proto 端口，不做端口轮换；
2. `prepare` 阶段只预留端点与表项，不立即建立后端连接；`start` 阶段建连；
3. 后端连接异常断开时置 `CLOSING`，清理条目并让 C 通过 `status` 感知失败（或按 cover 行为静默处理），不主动泄露后端故障细节。

---

## 8. 差异化整形与资源回收

### 8.1 整形策略

| 维度 | `MSG` 记录（消息流） | `FILE` 记录（文件流） |
| --- | --- | --- |
| 分片 / 合并 | 小包合并，多条消息打包 | 16–64KB 随机分片，不做小包合并 |
| Padding | 128 / 256 / 512B 固定档位 | 每片 0–255B 随机 padding |
| 时序 | 随机微延迟 + 空闲 cover 心跳 | 令牌桶限速，平滑峰值 |
| 生命周期 | 随 80/443 会话长期保活 | 随 `transfer_id`，传完即释放 |

> 收益：80/443 上同时存在两类流量，但文件大流的长度/时序分布不污染消息小流指纹，反之亦然；后端文件数据经独立 proto 端口进出，与消息后端路径分离。

### 8.2 超时与资源回收

| 场景 | 处理 |
| --- | --- |
| `PREPARED` 超过 60 秒无 `start` | 删除 `TransferEntry`，释放端点预留 |
| `ACTIVE` 空闲超过 120 秒 | 关闭后端连接，状态置 `CLOSING` 后清理 |
| 收到 `abort` | 立即关闭后端连接并删除映射 |
| 80/443 会话断开 | 清理该会话全部 `TransferEntry` 与后端连接 |
| 映射表容量达上限 | 拒绝新 `prepare`，返回 `boolFalse`（不返回具体原因） |
| 记录序号异常 / AEAD 失败 | 按 cover 行为处理并归一化响应耗时 |

---

## 9. 代理端状态机

```
[LISTEN] ──首包分流──▶ [LEGACY_PATH]
                   └──▶ [V2_HS]
                          │ auth_tag / MAC / profile / dc_id 校验通过
                          ▼
                    [V2_ESTABLISHED] ──MSG──▶ main DC
                          │
                          │ CTL(prepare) → boolTrue
                          ▼
                    [FILE_PREPARED] ──60s 无 start──▶ 清理
                          │ CTL(start)
                          ▼
                    [FILE_ACTIVE] ◀── FILE 双向映射 ──▶ 后端 proto 端口
                          │ abort / 空闲 120s / 会话断开
                          ▼
                    [V2_ESTABLISHED]
```

---

## 10. 探测防护与降级

### 10.1 cover 行为触发条件

以下情形**一律执行 cover 行为**，不得返回任何可区分的错误、alert 或时延差异：

- `auth_tag` 校验失败；
- `profile` 与端口不匹配、`dc_id` 无效；
- init MAC / 记录 MAC / AEAD 校验失败、记录序号异常；
- 非法 `file_control` 参数、重复 `transfer_id`、`FILE` 引用未知 `transfer_id`；
- `prepare` 被限流或映射表满。

**cover 行为**：转发至真实 HTTPS 站点，或静默丢弃 + 随机延迟后关闭；响应耗时做常量时间归一化，HMAC 校验使用常量时间比较。

### 10.2 兼容与降级

| 客户端类型 | P 的行为 |
| --- | --- |
| legacy `16B` / `0xdd` / `0xee` | 原路径转发，不受 v2.1 影响 |
| v2.0 | 完整 v2 握手与记录层，忽略任何未知 `CTL` 构造器，保持单通道转发 |
| v2.1 | 启用 `CTL` 解析与 `TransferEntry`、后端 proto 端口分流 |

- 后端 proto 端点不可用时，`prepare` 返回 `boolFalse`，C 回退 v2.0 单通道路径；
- 任何降级均不影响已建立的 v2 会话与 MTProto 会话状态。

---

## 11. 安全与运维要点

1. **密钥管理**：`secret` 使用 CSPRNG 生成并按 DC 隔离存储，轮换时保留旧 secret 宽限期；X25519 临时私钥仅存内存，会话结束即清零；
2. **常量时间**：所有 `auth_tag`、MAC 校验使用常量时间比较；首包分流匹配与 cover 响应耗时做归一化；
3. **资源防护**：对单会话并发 `transfer_id` 数量、映射表总容量、后端连接数与总带宽设上限，防止资源耗尽攻击；`expires_at` 防止长期挂起条目；
4. **日志脱敏**：禁止记录 `secret`、会话密钥、`auth_tag`、`transfer_id` 与明文文件元数据；
5. **监控指标**：首包分流各路径计数、v2 握手失败率、`auth_tag` 失败率、`prepare` 成功率与拒绝原因分类、映射表占用、`PREPARED`/`ACTIVE` 超时清理数、MSG/FILE 字节比、后端 proto 端口连接数与错误率、cover 触发次数；
6. **性能**：AEAD 与 X25519 使用支持 AES-NI / AVX2 的库；记录层采用零拷贝分片；FILE 整形使用令牌桶避免突发。

---

## 12. 代理端联调验收清单

- [ ] 首包分流正确识别 legacy `16B` / `0xdd` / `0xee` 与 v2 `0xab`，且互不干扰
- [ ] 随机长度 init 解析、MAC 与 `auth_tag` 常量时间校验通过；client/server 密钥方向互反
- [ ] 记录层 AEAD / AAD / `record_seq` 校验与防重放正确
- [ ] `MSG` / `FILE` / `CTL` / `COVER` 按 `record_type` 正确分派
- [ ] `proxy.file_control#9e9c064e` 四种 `op` 语义与 `boolTrue`/`boolFalse` 响应正确
- [ ] `TransferEntry` 按 `(session_id, transfer_id)` 双重隔离，会话断开完整清理
- [ ] 后端 proto 端口转发与回传映射正确，文件字节流无错位、丢失或跨传输串流
- [ ] MSG 档位填充 / FILE 随机分片 + padding + 令牌桶限速分别生效
- [ ] 60s / 120s 超时、abort、映射表满、proto 端点不可达均能正确清理或降级
- [ ] 认证失败、非法控制消息、探测包一律进入 cover 行为且无可区分响应
- [ ] legacy 与 v2.0 客户端回归测试通过

---

## 13. 文档索引

| 文档 | 用途 |
| --- | --- |
| 《MTProto\_v2.1\_服务端侧协议文档.md》 | **本文**，代理端逐字节实现规格 |
| 《MTProto\_v2.1\_客户端侧协议文档.md》 | 客户端握手、记录层、控制消息与文件流程 |
| 《MTProto 协议详解.md》 | 官方 MTProto 2.0 加密数学、TL、服务消息、传输与混淆（未改动） |
| 《MTProto 服务端实现指南.md》 | 官方服务端状态机、可靠传输、PFS、DC 路由（未改动） |
| 《MTProxy\_v2.1\_两端协议规格说明书.md》 | v2.1 两端合订版规格（前序文档） |

**参考链接**：

- Telegram 传输混淆：https://core.telegram.org/mtproto/mtproto-transports#transport-obfuscation
- MTProxy 官方源码：https://github.com/TelegramMessenger/MTProxy

---

> **说明**：MTProto v2.1 为私有协议扩展设计，仅用于双端可控的代理系统实现与研究；MTProto 内部协议与 80/443 原有 MTProxy 功能均保持兼容不变。
