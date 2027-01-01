# MTProxy\_v2.1\_两端协议规格说明书

# MTProxy v2.1 两端协议规格说明书

> **版本**：v2.1（基于 MTProxy v2.0 基线的最小增量）
> **适用范围**：客户端（Client，下称 **C**）与 MTProxy 代理端（Proxy，下称 **P**）
> **端口模型**：固定 80 / 443（保留原有功能），可配置为其他固定端口；不做端口池或端口轮换
> **基础保留**：MTProto 2.0 加密、auth\_key/DH 握手、TL 序列化、会话/msg\_id/salt 语义全部不变

---

## 目录

1. [版本定位与变更范围](#1-版本定位与变更范围)
2. [总体架构与两端职责](#2-总体架构与两端职责)
3. [端口模型与首包分流](#3-端口模型与首包分流)
4. [v2.0 基线：握手与密钥派生（两端）](#4-v20-基线握手与密钥派生两端)
5. [v2.0 基线：记录层与 Profile](#5-v20-基线记录层与-profile)
6. [v2.1 增量：文件传输控制功能](#6-v21-增量文件传输控制功能)
7. [两端状态机](#7-两端状态机)
8. [安全设计](#8-安全设计)
9. [兼容与降级](#9-兼容与降级)
10. [联调与验收检查清单](#10-联调与验收检查清单)
11. [附录：术语与参考](#11-附录术语与参考)

---

## 1. 版本定位与变更范围

### 1.1 设计目标

在**不改动 MTProto 基础协议**、**不破坏 80/443 原有功能**的前提下：

1. 在协议外层弱化 MTProto / MTProxy 的可识别特征（随机化握手、会话级前向保密、记录级认证、长度与时序整形、探测防护）；
2. 在文件上传/下载时，让 80/443 承担**控制面**职责，由代理通过后端 **proto 端口**转发文件数据，实现文件流与消息流的内容分离；
3. 相对 v2.0 **只增加一个功能**：一条 `proxy.file_control` 控制消息及代理侧对应的 proto 端口转发映射。

### 1.2 版本差异

| 项目 | v2.0 基线 | v2.1 增量 |
| --- | --- | --- |
| 外层握手 | 随机长度 init + X25519 + HKDF + AEAD + MAC | **不变** |
| 密钥派生 | `HKDF-SHA256(shared‖secret, ...)` | **不变** |
| Profile（P1/P2/P3） | 不变 | **不变** |
| 端口 | 固定 80/443 | **不变** |
| 文件控制 | 无（文件与消息走同一整形策略） | **新增 **`proxy.file_control#9e9c064e` |
| 代理侧文件路由 | 按 `dc_id` 统一转发 | **按 **`transfer_id`** 将文件数据路由到后端 proto 端口并映射回控制会话** |
| 文件数据整形 | 与消息共用 | **独立的大块分片 + 随机 padding + 限速策略** |

> **明确不采用的机制**：端口池/端口轮换、客户端独立文件端口、独立文件通道令牌与二次握手。v2.1 的客户端侧复杂度仅为 v2.0 加一条控制消息。

---

## 2. 总体架构与两端职责

```
                           ┌──────────────────────────────┐
   C ── 80/443 固定端口 ──▶ │ P：v2 握手 + 记录层           │
      （v2.0 基线 + 1 条    │   ├─ 消息流 ──▶ main DC       │
        file_control 消息） │   └─ file_control → 路由表    │
                           │        transfer_id → proto 端点│
                           │      文件流 ◀── proto 端口 ◀──│── 后端 DC
                           └──────────────────────────────┘
```

### 2.1 客户端（C）职责

- 在固定 80/443 端口完成 v2 握手，建立加密会话；
- 在该会话内完成 MTProto 2.0 的 auth\_key 握手与全部消息/RPC；
- 需要文件传输时，在同一加密会话内发送 `proxy.file_control`；
- 按 `transfer_id` 接收文件数据记录，与消息记录区分处理；
- 文件传输结束后发送 `op=abort` 或等待服务端完成，释放 `transfer_id`。

### 2.2 代理端（P）职责

- 同一固定端口按首包特征分流：legacy 路径与 v2 路径；
- 完成 v2 握手、密钥派生、记录层解密与认证；
- 解析 `proxy.file_control`，建立/更新 `transfer_id → (后端 proto 端点, profile, 整形参数)` 映射；
- 将消息记录转发到 main DC，将文件记录经后端 proto 端口转发，并把回传数据映射回 `transfer_id` 经 80/443 会话返回 C；
- 对探测与认证失败连接执行统一 cover 行为。

---

## 3. 端口模型与首包分流

### 3.1 端口规则

| 规则 | 说明 |
| --- | --- |
| 固定监听 | 80、443（或部署时指定的其他固定端口），**不轮换、不使用端口池** |
| 80/443 功能保留 | legacy `16B` / `0xdd` / `0xee` secret 行为完全不变 |
| Profile 绑定 | 443：P2 真实 TLS 1.3（与标准 HTTPS 语义一致）；80：P1 增强噪声流或 HTTP/2 伪装；自定义固定端口按配置 |

### 3.2 首包分流表（P 侧）

| 首包特征 | 处理 |
| --- | --- |
| 首字节 `0xef` | Abridged（legacy 混淆路径） |
| 首 4 字节 `0xeeeeeeee` | Intermediate（legacy） |
| 首 4 字节 `0xdddddddd` | Padded Intermediate（legacy `0xdd` secret） |
| `POST` / `GET` / `HEAD` 等 HTTP 方法 | HTTP 路径 |
| `0x16 0x03 0x01` 等 TLS ClientHello（`0xee` secret） | FakeTLS 路径 |
| 随机长度 init，避开上述保留标识，含 v2 profile 标记 `0xab` | **v2 握手流程** |
| 其他不符合任何路径 | cover 行为（见 §8.4） |

---

## 4. v2.0 基线：握手与密钥派生（两端）

### 4.1 客户端握手构造（C）

C 生成随机长度 `L ∈ [64, 256]` 字节的 init 载荷，前 8 字节须避开 §3.2 的保留标识：

```
pad_a (0..32B 随机)
X25519_pub_c (32B)          // C 的临时 X25519 公钥
client_nonce (16B 随机)
AEAD_enc(profile, dc_id, auth_tag, pad_b)   // 用 handshake_key 加密
MAC (16B)                   // HMAC-SHA256(handshake_mac_key, 前述全部字节) 截断 16B
```

其中：

```
secret_auth_key = HKDF-SHA256(secret, salt = client_nonce,
                              info = "mtproxy-v2-hs" || profile)
handshake_key   = 前 32 字节；handshake_mac_key = 后 32 字节
auth_tag        = HMAC-SHA256(secret, X25519_pub_c || client_nonce || profile || dc_id)[0:16]
```

`profile` 取值：`0x01 = P1 增强噪声流`、`0x02 = P2 真实 TLS 1.3`、`0x03 = P3 HTTP/2`。端口与 profile 的对应由 §3.1 约束。

### 4.2 代理端握手解析（P）

1. 按 §3.2 识别为 v2 后，读取随机长度 init；
2. 解析 `pad_a`、`X25519_pub_c`、`client_nonce`，用 `secret_auth_key` 解密 AEAD 段，得到 `profile`、`dc_id`、`auth_tag`、`pad_b`；
3. **常量时间**校验 `auth_tag`；失败进入 cover 行为；
4. 校验 `profile` 是否被当前端口允许、`dc_id` 是否有效；
5. 生成 P 的 X25519 临时密钥对与 `server_nonce`，构造响应：

```
X25519_pub_p (32B) | server_nonce (16B) | AEAD_enc(accept_profile, pad) | MAC (16B)
```

1. 派生会话密钥：

```
shared = X25519(priv_c, X25519_pub_p)  ==  X25519(priv_p, X25519_pub_c)
key_material = HKDF-SHA256(
    ikm  = shared || secret,
    salt = client_nonce || server_nonce,
    info = "mtproxy-v2" || profile || dc_id,
    L    = 96
)
→ enc_key[0:32] | dec_key[32:64] | mac_key[64:96]
```

C 与 P 的 `enc_key` / `dec_key` 方向互反；后续每个记录独立递增序号，AEAD nonce 由 `record_seq || record_salt` 构成。

---

## 5. v2.0 基线：记录层与 Profile

### 5.1 记录层帧格式

```
+------------------+------------------+-------------------+------------------+
| record_len (2B)  | record_type (1B) | payload (AEAD)    | tag (16B)        |
+------------------+------------------+-------------------+------------------+
```

- `record_type`：`0x01 = MSG（消息记录）`、`0x02 = FILE（文件记录）`、`0x03 = CTL（控制记录）`、`0x04 = COVER（填充记录）`；
- 记录长度与内层 MTProto 帧长度**解耦**：由整形器决定分片/合并与 padding；
- 每个记录的 AEAD 认证覆盖 `record_len || record_type || record_seq || payload`。

### 5.2 Profile 定义

| Profile | 外层形态 | 说明 |
| --- | --- | --- |
| P1 增强噪声流 | 随机长度 init + X25519/HKDF + 每记录 AEAD | 低开销，替代 obfuscated2 |
| P2 真实 TLS 1.3 | 真实 TLS 栈 + 合法证书/SNI/ALPN，ClientHello 从真实浏览器指纹库轮换；用 `TLS exporter` 绑定 secret 认证 | 替代静态 FakeTLS，抗 JA3/JA4 与主动证书探测 |
| P3 HTTP/2 | 标准 HTTP/2 帧交互，MTProto 字节流承载于 DATA 帧 | 支持多路逻辑流，抗单一长流特征 |

---

## 6. v2.1 增量：文件传输控制功能

### 6.1 控制消息定义

在已建立的 v2 加密会话内，以 `record_type = CTL (0x03)` 承载以下 TL 构造器：

```
proxy.file_control#9e9c064e transfer_id:long op:int direction:int
  dc_id:int file_size:long proto_hint:int = Bool;
```

> 构造器编号 `0x9e9c064e` = `CRC32("proxy.file_control transfer_id:long op:int direction:int dc_id:int file_size:long proto_hint:int = Bool;")`，落在 TL 合法区间 `[0x01000000, 0xffffff00]`。

| 字段 | 类型 | 含义 |
| --- | --- | --- |
| `transfer_id` | long | 本次文件传输的唯一标识，由 C 随机生成；在会话内唯一 |
| `op` | int | `0 = prepare`、`1 = start`、`2 = status`、`3 = abort` |
| `direction` | int | `0 = 下载（download）`、`1 = 上传（upload）` |
| `dc_id` | int | 目标 DC（P 据此选择后端 proto 端点） |
| `file_size` | long | 文件总字节数；未知时填 `0` |
| `proto_hint` | int | 建议的后端 proto 端口/通道编号；`0` 表示由 P 按 `dc_id` 自动选择 |

响应：以 `record_type = CTL` 返回 `boolTrue#997275b5` 或 `boolFalse#bc799737`，并附 `transfer_id` 便于关联；失败时不得泄露后端拓扑信息。

### 6.2 客户端流程（C）

#### 下载（direction = 0）

1. 在 80/443 的 v2 会话内完成 MTProto 鉴权与常规消息交互；
2. 发送 `proxy.file_control(transfer_id, op=prepare, direction=0, dc_id, file_size, proto_hint)`；
3. 收到 `boolTrue` 后，发送 `op=start`；
4. 在同一会话中接收 `record_type = FILE` 的记录，按记录头中的 `transfer_id` 前缀或会话内映射重组文件字节流；
5. 校验总长度与 `file_size`（若非 0），完成后释放 `transfer_id`；异常中断发送 `op=abort`。

#### 上传（direction = 1）

1. 发送 `proxy.file_control(transfer_id, op=prepare, direction=1, dc_id, file_size, proto_hint)`；
2. 收到 `boolTrue` 后，以 `record_type = FILE` 分块发送文件字节流；
3. 发送完毕后发 `op=status` 查询后端确认，或直接等待 P 的完成状态；
4. 释放 `transfer_id`；中断时发 `op=abort`。

> **文件内容与 MTProto 层的关系**：`file_control` 仅是代理侧路由控制信号，C 与后端 DC 之间的 MTProto 文件 API（如 `upload.getFile` / `upload.saveFilePart`）仍封装在 `FILE` 记录内端到端传输，P 不解密 MTProto 层。

### 6.3 代理端流程（P）

P 维护文件传输映射表：

```
TransferEntry {
    transfer_id  : int64
    session_key  : (enc_key, dec_key, mac_key)  // 所属 v2 会话
    direction    : int
    dc_id        : int
    proto_ep     : (host, port, profile)        // 后端 proto 端点
    backend_conn : Conn?                        // 到后端 proto 端口的连接
    state        : PREPARED | ACTIVE | CLOSING | DONE
    bytes_seen   : int64
    expires_at   : int32
}
```

**控制处理**：

| `op` | P 的动作 |
| --- | --- |
| `prepare` | 校验 `transfer_id` 未占用；按 `dc_id` / `proto_hint` 选定后端 proto 端点；创建 `TransferEntry(state=PREPARED)`；返回 `boolTrue` |
| `start` | 建立或复用后端 proto 端口连接；状态置 `ACTIVE`；开始双向转发 |
| `status` | 返回该 `transfer_id` 的传输进度/状态（仅向所属会话返回） |
| `abort` | 关闭后端连接，删除映射，释放资源 |

**数据转发**：

- `MSG` 记录：按 v2.0 原路径转发到 main DC；
- `FILE` 记录：记录载荷前附 `transfer_id`（8 字节 little endian）供 P 查表，P 将剩余字节写入对应 `backend_conn`；后端 proto 端口回传的数据由 P 按相同整形策略封装为 `FILE` 记录，经 80/443 会话返回 C；
- 映射表按 `transfer_id` 隔离，不同传输之间互不混淆；会话断开时清理其全部 `TransferEntry`。

### 6.4 两类流量的整形策略

| 维度 | `MSG` 记录（消息流） | `FILE` 记录（文件流） |
| --- | --- | --- |
| 分片/合并 | 小包合并，多个 RPC/服务消息打包 | 大块随机分片 16–64KB，不做小包合并 |
| Padding | 128 / 256 / 512B 固定档位填充 | 每片 0–255B 随机 padding |
| 时序 | 随机微延迟 + 空闲 cover 心跳 | 速率整形（令牌桶），避免恒定峰值 |
| 生命周期 | 随 80/443 会话长期保活 | 随 `transfer_id` 生命周期，传完即释放 |

> 关键收益：80/443 上同时存在消息与文件两类流量，但通过 `transfer_id` 与独立整形策略，文件大流的长度/时序分布**不会污染**消息小流的指纹，反之亦然；而后端文件数据经独立 proto 端口进出，与消息后端路径分离。

### 6.5 传输超时与资源回收

| 场景 | 处理 |
| --- | --- |
| `PREPARED` 后超过 60 秒无 `start` | 删除 `TransferEntry`，释放 proto 端点预留 |
| `ACTIVE` 空闲超过 120 秒 | 关闭后端连接，状态置 `CLOSING` |
| 收到 `abort` | 立即关闭后端连接并删除映射 |
| 80/443 会话断开 | 清理该会话全部 `TransferEntry` |
| 映射表容量达上限 | 拒绝新 `prepare`，返回 `boolFalse`（不返回具体原因） |

---

## 7. 两端状态机

### 7.1 客户端状态机

```
[INIT] ──connect(80/443)──▶ [HS_SENT]
                                │ 收 server 握手 + MAC 校验通过
                                ▼
                          [ESTABLISHED] ◀── 消息收发（MSG）
                                │ proxy.file_control(prepare)
                                ▼
                          [FILE_PREPARED]
                                │ proxy.file_control(start)
                                ▼
                          [FILE_ACTIVE] ◀──▶ FILE 记录收发
                                │ 传完 / abort
                                ▼
                          [ESTABLISHED]（释放 transfer_id）
```

### 7.2 代理端状态机

```
[LISTEN] ──首包分流──▶ [LEGACY_PATH] 或 [V2_HS]
                                        │ auth_tag / profile / dc_id 校验通过
                                        ▼
                                  [V2_ESTABLISHED] ──MSG──▶ main DC
                                        │
                                        │ CTL(prepare / start)
                                        ▼
                                  [TRANSFER_ACTIVE] ◀── proto 端口 ◀── 后端 DC
                                        │ FILE 记录双向映射
                                        │ abort / 超时 / 断开
                                        ▼
                                  [V2_ESTABLISHED]
```

---

## 8. 安全设计

### 8.1 认证与前向保密

- `auth_tag` 绑定 `secret`、客户端临时公钥、nonce、profile、dc\_id，防止未授权方使用代理；
- X25519 每次连接独立，握手层具备前向保密，secret 泄露不解密历史流量；
- 记录级 AEAD + 序号防重放、防篡改、防注入（修正原 obfuscated2 无 MAC 的缺陷）。

### 8.2 文件传输隔离

- `transfer_id` 仅对所属 v2 会话有效，P 校验 `FILE` 记录与会话映射的一致性；
- `transfer_id` 随机生成，避免可预测；`prepare` 时检查未占用；
- `FILE` 记录载荷中的 `transfer_id` 受 AEAD 保护，无法被外部篡改指向其他传输。

### 8.3 时间同步与重放

- `client_nonce` / `server_nonce` 参与 HKDF salt，每次握手密钥不同；
- `TransferEntry` 设置 `expires_at`，防止长期挂起的传输占用资源；
- 记录序号在会话内单调递增，重复序号直接丢弃。

### 8.4 探测防护（cover 行为）

以下情形**一律执行 cover 行为**，不得返回任何可区分的错误、alert 或时延差异：

- `auth_tag` 校验失败；
- `profile` 与端口不匹配、`dc_id` 无效；
- MAC 校验失败、记录解密失败；
- `prepare` 被限流或映射表满；
- 非法的 `file_control` 参数。

cover 行为可选：转发至真实 HTTPS 站点，或静默丢弃 + 随机延迟后关闭；响应耗时做常量时间归一化，HMAC 校验使用常量时间比较。

---

## 9. 兼容与降级

| 客户端类型 | 行为 |
| --- | --- |
| legacy `16B` / `0xdd` / `0xee` | 80/443 原路径，文件与消息均走原 MTProxy 行为，不受 v2.1 影响 |
| v2.0 | 完整 v2 握手与记录层，不发送 `proxy.file_control`；文件数据按 v2.0 统一策略传输 |
| v2.1 | 在 v2.0 基础上发送 `proxy.file_control`，启用文件控制面与 proto 端口分流 |

**降级规则**：

- P 不支持 `proxy.file_control`（未知 `record_type = CTL` 或未知构造器）时，忽略控制消息，C 回退到 v2.0 单通道文件传输；
- P 的后端 proto 端点不可用时，`prepare` 返回 `boolFalse`，C 回退到 v2.0 路径；
- 任何降级均不影响已建立的 MTProto 会话与 auth\_key。

---

## 10. 联调与验收检查清单

### 客户端侧

- [ ] 80/443 固定端口握手成功，init 长度在 64–256B 且前 8 字节避开保留标识
- [ ] HKDF 派生的 `enc_key/dec_key` 与 P 端方向互反
- [ ] 记录级 AEAD/MAC 校验通过，序号连续无重放
- [ ] `proxy.file_control#9e9c064e` 以 `CTL` 记录发送，字段 little endian 编码正确
- [ ] 下载/上传流程按 `prepare → start → FILE → 释放` 完整执行
- [ ] `MSG` 与 `FILE` 记录按 `record_type` 正确分流与重组

### 代理端侧

- [ ] 首包分流正确识别 legacy `16B`/`0xdd`/`0xee` 与 v2 `0xab`
- [ ] `auth_tag` 常量时间校验；失败进入 cover 行为且无可区分响应
- [ ] `TransferEntry` 按 `transfer_id` 隔离，会话断开能完整清理
- [ ] 后端 proto 端口转发与回传映射正确，文件字节流无错位/丢失
- [ ] `MSG` 与 `FILE` 分别应用档位填充与随机分片策略
- [ ] 超时、abort、映射表满、proto 端点不可达均能正确降级或清理
- [ ] legacy 与 v2.0 客户端回归测试通过

---

## 11. 附录：术语与参考

| 术语 | 含义 |
| --- | --- |
| **C / P** | 客户端 / MTProxy 代理端 |
| **v2.0 基线** | 随机 init + X25519 + HKDF + AEAD/MAC + Profile 的外层混淆协议 |
| **v2.1 增量** | `proxy.file_control#9e9c064e` 控制消息 + P 侧 proto 端口转发映射 |
| **控制面** | 80/443 上承载握手、鉴权、消息与控制消息的 v2 会话 |
| **文件数据面** | `FILE` 记录及其在 P 与后端 proto 端口之间的转发路径 |
| **proto 端口** | P 与后端 DC 之间用于文件数据传输的固定端口 |
| **cover 行为** | 对探测/非法连接执行无特征性响应（真实 HTTPS 转发或静默丢弃+随机延迟） |

**相关文档**：

- 《MTProto 协议详解》—— MTProto 2.0 加密数学、TL 序列化、服务消息、传输封包与混淆算法
- 《MTProto 服务端实现指南》—— 服务端状态机、可靠传输、PFS、DC 路由与错误体系
- Telegram 官方传输混淆文档：https://core.telegram.org/mtproto/mtproto-transports#transport-obfuscation
- MTProxy 官方源码：https://github.com/TelegramMessenger/MTProxy

---

> **说明**：本规格为私有协议设计文档，用于双端可控的代理系统实现与研究；MTProto 内部协议与 80/443 原有 MTProxy 功能均保持兼容不变。
