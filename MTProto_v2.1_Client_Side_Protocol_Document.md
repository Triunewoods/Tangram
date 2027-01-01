# MTProto\_v2.1\_Client\_Side\_Protocol\_Document

# MTProto v2.1 Client-Side Protocol Document

> **Document scope**: This document is the **standalone implementation specification for the client (Client, hereinafter C)** of the MTProto v2.1 private extension. It is paired with `MTProto_v2.1_Server_Side_Protocol_Document.md`; either side can be read and implemented independently.
> **Relationship to official/original documents**: This document neither modifies nor replaces `MTProto_Protocol_Details.md` (the official MTProto 2.0 reference). v2.1 adds only to the outer obfuscation and proxy control plane; the internals of MTProto 2.0 (auth\_key / DH handshake, AES-256-IGE, msg\_key, TL serialization, session/msg\_id/salt) and the existing MTProxy functionality on ports 80/443 (legacy `16B` / `0xdd` / `0xee` secrets) are **completely unchanged**.
> **Version**: v2.1 = v2.0 baseline + one `proxy.file_control` control message; fixed ports 80/443 only, with no port pool, port rotation, client-side dedicated file port, or extra handshake token.

---

## Table of Contents

1. [Design Goals and Scope](#1-design-goals-and-scope)
2. [Overall Architecture and Port Model](#2-overall-architecture-and-port-model)
3. [v2.0 Baseline: Client Handshake](#3-v20-baseline-client-handshake)
4. [v2.0 Baseline: Profiles and Port Mapping](#4-v20-baseline-profiles-and-port-mapping)
5. [v2.0 Baseline: Record Layer Format](#5-v20-baseline-record-layer-format)
6. [Traffic Shaping: MSG and FILE](#6-traffic-shaping-msg-and-file)
7. [The Only v2.1 Addition: proxy.file_control](#7-the-only-v21-addition-proxyfile_control)
8. [Client File Transfer Flow](#8-client-file-transfer-flow)
9. [Client State Machine](#9-client-state-machine)
10. [Security and Anti-Probing (Client Perspective)](#10-security-and-anti-probing-client-perspective)
11. [Compatibility Matrix and Fallback Rules](#11-compatibility-matrix-and-fallback-rules)
12. [Client Integration and Acceptance Checklist](#12-client-integration-and-acceptance-checklist)
13. [Document Index](#13-document-index)

---

## 1. Design Goals and Scope

### 1.1 Goals

1. **Weaken protocol fingerprints**: Beyond MTProto, remove the fixed 64 B init, 56 B plaintext prefix, directional asymmetry, MAC-less high-entropy CTR stream, static FakeTLS fingerprint (constant JA3/JA3S/JA4), and fixed handshake length sequence;
2. **Preserve the protocol foundation**: MTProto 2.0 encryption, authorization key generation, TL serialization, service messages, and session rules remain entirely intact;
3. **Separate file and message content**: During uploads and downloads, ports 80/443 handle the **control plane** and the client sends only one additional control message; file data is forwarded by the proxy through the backend proto port and mapped back to the same session, so the shaping policies for large file streams and small message streams never contaminate each other.

### 1.2 Client-Side Change List

| Item | v2.0 Baseline | v2.1 Client |
| --- | --- | --- |
| Connection port | Fixed 80/443 | **Unchanged** |
| Handshake | Random-length init + X25519 + HKDF + AEAD + MAC | **Unchanged** |
| Key derivation | `HKDF-SHA256(shared‖secret, ...)` | **Unchanged** |
| Record types | `MSG` / `FILE` / `COVER` | **Added: `CTL` to carry `proxy.file_control`** |
| File flow | Shares the shaping policy with messages | **prepare → start → FILE send/receive → release** |

> Client-side complexity = v2.0 baseline + one control message; no new ports, no extra handshake round trips, no new tokens.

---

## 2. Overall Architecture and Port Model

```
                         Fixed 80 / 443 (control plane)
  C ───────────────────────────────────────────────▶ P (Proxy)
      v2 handshake + record layer (MSG / CTL / FILE / COVER)      │
      MTProto 2.0 messages, RPCs, updates                         ├─ MSG ──▶ backend main DC
      proxy.file_control control plane                            └─ CTL ──▶ routing table
                                                                     transfer_id → proto endpoint
                                                     ◀── file data relayed via backend proto port
```

| Rule | Description |
| --- | --- |
| Fixed ports | C connects only to 80/443 (or another fixed port specified by the deployment), with no rotation and no port pool |
| 80/443 feature preservation | Legacy `16B` / `0xdd` / `0xee` clients behave as before; v2 coexists on the same port |
| Control plane | The v2 encrypted session on 80/443 carries the handshake, authentication, messages, updates, and `file_control` |
| File data plane | `FILE` records and their forwarding path between P and the backend proto port; **the proto port exists only between P and the backend — C never connects to it directly** |

C cannot determine on its own whether a given MTProto message is a file request (the proxy does not decrypt the MTProto layer), so **C must explicitly declare file intent**. That is the role of `file_control`.

---

## 3. v2.0 Baseline: Client Handshake

### 3.1 Initial Packet Construction

C generates an init payload of random length `L ∈ [64, 256]` bytes. **The first 8 bytes must avoid** the following reserved first-packet signatures so P does not misclassify the connection as a legacy path:

- `0xef` (Abridged)
- `0xeeeeeeee` (Intermediate)
- `0xdddddddd` (Padded Intermediate, `0xdd` secret)
- HTTP methods such as `POST` / `GET` / `HEAD`
- TLS ClientHello such as `0x16 0x03 0x01`
- v2 profile reserved marker `0xab` (used for demultiplexing)

```
pad_a (0..32B random)
X25519_pub_c (32B)                  // C's ephemeral X25519 public key
client_nonce (16B random)
AEAD_enc(profile, dc_id, auth_tag, pad_b)   // encrypted with handshake_key
MAC (16B)                           // HMAC-SHA256(handshake_mac_key, all preceding bytes)[0:16]
```

Derive the handshake keys and authentication tag:

```
secret_auth_key = HKDF-SHA256(secret, salt = client_nonce,
                              info = "mtproxy-v2-hs" || profile)
handshake_key     = secret_auth_key[0:32]
handshake_mac_key = secret_auth_key[32:64]
auth_tag          = HMAC-SHA256(secret,
                                X25519_pub_c || client_nonce || profile || dc_id)[0:16]
```

Here `secret` is the pre-shared 16-byte proxy key (v2.1 keeps the existing secret distribution mechanism).

### 3.2 Server Response and Session Key Derivation

P's response format:

```
X25519_pub_p (32B) | server_nonce (16B) | AEAD_enc(accept_profile, pad) | MAC (16B)
```

After verifying the response MAC, C computes the shared secret from P's public key and derives the session keys (the directions are mirrored: C sends with `enc_key` and receives with `dec_key`; P does the opposite):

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

> Including `client_nonce` / `server_nonce` in the salt gives every handshake an independent key set. `shared` provides forward secrecy for the obfuscation layer, so a leaked `secret` cannot be used to decrypt historical traffic.

---

## 4. v2.0 Baseline: Profiles and Port Mapping

| `profile` | Name | Outer form | Default port |
| --- | --- | --- | --- |
| `0x01` | **P1 Enhanced Noise Stream** | Random-length init + X25519/HKDF + per-record AEAD | 80 (or a custom fixed port) |
| `0x02` | **P2 Real TLS 1.3** | Real TLS stack with a valid certificate/SNI/ALPN; ClientHello rotated from a library of genuine browser fingerprints; `TLS exporter` binds the secret for ownership authentication | 443 |
| `0x03` | **P3 HTTP/2** | Standard HTTP/2 frame exchange, with the MTProto byte stream carried in DATA frames | 80 / custom |

**High-port disguise constraint**: Presenting a standard browser HTTPS ClientHello on a non-443 port creates a new inconsistency. Custom fixed ports should therefore use P1 or a tailored HTTP/2 fingerprint; use P2 only on ports configured with matching SNI/ALPN and origin-fetch semantics. C must choose a profile appropriate for the port; if `accept_profile` does not match the requested profile, abort and follow §10.

---

## 5. v2.0 Baseline: Record Layer Format

```
+------------------+------------------+-------------------+------------------+
| record_len (2B)  | record_type (1B) | payload (AEAD)    | tag (16B)        |
+------------------+------------------+-------------------+------------------+
```

- `record_len` / `record_type` / `record_seq` are little endian;
- AEAD nonce = `record_seq || record_salt`; `record_seq` increases monotonically within a session, and duplicate sequence numbers must be discarded;
- Authentication covers `record_len || record_type || record_seq || payload` (AAD), with a 16-byte tag;
- **Outer record length is completely decoupled from the inner MTProto frame length**; the shaper decides fragmentation, coalescing, and padding.

| `record_type` | Value | Purpose | Handling on C |
| --- | --- | --- | --- |
| `MSG` | `0x01` | Message and RPC records (including MTProto auth\_key handshake and encrypted messages) | Extract the byte stream and hand it to the MTProto layer |
| `FILE` | `0x02` | File data records; the first 8 bytes of the payload are `transfer_id:int64` | Reassemble into the buffer for the matching `transfer_id` |
| `CTL` | `0x03` | Control records carrying `proxy.file_control` and its responses | Parse the TL constructor and update transfer state |
| `COVER` | `0x04` | Padding / decoy records | Discard and keep the connection alive |

---

## 6. Traffic Shaping: MSG and FILE

| Dimension | `MSG` records (message stream) | `FILE` records (file stream) |
| --- | --- | --- |
| Fragmentation / coalescing | Coalesce small packets; pack multiple MTProto messages into one record | Random-sized chunks of **16–64 KB**; no small-packet coalescing |
| Padding | **Fixed tiers of 128 / 256 / 512 B** | **0–255 B random padding per chunk** |
| Timing | Random micro-delays + idle cover heartbeats | Smoothed to the backend token-bucket rate to avoid a constant peak |
| Handshake length smoothing | The four plaintext handshake queries/responses with `auth_key_id = 0` are padded to the 128/256/512 B tiers | Not applicable |
| Lifetime | Long-lived with the 80/443 session | Tied to `transfer_id`; released as soon as the transfer completes |

> The two traffic classes coexist on the same port without contaminating each other's length/timing distributions: the message stream keeps a "small packets + fixed tiers" profile, while the file stream keeps a "large chunks + random padding" profile. Backend file data enters and leaves through a separate proto port, isolated from the message backend path.

---

## 7. The Only v2.1 Addition: proxy.file_control

Carried in `record_type = CTL (0x03)` using the following TL constructor:

```
proxy.file_control#9e9c064e transfer_id:long op:int direction:int
  dc_id:int file_size:long proto_hint:int = Bool;
```

> Constructor ID `0x9e9c064e` = `CRC32("proxy.file_control transfer_id:long op:int direction:int dc_id:int file_size:long proto_hint:int = Bool;")`, which falls in the valid TL range `[0x01000000, 0xffffff00]`. All fields use TL little endian encoding; total payload length = 4 (constructor) + 8 + 4 + 4 + 4 + 8 + 4 = **36 bytes**.

| Field | Type | Meaning |
| --- | --- | --- |
| `transfer_id` | long | Unique identifier for this file transfer, generated by C with a CSPRNG; unique within the session |
| `op` | int | `0 = prepare`, `1 = start`, `2 = status`, `3 = abort` |
| `direction` | int | `0 = download`, `1 = upload` |
| `dc_id` | int | Target DC; P uses it to select the backend proto endpoint |
| `file_size` | long | Total file size in bytes; `0` if unknown |
| `proto_hint` | int | Suggested backend proto port / channel number; `0` lets P choose automatically by `dc_id` |

**Response**: P returns `boolTrue#997275b5` or `boolFalse#bc799737` in a `record_type = CTL` record, along with `transfer_id` for correlation; response byte order follows the constructor and standard TL Bool.

> **Relationship to the MTProto file API**: `file_control` is only a proxy-side routing control signal. The MTProto file API between C and the backend DC (`upload.getFile` / `upload.saveFilePart`, etc.) is still carried end to end inside `FILE` records; **P does not decrypt the MTProto layer** and has no visibility into file plaintext or TL method names.

---

## 8. Client File Transfer Flow

### 8.1 Download (direction = 0)

1. Complete the v2 handshake on the 80/443 v2 session, then complete the MTProto 2.0 auth\_key handshake and normal message exchange;
2. Send `proxy.file_control(transfer_id, op=prepare, direction=0, dc_id, file_size, proto_hint)`;
3. After receiving `boolTrue#997275b5`, send `op=start`;
4. Receive `record_type = FILE` records on the same session, read the 8-byte `transfer_id` prefix, and reassemble only payloads matching the current `transfer_id` (dropping that 8-byte prefix);
5. Verify the reassembled length (if `file_size != 0`), per-record AEAD, and sequence numbers; release `transfer_id` on completion;
6. On abnormal interruption, send `op=abort` and discard the buffer for that `transfer_id`.

### 8.2 Upload (direction = 1)

1. Send `proxy.file_control(transfer_id, op=prepare, direction=1, dc_id, file_size, proto_hint)`;
2. After receiving `boolTrue`, send the file byte stream in `FILE` records using the random 16–64 KB chunks and 0–255 B random padding of §6 (prefixing each chunk with `transfer_id:int64`);
3. After sending, issue `op=status` to confirm with the backend, or wait for P's completion status;
4. Release `transfer_id`; on interruption, send `op=abort`.

### 8.3 Local Failures and Timeouts

| Scenario | Handling on C |
| --- | --- |
| `prepare` returns `boolFalse` or times out with no response | Treat the backend proto endpoint as unavailable and fall back to v2.0 single-channel file transfer (§11) |
| No `FILE` data for a long time after `start` | Actively send `op=abort`, free the local buffer, and fall back according to policy |
| `FILE` record has a mismatched `transfer_id` | Discard the record (it does not belong to the current transfer); do not infer proxy state from it |
| Record AEAD/MAC failure or duplicate sequence number | Immediately close this v2 session and re-handshake; do not attempt recovery |
| Session disconnects | Clean up all outstanding `transfer_id`s and re-run `prepare` after reconnecting |

---

## 9. Client State Machine

```
[INIT] ──connect(80/443)──▶ [HS_SENT]
                                │ receive server handshake + MAC check passes
                                ▼
                          [ESTABLISHED] ◀── MSG (all MTProto 2.0 messages)
                                │ CTL: file_control(prepare) → boolTrue
                                ▼
                          [FILE_PREPARED]
                                │ CTL: file_control(start)
                                ▼
                          [FILE_ACTIVE] ◀──▶ FILE records sent/received (by transfer_id)
                                │ transfer complete / CTL: abort
                                ▼
                          [ESTABLISHED] (release transfer_id)
```

- A single v2 session permits multiple serial `transfer_id`s; whether transfers run concurrently is up to the implementation (serial execution within one session is recommended so file streams do not overlap);
- `ESTABLISHED` and `FILE_ACTIVE` can coexist: `MSG` and `FILE` records are handled independently by `record_type` and do not block each other.

---

## 10. Security and Anti-Probing (Client Perspective)

1. **Forward secrecy**: a fresh ephemeral X25519 key pair per connection; a leaked `secret` does not decrypt past sessions;
2. **Tamper and replay protection**: record-level AEAD + monotonic `record_seq`, with AAD covering length and type;
3. **Authentication tag**: `auth_tag` binds `secret`, the client ephemeral public key, nonce, profile, and `dc_id`; constant-time verification is performed on P;
4. **Transfer isolation**: `transfer_id` is CSPRNG-generated and AEAD-protected, valid only for its own session, and cannot be replayed across sessions or transfers;
5. **Anti-probing coordination**: on authentication failure, profile mismatch, MAC failure, invalid `file_control`, or a full mapping table, P always performs cover behavior (forwarding to a real HTTPS site, or silently dropping with randomized delay and normalized response time). **C must not infer proxy state from response differences, error text, or timing**; treat any authentication-class failure uniformly as a network fault and fall back.

---

## 11. Compatibility Matrix and Fallback Rules

| Client type | Behavior |
| --- | --- |
| legacy `16B` / `0xdd` / `0xee` | Uses the original MTProxy path; unaffected by v2.1 |
| v2.0 | Full v2 handshake and record layer; does not send `proxy.file_control`, and transfers files under the unified v2.0 policy |
| v2.1 | Adds `CTL` control messages and `FILE`/`MSG` separation on top of v2.0 |

**Fallback rules**:

- P does not support `proxy.file_control` (ignores unknown `CTL` / unknown constructors) → C falls back to v2.0 single-channel file transfer after a timeout;
- P's backend proto endpoint is unavailable → `prepare` returns `boolFalse`, and C falls back to the v2.0 path;
- No fallback affects the established MTProto session, `auth_key`, or RPC state;
- Explicitly not enabled: port pools / port rotation, client-side dedicated file ports, separate file-channel tokens, and a second handshake.

---

## 12. Client Integration and Acceptance Checklist

- [ ] Fixed-port 80/443 handshake succeeds; init is 64–256 B and its first 8 bytes avoid all reserved signatures
- [ ] `secret_auth_key` / `auth_tag` computation matches P; `enc_key`/`dec_key` directions are mirrored
- [ ] Record-level AEAD and `record_seq` checks pass; duplicate sequence numbers are discarded
- [ ] `MSG` / `FILE` / `CTL` / `COVER` are dispatched correctly by `record_type`
- [ ] `proxy.file_control#9e9c064e` is sent in `CTL` with correct 36-byte little endian encoding
- [ ] Download: `prepare → start → FILE reassembly → release` completes, with length and AEAD checks passing
- [ ] Upload: random 16–64 KB chunks + 0–255 B padding, released after `status` confirmation
- [ ] `MSG` fixed-tier padding and `FILE` random fragmentation strategies do not interfere with each other
- [ ] `abort`, timeout, `boolFalse`, and session disconnect all clean up and fall back correctly
- [ ] Legacy and v2.0 compatibility regression passes; authentication failures expose no distinguishable errors

---

## 13. Document Index

| Document | Purpose |
| --- | --- |
| `MTProto_v2.1_Client_Side_Protocol_Document.md` | **This document**, byte-level client implementation specification |
| `MTProto_v2.1_Server_Side_Protocol_Document.md` | Proxy-side first-packet demultiplexing, handshake parsing, mapping table, and backend proto port forwarding |
| `MTProto_Protocol_Details.md` | Official MTProto 2.0 cryptographic math, TL, service messages, transport, and obfuscation (unchanged) |
| `MTProto_Server_Implementation_Guide.md` | Official server state machine, reliable transport, PFS, DC routing (unchanged) |
| `MTProxy_v2.1_Dual_End_Protocol_Specification.md` | Combined two-end v2.1 specification (predecessor document) |

**Reference links**:

- Telegram transport obfuscation: https://core.telegram.org/mtproto/mtproto-transports#transport-obfuscation
- Official MTProxy source code: https://github.com/TelegramMessenger/MTProxy

---

> **Note**: MTProto v2.1 is a private protocol extension design, intended solely for implementation and research in proxy systems where both ends are under controlled deployment; the MTProto internals and the existing MTProxy functionality on 80/443 remain compatible and unchanged.
