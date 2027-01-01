# MTProto\_v2.1\_Server\_Side\_Protocol\_Document

# MTProto v2.1 Server-Side (Proxy) Protocol Document

> **Document scope**: This document is the **standalone implementation specification for the proxy (Proxy, hereinafter P)** of the MTProto v2.1 private extension. It is paired with `MTProto_v2.1_Client_Side_Protocol_Document.md`; either side can be read and implemented independently.
> **Relationship to official/original documents**: This document neither modifies nor replaces `MTProto_Server_Implementation_Guide.md` (the official MTProto server engineering reference). v2.1 adds only to the proxy's outermost obfuscation and control plane; the internal semantics of MTProto 2.0 and the existing MTProxy functionality on ports 80/443 (legacy `16B` / `0xdd` / `0xee` secrets) are **completely unchanged**.
> **Version**: v2.1 = v2.0 baseline + `proxy.file_control#9e9c064e` control message parsing + proxy-side proto port forwarding mapping; fixed ports 80/443 only, with no port pool or port rotation.

---

## Table of Contents

1. [Design Goals and Scope](#1-design-goals-and-scope)
2. [Proxy Responsibilities and Backend Topology](#2-proxy-responsibilities-and-backend-topology)
3. [Fixed Ports and First-Packet Demultiplexing](#3-fixed-ports-and-first-packet-demultiplexing)
4. [v2.0 Baseline: Handshake Parsing and Key Derivation](#4-v20-baseline-handshake-parsing-and-key-derivation)
5. [v2.0 Baseline: Record Layer Parsing and Verification](#5-v20-baseline-record-layer-parsing-and-verification)
6. [v2.1 Addition: Control Messages and TransferEntry](#6-v21-addition-control-messages-and-transferentry)
7. [Backend Proto Port Forwarding](#7-backend-proto-port-forwarding)
8. [Differentiated Shaping and Resource Reclamation](#8-differentiated-shaping-and-resource-reclamation)
9. [Proxy State Machine](#9-proxy-state-machine)
10. [Anti-Probing and Fallback](#10-anti-probing-and-fallback)
11. [Security and Operations Considerations](#11-security-and-operations-considerations)
12. [Proxy Integration and Acceptance Checklist](#12-proxy-integration-and-acceptance-checklist)
13. [Document Index](#13-document-index)

---

## 1. Design Goals and Scope

### 1.1 Goals

1. Use the v2 outer handshake and record-level AEAD on fixed ports 80/443 to weaken identifiable MTProto / MTProxy signatures (eliminating the fixed 64 B init and 56 B plaintext prefix, directional asymmetry, MAC-less continuous CTR stream, static FakeTLS fingerprint, and fixed handshake length sequence);
2. Keep the legacy `16B` / `0xdd` / `0xee` paths completely unchanged, with automatic demultiplexing on the same port;
3. Use one added `proxy.file_control` control message to route file streams to backend **proto ports** and map them back to the 80/443 session, separating file from message content and applying differentiated shaping;
4. Funnel all authentication failures and probes into **cover behavior**, revealing neither the proxy's existence nor the channel type or backend topology.

### 1.2 Proxy-Side Change List

| Item | v2.0 Baseline | v2.1 Proxy |
| --- | --- | --- |
| First-packet demultiplexing | Legacy and v2 coexist | **Unchanged** |
| Handshake and HKDF | Unchanged | **Unchanged** |
| Record types | `MSG` / `FILE` / `COVER` | **Added: `CTL` parsing and `TransferEntry` mapping** |
| File backend routing | Unified forwarding by `dc_id` | **Route by `transfer_id` to a backend proto port and map back to the control session** |
| File shaping | Shared with messages | **Independent large random chunks + random padding + rate limiting** |

---

## 2. Proxy Responsibilities and Backend Topology

```
                          ┌───────────────────────────────────────────────────────────────┐
  C ── 80/443 ──────────▶ │ P: first-packet demux → v2 handshake → record decrypt/auth    │
      (control plane)      │    ├─ MSG ───────────────────────────────────────▶ main DC   │
                          │    └─ CTL(prepare/start) → routing table                      │
                          │         transfer_id → (host, proto_port)                      │
                          │    ├─ FILE ──▶ backend proto port ──────────────▶ media DC    │
                          │    └─ backend reply ◀── proto port ──▶ FILE ──▶ C             │
                          └───────────────────────────────────────────────────────────────┘
```

P's core responsibilities:

1. Distinguish legacy and v2 paths on the same fixed port by first-packet signatures;
2. Complete the v2 handshake, key derivation, record-layer AEAD decryption, and anti-replay sequence checks;
3. Parse `proxy.file_control` and establish/maintain the `transfer_id → backend proto endpoint` mapping;
4. Send `MSG` along the original main DC path; forward `FILE` through the backend proto port, and wrap returning data in `FILE` records back to C over the 80/443 session;
5. Apply differentiated shaping to MSG and FILE, and enforce uniform cover behavior for invalid connections.

> **Key premise**: P is a ciphertext relay and **does not decrypt the MTProto layer**, so it cannot identify `upload.getFile` / `upload.saveFilePart` on its own. Separation is explicitly declared by C in an AEAD-encrypted `CTL` record.

---

## 3. Fixed Ports and First-Packet Demultiplexing

### 3.1 Port Rules

| Rule | Description |
| --- | --- |
| Fixed listening | 80, 443 (or another fixed port specified at deployment), **no rotation, no port pool** |
| 80/443 feature preservation | Legacy `16B` / `0xdd` / `0xee` secret behavior remains completely unchanged |
| Profile constraints | 443: P2 real TLS 1.3 (consistent with standard HTTPS semantics); 80: P1 enhanced noise stream or HTTP/2 disguise; custom fixed ports per configuration |

### 3.2 First-Packet Demultiplexing Table

| First-packet signature | Handling |
| --- | --- |
| First byte `0xef` | Abridged (legacy obfuscation path) |
| First 4 bytes `0xeeeeeeee` | Intermediate (legacy) |
| First 4 bytes `0xdddddddd` | Padded Intermediate (legacy `0xdd` secret) |
| HTTP methods such as `POST` / `GET` / `HEAD` | HTTP path |
| TLS ClientHello such as `0x16 0x03 0x01` (`0xee` secret) | FakeTLS path |
| Random-length init (64–256 B), avoiding the reserved signatures above, containing the v2 profile marker `0xab` | **Enter the v2 handshake flow** |
| Anything else matching no path | Cover behavior (see §10) |

> Randomizing the first-packet length is key to removing the "fixed 64 B init" signature; demultiplexing must compare reserved signatures in constant time over prefixes to avoid timing side channels.

---

## 4. v2.0 Baseline: Handshake Parsing and Key Derivation

### 4.1 Client Init Parsing

C's init payload:

```
pad_a (0..32B random)
X25519_pub_c (32B)
client_nonce (16B random)
AEAD_enc(profile, dc_id, auth_tag, pad_b)
MAC (16B)
```

P's parsing steps:

1. Identify as v2 according to §3.2 and read the random-length init;
2. Parse `pad_a`, `X25519_pub_c`, `client_nonce`;
3. Compute the handshake keys and decrypt the AEAD segment:

```
secret_auth_key = HKDF-SHA256(secret, salt = client_nonce,
                              info = "mtproxy-v2-hs" || profile)
handshake_key     = secret_auth_key[0:32]
handshake_mac_key = secret_auth_key[32:64]
```

1. Verify the overall init MAC (HMAC-SHA256 truncated to 16 B, constant-time comparison);
2. **Constant-time** verify the authentication tag:

```
auth_tag = HMAC-SHA256(secret, X25519_pub_c || client_nonce || profile || dc_id)[0:16]
```

1. Verify that `profile` is allowed on the current port (443 → P2, 80 → P1/P3, etc.) and that `dc_id` is valid; any failure enters cover behavior.

### 4.2 Response Construction and Session Key Derivation

P generates an ephemeral X25519 key pair and `server_nonce`, and constructs the response:

```
X25519_pub_p (32B) | server_nonce (16B) | AEAD_enc(accept_profile, pad) | MAC (16B)
```

Derive the session keys (mirroring C's directions: P receives with `dec_key` and sends with `enc_key`):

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

## 5. v2.0 Baseline: Record Layer Parsing and Verification

```
+------------------+------------------+-------------------+------------------+
| record_len (2B)  | record_type (1B) | payload (AEAD)    | tag (16B)        |
+------------------+------------------+-------------------+------------------+
```

| Check | Rule |
| --- | --- |
| AEAD nonce | `record_seq \|\| record_salt` |
| AAD | `record_len \|\| record_type \|\| record_seq \|\| payload` |
| Anti-replay | Discard any record with a repeated or regressed `record_seq`; severe violations enter cover behavior |
| Length decoupling | Outer record length is independent of the inner MTProto frame length, as decided by the shaper |

`record_type` dispatch:

| Value | Name | Action on P |
| --- | --- | --- |
| `0x01` | `MSG` | Decrypt the inner byte stream on the v2.0 path and forward to main DC; wrap returning data in MSG-shaped records |
| `0x02` | `FILE` | The first 8 B of the payload are `transfer_id` (little endian int64); look up the mapping table and forward to the corresponding backend proto connection |
| `0x03` | `CTL` | Parse `proxy.file_control#9e9c064e` and update `TransferEntry` |
| `0x04` | `COVER` | Discard and keep the connection alive (optionally send a cover response to smooth timing) |

---

## 6. v2.1 Addition: Control Messages and TransferEntry

### 6.1 Control Message Definition

```
proxy.file_control#9e9c064e transfer_id:long op:int direction:int
  dc_id:int file_size:long proto_hint:int = Bool;
```

> `0x9e9c064e` = `CRC32("proxy.file_control transfer_id:long op:int direction:int dc_id:int file_size:long proto_hint:int = Bool;")`, with a 36-byte little endian payload.

Field descriptions are in `MTProto_v2.1_Client_Side_Protocol_Document.md` §7. The response returns `boolTrue#997275b5` / `boolFalse#bc799737` in a `record_type = CTL` record along with `transfer_id`; failures must not disclose backend topology or rate-limiting reasons.

### 6.2 TransferEntry Data Structure

```
TransferEntry {
    transfer_id  : int64                     // unique within the session, generated by CSPRNG
    session_keys : (enc_key, dec_key, mac_key) // owning v2 session, used to wrap return traffic
    session_id   : uint64                    // session identifier, second layer of isolation
    direction    : int                       // 0=download, 1=upload
    dc_id        : int
    proto_ep     : (host, port, profile)     // backend proto endpoint
    backend_conn : Conn?                     // connection to the backend proto port
    state        : PREPARED | ACTIVE | CLOSING | DONE
    bytes_seen   : int64
    expires_at   : int32
}
```

### 6.3 Control Operation Semantics

| `op` | Value | Action on P |
| --- | --- | --- |
| `prepare` | `0` | Verify `transfer_id` is unused in the session and the mapping table is not full; select the backend proto endpoint by `dc_id`/`proto_hint`; create `TransferEntry(state=PREPARED)`; return `boolTrue` |
| `start` | `1` | Establish or reuse the backend proto port connection, set state to `ACTIVE`, and begin bidirectional forwarding; on failure, delete the entry and follow cover behavior |
| `status` | `2` | Return progress/state for that `transfer_id`, only to its owning session |
| `abort` | `3` | Close the backend connection, delete the mapping, and release all resources |

Rejection conditions (full mapping table, rate limiting, invalid parameters, invalid `dc_id`, unavailable `proto_hint`, duplicate `transfer_id`) **are all handled uniformly as cover behavior or `boolFalse` (without a specific reason)**; no distinguishable error text or timing differences may be produced.

---

## 7. Backend Proto Port Forwarding

### 7.1 Data Forwarding Path

- **`MSG` records**: forwarded to main DC on the original v2.0 path;
- **`FILE` records (C → P)**: strip the 8-byte `transfer_id` prefix, look up `TransferEntry` by `(session_id, transfer_id)`, and write the remaining bytes to the corresponding `backend_conn` (backend proto port);
- **Backend return traffic (P → C)**: read file data from the backend proto port, fragment it under the FILE shaping policy of §8 with 0–255 B random padding, prepend `transfer_id:int64`, and return it to C as a `record_type = FILE` record over the 80/443 session;
- **Isolation constraint**: a `FILE` record's `transfer_id` must belong to an `ACTIVE` entry of the current session, or it is discarded; mappings are isolated by both `transfer_id` and session, and all `TransferEntry` records for a session are cleaned up when it disconnects.

### 7.2 Backend Connection Management

1. `proto_ep` is determined by mapping `(dc_id, proto_hint)`; the backend uses fixed proto ports only, with no port rotation;
2. During `prepare`, only the endpoint and table entry are reserved; the backend connection is established in `start`;
3. When a backend connection drops unexpectedly, set `CLOSING`, clean up the entry, and let C detect the failure via `status` (or handle it silently as cover behavior), without actively disclosing backend failure details.

---

## 8. Differentiated Shaping and Resource Reclamation

### 8.1 Shaping Policies

| Dimension | `MSG` records (message stream) | `FILE` records (file stream) |
| --- | --- | --- |
| Fragmentation / coalescing | Coalesce small packets; pack multiple messages | 16–64 KB random chunks; no small-packet coalescing |
| Padding | Fixed tiers of 128 / 256 / 512 B | 0–255 B random padding per chunk |
| Timing | Random micro-delays + idle cover heartbeats | Token-bucket rate limiting to smooth peaks |
| Lifetime | Long-lived with the 80/443 session | Tied to `transfer_id`; released as soon as the transfer completes |

> Benefit: both traffic classes share ports 80/443, but the length/timing distribution of large file streams neither pollutes the fingerprint of small message streams nor vice versa; backend file data enters and leaves through a separate proto port, isolated from the message backend path.

### 8.2 Timeouts and Resource Reclamation

| Scenario | Handling |
| --- | --- |
| `PREPARED` with no `start` for over 60 seconds | Delete `TransferEntry` and release the endpoint reservation |
| `ACTIVE` idle for over 120 seconds | Close the backend connection, set state to `CLOSING`, then clean up |
| `abort` received | Immediately close the backend connection and delete the mapping |
| 80/443 session disconnects | Clean up all `TransferEntry` records and backend connections for that session |
| Mapping table reaches capacity | Reject new `prepare` requests with `boolFalse` (no specific reason) |
| Abnormal record sequence / AEAD failure | Handle as cover behavior and normalize response timing |

---

## 9. Proxy State Machine

```
[LISTEN] ──first-packet demux──▶ [LEGACY_PATH]
                   └──▶ [V2_HS]
                          │ auth_tag / MAC / profile / dc_id checks pass
                          ▼
                    [V2_ESTABLISHED] ──MSG──▶ main DC
                          │
                          │ CTL(prepare) → boolTrue
                          ▼
                    [FILE_PREPARED] ──no start for 60s──▶ cleanup
                          │ CTL(start)
                          ▼
                    [FILE_ACTIVE] ◀── bidirectional FILE mapping ──▶ backend proto port
                          │ abort / idle 120s / session disconnect
                          ▼
                    [V2_ESTABLISHED]
```

---

## 10. Anti-Probing and Fallback

### 10.1 Cover Behavior Triggers

All of the following **must trigger cover behavior**, with no distinguishable error, alert, or timing difference:

- `auth_tag` verification failure;
- `profile` mismatch with the port, or invalid `dc_id`;
- init MAC / record MAC / AEAD verification failure, or abnormal record sequence;
- Invalid `file_control` parameters, duplicate `transfer_id`, or a `FILE` record referencing an unknown `transfer_id`;
- `prepare` rate-limited or mapping table full.

**Cover behavior**: forward to a real HTTPS site, or silently drop and close after a random delay; normalize response time to constant time, and use constant-time comparison for HMAC checks.

### 10.2 Compatibility and Fallback

| Client type | Behavior on P |
| --- | --- |
| legacy `16B` / `0xdd` / `0xee` | Forward on the original path; unaffected by v2.1 |
| v2.0 | Full v2 handshake and record layer; ignore any unknown `CTL` constructors and keep single-channel forwarding |
| v2.1 | Enable `CTL` parsing, `TransferEntry`, and backend proto port separation |

- When the backend proto endpoint is unavailable, `prepare` returns `boolFalse` and C falls back to the v2.0 single-channel path;
- No fallback affects the established v2 session or MTProto session state.

---

## 11. Security and Operations Considerations

1. **Key management**: generate `secret` with a CSPRNG and store it isolated by DC; keep a grace period for the old secret during rotation; keep X25519 ephemeral private keys in memory only and zeroize them when the session ends;
2. **Constant time**: use constant-time comparison for all `auth_tag` and MAC checks; normalize first-packet demultiplexing matches and cover response times;
3. **Resource protection**: cap the number of concurrent `transfer_id`s per session, total mapping table capacity, backend connections, and total bandwidth to prevent resource exhaustion; `expires_at` prevents long-lived dangling entries;
4. **Log redaction**: never log `secret`, session keys, `auth_tag`, `transfer_id`, or plaintext file metadata;
5. **Monitoring metrics**: counts per first-packet demultiplexing path, v2 handshake failure rate, `auth_tag` failure rate, `prepare` success rate and rejection categories, mapping table occupancy, `PREPARED`/`ACTIVE` timeout cleanups, MSG/FILE byte ratio, backend proto port connection count and error rate, and cover behavior trigger count;
6. **Performance**: use AEAD and X25519 libraries with AES-NI / AVX2 support; use zero-copy fragmentation in the record layer; use a token bucket for FILE shaping to avoid bursts.

---

## 12. Proxy Integration and Acceptance Checklist

- [ ] First-packet demultiplexing correctly identifies legacy `16B` / `0xdd` / `0xee` and v2 `0xab` without interference
- [ ] Random-length init parsing, MAC and `auth_tag` constant-time checks pass; client/server key directions are mirrored
- [ ] Record-layer AEAD / AAD / `record_seq` verification and anti-replay work correctly
- [ ] `MSG` / `FILE` / `CTL` / `COVER` are dispatched correctly by `record_type`
- [ ] All four `op` semantics of `proxy.file_control#9e9c064e` and `boolTrue`/`boolFalse` responses are correct
- [ ] `TransferEntry` is doubly isolated by `(session_id, transfer_id)` and fully cleaned up on session disconnect
- [ ] Backend proto port forwarding and return mapping are correct, with no misalignment, loss, or cross-transfer bleed in the file byte stream
- [ ] MSG fixed-tier padding and FILE random fragmentation + padding + token-bucket rate limiting take effect separately
- [ ] 60 s / 120 s timeouts, abort, full mapping table, and unreachable proto endpoints all clean up or fall back correctly
- [ ] Authentication failures, invalid control messages, and probes all enter cover behavior with no distinguishable response
- [ ] Legacy and v2.0 client regression tests pass

---

## 13. Document Index

| Document | Purpose |
| --- | --- |
| `MTProto_v2.1_Server_Side_Protocol_Document.md` | **This document**, byte-level proxy implementation specification |
| `MTProto_v2.1_Client_Side_Protocol_Document.md` | Client handshake, record layer, control messages, and file flow |
| `MTProto_Protocol_Details.md` | Official MTProto 2.0 cryptographic math, TL, service messages, transport, and obfuscation (unchanged) |
| `MTProto_Server_Implementation_Guide.md` | Official server state machine, reliable transport, PFS, DC routing (unchanged) |
| `MTProxy_v2.1_Dual_End_Protocol_Specification.md` | Combined two-end v2.1 specification (predecessor document) |

**Reference links**:

- Telegram transport obfuscation: https://core.telegram.org/mtproto/mtproto-transports#transport-obfuscation
- Official MTProxy source code: https://github.com/TelegramMessenger/MTProxy

---

> **Note**: MTProto v2.1 is a private protocol extension design, intended solely for implementation and research in proxy systems where both ends are under controlled deployment; the MTProto internals and the existing MTProxy functionality on 80/443 remain compatible and unchanged.
