# MTProxy\_v2.1\_Dual\_End\_Protocol\_Specification

# MTProxy v2.1 Dual-End Protocol Specification

> **Version**: v2.1 (a minimal increment over the MTProxy v2.0 baseline)
> **Scope**: Client (hereinafter **C**) and MTProxy proxy (hereinafter **P**)
> **Port model**: Fixed 80 / 443 (preserving existing functionality), configurable to other fixed ports; no port pool or port rotation
> **Preserved foundation**: MTProto 2.0 encryption, auth\_key/DH handshake, TL serialization, and session/msg\_id/salt semantics all remain unchanged

---

## Table of Contents

1. [Version Position and Change Scope](#1-version-position-and-change-scope)
2. [Overall Architecture and Responsibilities of Both Ends](#2-overall-architecture-and-responsibilities-of-both-ends)
3. [Port Model and First-Packet Demultiplexing](#3-port-model-and-first-packet-demultiplexing)
4. [v2.0 Baseline: Handshake and Key Derivation (Both Ends)](#4-v20-baseline-handshake-and-key-derivation-both-ends)
5. [v2.0 Baseline: Record Layer and Profiles](#5-v20-baseline-record-layer-and-profiles)
6. [v2.1 Addition: File Transfer Control](#6-v21-addition-file-transfer-control)
7. [State Machines of Both Ends](#7-state-machines-of-both-ends)
8. [Security Design](#8-security-design)
9. [Compatibility and Fallback](#9-compatibility-and-fallback)
10. [Integration and Acceptance Checklist](#10-integration-and-acceptance-checklist)
11. [Appendix: Terminology and References](#11-appendix-terminology-and-references)

---

## 1. Version Position and Change Scope

### 1.1 Design Goals

Without **changing the MTProto base protocol** or **breaking the existing functionality on 80/443**:

1. Weaken identifiable MTProto / MTProxy signatures in the outer protocol (randomized handshake, session-level forward secrecy, record-level authentication, length and timing shaping, anti-probing);
2. During file uploads and downloads, have 80/443 serve the **control plane** while the proxy forwards file data through the backend **proto port**, separating file and message streams by content;
3. Add **only one feature** relative to v2.0: one `proxy.file_control` control message and the corresponding proxy-side proto port forwarding mapping.

### 1.2 Version Differences

| Item | v2.0 Baseline | v2.1 Addition |
| --- | --- | --- |
| Outer handshake | Random-length init + X25519 + HKDF + AEAD + MAC | **Unchanged** |
| Key derivation | `HKDF-SHA256(shared‖secret, ...)` | **Unchanged** |
| Profiles (P1/P2/P3) | Unchanged | **Unchanged** |
| Ports | Fixed 80/443 | **Unchanged** |
| File control | None (files and messages share one shaping policy) | **Added: `proxy.file_control#9e9c064e`** |
| Proxy-side file routing | Unified forwarding by `dc_id` | **Route file data by `transfer_id` to a backend proto port and map back to the control session** |
| File data shaping | Shared with messages | **Independent large-chunk fragmentation + random padding + rate limiting** |

> **Explicitly excluded mechanisms**: port pools / port rotation, client-side dedicated file ports, separate file-channel tokens, and a second handshake. The client-side complexity of v2.1 is just v2.0 plus one control message.

---

## 2. Overall Architecture and Responsibilities of Both Ends

```
                                ┌───────────────────────────────────────────────────┐
   C ── fixed 80/443 ─────────▶ │ P: v2 handshake + record layer                    │
      (v2.0 baseline + 1        │   ├─ message stream ──────────────▶ main DC       │
       file_control message)    │   └─ file_control → routing table                 │
                                │        transfer_id → proto endpoint               │
                                │      file stream ◀── proto port ◀──── backend DC  │
                                └───────────────────────────────────────────────────┘
```

### 2.1 Client (C) Responsibilities

- Complete the v2 handshake on fixed port 80/443 to establish an encrypted session;
- Complete the MTProto 2.0 auth\_key handshake and all message/RPC exchanges within that session;
- When a file transfer is needed, send `proxy.file_control` within the same encrypted session;
- Receive file data records by `transfer_id` and handle them separately from message records;
- After the transfer, send `op=abort` or wait for server completion, and release `transfer_id`.

### 2.2 Proxy (P) Responsibilities

- Demultiplex on the same fixed port by first-packet signature: legacy path vs. v2 path;
- Complete the v2 handshake, key derivation, and record-layer decryption/authentication;
- Parse `proxy.file_control` and create/update the `transfer_id → (backend proto endpoint, profile, shaping parameters)` mapping;
- Forward message records to main DC, forward file records through the backend proto port, and map returning data back to `transfer_id` for delivery to C over the 80/443 session;
- Enforce uniform cover behavior for probes and authentication failures.

---

## 3. Port Model and First-Packet Demultiplexing

### 3.1 Port Rules

| Rule | Description |
| --- | --- |
| Fixed listening | 80, 443 (or another fixed port specified at deployment), **no rotation, no port pool** |
| 80/443 feature preservation | Legacy `16B` / `0xdd` / `0xee` secret behavior remains completely unchanged |
| Profile binding | 443: P2 real TLS 1.3 (consistent with standard HTTPS semantics); 80: P1 enhanced noise stream or HTTP/2 disguise; custom fixed ports per configuration |

### 3.2 First-Packet Demultiplexing Table (P Side)

| First-packet signature | Handling |
| --- | --- |
| First byte `0xef` | Abridged (legacy obfuscation path) |
| First 4 bytes `0xeeeeeeee` | Intermediate (legacy) |
| First 4 bytes `0xdddddddd` | Padded Intermediate (legacy `0xdd` secret) |
| HTTP methods such as `POST` / `GET` / `HEAD` | HTTP path |
| TLS ClientHello such as `0x16 0x03 0x01` (`0xee` secret) | FakeTLS path |
| Random-length init, avoiding the reserved signatures above, containing the v2 profile marker `0xab` | **v2 handshake flow** |
| Anything else matching no path | Cover behavior (see §8.4) |

---

## 4. v2.0 Baseline: Handshake and Key Derivation (Both Ends)

### 4.1 Client Handshake Construction (C)

C generates an init payload of random length `L ∈ [64, 256]` bytes; its first 8 bytes must avoid the reserved signatures in §3.2:

```
pad_a (0..32B random)
X25519_pub_c (32B)          // C's ephemeral X25519 public key
client_nonce (16B random)
AEAD_enc(profile, dc_id, auth_tag, pad_b)   // encrypted with handshake_key
MAC (16B)                   // HMAC-SHA256(handshake_mac_key, all preceding bytes), truncated to 16 B
```

where:

```
secret_auth_key = HKDF-SHA256(secret, salt = client_nonce,
                              info = "mtproxy-v2-hs" || profile)
handshake_key   = first 32 bytes; handshake_mac_key = last 32 bytes
auth_tag        = HMAC-SHA256(secret, X25519_pub_c || client_nonce || profile || dc_id)[0:16]
```

`profile` values: `0x01 = P1 Enhanced Noise Stream`, `0x02 = P2 Real TLS 1.3`, `0x03 = P3 HTTP/2`. Port-to-profile binding is constrained by §3.1.

### 4.2 Proxy Handshake Parsing (P)

1. Identify as v2 per §3.2, then read the random-length init;
2. Parse `pad_a`, `X25519_pub_c`, `client_nonce`, decrypt the AEAD segment with `secret_auth_key` to obtain `profile`, `dc_id`, `auth_tag`, `pad_b`;
3. **Constant-time** verify `auth_tag`; failure enters cover behavior;
4. Verify that `profile` is allowed on the current port and that `dc_id` is valid;
5. Generate P's ephemeral X25519 key pair and `server_nonce`, and construct the response:

```
X25519_pub_p (32B) | server_nonce (16B) | AEAD_enc(accept_profile, pad) | MAC (16B)
```

1. Derive the session keys:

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

C's and P's `enc_key` / `dec_key` directions are mirrored; each subsequent record increments its sequence number independently, and the AEAD nonce is `record_seq || record_salt`.

---

## 5. v2.0 Baseline: Record Layer and Profiles

### 5.1 Record Layer Frame Format

```
+------------------+------------------+-------------------+------------------+
| record_len (2B)  | record_type (1B) | payload (AEAD)    | tag (16B)        |
+------------------+------------------+-------------------+------------------+
```

- `record_type`: `0x01 = MSG (message record)`, `0x02 = FILE (file record)`, `0x03 = CTL (control record)`, `0x04 = COVER (padding record)`;
- Record length is **decoupled** from the inner MTProto frame length: the shaper decides fragmentation/coalescing and padding;
- AEAD authentication of each record covers `record_len || record_type || record_seq || payload`.

### 5.2 Profile Definitions

| Profile | Outer form | Description |
| --- | --- | --- |
| P1 Enhanced Noise Stream | Random-length init + X25519/HKDF + per-record AEAD | Low overhead; replaces obfuscated2 |
| P2 Real TLS 1.3 | Real TLS stack with a valid certificate/SNI/ALPN; ClientHello rotated from a library of genuine browser fingerprints; `TLS exporter` binds the secret for authentication | Replaces static FakeTLS; resists JA3/JA4 and active certificate probing |
| P3 HTTP/2 | Standard HTTP/2 frame exchange, with the MTProto byte stream carried in DATA frames | Supports multiple logical streams; resists the single long-stream signature |

---

## 6. v2.1 Addition: File Transfer Control

### 6.1 Control Message Definition

In an established v2 encrypted session, `record_type = CTL (0x03)` carries the following TL constructor:

```
proxy.file_control#9e9c064e transfer_id:long op:int direction:int
  dc_id:int file_size:long proto_hint:int = Bool;
```

> Constructor ID `0x9e9c064e` = `CRC32("proxy.file_control transfer_id:long op:int direction:int dc_id:int file_size:long proto_hint:int = Bool;")`, which falls in the valid TL range `[0x01000000, 0xffffff00]`.

| Field | Type | Meaning |
| --- | --- | --- |
| `transfer_id` | long | Unique identifier for this file transfer, randomly generated by C; unique within the session |
| `op` | int | `0 = prepare`, `1 = start`, `2 = status`, `3 = abort` |
| `direction` | int | `0 = download`, `1 = upload` |
| `dc_id` | int | Target DC (P uses it to select the backend proto endpoint) |
| `file_size` | long | Total file size in bytes; `0` if unknown |
| `proto_hint` | int | Suggested backend proto port / channel number; `0` lets P choose automatically by `dc_id` |

Response: `boolTrue#997275b5` or `boolFalse#bc799737` is returned in a `record_type = CTL` record, along with `transfer_id` for correlation; failures must not disclose backend topology information.

### 6.2 Client Flow (C)

#### Download (direction = 0)

1. Complete MTProto authentication and normal message exchange within the v2 session on 80/443;
2. Send `proxy.file_control(transfer_id, op=prepare, direction=0, dc_id, file_size, proto_hint)`;
3. After receiving `boolTrue`, send `op=start`;
4. Receive `record_type = FILE` records on the same session and reassemble the file byte stream using the `transfer_id` prefix in the record header or the session-local mapping;
5. Validate the total length against `file_size` (if non-zero), release `transfer_id` on completion, and send `op=abort` on abnormal interruption.

#### Upload (direction = 1)

1. Send `proxy.file_control(transfer_id, op=prepare, direction=1, dc_id, file_size, proto_hint)`;
2. After receiving `boolTrue`, send the file byte stream in chunks using `record_type = FILE`;
3. After sending, issue `op=status` to confirm with the backend, or wait directly for P's completion status;
4. Release `transfer_id`; on interruption, send `op=abort`.

> **Relationship between file content and the MTProto layer**: `file_control` is only a proxy-side routing control signal. The MTProto file API between C and the backend DC (such as `upload.getFile` / `upload.saveFilePart`) is still carried end to end inside `FILE` records; P does not decrypt the MTProto layer.

### 6.3 Proxy Flow (P)

P maintains a file transfer mapping table:

```
TransferEntry {
    transfer_id  : int64
    session_key  : (enc_key, dec_key, mac_key)  // owning v2 session
    direction    : int
    dc_id        : int
    proto_ep     : (host, port, profile)        // backend proto endpoint
    backend_conn : Conn?                        // connection to the backend proto port
    state        : PREPARED | ACTIVE | CLOSING | DONE
    bytes_seen   : int64
    expires_at   : int32
}
```

**Control handling**:

| `op` | Action on P |
| --- | --- |
| `prepare` | Verify `transfer_id` is unused; select the backend proto endpoint by `dc_id` / `proto_hint`; create `TransferEntry(state=PREPARED)`; return `boolTrue` |
| `start` | Establish or reuse the backend proto port connection; set state to `ACTIVE`; begin bidirectional forwarding |
| `status` | Return transfer progress/state for that `transfer_id` (only to its owning session) |
| `abort` | Close the backend connection, delete the mapping, and release resources |

**Data forwarding**:

- `MSG` records: forwarded to main DC on the original v2.0 path;
- `FILE` records: the payload is prefixed with `transfer_id` (8 bytes, little endian) for P's table lookup; P writes the remaining bytes to the corresponding `backend_conn`. Data returned from the backend proto port is wrapped by P into `FILE` records under the same shaping policy and delivered to C over the 80/443 session;
- The mapping table isolates transfers by `transfer_id` so they never mix; all `TransferEntry` records for a session are cleaned up when it disconnects.

### 6.4 Shaping Policies for the Two Traffic Classes

| Dimension | `MSG` records (message stream) | `FILE` records (file stream) |
| --- | --- | --- |
| Fragmentation / coalescing | Coalesce small packets; pack multiple RPC/service messages | Random-sized chunks of 16–64 KB; no small-packet coalescing |
| Padding | Fixed tiers of 128 / 256 / 512 B | 0–255 B random padding per chunk |
| Timing | Random micro-delays + idle cover heartbeats | Rate shaping (token bucket) to avoid a constant peak |
| Lifetime | Long-lived with the 80/443 session | Tied to the `transfer_id` lifetime; released as soon as the transfer completes |

> Key benefit: message and file traffic coexist on 80/443, but through `transfer_id` separation and independent shaping policies, the length/timing distribution of large file streams **does not pollute** the fingerprint of small message streams, and vice versa; backend file data enters and leaves through a separate proto port, isolated from the message backend path.

### 6.5 Transfer Timeouts and Resource Reclamation

| Scenario | Handling |
| --- | --- |
| `PREPARED` with no `start` for over 60 seconds | Delete `TransferEntry` and release the proto endpoint reservation |
| `ACTIVE` idle for over 120 seconds | Close the backend connection and set state to `CLOSING` |
| `abort` received | Immediately close the backend connection and delete the mapping |
| 80/443 session disconnects | Clean up all `TransferEntry` records for that session |
| Mapping table reaches capacity | Reject new `prepare` requests with `boolFalse` (no specific reason) |

---

## 7. State Machines of Both Ends

### 7.1 Client State Machine

```
[INIT] ──connect(80/443)──▶ [HS_SENT]
                                │ receive server handshake + MAC check passes
                                ▼
                          [ESTABLISHED] ◀── message send/receive (MSG)
                                │ proxy.file_control(prepare)
                                ▼
                          [FILE_PREPARED]
                                │ proxy.file_control(start)
                                ▼
                          [FILE_ACTIVE] ◀──▶ FILE records sent/received
                                │ transfer complete / abort
                                ▼
                          [ESTABLISHED] (release transfer_id)
```

### 7.2 Proxy State Machine

```
[LISTEN] ──first-packet demux──▶ [LEGACY_PATH] or [V2_HS]
                                        │ auth_tag / profile / dc_id checks pass
                                        ▼
                                  [V2_ESTABLISHED] ──MSG──▶ main DC
                                        │
                                        │ CTL(prepare / start)
                                        ▼
                                  [TRANSFER_ACTIVE] ◀── proto port ◀── backend DC
                                        │ bidirectional FILE record mapping
                                        │ abort / timeout / disconnect
                                        ▼
                                  [V2_ESTABLISHED]
```

---

## 8. Security Design

### 8.1 Authentication and Forward Secrecy

- `auth_tag` binds `secret`, the client ephemeral public key, nonce, profile, and dc\_id, preventing unauthorized parties from using the proxy;
- X25519 uses a fresh key pair per connection, providing forward secrecy at the handshake layer so a leaked `secret` does not decrypt historical traffic;
- Record-level AEAD with sequence-based anti-replay provides tamper and injection protection (fixing the MAC-less flaw of the original obfuscated2).

### 8.2 File Transfer Isolation

- `transfer_id` is valid only for its owning v2 session, and P verifies consistency between `FILE` records and the session mapping;
- `transfer_id` is randomly generated to prevent prediction; `prepare` checks that it is unused;
- `transfer_id` in the `FILE` record payload is protected by AEAD and cannot be altered externally to point at another transfer.

### 8.3 Time Synchronization and Replay

- `client_nonce` / `server_nonce` contribute to the HKDF salt, so every handshake produces different keys;
- `TransferEntry` sets `expires_at` so long-suspended transfers cannot hold resources indefinitely;
- Record sequence numbers increase monotonically within a session, and duplicates are discarded immediately.

### 8.4 Anti-Probing (Cover Behavior)

All of the following **must trigger cover behavior**, with no distinguishable error, alert, or timing difference:

- `auth_tag` verification failure;
- `profile` mismatch with the port, or invalid `dc_id`;
- MAC verification failure or record decryption failure;
- `prepare` rate-limited or mapping table full;
- Invalid `file_control` parameters.

Cover behavior may forward to a real HTTPS site, or silently drop and close after a random delay; response time is normalized to constant time, and HMAC checks use constant-time comparison.

---

## 9. Compatibility and Fallback

| Client type | Behavior |
| --- | --- |
| legacy `16B` / `0xdd` / `0xee` | Original path on 80/443; both files and messages follow the original MTProxy behavior, unaffected by v2.1 |
| v2.0 | Full v2 handshake and record layer; does not send `proxy.file_control`; file data uses the unified v2.0 policy |
| v2.1 | Adds `proxy.file_control` on top of v2.0, enabling the file control plane and proto port separation |

**Fallback rules**:

- When P does not support `proxy.file_control` (unknown `record_type = CTL` or unknown constructor), it ignores the control message and C falls back to v2.0 single-channel file transfer;
- When P's backend proto endpoint is unavailable, `prepare` returns `boolFalse` and C falls back to the v2.0 path;
- No fallback affects the established MTProto session or `auth_key`.

---

## 10. Integration and Acceptance Checklist

### Client Side

- [ ] Fixed-port 80/443 handshake succeeds; init is 64–256 B and its first 8 bytes avoid reserved signatures
- [ ] HKDF-derived `enc_key`/`dec_key` directions are mirrored relative to P
- [ ] Record-level AEAD/MAC checks pass, with continuous sequence numbers and no replay
- [ ] `proxy.file_control#9e9c064e` is sent in a `CTL` record with correct little endian field encoding
- [ ] Download/upload flows execute fully as `prepare → start → FILE → release`
- [ ] `MSG` and `FILE` records are correctly dispatched and reassembled by `record_type`

### Proxy Side

- [ ] First-packet demultiplexing correctly identifies legacy `16B`/`0xdd`/`0xee` and v2 `0xab`
- [ ] `auth_tag` constant-time verification; failures enter cover behavior with no distinguishable response
- [ ] `TransferEntry` is isolated by `transfer_id` and fully cleaned up on session disconnect
- [ ] Backend proto port forwarding and return mapping are correct, with no misalignment or loss in the file byte stream
- [ ] `MSG` and `FILE` apply fixed-tier padding and random fragmentation respectively
- [ ] Timeouts, abort, full mapping table, and unreachable proto endpoints all fall back or clean up correctly
- [ ] Legacy and v2.0 client regression tests pass

---

## 11. Appendix: Terminology and References

| Term | Meaning |
| --- | --- |
| **C / P** | Client / MTProxy proxy |
| **v2.0 baseline** | Outer obfuscation protocol: random init + X25519 + HKDF + AEAD/MAC + Profiles |
| **v2.1 addition** | `proxy.file_control#9e9c064e` control message + proxy-side proto port forwarding mapping |
| **Control plane** | The v2 session on 80/443 carrying the handshake, authentication, messages, and control messages |
| **File data plane** | `FILE` records and their forwarding path between P and the backend proto port |
| **Proto port** | Fixed port between P and the backend DC used for file data transfer |
| **Cover behavior** | Non-signature-bearing response to probes / invalid connections (real HTTPS forwarding or silent drop + random delay) |

**Related documents**:

- `MTProto_Protocol_Details` — MTProto 2.0 cryptographic math, TL serialization, service messages, transport framing, and obfuscation algorithms
- `MTProto_Server_Implementation_Guide` — Server state machine, reliable transport, PFS, DC routing, and error system
- Telegram official transport obfuscation documentation: https://core.telegram.org/mtproto/mtproto-transports#transport-obfuscation
- Official MTProxy source code: https://github.com/TelegramMessenger/MTProxy

---

> **Note**: This specification is a private protocol design document, intended solely for implementation and research in proxy systems where both ends are under controlled deployment; the MTProto internals and the existing MTProxy functionality on 80/443 remain compatible and unchanged.
