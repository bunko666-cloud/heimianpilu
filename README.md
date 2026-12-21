> **Renamed & Archived**: To avoid Chinese species-name duplication with Taiwan Wildlife PostgreSQL Extension #11 (`pilu`), this project has been renamed to **黑翅鳶 (`heichiyuan`, SQL prefix `hcy_`)** and moved to **[bunko666-cloud/heichiyuan](https://github.com/bunko666-cloud/heichiyuan)**.

# heimianpilu (黑面琵鷺 / Black-faced Spoonbill)

<p align="center"><img src="docs/logo.png" width="180" alt="heimianpilu logo" /></p>

Pure-Rust PostgreSQL 19 extension, standalone CLI, and interactive 3-pane `ratatui` TUI for **Post-Quantum Hybrid Double Ratchet E2E Forward-Secret Sessions**, **Enterprise Group Sender Keys with Epoch Rotation**, **Sliding-Window Anti-Replay & Gap Detection**, **Large-Payload Chunking/Reassembly**, and **BLAKE3 Conversation Transcript Hash Chains**.

Part of the **Taiwan Wildlife PostgreSQL 19 Extension Family (#22)**, designed to pair directly with **#20 Formosan Flying Fox (`hufu`)** and **#21 Crested Serpent Eagle (`daguanjiu`)** to form an end-to-end zero-trust enterprise security stack inside PostgreSQL 19.

- 100% Pure Rust, zero OpenSSL, zero C crypto dependencies
- XMPP-Ready standardized versioned JSON / base64url payloads (`"format": "hmp-v1"`) for future integration into a unified XMPP Server and XMPP Client (GUI/TUI)
- Dual-licensed under `MIT OR Apache-2.0`

## Core Cryptographic & Protocol Architecture

1. **PQ Hybrid Handshake (`X25519 + NIST FIPS 203 ML-KEM-768`)**: Establishes a 256-bit shared root key resistant to Harvest-Now-Decrypt-Later attacks.
2. **Pure-Function Double Ratchet (1:1 Forward Secrecy + Post-Compromise Security)**:
   - Asymmetric X25519 DH ratchet rotation on turn-taking combined with BLAKE3 symmetric chain key ratcheting deriving one-time 256-bit `XChaCha20-Poly1305` message keys.
   - Bounded `skipped_keys` cache inside state JSON handles out-of-order delivery; consumed keys are immediately deleted and zeroized so replaying any frame fails.
   - Deferred sending DH ratchet keeps `hmp_ratchet_decrypt` 100% deterministic (`IMMUTABLE + PARALLEL SAFE`).
3. **Enterprise Group Sender Keys with Epoch Rotation**:
   - O(1) symmetric chain ratchet per group sender with PQ Hybrid (`X25519 + ML-KEM-768`) key distribution envelopes.
   - Rotating to a new epoch generates a fresh CSPRNG chain key; departed or revoked members holding an older epoch cannot decrypt new group frames.
4. **128-Bit Sliding-Window Anti-Replay & Gap Detection**:
   - Tracks highest sequence number and seen bitmap, rejects duplicates and stale frames outside the window, and reports `missing_seqs` gaps.
5. **Large-Payload Chunking & Order-Independent Reassembly**:
   - Splits encrypted frames or attachments into bounded envelopes (default 4,000 bytes, fitting inside PG `LISTEN/NOTIFY` 8 KB limits and XMPP stanzas) with per-chunk and whole-message BLAKE3 integrity verification.
6. **BLAKE3 Conversation Transcript Hash Chain**:
   - Domain-separated hash chain linking encrypted frame digests for tamper-evident non-repudiation.

## PostgreSQL 19 SQL Functions (`hmp_*`, 16/16 `PARALLEL SAFE`)

| Function | Volatility | Parallel | Purpose |
| :--- | :--- | :--- | :--- |
| `hmp_version()` | `IMMUTABLE` | `SAFE` | Extension version string |
| `hmp_info()` | `IMMUTABLE` | `SAFE` | Metadata and cryptographic primitives JSONB |
| `hmp_prekey_keygen(peer_id, kid)` | `VOLATILE` | `SAFE` | Generate X25519 + ML-KEM-768 prekey bundle pair |
| `hmp_session_init(initiator_id, responder_pk_bundle)` | `VOLATILE` | `SAFE` | Initiate PQ Hybrid Double Ratchet session |
| `hmp_session_accept(responder_id, responder_sk_bundle, handshake_msg)` | `IMMUTABLE` | `SAFE` | Decapsulate PQ Hybrid handshake |
| `hmp_ratchet_encrypt(state, plaintext, aad)` | `VOLATILE` | `SAFE` | Advance ratchet and encrypt frame |
| `hmp_ratchet_decrypt(state, frame, aad)` | `IMMUTABLE` | `SAFE` | Decrypt in-order or out-of-order frame, reject replay/tamper |
| `hmp_group_init(group_id, sender_id, epoch)` | `VOLATILE` | `SAFE` | Initialize Group Sender Key state |
| `hmp_group_encrypt(group_state, plaintext, aad)` | `VOLATILE` | `SAFE` | Encrypt group frame |
| `hmp_group_decrypt(group_state, frame, aad)` | `IMMUTABLE` | `SAFE` | Decrypt group frame and enforce epoch match |
| `hmp_group_rotate(group_state, new_epoch)` | `VOLATILE` | `SAFE` | Rotate group Sender Key to new epoch |
| `hmp_replay_check(window_state, seq, window_size)` | `IMMUTABLE` | `SAFE` | Sliding-window anti-replay and gap detection |
| `hmp_chunk_split(payload, msg_id, max_chunk_bytes)` | `IMMUTABLE` | `SAFE` | Split payload into bounded BLAKE3-verified chunks |
| `hmp_chunk_reassemble(chunks)` | `IMMUTABLE` | `SAFE` | Order-independent reassembly and integrity check |
| `hmp_transcript_link(prev_hash, frame_digest, context)` | `IMMUTABLE` | `SAFE` | Append frame digest to BLAKE3 transcript chain |
| `hmp_transcript_verify(entries, context)` | `IMMUTABLE` | `SAFE` | Verify full BLAKE3 transcript chain |

## CLI & Interactive 3-Pane TUI

```bash
# Inspect primitives
heimianpilu info

# Launch interactive 3-pane ratatui TUI monitor
heimianpilu tui --demo

# Run pure-Rust PQ handshake & Double Ratchet benchmark
heimianpilu bench --iterations 200
```

## Live PostgreSQL 19.0 Verification & Benchmarks

Verified on live PostgreSQL 19.0 (`tests/pg19_verify.sql`):

- `pg_proc` audit: **16 / 16 `PARALLEL SAFE`** (10 `IMMUTABLE` + 6 `VOLATILE`)
- 3-extension live SQL pipeline (`daguanjiu` x `heimianpilu` x `hufu`): passed end-to-end in `9.759 ms`
- 10,000-row `hmp_chunk_reassemble` parallel benchmark:
  - 0 parallel workers: `151.110 ms`
  - 4 parallel workers: `38.736 ms` (**3.90x speedup**)
- Binary sizes: `heimianpilu.so` `4.6 MiB`, `heimianpilu` CLI (with TUI) `2.0 MiB`

## License

Dual-licensed under MIT OR Apache-2.0. See [LICENSE](LICENSE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
