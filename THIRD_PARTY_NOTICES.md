# Third-Party Notices

`heimianpilu` is dual-licensed under MIT OR Apache-2.0.
Core pure-Rust crates used in this workspace (zero OpenSSL, zero C crypto):

- `x25519-dalek` (BSD-3-Clause) — Curve25519 Diffie-Hellman key agreement
- `fips203` (MIT / Apache-2.0) — NIST FIPS 203 ML-KEM-768 post-quantum KEM
- `chacha20poly1305` (MIT / Apache-2.0) — XChaCha20-Poly1305 AEAD
- `hkdf` / `sha2` (MIT / Apache-2.0) — HKDF-SHA256 key derivation
- `blake3` (CC0-1.0 / Apache-2.0 / Apache-2.0 WITH LLVM-exception) — pure-Rust BLAKE3 hashing and transcript chain
- `zeroize` / `subtle` / `rand_core` (MIT / Apache-2.0) — memory wiping, constant-time comparisons, OS CSPRNG
- `base64` / `hex` / `serde` / `serde_json` / `thiserror` (MIT / Apache-2.0)
- `clap` (MIT / Apache-2.0) — CLI crate only
- `ratatui` / `crossterm` (MIT) — CLI interactive 3-pane TUI dashboard only
- `pgrx` (MIT) — PostgreSQL 19 extension crate only
