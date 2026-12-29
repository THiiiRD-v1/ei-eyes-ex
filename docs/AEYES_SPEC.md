# `/eɪ/eyes/∃!` (`ei-eyes-ex`) — Unified Open Wire Specification (v4.5.1)

**Status:** Open Reference Specification (Library-Independent · Wire-Compatible with `v4.5.0`)  
**Version:** `v4.5.1` (`AE1!` / `APACK1_V1` / `AEYES_LP_V4.3` / `AGV1` / `APK2` / `ALB2` / `ASH2`)  
**Date:** December 29, 2026  
**Purpose:** Enable any independent engineer to write a bit-compatible encoder, decoder, or verifier in any programming language without relying on any single script or third-party crypto library.

---

## 1. Fundamental Cryptographic Primitives

### 1.1 Key Derivation, Stream Cipher & Compression
* **PBKDF2-HMAC-SHA256:** `100,000` iterations, `dkLen = 32` bytes.
  * `AE1!` salt: `b"aeyes-ae1-v41-salt"` (for Open Access bundles, `passphrase = ""`).
  * `AGV1` salt: `b"aeyes-agv1-v41-salt"`.
* **RFC 5869 HKDF-SHA256 (`salt = b"aeyes-v41"`, `len = 32`):**
  * `AE1!`: `info` in `{b"ae1-pos", b"ae1-enc", b"ae1-mac"}`.
  * `AGV1`: `info` in `{b"agv1-pos", b"agv1-enc", b"agv1-mac", b"agv1-surv"}`.
* **CTR Stream Cipher (`aeyes-ctr-v41`):**
  * For block counter `ctr = 0, 1, 2, ...` (`uint32_be`):  
    `ks[ctr] = HMAC-SHA256(enc_key, domain || nonce(16) || uint32_be(ctr))`
  * Default `domain = b"aeyes-ctr-v41"` (for `APK2`, `domain = b"aeyes-apk2-enc-v1"`).
  * Encryption/decryption is bytewise XOR with the truncated keystream.
* **Bounded Compression:** RFC 1950 `zlib` (DEFLATE, level 9). Sets `flags |= 0x01` only when compressed length `<` raw length. Decoders MUST enforce `MAX_DECOMPRESSED_BYTES = 32 MiB` (`33,554,432` B) and reject trailing bytes after EOF.
* **Canonical JSON:** `json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")`. Object keys MUST be sorted in **Unicode code-point order** (NOT UTF-16 code-unit order — e.g., `U+E000` sorts before `U+1F600`; in JavaScript, use a code-point comparator rather than bare `Array.prototype.sort()`). Decoders MUST reject duplicate object keys at any nesting depth, non-finite constants (`NaN`, `Infinity`), and excessive recursion depth (`> 64`).

### 1.2 PNG IHDR Constraints & Pixel Channel Layout
* **Canonical Sealed Output:** Both the Python/Pillow CLI (`aeyes/aeyes_apack1.py`) and the `v4.5.1` Offline Browser Studio Pure-JS Raw PNG Encoder (`index.html`) emit **8-bit, non-interlaced Truecolor RGB PNGs**:
  * `bit_depth = 8`, `color_type = 2` (24-bit RGB, 3 bytes/pixel), `compression = 0`, `filter_method = 0`, `interlace = 0`.
  * The Browser Studio encoder writes RFC 2083 Filter-0 (`None`) scanlines with `CompressionStream("deflate")` and real IEEE CRC-32 per chunk (`IHDR`, `IDAT`, `IEND`), bypassing `<canvas>` export so Display-P3 color profiles cannot alter pixel LSBs.
* **Raw PNG Decoder Acceptance (`decodePngRawRgb`):**
  * Strictly accepts `bit_depth = 8`, `color_type in {2, 6}`, `interlace = 0`, `W > 0`, `H > 0`, `W * H <= 36,000,000`, and all five RFC 2083 scanline filters (`0=None`, `1=Sub`, `2=Up`, `3=Average`, `4=Paeth`).
  * Rejects 16-bit (`bit_depth = 16`), grayscale (`color_type in {0, 4}`), indexed-palette (`color_type = 3`), and Adam7 interlaced (`interlace = 1`) PNGs from the bit-exact Raw PNG path.
* **Alpha Handling:** Only `R`, `G`, and `B` channels carry embedded payload bits (`N = W * H * 3` row-major `[R0, G0, B0, R1, G1, B1, ...]`). When reading a `color_type = 6` (RGBA) PNG, decoders MUST unfilter full 4-byte pixels (`bpp = 4`), extract **un-premultiplied** `R, G, B` bytes verbatim, and discard `A` untouched (never premultiplying RGB by alpha).

### 1.3 Deterministic Channel Permutation & LSB Matching (`±1`)
Given 32-byte `pos_key`, flattened row-major RGB buffer of length `N = W * H * 3`, and bit count `C` (`0 <= C <= N`):
1. Maintain a seen-bitmap of length `N` (initialized to all-zero) and counter `ctr = 0`.
2. While fewer than `C` indices have been emitted:
   * Compute `blk = HMAC-SHA256(pos_key, uint32_be(ctr))`, increment `ctr`, and unpack eight unsigned big-endian 32-bit integers `u_0..u_7`.
   * For each `u` in `u_0..u_7`:
     * Compute **`idx = u % N` directly (NO rejection sampling)**.
     * **First-seen wins:** if `seen[idx] == 0`, set `seen[idx] = 1` and emit `idx`; if `seen[idx] == 1`, skip it. Stop immediately once `C` unique indices are collected.
3. Envelope bits are unpacked **MSB-first** (`bit 7` down to `bit 0` per byte).
4. **Embedding (LSB Matching `±1`):** Whenever `(pixel[idx] & 1) != bit`, adjust `pixel[idx]` by CSPRNG `+1` or `-1`, clamping `0 -> 1` and `255 -> 254`. Decoders simply read `pixel[idx] & 1`.

### 1.4 Asymmetric Primitives & Key Encodings
* **Ed25519 (RFC 8032):** Private seed `AEYES-SK-<64 hex>`, public key `AEYES-VK-<64 hex>`. Strict ASCII hex ONLY (zero whitespace). Verifiers MUST reject small-order/identity public keys (`8 * A == identity`), `S >= L`, and non-canonical point encodings.
* **X25519 (RFC 7748):** Private scalar `AEYES-PRIV-<64 hex>`, public key `AEYES-PK-<64 hex>`. Decoders MUST reject all-zero peer keys and all-zero shared secrets.

---

## 2. Outer Lossless Pixel Containers

### 2.1 `AE1!` Single-Layer Pixel Vault
```text
Offset  Len  Field
0       4    Magic: b"AE1!"
4       1    Flags: bit 0 = zlib compressed
5       16   Nonce (128-bit CSPRNG)
21      4    ct_len (uint32 big-endian)
25      L    Ciphertext (L = ct_len)
25+L    32   MAC = HMAC-SHA256(mac_key, b"AE1-MAC|" || header[0..25] || ciphertext)
```
Embedded across `(57 + L) * 8` unique RGB channels selected by `ae1-pos`.

### 2.2 `AGV1` Dual-Key Ghost Vault (+ Optional Dual-DCT `SURVIVOR`)
Identical 25-byte header + ciphertext + 32-byte MAC layout (`Magic = b"AGV1"`, `MAC domain = b"AGV1-MAC|"`), except each bit `k` is encoded as `LSB(u_k) XOR LSB(v_k)` across pairs `(u_k, v_k)` drawn from `agv1-pos`. Multiple independent passphrases are solved simultaneously via BFS 2-coloring of the sparse XOR constraint graph anchored to original cover LSBs, leaving zero cross-layer pointers. Optional Dual-DCT `SURVIVOR` (`AS1`) embeds compact lifeboats in 8×8 luminance DCT coefficient pairs with Extended Hamming `(8,4)` soft-decision FEC.

### 2.3 `APK2` Public-Key Dead Drop (Stealth Elligator2 VAULT)
Places a 32-byte Curve25519 Elligator2-encoded uniform random representative of the ephemeral public key at cover-anchored coordinates; all remaining envelope bit coordinates and symmetric keys are derived from `HKDF(ECDH(eph, recipient))`. Full-transcript Ed25519 signature binds domain (`APK2-SIG-V1|`), flags, recipient PK, sender VK, ephemeral PK, nonce, message ID, and payload.

---

## 3. Inner Signed Application Envelopes

### 3.1 `APACK1_V1` — Multi-File Directory Tree & Evolving Edition Chain (`v4.5`)
```text
Offset  Len  Field
0       6    Magic: b"APACK1"
6       4    manifest_len (uint32 big-endian; strict bounds: 1 <= M <= 1,048,576)
10      M    Canonical UTF-8 JSON manifest
10+M    T    Concatenated raw file bytes in exact sorted manifest.files order (T == total_bytes)
```

* **Path Security & Unicode NFC Rules (`v4.5.1`):**
  * Every `path` in `files` MUST be a non-empty relative POSIX path (`<= 512` UTF-8 bytes) with forward slashes only; rejects `..`, `.`, leading/trailing/double slashes, backslashes, Windows drive prefixes (`[A-Za-z]:`), trailing dots/spaces, NUL/C0/C1 controls, Unicode bidi overrides, duplicate paths, **Unicode NFC-equivalent collisions** (e.g., macOS NFD vs Linux/Windows NFC of `café.md`), case-insensitive collisions (`README.md` vs `readme.md`), and file/directory prefix collisions.
  * Encoders normalize collected relative POSIX paths to **Unicode NFC** on pack before sorting so macOS (HFS+/APFS NFD) and Linux/Windows (NFC) produce identical `tree_sha256` and `ManifestSHA` values.
  * `1 <= len(files) <= 2000`, `total_bytes <= 32 MiB`, strictly sorted ascending by **Unicode code-point order** of `path`.
* **Allowed Keys:**
  * Top-level: `{schema, pack_id, name, edition, created_utc, description, files, total_bytes, tree_sha256, provenance}` (`schema == "APACK1_V1"`).
  * File entry: `{path, size, sha256}`.
  * Provenance: `{scheme, genesis_vkey, vkey, tip_hash, key_rotation, chain, manifest_sig}` (`scheme == "APACK1-ED25519-CHAIN-V1"`).
  * Chain entry: `{edition, date_utc, note, tree_sha256, prev_hash, entry_hash, signer_vkey, sig}`.
  * Key rotation: `{scheme, old_vkey, new_vkey, at_edition, prev_tip_hash, reason, sig_by_old_key}` (`scheme == "ED25519-KEY-ROTATE-V1"`).
* **Digests & Signatures:**
  * `tree_sha256 = SHA-256(canonical_json(files))`
  * Edition `i` (`1..N`, `prev_hash = "0"*64` at `i=1`):
    `entry_hash = SHA-256(canonical_json({"pack_id", "edition", "prev_hash", "tree_sha256", "note", "date_utc"}))`
    `sig = Ed25519_Sign(signer_sk, bytes.fromhex(entry_hash))`
  * Optional key rotation at `2 <= at_edition <= N`:
    `sig_by_old_key = Ed25519_Sign(old_sk, b"AEYES-KEY-ROTATE-V1|" || canonical_json({"old_vkey", "new_vkey", "at_edition", "prev_tip_hash", "reason"}))`
  * Whole-manifest signature (omitting ONLY `provenance.manifest_sig`):
    `manifest_bytes = b"APACK1-MANIFEST-V1|" || canonical_json(manifest_without_manifest_sig)`
    `manifest_sig = Ed25519_Sign(current_sk, manifest_bytes)`
    `ManifestSHA = SHA-256(manifest_bytes)`

### 3.2 `AEYES_LP_V4.3` — Whole-Manifest Signed Living Portrait (`v4.4`)
JSON payload signed over `b"AEYES-LP-MANIFEST-V4.3|" || canonical_json(lp_without_manifest_sig)` with full 256-bit `core_sha256`, strict key allowlists across top-level / `memory` / `provenance` / `chain` / `key_rotation`, sequential jump numbering `1..N`, and mandatory `AEYES_LP_V4.3` enforcement whenever any pin (`--trusted-vkey` or `--expected-manifest`) is active.

### 3.3 `ALB2` & `ASH2` — M-of-N Shamir Preservation Plates (`v4.4`)
* **`ALB2` Envelope:** `b"ALB2"(4) || meta_len(u32be) || canonical_json(meta) || book_bytes`. Publisher signature over `b"ALB2-MANIFEST-V1|" || canonical_json({title, author, year, filename, mime, size, sha256, mode, drop_id, m, n})`.
* **`ASH2` Signed Shamir Share (GF(256), AES polynomial `0x11B`, `2 <= m <= n <= 255`, `1 <= x <= n`):**
  `b"ASH2"(4) || drop_id(8) || m(1) || n(1) || x(1) || share_len(u32be) || publisher_vk(32) || sig(64) || share_bytes`, where `sig` signs `b"ASH2-SHARE-V1|" || drop_id || bytes([m, n, x]) || u32be(share_len) || SHA-256(share_bytes)`.

---

## 4. Verifier Fail-Closed Requirements
1. **Empty Pin Rejection:** Explicit empty or whitespace-padded pin flags (`""`, `" "`) MUST abort with exit code `2`.
2. **No Silent Ambiguity:** Multi-image scans with `> 1` distinct qualifying candidate MUST refuse to choose and exit with code `2` (`[AMBIGUOUS]`).
3. **Truthful Trust Labels:** Reserve `VERIFIED (PINNED)` exclusively for cryptographically verified payloads matching an explicit out-of-band creator public-key pin.
4. **Raw PNG Fidelity:** Browser encoders and decoders SHOULD bypass color-managed `<canvas>` pixel pipelines (decoding raw `IHDR`/`IDAT` with filters `0–4`, and encoding 8-bit `color_type=2` PNGs directly with real RFC 2083 CRC-32).

---

## 5. Honest Design Notes (`v1` Wire Compatibility & `v4.6` Roadmap)
To remain 100% wire-compatible with all `v4.5.0` artifacts and audits, `v4.5.1` preserves two known `v1` behaviors and documents them explicitly:
1. **Static `pos_key` in Open Access Mode (`passphrase = ""`):** Because `ae1-pos` is derived deterministically from `PBKDF2/HKDF(passphrase)` with fixed salts, all Open Access (`""`) PNGs of identical pixel dimensions `W × H` visit the exact same channel sequence (so the 32 header-magic bits `b"AE1!"` sit at fixed coordinates for a given `W × H`). Open Access mode is designed for **public preservation and blind statistical stealth** (`~1–2%` blind RS-Analysis, `~52–58 dB` PSNR), not targeted forensic undetectability against an adversary who already knows the protocol and tests the empty passphrase. Use a high-entropy passphrase whenever concealment against a targeted protocol-aware adversary is required.
2. **Raw 32-Byte `entry_hash` Signing on `APACK1_V1` Chain Links:** In `APACK1_V1`, each edition link's `chain[i].sig` signs the raw 32-byte `bytes.fromhex(entry_hash)` digest directly (no link-level domain prefix), whereas the enclosing whole-manifest signature (`b"APACK1-MANIFEST-V1|"`) and key-rotation certificate (`b"AEYES-KEY-ROTATE-V1|"`) carry explicit domain separation. Explicit per-link domain separation (`b"APACK1-CHAIN-V2|"`) is scheduled for the `v4.6` / V2 wire revision alongside unified CLI consolidation.
