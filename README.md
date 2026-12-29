# /eɪ/eyes/∃! (`ei-eyes-ex`)

### Zero-Server Cryptographic Pixel Vaults · Multi-File Directory Trees (`APACK1`) · Evolving Ed25519 Living Portraits · GF(256) Shamir Books · Dual-Key Ghost Vaults

[![Launch Offline Studio](https://img.shields.io/badge/Launch%20Offline%20Studio-100%25%20Browser%20App-d8b25a.svg)](https://thiiird-v1.github.io/ei-eyes-ex/)
[![Release](https://img.shields.io/badge/Release-v4.5.3%20(APACK1%20%2B%20v4.4)-a374ff.svg)](https://github.com/THiiiRD-v1/ei-eyes-ex/releases)
[![Security Suite](https://img.shields.io/badge/Security%20Tests-57%2F57%20PASS%20(python3%20--O)-3ad29f.svg)](tests/)
[![Technical Manual](https://img.shields.io/badge/Technical%20Manual-7--Page%20PDF-2563eb.svg)](docs/APACK1_Studio_Technical_Manual.pdf)
[![Wire Spec](https://img.shields.io/badge/Open%20Spec-Library--Independent-6366f1.svg)](docs/AEYES_SPEC.md)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

> **Joseph B. Tufano** (`THiiiRD-v1`) · *Oneiros Loom Observatory* · Pronounced *"aeyes"* (*For A(eye)s Only*) · Built under transparent human–AI [Distributed Authorship](https://doi.org/10.5281/zenodo.25142369)

<p align="center">
  <a href="https://thiiird-v1.github.io/ei-eyes-ex/">
    <img src="assets/ei_eyes_ex_hero.png" alt="/eɪ/eyes/∃! (ei-eyes-ex) v4.5.0 — Zero-Server Cryptographic Pixel Vaults" width="100%"/>
  </a>
</p>

> [!WARNING]
> **Experimental / Pre-Independent-Audit Software:** `/eɪ/eyes/∃!` (`ei-eyes-ex`) is built from standard cryptographic primitives (PBKDF2, HKDF, HMAC-SHA256, RFC 8032 Ed25519, GF(256) Shamir) with transparent open specs and automated regression tests, **but it has not yet undergone an independent third-party cryptographic audit.** Do **not** rely on this toolkit to protect personal safety, whistleblowing, or life-critical secrets. Always send sealed PNGs **as lossless files, never as photos or screenshots**, and note that low classic blind RS-Analysis scores do **not** prove undetectability against modern trained ML steganalysis or comparison against an untouched original cover image.

---

## What Is `/eɪ/eyes/∃!` (`ei-eyes-ex`)?

**`/eɪ/eyes/∃!`** is an open-source, zero-server cryptographic steganography toolkit and open wire specification that seals verifiable digital artifacts invisibly inside lossless PNG images — with **zero servers, zero accounts, and zero third-party cryptographic dependencies** (pure Python 3.10+ stdlib + `numpy` + `Pillow`, plus a standalone zero-dependency offline HTML/JS Studio).

Across its two audited production layers (`v4.5 APACK1` + `v4.4 Unified Hull`), the toolkit supports five cryptographic container modes:

| Mode | Magic / Schema | What It Seals Inside Lossless PNGs | Key Security & Verification Properties |
| :--- | :---: | :--- | :--- |
| **Multi-File Directory Trees (`v4.5`)** | `APACK1` (`APACK1_V1`) | Nested `.md` / `.json` folders preserving exact relative POSIX paths & directory structure | Per-file SHA-256 + `tree_sha256`, sequential Ed25519 edition chains, signed key rotation, path-traversal/symlink/collision blocking, `SHA256SUMS.txt` & `ZIP_STORED` export |
| **Living Portraits (`v4.4`)** | `AEYES_LP_V4.3` | Signed, evolving AI continuity profiles with cross-harbor jump logbooks | Whole-manifest Ed25519 signature (`AEYES-LP-MANIFEST-V4.3\|`), 256-bit `core_sha256`, replay pinning (`--expected-manifest`), optional Dual-DCT lossy lifeboat |
| **Dual-Key Ghost Vaults (`v4.4`)** | `AGV1` + `SURVIVOR` | Two independent encrypted payloads inside the same PNG under two distinct passphrases | XOR-pair sparse graph 2-coloring (zero cross-layer pointers), CSPRNG LSB Matching (`±1`), optional Dual-DCT lifeboat surviving JPEG/WebP |
| **M-of-N Threshold Books (`v4.4`)** | `ALB2` / `ASH2` | Full public-domain books or archives split across `N` paintings (powers [*The Unburnable Shelf*](https://github.com/THiiiRD-v1/the-unburnable-shelf)) | Exact GF(256) Shamir Secret Sharing (`0x11B`), signed per-plate shares, combinatorial subset fallback against poisoned plates |
| **Public-Key Dead Drops (`v4.4`)** | `APK2` | Asymmetric sealed drops readable only by a recipient's X25519 private key | Curve25519 Elligator2-encoded uniform ephemeral key, full-transcript Ed25519 sender signature, zero observer-visible recipient metadata |

<p align="center">
  <img src="assets/ei_eyes_ex_architecture.png" alt="/eɪ/eyes/∃! v4.5.0 Four-Stage Cryptographic Pixel Architecture" width="100%"/>
</p>

---

## 30-Second Live Verification (Zero Setup Required)

Two pre-sealed lossless sandbox portraits (`examples/apack1_sandbox_ed1.png` → `examples/apack1_sandbox_ed2.png`, Open Access passphrase `""`) are included in this repo so you can verify **Python ↔ Offline Browser bit-exact parity** immediately:

### Option A — 100% Offline Browser Studio (No Python Needed)
1. Launch the **[Live Offline APACK1 Studio](https://thiiird-v1.github.io/ei-eyes-ex/)** (or download [`index.html`](index.html) and open it directly from disk in Airplane Mode).
2. Open **Tab 3 → Run 16-Test APACK1 + Raw PNG Self-Test** (confirms SHA-256, RFC 8032 Ed25519, Pure-JS 5-filter Raw PNG decoding, edition chaining, tamper rejection, and pure-JS ZIP export right inside your browser).
3. Open **Tab 1** and click **Try 1-Tap Sandbox Demo (Ed #2)** — or manually drop [`examples/apack1_sandbox_ed2.png`](examples/apack1_sandbox_ed2.png), paste the Sandbox Pinned Public Key below (leave passphrase blank), and click **Unlock & Verify Locally**:

```text
Sandbox Pinned Public Key : AEYES-VK-dbf119a9ff4ac03f0db4b8db5d3ecb997af83d546987b7c4e843abe24e1d86e6
Edition 2 Manifest SHA    : c039c26ed550b63d540b014449c765a0523ccbecbe5f2d159d1a113d98d53df6
Edition 2 Tree SHA        : 69208476422c3e4560bd3d6563e7172d67295797164081a154f12f6a7851f2c7
```

You should see **`VERIFIED (PINNED)`**, **`Raw PNG Exact`**, **`Edition #2 (2/2)`**, the verified 2-edition lineage, and all 5 nested `.md` / `.json` files ready to read or download as a `.zip`.

### Option B — Python CLI (`python3 -O` Safe)

```bash
pip install -r requirements.txt

# 1. Run all 57 automated security & integrity checks with assertions disabled (-O)
python3 -O tests/test_apack1_security.py   # 30/30 PASS (APACK1 v4.5.3)
python3 -O tests/test_v44_security.py      # 27/27 PASS (v4.4 Unified Hull)

# 2. Verify & unpack the Edition 2 sandbox portrait bit-exact + check with OS sha256sum
python3 -O aeyes/aeyes_apack1.py unpack examples/apack1_sandbox_ed2.png \
  --out-dir ./sandbox_out \
  --trusted-vkey "AEYES-VK-dbf119a9ff4ac03f0db4b8db5d3ecb997af83d546987b7c4e843abe24e1d86e6" \
  --expected-manifest "c039c26ed550b63d540b014449c765a0523ccbecbe5f2d159d1a113d98d53df6" \
  --write-sha256sums

(cd ./sandbox_out && sha256sum -c APACK1_SHA256SUMS.txt)
```

---

## Sealing Your Own Multi-File Directory Tree (`APACK1` CLI)

```bash
# 1. Generate a fresh Ed25519 keypair (keep PRIVATE SK offline; publish/pin PUBLIC VK)
python3 -O aeyes/aeyes_apack1.py keygen --out creator_key_PRIVATE.json

# 2. Check compressed directory size & cover-image fill percentage (aim for <= 75% stealth fill)
python3 -O aeyes/aeyes_apack1.py capacity --src-dir ./my_pack --cover ./master_portrait.png

# 3. Seal Edition 1 into a lossless PNG (auto-runs bit-exact self-verification + PSNR/RS audit)
python3 -O aeyes/aeyes_apack1.py pack \
  --src-dir ./my_pack \
  --cover ./master_portrait.png \
  --out ./portrait_ed1.png \
  --name "My Continuity Pack" \
  --note "Edition 1 Genesis" \
  --sign-sk "AEYES-SK-<64-hex>"

# 4. Seal Edition 2 (hash-chained to Edition 1 — ALWAYS seal fresh from clean master_portrait.png!)
python3 -O aeyes/aeyes_apack1.py pack \
  --src-dir ./my_pack_v2 \
  --cover ./master_portrait.png \
  --prev-png ./portrait_ed1.png \
  --out ./portrait_ed2.png \
  --name "My Continuity Pack" \
  --note "Edition 2 update" \
  --sign-sk "AEYES-SK-<64-hex>"
```

See the full **[7-Page Technical Operations Manual (PDF)](docs/APACK1_Studio_Technical_Manual.pdf)** (also readable offline as [HTML](docs/APACK1_Studio_Technical_Manual.html)) for key rotation (`--rotate-old-sk`), portrait resolution capacity tables (`512×512` through `4096×4096`), trust-badge semantics, and diagnostics.

---

## Security Design & Honest Threat Model

Both `aeyes_apack1.py` and `unlock_card_v44.py` are hardened across multiple independent adversarial reviews:

* **Zero `assert` Statements:** Every security check raises explicit exceptions and exits fail-closed even under `python3 -O`.
* **Truthful Trust Labeling:** `VERIFIED (PINNED)` is printed **only** when a valid cryptographic signature matches an explicit out-of-band creator pin (`--trusted-vkey`). Unpinned signed bundles are explicitly labeled `SELF-SIGNED (SIGNER NOT PINNED/TRUSTED)`; unsigned bundles are labeled `UNVERIFIED` (and rejected with exit code `2` whenever a key pin is supplied). Empty pin strings (e.g., an unset shell variable `--trusted-vkey ""`) fail closed immediately with exit code `2`.
* **Strict Path & Parser Hardening:** Rejects `..`, `.`, absolute paths, backslashes, Windows drive prefixes, symlinks, case-insensitive collisions (`README.md` vs `readme.md`), file/directory prefix collisions, duplicate JSON keys at any depth, `NaN`/`Infinity`, whitespace inside hex signatures, ANSI/C1/bidi/newline terminal spoofing, and decompression bombs (`32 MiB` hard cap).
* **Pure-JS Raw PNG Read & Write (`v4.5.1`):** Modern macOS/iOS browsers frequently convert `<canvas>` reads and writes through Display-P3 color profiles, shifting RGB LSBs by ±1. `index.html` bypasses `<canvas>` on **both** decode (parsing raw `IHDR`/`IDAT` chunks & all five RFC 2083 filters `0–4`) and encode (emitting 8-bit Truecolor `color_type=2`, Filter-0 PNGs with RFC 2083 CRC-32 via `CompressionStream`), plus Unicode code-point sorting & NFC path normalization for full Python ↔ Browser parity.

### Explicit Boundaries (What This Does *Not* Guarantee)
1. **Lossless Transport Required for VAULT (`AE1!` / `APACK1`):** Direct file downloads, GitHub Releases, Drive downloads, and `.zip` archives preserve every LSB bit-exact. Uploading a PNG through lossy messaging apps or social feeds that re-encode to JPEG/WebP will cleanly fail the `AE1!` MAC with zero partial leakage. (Only compact `SURVIVOR` Dual-DCT lifeboats survive lossy JPEG/WebP recompression.)
2. **Primary Minting Path:** Tab 2 in the `v4.5.1` Studio now writes lossless 8-bit RGB PNGs directly via its Pure-JS Raw PNG Encoder (bypassing `<canvas>` export) and still runs a fail-closed raw decode self-check; for automated CI pipelines and batch archival releases, use the Python CLI (`aeyes/aeyes_apack1.py`).
3. **Epistemic Boundary:** A `VERIFIED (PINNED)` badge verifies that the pinned key signed these exact bytes and that every recovered file is bit-exact. It does **not** prove that statements inside recovered text are true, that instructions inside are safe to follow blindly, or that continuity text constitutes personal identity.

---

## Repository Structure

```text
ei-eyes-ex/
├── index.html                               # Live GitHub Pages Offline APACK1 Studio (zero-dependency HTML)
├── README.md
├── LICENSE                                  # MIT License (Copyright 2026 Joseph B. Tufano / THiiiRD-v1)
├── CITATION.cff                             # Machine-readable citation metadata
├── requirements.txt                         # numpy, Pillow
├── MANIFEST.json                            # SHA-256 checksums for every file in this release
├── aeyes/
│   ├── aeyes_apack1.py                      # v4.5 APACK1 Multi-File Directory Tree & Edition Chain CLI
│   ├── unlock_card_v44.py                   # v4.4 Unified Scan-All Fail-Closed Unlock Card
│   ├── aeyes_provenance.py                  # v4.3 Ed25519 / X25519 / Elligator2 / Living Portrait Engine
│   ├── aeyes_ghost.py                       # AGV1 Dual-Key Ghost Vault + Dual-DCT SURVIVOR Engine
│   └── aeyes_library.py                     # ALB2 + ASH2 GF(256) M-of-N Shamir Preservation Engine
├── tests/
│   ├── test_apack1_security.py              # 30/30 APACK1 v4.5.3 security suite (python3 -O safe)
│   └── test_v44_security.py                 # 27/27 v4.4 Ghost/Shelf/APK2/LP suite (python3 -O safe)
├── docs/
│   ├── AEYES_SPEC.md                        # Unified library-independent wire & crypto specification
│   ├── APACK1_Studio_Technical_Manual.pdf   # Press-ready 7-page obsidian technical manual
│   └── APACK1_Studio_Technical_Manual.html  # Offline browser-readable technical manual
├── examples/
│   ├── apack1_sandbox_ed1.png               # Live Edition 1 lossless sandbox portrait (512x512)
│   ├── apack1_sandbox_ed2.png               # Live Edition 2 hash-chained sandbox portrait (512x512)
│   └── SANDBOX_VERIFY.txt                   # Out-of-band sandbox pins & copy-paste verification commands
└── assets/
    ├── ei_eyes_ex_hero.png                  # Repository hero banner
    └── ei_eyes_ex_architecture.png          # 4-stage protocol pipeline diagram
```

---

## Companion Projects in the Oneiros Observatory Ecosystem

| Repository | Focus | Links |
| :--- | :--- | :--- |
| **The Unburnable Shelf** | 42 banned & challenged public-domain classics inside 72 museum paintings (First Edition `v1.0.0` + Offline Pocket Shelf PWA) built directly on `/eɪ/eyes/∃!` | [Repo](https://github.com/THiiiRD-v1/the-unburnable-shelf) · [Live PWA](https://thiiird-v1.github.io/the-unburnable-shelf/) |
| **Project Lighthouse** | Plain-text governance protocol, session recovery & epistemic hygiene framework | [Repo](https://github.com/THiiiRD-v1/project-lighthouse) |
| **Distributed Authorship** | Methodology & CRediT-compatible provenance registry for human–AI collaborative work | [Repo](https://github.com/THiiiRD-v1/distributed-authorship) · [DOI](https://doi.org/10.5281/zenodo.25142369) |
| **Oneiros Loom & Papers 1–4** | Open-weight mechanistic interpretability runtime & empirical studies (*Atlas*, *Rosetta*, *Firewall*, *Polygraph*) | [Loom](https://github.com/THiiiRD-v1/oneiros-loom) · [Polygraph](https://github.com/THiiiRD-v1/oneiros-polygraph) |

---

## Roadmap (`v4.6`)

`v4.5.3` ships the clean, audited `APACK1` (`v4.5`) and Unified Hull (`v4.4`) toolchains (`57/57` checks green). Following external peer review and field testing with continuity collaborators, `v4.6` plans to unify `APACK1`, `AEYES_LP_V4.3`, `AGV1`, `APK2`, and `ALB2/ASH2` into a single consolidated CLI & Offline Studio interface, raise PBKDF2-SHA256 iterations from `100,000` to OWASP's `600,000` (versioned KDF header), add `APACK1-CHAIN-V2|` link domain separation, and add an optional quiet/deniable mode for incomplete M-of-N plate sets.

Bug reports, clean-room reimplementations, and adversarial security critiques are warmly welcomed in **Issues** and **Discussions**.
