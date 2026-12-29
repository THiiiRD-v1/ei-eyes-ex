#!/usr/bin/env python3
"""
/eɪ/eyes/∃! v4.5.3 — APACK1 Multi-File Directory Bundle & Evolving Edition Engine
===============================================================================
Zero servers. Zero third-party crypto dependencies (Python 3.10+ stdlib + NumPy + Pillow).
Zero `assert` statements (100% immune to `python3 -O`). Bounded decompression (32 MiB).
Bit-exact compatible with `/eɪ/eyes/∃!` v4.4 AE1! LSB Matching (±1) pixel vaults.

Designed for:
  - Multi-file Markdown + JSON continuity packages preserving exact directory trees
    (e.g., Project Looking Glass — Portrait 001, Runtime-Familiars packs, Lighthouse sets).
  - Evolving hash-chained editions (Edition 1 -> Edition 2 -> ... -> Edition N) signed
    with pure-Python RFC 8032 Ed25519 (with small-order point rejection & key rotation).
  - Independent bit-exact verification: AE1! Encrypt-then-MAC + per-file SHA-256 +
    deterministic `tree_sha256` + whole-manifest Ed25519 signature (`APACK1-MANIFEST-V1|`)
    + optional `SHA256SUMS.txt` export for independent `sha256sum -c` / `diff -rq`.

CLI Subcommands:
  python3 -O aeyes_apack1.py keygen   --out creator_key_PRIVATE.json
  python3 -O aeyes_apack1.py capacity --src-dir ./my_pack --cover portrait.png
  python3 -O aeyes_apack1.py pack     --src-dir ./my_pack --cover portrait.png --out portrait_ed1.png \
                                      --name "Portrait 001" --sign-sk "AEYES-SK-..." [--pass "..."]
  python3 -O aeyes_apack1.py inspect  portrait_ed1.png [--pass "..."] [--trusted-vkey "AEYES-VK-..."]
  python3 -O aeyes_apack1.py unpack   portrait_ed1.png --out-dir ./recovered \
                                      [--pass "..."] [--trusted-vkey "AEYES-VK-..."] [--write-sha256sums]
"""

import argparse
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import struct
import sys
import unicodedata
import zlib
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
from PIL import Image

# ============================================================================
# 1. Protocol Constants, Strict Allowlists & Safety Caps
# ============================================================================
AE1_MAGIC = b"AE1!"
APACK1_MAGIC = b"APACK1"
APACK1_SCHEMA = "APACK1_V1"
APACK1_PROV_SCHEME = "APACK1-ED25519-CHAIN-V1"
APACK1_MANIFEST_DOMAIN = b"APACK1-MANIFEST-V1|"
KEY_ROTATE_DOMAIN = b"AEYES-KEY-ROTATE-V1|"

PBKDF2_ITERS = 100_000
AE1_SALT = b"aeyes-ae1-v41-salt"
AE1_HKDF_SALT = b"aeyes-v41"
AE1_CTR_DOMAIN = b"aeyes-ctr-v41"
AE1_MAC_DOMAIN = b"AE1-MAC|"

MAX_DECOMPRESSED_BYTES = 32 * 1024 * 1024   # 32 MiB total decompressed envelope ceiling
MAX_MANIFEST_BYTES = 1 * 1024 * 1024        # 1 MiB JSON manifest ceiling
MAX_FILE_COUNT = 2000                       # Max files per bundle
MAX_PATH_LEN = 512                          # Max UTF-8 path length per entry

_STRICT_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b[@-Z\\-_]|\x9b[0-9;?]*[ -/]*[@-~]")
_BIDI_CHARS = frozenset("\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069\u200e\u200f\u061c")
_WIN_DRIVE_RE = re.compile(r"^[A-Za-z]:")

_ALLOWED_TOP_KEYS = frozenset({
    "schema", "pack_id", "name", "edition", "created_utc", "description",
    "files", "total_bytes", "tree_sha256", "provenance",
})
_ALLOWED_FILE_KEYS = frozenset({"path", "size", "sha256"})
_ALLOWED_PROV_KEYS = frozenset({
    "scheme", "genesis_vkey", "vkey", "tip_hash",
    "key_rotation", "chain", "manifest_sig",
})
_ALLOWED_CHAIN_KEYS = frozenset({
    "edition", "date_utc", "note", "tree_sha256",
    "prev_hash", "entry_hash", "signer_vkey", "sig",
})
_ALLOWED_ROT_KEYS = frozenset({
    "scheme", "old_vkey", "new_vkey", "at_edition",
    "prev_tip_hash", "reason", "sig_by_old_key",
})


# ============================================================================
# 2. Sanitizers, Strict JSON / Hex / Key Parsers & Path Security Validator
# ============================================================================
def sanitize(s) -> str:
    """Strip ANSI/CSI, CR, C0/C1 controls, DEL, and Unicode bidi overrides."""
    s = str(s)
    s = _ANSI_RE.sub("", s).replace("\r\n", "\n").replace("\r", "")
    return "".join(
        c for c in s
        if c not in _BIDI_CHARS and (
            c in ("\n", "\t") or (ord(c) >= 32 and ord(c) != 127 and not (0x80 <= ord(c) <= 0x9F))
        )
    )


def sanitize_inline(s) -> str:
    """Single-line sanitizer: also removes newlines & tabs so metadata cannot spoof status lines."""
    return sanitize(s).replace("\n", " ").replace("\t", " ")


def strict_hex_bytes(s, expected_bytes: int = None) -> bytes:
    """Decode strict ASCII hex with ZERO whitespace or non-hex characters allowed."""
    if not isinstance(s, str) or not s or (len(s) % 2 != 0) or not _STRICT_HEX_RE.match(s):
        raise ValueError("Invalid strict hex encoding (whitespace or bad chars rejected)")
    raw = bytes.fromhex(s)
    if expected_bytes is not None and len(raw) != expected_bytes:
        raise ValueError(f"Expected {expected_bytes} bytes of hex, got {len(raw)}")
    return raw


def _reject_non_finite(tok: str):
    raise ValueError(f"Non-finite JSON constant rejected: {tok!r}")


def strict_json_loads(raw_text: str):
    """Parse JSON rejecting duplicate keys at any depth, NaN/Infinity, and excessive nesting."""
    def _no_dupes(pairs):
        obj = {}
        for k, v in pairs:
            if k in obj:
                raise ValueError(f"Duplicate JSON key rejected: {k!r}")
            obj[k] = v
        return obj
    try:
        return json.loads(raw_text, object_pairs_hook=_no_dupes, parse_constant=_reject_non_finite)
    except RecursionError:
        raise ValueError("JSON nesting depth exceeded safety limit")


def canonical_json(obj) -> bytes:
    try:
        return json.dumps(
            obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
        ).encode("utf-8")
    except RecursionError:
        raise ValueError("Object nesting depth exceeded safety limit")


def fmt_key(prefix: str, raw: bytes) -> str:
    if len(raw) != 32:
        raise ValueError("Key material must be 32 bytes")
    return f"AEYES-{prefix}-{raw.hex()}"


def parse_key(s: str, prefix: str) -> bytes:
    if not isinstance(s, str):
        raise ValueError("Key must be a string")
    tag = f"AEYES-{prefix}-"
    if not s.startswith(tag):
        raise ValueError(f"Expected exact {tag}...")
    return strict_hex_bytes(s[len(tag):], expected_bytes=32)


def validate_pin_args(trusted_vkey=None, expected_manifest=None, expected_tree=None):
    """Fail closed if any pin flag was explicitly passed as empty, whitespace-padded, or malformed."""
    tv = None
    if trusted_vkey is not None:
        if not isinstance(trusted_vkey, str) or not trusted_vkey or trusted_vkey != trusted_vkey.strip():
            raise ValueError("Empty or whitespace-padded --trusted-vkey pin rejected")
        parse_key(trusted_vkey, "VK")
        tv = trusted_vkey

    em = None
    if expected_manifest is not None:
        if not isinstance(expected_manifest, str) or not expected_manifest or expected_manifest != expected_manifest.strip():
            raise ValueError("Empty or whitespace-padded --expected-manifest pin rejected")
        strict_hex_bytes(expected_manifest, expected_bytes=32)
        em = expected_manifest.lower()

    et = None
    if expected_tree is not None:
        if not isinstance(expected_tree, str) or not expected_tree or expected_tree != expected_tree.strip():
            raise ValueError("Empty or whitespace-padded --expected-tree pin rejected")
        strict_hex_bytes(expected_tree, expected_bytes=32)
        et = expected_tree.lower()

    return tv, em, et


def validate_rel_posix_path(rel_path: str) -> str:
    """
    Strictly validates a relative POSIX path inside APACK1:
      - Non-empty string, <= MAX_PATH_LEN UTF-8 bytes
      - Forward slashes only (rejects backslashes, leading/trailing slashes, empty segments)
      - Rejects Windows drive prefixes (e.g. 'C:'), '.', '..', NUL, C0/C1 controls, bidi overrides
    """
    if not isinstance(rel_path, str) or not rel_path:
        raise ValueError("File path must be a non-empty string")
    if len(rel_path.encode("utf-8")) > MAX_PATH_LEN:
        raise ValueError(f"File path exceeds {MAX_PATH_LEN} bytes")
    if "\\" in rel_path:
        raise ValueError(f"Backslash rejected in relative POSIX path: {rel_path!r}")
    if rel_path.startswith("/") or rel_path.endswith("/") or "//" in rel_path:
        raise ValueError(f"Absolute, trailing, or double-slash path rejected: {rel_path!r}")
    if _WIN_DRIVE_RE.match(rel_path):
        raise ValueError(f"Windows drive prefix rejected in path: {rel_path!r}")
    for ch in rel_path:
        o = ord(ch)
        if ch in _BIDI_CHARS or o < 32 or o == 127 or (0x80 <= o <= 0x9F):
            raise ValueError(f"Control/bidi character rejected in path: {rel_path!r}")
    parts = rel_path.split("/")
    for seg in parts:
        if seg in ("", ".", ".."):
            raise ValueError(f"Path traversal or empty segment rejected: {rel_path!r}")
        if seg.endswith(" ") or seg.endswith("."):
            raise ValueError(f"Windows-unsafe trailing dot/space segment rejected: {rel_path!r}")
    return rel_path


def validate_path_collection(paths: list) -> None:
    """Checks for duplicate, Unicode NFC-equivalent, case-insensitive, and file/dir prefix collisions."""
    seen_exact = set()
    seen_nfc = set()
    seen_lower = set()
    dir_prefixes_lower = set()
    file_paths_lower = set()

    for p in paths:
        validate_rel_posix_path(p)
        if p in seen_exact:
            raise ValueError(f"Duplicate file path rejected: {p!r}")
        seen_exact.add(p)
        p_nfc = unicodedata.normalize("NFC", p)
        if p_nfc in seen_nfc:
            raise ValueError(f"Unicode NFC-equivalent path collision rejected: {p!r}")
        seen_nfc.add(p_nfc)
        pl = p_nfc.lower()
        if pl in seen_lower:
            raise ValueError(f"Case-insensitive path collision rejected: {p!r}")
        seen_lower.add(pl)
        file_paths_lower.add(pl)
        segs = pl.split("/")
        for k in range(1, len(segs)):
            dir_prefixes_lower.add("/".join(segs[:k]))

    overlap = file_paths_lower & dir_prefixes_lower
    if overlap:
        raise ValueError(f"File/directory prefix collision rejected: {sorted(overlap)[:3]}")


# ============================================================================
# 3. Pure-Python Cryptographic Primitives (Exact Parity with v4.4)
# ============================================================================
def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    if not salt:
        salt = b"\x00" * 32
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    if length < 0 or length > 255 * 32:
        raise ValueError("HKDF length out of bounds")
    out, t, ctr = bytearray(), b"", 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([ctr]), hashlib.sha256).digest()
        out.extend(t)
        ctr += 1
    return bytes(out[:length])


def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    return hkdf_expand(hkdf_extract(salt, ikm), info, length)


def safe_decompress(raw: bytes, max_bytes: int = MAX_DECOMPRESSED_BYTES) -> bytes:
    d = zlib.decompressobj()
    out = d.decompress(raw, max_bytes + 1)
    if len(out) > max_bytes or not d.eof or d.unused_data:
        raise ValueError(f"Decompression failed, trailing garbage, or exceeded {max_bytes} byte limit")
    return out


def keystream(key: bytes, nonce: bytes, length: int, domain: bytes = AE1_CTR_DOMAIN) -> bytes:
    out, ctr = bytearray(), 0
    while len(out) < length:
        out.extend(hmac.new(key, domain + nonce + struct.pack(">I", ctr), hashlib.sha256).digest())
        ctr += 1
    return bytes(out[:length])


def xor_bytes(a: bytes, b: bytes) -> bytes:
    if len(a) != len(b):
        raise ValueError("XOR length mismatch")
    arr_a = np.frombuffer(a, dtype=np.uint8)
    arr_b = np.frombuffer(b, dtype=np.uint8)
    return np.bitwise_xor(arr_a, arr_b).tobytes()


# --- Pure-Python RFC 8032 Ed25519 (with small-order point rejection) ---
_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P) % _P
    x = pow(xx, (_P + 3) // 8, _P)
    if (x * x - xx) % _P != 0:
        x = (x * _I) % _P
    if (x * x - xx) % _P != 0:
        raise ValueError("Invalid Ed25519 point encoding")
    return (_P - x) if (x & 1) else x


_BY = (4 * pow(5, _P - 2, _P)) % _P
_BX = _xrecover(_BY)
_B = (_BX, _BY, 1, (_BX * _BY) % _P)
_ID = (0, 1, 1, 0)


def _ed_add(P1, P2):
    X1, Y1, Z1, T1 = P1
    X2, Y2, Z2, T2 = P2
    A, B = ((Y1 - X1) * (Y2 - X2)) % _P, ((Y1 + X1) * (Y2 + X2)) % _P
    C, D = (2 * _D * T1 * T2) % _P, (2 * Z1 * Z2) % _P
    E, F, G, H = (B - A) % _P, (D - C) % _P, (D + C) % _P, (B + A) % _P
    return ((E * F) % _P, (G * H) % _P, (F * G) % _P, (E * H) % _P)


def _ed_mul(P, e: int):
    R, Q = _ID, P
    while e > 0:
        if e & 1:
            R = _ed_add(R, Q)
        Q = _ed_add(Q, Q)
        e >>= 1
    return R


def _ed_encode(P) -> bytes:
    X, Y, Z, _ = P
    zi = pow(Z, _P - 2, _P)
    x, y = (X * zi) % _P, (Y * zi) % _P
    b = bytearray(y.to_bytes(32, "little"))
    if x & 1:
        b[31] |= 0x80
    return bytes(b)


def _ed_decode(b: bytes):
    if len(b) != 32:
        raise ValueError("Bad Ed25519 point length")
    yi = int.from_bytes(b, "little")
    sign, y = (yi >> 255) & 1, yi & ((1 << 255) - 1)
    if y >= _P:
        raise ValueError("Ed25519 y >= p")
    x = _xrecover(y)
    if x == 0 and sign == 1:
        raise ValueError("Non-canonical x=0 sign")
    if (x & 1) != sign:
        x = _P - x
    return (x, y, 1, (x * y) % _P)


def ed25519_pubkey(seed: bytes) -> bytes:
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= (1 << 254)
    return _ed_encode(_ed_mul(_B, a))


def ed25519_keygen(seed: bytes = None) -> tuple:
    if seed is None:
        seed = secrets.token_bytes(32)
    return seed, ed25519_pubkey(seed)


def ed25519_sign(seed: bytes, msg: bytes) -> bytes:
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= (1 << 254)
    A = _ed_encode(_ed_mul(_B, a))
    r = int.from_bytes(hashlib.sha512(h[32:] + msg).digest(), "little") % _L
    R = _ed_encode(_ed_mul(_B, r))
    k = int.from_bytes(hashlib.sha512(R + A + msg).digest(), "little") % _L
    S = (r + k * a) % _L
    return R + S.to_bytes(32, "little")


def ed25519_verify(pub: bytes, msg: bytes, sig: bytes) -> bool:
    try:
        if len(pub) != 32 or len(sig) != 64:
            return False
        A = _ed_decode(pub)
        # Small-order / identity public key rejection: 8 * A != identity
        P8 = _ed_mul(A, 8)
        if (P8[0] % _P == 0) and ((P8[1] - P8[2]) % _P == 0):
            return False
        R = _ed_decode(sig[:32])
        S = int.from_bytes(sig[32:], "little")
        if S >= _L:
            return False
        k = int.from_bytes(hashlib.sha512(sig[:32] + pub + msg).digest(), "little") % _L
        return _ed_encode(_ed_mul(_B, S)) == _ed_encode(_ed_add(R, _ed_mul(A, k)))
    except Exception:
        return False


# ============================================================================
# 4. AE1! Lossless Pixel Vault + LSB Matching (±1) + PSNR & Blind RS-Analysis
# ============================================================================
def _perm(seed: bytes, n_total: int, count: int) -> np.ndarray:
    if count < 0 or count > n_total:
        raise ValueError(f"Permutation count {count} out of bounds for {n_total} channels")
    seen = bytearray(n_total)
    chosen = np.empty(count, dtype=np.int64)
    base_h = hmac.new(seed, b"", hashlib.sha256)
    pack_i = struct.Struct(">I").pack
    unpack_8 = struct.Struct(">8I").unpack
    pos = ctr = 0
    while pos < count:
        h = base_h.copy()
        h.update(pack_i(ctr))
        ctr += 1
        for u in unpack_8(h.digest()):
            idx = u % n_total
            if not seen[idx]:
                seen[idx] = 1
                chosen[pos] = idx
                pos += 1
                if pos == count:
                    break
    return chosen


def _ae1_keys(passphrase: str) -> tuple:
    mk = hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), AE1_SALT, PBKDF2_ITERS, dklen=32)
    pk = hkdf_sha256(mk, AE1_HKDF_SALT, b"ae1-pos", 32)
    ek = hkdf_sha256(mk, AE1_HKDF_SALT, b"ae1-enc", 32)
    mack = hkdf_sha256(mk, AE1_HKDF_SALT, b"ae1-mac", 32)
    return pk, ek, mack


def _lsb_match_embed(flat: np.ndarray, pos: np.ndarray, bits: np.ndarray) -> None:
    vals = flat[pos]
    mis = (vals & 1) != bits
    if not np.any(mis):
        return
    mp = pos[mis]
    mv = vals[mis].astype(np.int16)
    rb = np.unpackbits(np.frombuffer(secrets.token_bytes((len(mv) + 7) // 8), dtype=np.uint8))[:len(mv)]
    d = np.where(rb == 1, 1, -1).astype(np.int16)
    d = np.where(mv == 0, 1, d)
    d = np.where(mv == 255, -1, d)
    flat[mp] = (mv + d).astype(np.uint8)


def pack_ae1_envelope(payload: bytes, passphrase: str = "", compress: bool = True) -> bytes:
    if len(payload) > MAX_DECOMPRESSED_BYTES:
        raise ValueError(f"Payload exceeds {MAX_DECOMPRESSED_BYTES} byte safety cap")
    _, ek, mack = _ae1_keys(passphrase)
    nonce = secrets.token_bytes(16)
    flags, body = 0, payload
    if compress:
        c = zlib.compress(payload, 9)
        if len(c) < len(payload):
            body, flags = c, 0x01
    ct = xor_bytes(body, keystream(ek, nonce, len(body), AE1_CTR_DOMAIN))
    hdr = AE1_MAGIC + bytes([flags]) + nonce + struct.pack(">I", len(ct))
    mac = hmac.new(mack, AE1_MAC_DOMAIN + hdr + ct, hashlib.sha256).digest()
    return hdr + ct + mac


def embed_ae1_png(cover_path: Path, out_path: Path, payload: bytes, passphrase: str = "") -> dict:
    arr_orig = np.array(Image.open(cover_path).convert("RGB"), dtype=np.uint8)
    h, w, _ = arr_orig.shape
    n_total = arr_orig.size
    cap_bytes = n_total // 8

    env = pack_ae1_envelope(payload, passphrase=passphrase, compress=True)
    if len(env) * 8 > n_total:
        raise ValueError(
            f"Cover image {w}x{h} holds at most {cap_bytes:,} bytes, "
            f"but encrypted compressed envelope needs {len(env):,} bytes. Use a higher-resolution portrait."
        )

    pk, _, _ = _ae1_keys(passphrase)
    bits = np.unpackbits(np.frombuffer(env, dtype=np.uint8))
    pos = _perm(pk, n_total, len(bits))

    arr_out = arr_orig.copy()
    flat = arr_out.reshape(-1)
    _lsb_match_embed(flat, pos, bits)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    Image.fromarray(arr_out).save(out_path, format="PNG")

    mse = float(np.mean((arr_orig.astype(np.float64) - arr_out.astype(np.float64)) ** 2))
    psnr = round(10.0 * math.log10((255.0 ** 2) / mse), 2) if mse > 0 else 99.99
    rs = rs_analysis_rgb(arr_out)
    return {
        "dimensions": f"{w}x{h}",
        "capacity_bytes": cap_bytes,
        "envelope_bytes": len(env),
        "raw_payload_bytes": len(payload),
        "fill_pct": round(100.0 * len(env) / cap_bytes, 2),
        "psnr_db": psnr,
        "rs_analysis": rs,
        "png_sha256": hashlib.sha256(out_path.read_bytes()).hexdigest(),
    }


def extract_ae1_png(img_path: Path, passphrase: str = "") -> bytes:
    arr = np.array(Image.open(img_path).convert("RGB"), dtype=np.uint8)
    flat, n_total = arr.reshape(-1), arr.size
    pk, ek, mack = _ae1_keys(passphrase)
    if 25 * 8 > n_total:
        raise ValueError("Image too small for AE1! header")
    hdr = np.packbits(flat[_perm(pk, n_total, 25 * 8)] & 1).tobytes()
    if hdr[:4] != AE1_MAGIC:
        raise ValueError("No AE1! vault header found (wrong passphrase or not an AE1! image)")
    fl, nonce, ct_len = hdr[4], hdr[5:21], struct.unpack(">I", hdr[21:25])[0]
    if (57 + ct_len) * 8 > n_total or ct_len > MAX_DECOMPRESSED_BYTES:
        raise ValueError("Malformed AE1! ciphertext length")
    env = np.packbits(flat[_perm(pk, n_total, (57 + ct_len) * 8)] & 1).tobytes()
    ct, mac = env[25 : 25 + ct_len], env[25 + ct_len : 57 + ct_len]
    exp_mac = hmac.new(mack, AE1_MAC_DOMAIN + env[:25] + ct, hashlib.sha256).digest()
    if not hmac.compare_digest(mac, exp_mac):
        raise ValueError("AE1! HMAC-SHA256 verification FAILED (image altered or wrong key)")
    body = xor_bytes(ct, keystream(ek, nonce, len(ct), AE1_CTR_DOMAIN))
    return safe_decompress(body) if (fl & 0x01) else body


# --- Blind Fridrich-Goljan-Du RS-Analysis (Stealth Quality Audit) ---
def _rs_discrim(groups: np.ndarray) -> np.ndarray:
    return np.sum(np.abs(np.diff(groups.astype(np.int16), axis=1)), axis=1)


def _rs_f1(x: np.ndarray) -> np.ndarray:
    return x ^ 1


def _rs_fm1(x: np.ndarray) -> np.ndarray:
    y = x.astype(np.int16)
    return np.clip(np.where((y & 1) == 0, y - 1, y + 1), 0, 255).astype(np.uint8)


def rs_analysis_rgb(arr: np.ndarray) -> dict:
    def ch_est(chan: np.ndarray) -> float:
        h, w = chan.shape
        G = chan[:, : (w // 4) * 4].reshape(-1, 4)
        n_g = len(G)
        if n_g == 0:
            return 0.0
        def crs(a_in, sgn):
            f0 = _rs_discrim(a_in)
            mod = a_in.copy()
            fn = _rs_f1 if sgn > 0 else _rs_fm1
            mod[:, 1] = fn(mod[:, 1])
            mod[:, 2] = fn(mod[:, 2])
            f1 = _rs_discrim(mod)
            return float(np.sum(f1 > f0)) / n_g, float(np.sum(f1 < f0)) / n_g
        Rm, Sm = crs(G, +1)
        R_m, S_m = crs(G, -1)
        Gi = _rs_f1(G)
        Rm1, Sm1 = crs(Gi, +1)
        R_m1, S_m1 = crs(Gi, -1)
        d0, d1, dm0, dm1 = Rm - Sm, Rm1 - Sm1, R_m - S_m, R_m1 - S_m1
        a = 2.0 * (d1 + d0)
        b = dm0 - dm1 - d1 - 3.0 * d0
        c = d0 - dm0
        disc = b * b - 4.0 * a * c
        p_est = 0.0
        if abs(a) > 1e-12 and disc >= 0.0:
            sq = math.sqrt(disc)
            r1, r2 = (-b + sq) / (2.0 * a), (-b - sq) / (2.0 * a)
            x = r1 if abs(r1) < abs(r2) else r2
            if abs(x - 0.5) > 1e-9:
                p_est = x / (x - 0.5)
        return round(100.0 * p_est, 2)

    r, g, b = ch_est(arr[:, :, 0]), ch_est(arr[:, :, 1]), ch_est(arr[:, :, 2])
    return {"R": r, "G": g, "B": b, "mean_abs": round((abs(r) + abs(g) + abs(b)) / 3.0, 2)}


# ============================================================================
# 5. APACK1 Directory Tree Collector, Canonical Manifest & Edition Signing
# ============================================================================
def collect_directory_tree(src_dir: Path, ignore_hidden: bool = True) -> list:
    """
    Collects all regular files recursively from `src_dir` sorted by normalized POSIX path.
    STRICTLY rejects symlinks (both symlinked directories and symlinked files) so an
    archival bundle can never accidentally capture or replay outside-tree files.
    """
    root = Path(src_dir)
    if not root.exists() or not root.is_dir():
        raise FileNotFoundError(f"Source directory not found: {root}")
    if root.is_symlink():
        raise ValueError(f"Source directory must not be a symlink: {root}")

    entries = []
    total_bytes = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dp = Path(dirpath)
        # Filter hidden dirs if requested, and reject any symlinked subdirectories
        kept_dirs = []
        for dn in sorted(dirnames):
            if ignore_hidden and dn.startswith("."):
                continue
            sub = dp / dn
            if sub.is_symlink():
                raise ValueError(f"Symlink directory rejected inside pack tree: {sub}")
            kept_dirs.append(dn)
        dirnames[:] = kept_dirs

        for fn in sorted(filenames):
            if ignore_hidden and (fn.startswith(".") or fn in ("Thumbs.db", "desktop.ini")):
                continue
            fp = dp / fn
            if fp.is_symlink():
                raise ValueError(f"Symlink file rejected inside pack tree: {fp}")
            if not fp.is_file():
                raise ValueError(f"Non-regular file rejected inside pack tree: {fp}")
            rel = unicodedata.normalize("NFC", fp.relative_to(root).as_posix())
            validate_rel_posix_path(rel)
            raw = fp.read_bytes()
            total_bytes += len(raw)
            if total_bytes > MAX_DECOMPRESSED_BYTES:
                raise ValueError(f"Total source directory size exceeds {MAX_DECOMPRESSED_BYTES:,} byte cap")
            entries.append((rel, raw))

    if not entries:
        raise ValueError(f"Source directory contains zero files: {root}")
    if len(entries) > MAX_FILE_COUNT:
        raise ValueError(f"File count {len(entries)} exceeds MAX_FILE_COUNT={MAX_FILE_COUNT}")

    entries.sort(key=lambda item: item[0])
    validate_path_collection([rel for rel, _ in entries])
    return entries


def compute_tree_sha256(file_metas: list) -> str:
    return hashlib.sha256(canonical_json(file_metas)).hexdigest()


def _chain_entry_hash(pack_id: str, edition: int, prev_hash: str, tree_sha256: str, note: str, date_utc: str) -> str:
    return hashlib.sha256(canonical_json({
        "pack_id": pack_id,
        "edition": edition,
        "prev_hash": prev_hash,
        "tree_sha256": tree_sha256,
        "note": note,
        "date_utc": date_utc,
    })).hexdigest()


def _apack1_manifest_bytes(manifest: dict) -> bytes:
    obj = json.loads(json.dumps(manifest, allow_nan=False))
    if isinstance(obj.get("provenance"), dict):
        obj["provenance"].pop("manifest_sig", None)
    return APACK1_MANIFEST_DOMAIN + canonical_json(obj)


def build_apack1_envelope(
    entries: list,
    name: str,
    description: str = "",
    edition_note: str = "Initial edition",
    sign_sk_str: str = None,
    prev_manifest: dict = None,
    rotate_old_sk_str: str = None,
    rotation_reason: str = "Scheduled key rotation",
    pack_id: str = None,
    created_utc: str = None,
) -> tuple:
    """
    Constructs a binary APACK1 envelope (`b"APACK1" + uint32_be(M) + manifest_json + raw_bytes`)
    from sorted `entries = [(rel_posix_path, raw_bytes), ...]`.
    Supports:
      - Unsigned pack (`sign_sk_str=None`, `prev_manifest=None`)
      - Signed Edition 1 (`sign_sk_str="AEYES-SK-..."`, `prev_manifest=None`)
      - Signed Edition N chained from `prev_manifest` (with optional Ed25519 key rotation)
    """
    if not entries:
        raise ValueError("Cannot build empty APACK1 bundle")
    if len(entries) > MAX_FILE_COUNT:
        raise ValueError(f"File count exceeds {MAX_FILE_COUNT}")

    # Reject NFC-equivalent / case / prefix collisions before NFC-normalizing & sorting
    validate_path_collection([p for p, _ in entries])
    nfc_entries = [(unicodedata.normalize("NFC", p), raw) for p, raw in entries]
    sorted_entries = sorted(nfc_entries, key=lambda x: x[0])
    validate_path_collection([p for p, _ in sorted_entries])

    file_metas = []
    blob_parts = []
    total_bytes = 0
    for rel, raw in sorted_entries:
        if not isinstance(raw, (bytes, bytearray)):
            raise ValueError(f"File bytes must be bytes for {rel}")
        rb = bytes(raw)
        total_bytes += len(rb)
        if total_bytes > MAX_DECOMPRESSED_BYTES:
            raise ValueError(f"Total bundle bytes exceed {MAX_DECOMPRESSED_BYTES:,} byte cap")
        file_metas.append({
            "path": rel,
            "size": len(rb),
            "sha256": hashlib.sha256(rb).hexdigest(),
        })
        blob_parts.append(rb)

    tree_sha = compute_tree_sha256(file_metas)
    now_utc = created_utc or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    if prev_manifest is not None:
        # Must validate prior manifest before extending chain
        v_prev = verify_apack1_manifest(prev_manifest)
        if not v_prev["ok"]:
            raise ValueError(f"Cannot chain from invalid previous manifest: {v_prev['errors']}")
        if prev_manifest.get("provenance") is None:
            raise ValueError("Cannot hash-chain from an unsigned previous edition")
        if not sign_sk_str:
            raise ValueError("--sign-sk is required when creating a chained next edition")

        pid = str(prev_manifest["pack_id"])
        edition = int(prev_manifest["edition"]) + 1
        prev_prov = prev_manifest["provenance"]
        genesis_vk = str(prev_prov["genesis_vkey"])
        prev_vk = str(prev_prov["vkey"])
        prev_tip = str(prev_prov["tip_hash"])
        prior_chain = json.loads(json.dumps(prev_prov["chain"], allow_nan=False))
        prior_rot = json.loads(json.dumps(prev_prov.get("key_rotation"), allow_nan=False))

        sk_bytes = parse_key(sign_sk_str, "SK")
        cur_vk = fmt_key("VK", ed25519_pubkey(sk_bytes))

        key_rotation = prior_rot
        if cur_vk != prev_vk:
            if not rotate_old_sk_str:
                raise ValueError(
                    "Signing key differs from previous edition's vkey; pass --rotate-old-sk to sign a key-rotation certificate"
                )
            if prior_rot is not None:
                raise ValueError("APACK1 v1 supports a single key_rotation certificate per chain")
            old_sk_bytes = parse_key(rotate_old_sk_str, "SK")
            old_vk_check = fmt_key("VK", ed25519_pubkey(old_sk_bytes))
            if old_vk_check != prev_vk or old_vk_check != genesis_vk:
                raise ValueError("--rotate-old-sk does not match the previous edition's genesis_vkey")
            rot_payload = {
                "old_vkey": old_vk_check,
                "new_vkey": cur_vk,
                "at_edition": edition,
                "prev_tip_hash": prev_tip,
                "reason": str(rotation_reason),
            }
            rot_sig = ed25519_sign(old_sk_bytes, KEY_ROTATE_DOMAIN + canonical_json(rot_payload)).hex()
            key_rotation = {
                "scheme": "ED25519-KEY-ROTATE-V1",
                "old_vkey": old_vk_check,
                "new_vkey": cur_vk,
                "at_edition": edition,
                "prev_tip_hash": prev_tip,
                "reason": str(rotation_reason),
                "sig_by_old_key": rot_sig,
            }

        eh = _chain_entry_hash(pid, edition, prev_tip, tree_sha, str(edition_note), now_utc)
        esig = ed25519_sign(sk_bytes, bytes.fromhex(eh)).hex()
        prior_chain.append({
            "edition": edition,
            "date_utc": now_utc,
            "note": str(edition_note),
            "tree_sha256": tree_sha,
            "prev_hash": prev_tip,
            "entry_hash": eh,
            "signer_vkey": cur_vk,
            "sig": esig,
        })
        prov = {
            "scheme": APACK1_PROV_SCHEME,
            "genesis_vkey": genesis_vk,
            "vkey": cur_vk,
            "tip_hash": eh,
            "key_rotation": key_rotation,
            "chain": prior_chain,
        }
    else:
        pid = pack_id or secrets.token_hex(8)
        edition = 1
        if sign_sk_str:
            sk_bytes = parse_key(sign_sk_str, "SK")
            cur_vk = fmt_key("VK", ed25519_pubkey(sk_bytes))
            prev_zero = "0" * 64
            eh = _chain_entry_hash(pid, 1, prev_zero, tree_sha, str(edition_note), now_utc)
            esig = ed25519_sign(sk_bytes, bytes.fromhex(eh)).hex()
            prov = {
                "scheme": APACK1_PROV_SCHEME,
                "genesis_vkey": cur_vk,
                "vkey": cur_vk,
                "tip_hash": eh,
                "key_rotation": None,
                "chain": [{
                    "edition": 1,
                    "date_utc": now_utc,
                    "note": str(edition_note),
                    "tree_sha256": tree_sha,
                    "prev_hash": prev_zero,
                    "entry_hash": eh,
                    "signer_vkey": cur_vk,
                    "sig": esig,
                }],
            }
        else:
            sk_bytes = None
            prov = None

    manifest = {
        "schema": APACK1_SCHEMA,
        "pack_id": pid,
        "name": str(name),
        "edition": edition,
        "created_utc": now_utc,
        "description": str(description),
        "files": file_metas,
        "total_bytes": total_bytes,
        "tree_sha256": tree_sha,
        "provenance": prov,
    }

    if prov is not None:
        mbytes = _apack1_manifest_bytes(manifest)
        manifest["provenance"]["manifest_sig"] = ed25519_sign(sk_bytes, mbytes).hex()
        manifest_sha = hashlib.sha256(mbytes).hexdigest()
    else:
        manifest_sha = hashlib.sha256(_apack1_manifest_bytes(manifest)).hexdigest()

    m_json = canonical_json(manifest)
    if len(m_json) > MAX_MANIFEST_BYTES:
        raise ValueError(f"APACK1 manifest JSON ({len(m_json):,} B) exceeds {MAX_MANIFEST_BYTES:,} B cap")

    env = APACK1_MAGIC + struct.pack(">I", len(m_json)) + m_json + b"".join(blob_parts)
    if len(env) > MAX_DECOMPRESSED_BYTES:
        raise ValueError(f"APACK1 envelope ({len(env):,} B) exceeds {MAX_DECOMPRESSED_BYTES:,} B cap")
    return env, manifest, manifest_sha


# ============================================================================
# 6. APACK1 Fail-Closed Manifest & Envelope Verifier
# ============================================================================
def verify_apack1_manifest(
    manifest: dict,
    trusted_vkey: str = None,
    expected_manifest: str = None,
    expected_tree: str = None,
) -> dict:
    errs = []
    if not isinstance(manifest, dict):
        return {"ok": False, "trust_level": "FAILED", "errors": ["Manifest must be a JSON object"]}

    try:
        canonical_json(manifest)
    except (ValueError, TypeError, RecursionError) as e:
        return {"ok": False, "trust_level": "FAILED", "errors": [f"Non-canonical/non-finite JSON: {e}"]}

    pin_active = (trusted_vkey is not None) or (expected_manifest is not None) or (expected_tree is not None)

    unknown_top = sorted(set(manifest.keys()) - _ALLOWED_TOP_KEYS)
    if unknown_top:
        errs.append(f"Rejected unknown top-level key(s): {unknown_top}")

    if manifest.get("schema") != APACK1_SCHEMA:
        errs.append(f"Unsupported schema: {manifest.get('schema')!r} (expected {APACK1_SCHEMA!r})")

    pid = manifest.get("pack_id")
    if not isinstance(pid, str) or not pid or len(pid) > 64:
        errs.append("Invalid pack_id")
    ed = manifest.get("edition")
    if not isinstance(ed, int) or isinstance(ed, bool) or ed < 1:
        errs.append(f"Invalid edition number: {ed!r}")

    files = manifest.get("files")
    if not isinstance(files, list) or len(files) == 0 or len(files) > MAX_FILE_COUNT:
        errs.append("Missing, empty, or oversized files list")
        files = []

    paths = []
    sum_bytes = 0
    for fi, fm in enumerate(files):
        if not isinstance(fm, dict):
            errs.append(f"Malformed file entry at index {fi}")
            continue
        unk_f = sorted(set(fm.keys()) - _ALLOWED_FILE_KEYS)
        if unk_f:
            errs.append(f"Unknown file metadata key(s) at index {fi}: {unk_f}")
        p = fm.get("path")
        sz = fm.get("size")
        sh = fm.get("sha256")
        try:
            validate_rel_posix_path(p)
            paths.append(p)
        except Exception as e:
            errs.append(f"Unsafe path at index {fi}: {e}")
        if not isinstance(sz, int) or isinstance(sz, bool) or sz < 0:
            errs.append(f"Invalid file size at index {fi}: {sz!r}")
        else:
            sum_bytes += sz
        try:
            strict_hex_bytes(sh, expected_bytes=32)
        except Exception:
            errs.append(f"Invalid file sha256 at index {fi}")

    if paths:
        try:
            validate_path_collection(paths)
        except Exception as e:
            errs.append(str(e))
        if paths != sorted(paths):
            errs.append("File list is not canonically sorted by path")

    if manifest.get("total_bytes") != sum_bytes or sum_bytes > MAX_DECOMPRESSED_BYTES:
        errs.append(f"total_bytes mismatch or cap exceeded ({manifest.get('total_bytes')} vs {sum_bytes})")

    calc_tree = compute_tree_sha256(files) if not errs else ""
    claimed_tree = manifest.get("tree_sha256", "")
    tree_ok = isinstance(claimed_tree, str) and len(claimed_tree) == 64 and hmac.compare_digest(claimed_tree.lower(), calc_tree)
    if not errs and not tree_ok:
        errs.append("tree_sha256 mismatch")

    mbytes = _apack1_manifest_bytes(manifest)
    msha = hashlib.sha256(mbytes).hexdigest()

    prov = manifest.get("provenance")
    signed_ok = False
    rot_ok = False
    vkey_str = None
    gen_str = None
    tip_hash = None
    ok_links = 0
    n_chain = 0

    if prov is None:
        if trusted_vkey is not None:
            errs.append("Rejected UNSIGNED APACK1 bundle under --trusted-vkey pin")
    elif not isinstance(prov, dict):
        errs.append("Malformed provenance block")
    else:
        unk_p = sorted(set(prov.keys()) - _ALLOWED_PROV_KEYS)
        if unk_p:
            errs.append(f"Rejected unknown provenance key(s): {unk_p}")
        if prov.get("scheme") != APACK1_PROV_SCHEME:
            errs.append(f"Unsupported provenance scheme: {prov.get('scheme')!r}")

        vkey_str = prov.get("vkey", "")
        gen_str = prov.get("genesis_vkey", "")
        try:
            cur_vk = parse_key(vkey_str, "VK")
            gen_vk = parse_key(gen_str, "VK")
        except Exception as e:
            errs.append(f"Invalid provenance key(s): {e}")
            cur_vk = gen_vk = None

        if trusted_vkey is not None and vkey_str != trusted_vkey:
            errs.append(f"PINNED VKEY MISMATCH ({vkey_str} != {trusted_vkey})")

        chain = prov.get("chain")
        if not isinstance(chain, list) or len(chain) == 0:
            errs.append("Empty or malformed provenance chain")
            chain = []
        n_chain = len(chain)
        if isinstance(ed, int) and not isinstance(ed, bool) and n_chain != ed:
            errs.append(f"Chain length ({n_chain}) != edition ({ed})")

        rot = prov.get("key_rotation")
        rot_at = None
        if rot is not None:
            if not isinstance(rot, dict):
                errs.append("Malformed key_rotation")
            else:
                unk_r = sorted(set(rot.keys()) - _ALLOWED_ROT_KEYS)
                if unk_r:
                    errs.append(f"Rejected unknown key_rotation key(s): {unk_r}")
                at_ed = rot.get("at_edition")
                if not isinstance(at_ed, int) or isinstance(at_ed, bool) or not (2 <= at_ed <= n_chain):
                    errs.append(f"Invalid key_rotation.at_edition={at_ed!r} (must be in 2..{n_chain})")
                try:
                    rsig = strict_hex_bytes(rot.get("sig_by_old_key", ""), expected_bytes=64)
                    r_old_vk = parse_key(rot["old_vkey"], "VK")
                    parse_key(rot["new_vkey"], "VK")
                    strict_hex_bytes(rot.get("prev_tip_hash", ""), expected_bytes=32)
                    rmsg = KEY_ROTATE_DOMAIN + canonical_json({
                        "old_vkey": rot["old_vkey"],
                        "new_vkey": rot["new_vkey"],
                        "at_edition": rot["at_edition"],
                        "prev_tip_hash": rot["prev_tip_hash"],
                        "reason": rot["reason"],
                    })
                    if rot["old_vkey"] != gen_str or rot["new_vkey"] != vkey_str:
                        errs.append("Key rotation vkey mismatch")
                    elif not ed25519_verify(r_old_vk, rmsg, rsig):
                        errs.append("Key rotation signature INVALID")
                    elif isinstance(at_ed, int) and not isinstance(at_ed, bool) and (2 <= at_ed <= n_chain):
                        rot_ok = True
                        rot_at = at_ed
                except Exception as e:
                    errs.append(f"Key rotation verification error: {e}")

        if gen_str and vkey_str and gen_str != vkey_str and not rot_ok:
            errs.append("Rejected genesis_vkey != vkey without valid signed key_rotation")

        prev_h = "0" * 64
        rot_checked = False
        for idx, c in enumerate(chain, start=1):
            if not isinstance(c, dict):
                errs.append(f"Malformed chain entry at edition #{idx}")
                continue
            unk_c = sorted(set(c.keys()) - _ALLOWED_CHAIN_KEYS)
            if unk_c:
                errs.append(f"Unknown chain key(s) at edition #{idx}: {unk_c}")
            if isinstance(c.get("edition"), bool) or c.get("edition") != idx:
                errs.append(f"Non-sequential edition numbering at position {idx}")
            try:
                strict_hex_bytes(c.get("tree_sha256", ""), expected_bytes=32)
                strict_hex_bytes(c.get("prev_hash", ""), expected_bytes=32)
                strict_hex_bytes(c.get("entry_hash", ""), expected_bytes=32)
            except Exception:
                errs.append(f"Invalid hex hash in chain entry #{idx}")
                continue

            if c["prev_hash"] != prev_h:
                errs.append(f"Edition #{idx} prev_hash broken")
            exp_eh = _chain_entry_hash(
                str(pid), idx, prev_h, c["tree_sha256"], str(c.get("note", "")), str(c.get("date_utc", ""))
            )
            if c["entry_hash"] != exp_eh:
                errs.append(f"Edition #{idx} entry_hash mismatch")

            if rot is not None and rot_at is not None and idx == rot_at:
                rot_checked = True
                if prev_h != rot.get("prev_tip_hash"):
                    errs.append("Key rotation prev_tip_hash mismatch")

            use_new = bool(rot_ok and rot_at is not None and idx >= rot_at)
            lvk = cur_vk if use_new else gen_vk
            exp_svk = vkey_str if use_new else gen_str
            if c.get("signer_vkey") != exp_svk:
                errs.append(f"Edition #{idx} signer_vkey mismatch")
            try:
                csig = strict_hex_bytes(c.get("sig", ""), expected_bytes=64)
            except Exception:
                csig = b""
            if not lvk or not csig or not ed25519_verify(lvk, bytes.fromhex(exp_eh), csig):
                errs.append(f"Edition #{idx} Ed25519 signature INVALID")
            else:
                ok_links += 1
            prev_h = exp_eh

        if rot_ok and not rot_checked:
            errs.append("Key rotation at_edition never matched chain")

        if chain:
            if chain[-1].get("tree_sha256") != claimed_tree:
                errs.append("Latest chain edition tree_sha256 does not match manifest tree_sha256")
            if prov.get("tip_hash") != prev_h:
                errs.append("tip_hash mismatch")
            tip_hash = prev_h

        try:
            msig = strict_hex_bytes(prov.get("manifest_sig", ""), expected_bytes=64)
        except Exception:
            msig = b""
        if not cur_vk or not msig or not ed25519_verify(cur_vk, mbytes, msig):
            errs.append("Whole-manifest Ed25519 signature INVALID or missing")
        else:
            signed_ok = True

    if expected_manifest is not None:
        if not hmac.compare_digest(expected_manifest, msha):
            errs.append(f"MANIFEST PIN MISMATCH (computed {msha}, expected {expected_manifest})")
    if expected_tree is not None:
        if not hmac.compare_digest(expected_tree, claimed_tree.lower()):
            errs.append(f"TREE PIN MISMATCH (computed {claimed_tree}, expected {expected_tree})")

    ok = len(errs) == 0
    if not ok:
        trust_level = "FAILED"
    elif signed_ok and trusted_vkey is not None:
        trust_level = "PINNED_VERIFIED"
    elif (expected_manifest is not None or expected_tree is not None) and trusted_vkey is None:
        trust_level = "MANIFEST_ONLY_PINNED"
    elif signed_ok:
        trust_level = "SELF_SIGNED"
    else:
        trust_level = "UNVERIFIED"

    return {
        "ok": ok,
        "trust_level": trust_level,
        "signed_ok": signed_ok,
        "key_rotation_ok": rot_ok,
        "links": f"{ok_links}/{n_chain}" if prov is not None else "unsigned",
        "vkey": vkey_str,
        "genesis_vkey": gen_str,
        "tip_hash": tip_hash,
        "manifest_sha256": msha,
        "tree_sha256": claimed_tree,
        "pinned_vkey_match": bool(ok and signed_ok and trusted_vkey is not None),
        "pinned_manifest_match": bool(ok and expected_manifest is not None),
        "pinned_tree_match": bool(ok and expected_tree is not None),
        "errors": errs,
    }


def unpack_apack1_envelope(
    raw: bytes,
    trusted_vkey: str = None,
    expected_manifest: str = None,
    expected_tree: str = None,
) -> dict:
    """Decrypts/parses and strictly verifies an APACK1 envelope completely in memory."""
    trusted_vkey, expected_manifest, expected_tree = validate_pin_args(
        trusted_vkey, expected_manifest, expected_tree
    )
    if len(raw) < 10 or raw[:6] != APACK1_MAGIC:
        raise ValueError("Not an APACK1 envelope (magic mismatch)")
    mlen = struct.unpack(">I", raw[6:10])[0]
    if mlen == 0 or mlen > MAX_MANIFEST_BYTES or 10 + mlen > len(raw):
        raise ValueError(f"Invalid APACK1 manifest length: {mlen}")
    m_text = raw[10 : 10 + mlen].decode("utf-8")
    manifest = strict_json_loads(m_text)
    audit = verify_apack1_manifest(
        manifest,
        trusted_vkey=trusted_vkey,
        expected_manifest=expected_manifest,
        expected_tree=expected_tree,
    )
    if not audit["ok"]:
        raise ValueError(f"APACK1 manifest verification FAILED: {audit['errors']}")

    blob = raw[10 + mlen :]
    if len(blob) != manifest["total_bytes"]:
        raise ValueError(
            f"APACK1 payload byte length mismatch: expected {manifest['total_bytes']}, got {len(blob)}"
        )

    files_out = []
    off = 0
    for fm in manifest["files"]:
        sz = fm["size"]
        chunk = blob[off : off + sz]
        off += sz
        if len(chunk) != sz:
            raise ValueError(f"Truncated file bytes for {fm['path']}")
        obs_sha = hashlib.sha256(chunk).hexdigest()
        if not hmac.compare_digest(obs_sha, fm["sha256"]):
            raise ValueError(f"Per-file SHA-256 mismatch on {fm['path']} ({obs_sha} != {fm['sha256']})")
        files_out.append((fm["path"], chunk))

    return {
        "manifest": manifest,
        "audit": audit,
        "files": files_out,
    }


def _check_sha256sums_collision(files: list, dest_resolved: Path, sums_target: Path) -> None:
    """
    LG-01 Preflight: fail closed BEFORE writing any files if the checksum destination
    collides (exact, case-insensitive, NFC-equivalent, or file/dir prefix) with any
    archived path inside `files`, or if `sums_target` is an existing directory/symlink.
    """
    if sums_target.is_symlink() or sums_target.is_dir():
        raise FileExistsError(f"Checksum output path must not be a directory or symlink: {sums_target}")
    sums_resolved = sums_target.resolve()
    try:
        rel_sums = unicodedata.normalize("NFC", sums_resolved.relative_to(dest_resolved).as_posix()).lower()
    except ValueError:
        # Checksum file lives safely outside out_dir — no in-tree collision possible
        return

    for rel, _ in files:
        rel_norm = unicodedata.normalize("NFC", rel).lower()
        if (
            rel_norm == rel_sums
            or rel_norm.startswith(rel_sums + "/")
            or rel_sums.startswith(rel_norm + "/")
        ):
            raise FileExistsError(
                f"Refused to overwrite archived path {rel!r} with checksum file {sums_target.name!r} "
                f"(pass --sha256sums-out <external-path> or omit --write-sha256sums)"
            )


def write_verified_tree(
    files: list,
    out_dir: Path,
    overwrite: bool = False,
    write_sha256sums: bool = False,
    sha256sums_out: Path = None,
) -> Path:
    """
    Safely writes already-verified `(rel_posix_path, bytes)` entries to `out_dir`.
    Re-checks every destination path resolves strictly inside `out_dir` (defense in depth)
    and preflights checksum output paths against archived entries BEFORE touching disk.
    """
    dest = Path(out_dir)
    if dest.exists():
        if not dest.is_dir() or dest.is_symlink():
            raise ValueError(f"Destination must be a regular directory (not file/symlink): {dest}")
        if any(dest.iterdir()) and not overwrite:
            raise FileExistsError(
                f"Destination directory is not empty: {dest} (pass --overwrite to allow writing into existing folder)"
            )

    root_resolved = dest.resolve()
    sums_target = None
    if sha256sums_out is not None:
        sums_target = Path(sha256sums_out)
    elif write_sha256sums:
        sums_target = dest / "APACK1_SHA256SUMS.txt"

    # Preflight ALL archived paths & checksum target BEFORE creating directories or writing bytes!
    for rel, _ in files:
        validate_rel_posix_path(rel)
        target = (dest / Path(*rel.split("/"))).resolve()
        try:
            target.relative_to(root_resolved)
        except ValueError:
            raise ValueError(f"Refused path escaping destination directory: {rel!r}")

    if sums_target is not None:
        _check_sha256sums_collision(files, root_resolved, sums_target)
        if sums_target.exists() and not overwrite:
            raise FileExistsError(
                f"Checksum output file already exists: {sums_target} (pass --overwrite to replace)"
            )

    dest.mkdir(parents=True, exist_ok=True)
    sums_lines = []
    for rel, data in files:
        target = (dest / Path(*rel.split("/"))).resolve()
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        sums_lines.append(f"{hashlib.sha256(data).hexdigest()}  {rel}")

    if sums_target is not None:
        sums_target.parent.mkdir(parents=True, exist_ok=True)
        sums_target.write_text("\n".join(sums_lines) + "\n", encoding="utf-8")
    return dest


# ============================================================================
# 7. CLI Entry Point
# ============================================================================
def _trust_banner(tl: str) -> str:
    if tl == "PINNED_VERIFIED":
        return "VERIFIED (PINNED)"
    if tl == "MANIFEST_ONLY_PINNED":
        return "MANIFEST-PINNED (CONTENT+METADATA PINNED; SIGNER NOT PINNED)"
    if tl == "SELF_SIGNED":
        return "SELF-SIGNED (SIGNER NOT PINNED/TRUSTED)"
    return "UNVERIFIED (NO SIGNATURE)"


def cmd_keygen(args) -> int:
    sk, vk = ed25519_keygen()
    sk_s, vk_s = fmt_key("SK", sk), fmt_key("VK", vk)
    payload = {
        "warning": "KEEP PRIVATE SK OFFLINE AND NEVER COMMIT TO GITHUB! Share only PUBLIC VK.",
        "created_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "private": sk_s,
        "public": vk_s,
    }
    if args.out:
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        print(sanitize_inline(f"[KEYGEN] Saved Ed25519 keypair -> {out_p}"))
    print(sanitize_inline(f"  PUBLIC VK (share & pin) : {vk_s}"))
    if not args.out:
        print(sanitize_inline(f"  PRIVATE SK (keep secret): {sk_s}"))
    return 0


def cmd_capacity(args) -> int:
    entries = collect_directory_tree(Path(args.src_dir), ignore_hidden=not args.include_hidden)
    dummy_sk = fmt_key("SK", b"\x11" * 32)
    env, manifest, _ = build_apack1_envelope(
        entries, name="capacity-estimate", sign_sk_str=dummy_sk
    )
    ae1 = pack_ae1_envelope(env, passphrase="", compress=True)
    print(f"[CAPACITY AUDIT] Source: {sanitize_inline(args.src_dir)}")
    print(f"  Files            : {len(entries)}")
    print(f"  Raw tree bytes   : {manifest['total_bytes']:,} B")
    print(f"  APACK1 envelope  : {len(env):,} B")
    print(f"  AE1! compressed  : {len(ae1):,} B (ratio {len(env) / max(1, len(ae1)):.2f}x)")
    if args.cover:
        im = Image.open(args.cover).convert("RGB")
        w, h = im.size
        cap = (w * h * 3) // 8
        pct = 100.0 * len(ae1) / cap
        verdict = "OK (STEALTH <=75%)" if pct <= 75.0 else ("OK (FITS, >75% FILL)" if pct <= 100.0 else "TOO SMALL")
        print(f"  Cover {w}x{h:<6d}: capacity={cap:,} B | fill={pct:.2f}% -> {verdict}")
    else:
        for res in (1024, 1536, 2048, 3072, 4096):
            cap = (res * res * 3) // 8
            pct = 100.0 * len(ae1) / cap
            st = "STEALTH OK" if pct <= 75.0 else ("FITS" if pct <= 100.0 else "TOO SMALL")
            print(f"  {res}x{res:<5d}      : capacity={cap:>9,} B | fill={pct:6.2f}% ({st})")
    return 0


def cmd_pack(args) -> int:
    entries = collect_directory_tree(Path(args.src_dir), ignore_hidden=not args.include_hidden)
    prev_manifest = None
    if args.prev_png:
        prev_raw = extract_ae1_png(Path(args.prev_png), passphrase=args.prev_pass if args.prev_pass is not None else args.passphrase)
        prev_res = unpack_apack1_envelope(prev_raw)
        prev_manifest = prev_res["manifest"]
    elif args.prev_manifest:
        prev_manifest = strict_json_loads(Path(args.prev_manifest).read_text(encoding="utf-8"))

    env, manifest, msha = build_apack1_envelope(
        entries,
        name=args.name,
        description=args.description,
        edition_note=args.note,
        sign_sk_str=args.sign_sk or None,
        prev_manifest=prev_manifest,
        rotate_old_sk_str=args.rotate_old_sk or None,
        rotation_reason=args.rotation_reason,
        pack_id=args.pack_id or None,
    )
    out_p = Path(args.out)
    stats = embed_ae1_png(Path(args.cover), out_p, env, passphrase=args.passphrase)

    # Mandatory fail-closed self-verification immediately after writing PNG!
    vk_pin = manifest["provenance"]["vkey"] if manifest.get("provenance") else None
    chk_raw = extract_ae1_png(out_p, passphrase=args.passphrase)
    chk = unpack_apack1_envelope(
        chk_raw,
        trusted_vkey=vk_pin,
        expected_manifest=msha,
        expected_tree=manifest["tree_sha256"],
    )
    if len(chk["files"]) != len(entries):
        raise RuntimeError("Self-verification file count mismatch!")
    for (p1, b1), (p2, b2) in zip(entries, chk["files"]):
        if p1 != p2 or b1 != b2:
            raise RuntimeError(f"Self-verification byte mismatch on {p1}!")

    if args.save_manifest:
        mp = Path(args.save_manifest)
        mp.parent.mkdir(parents=True, exist_ok=True)
        mp.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    print(sanitize_inline(f"[SEALED APACK1] {out_p} ({stats['dimensions']}, {len(entries)} files, {manifest['total_bytes']:,} B raw)"))
    print(sanitize_inline(f"  Pack Name / Edition : {manifest['name']} (Edition #{manifest['edition']}, pack_id={manifest['pack_id']})"))
    print(sanitize_inline(f"  Fill / Fidelity     : {stats['fill_pct']}% ({stats['envelope_bytes']:,} / {stats['capacity_bytes']:,} B) | PSNR={stats['psnr_db']} dB | Blind RS={stats['rs_analysis']['mean_abs']}%"))
    print(sanitize_inline(f"  PNG SHA-256         : {stats['png_sha256']}"))
    print(sanitize_inline(f"  Tree SHA-256        : {manifest['tree_sha256']}"))
    print(sanitize_inline(f"  Manifest SHA-256    : {msha}"))
    if vk_pin:
        print(sanitize_inline(f"  Pinned Public Key   : {vk_pin} (Chain {chk['audit']['links']} | Tip {chk['audit']['tip_hash'][:16]}...)"))
    else:
        print("  Signing             : UNSIGNED (pass --sign-sk to enable Ed25519 pinning & edition chaining)")
    print("  Self-Verification   : 100% BIT-EXACT PASS")
    return 0


def cmd_inspect_or_unpack(args, do_unpack: bool) -> int:
    try:
        tv, em, et = validate_pin_args(args.trusted_vkey, args.expected_manifest, args.expected_tree)
    except Exception as e:
        print(sanitize_inline(f"[PIN ERROR] {e}"), file=sys.stderr)
        return 2

    try:
        raw = extract_ae1_png(Path(args.image), passphrase=args.passphrase)
        res = unpack_apack1_envelope(raw, trusted_vkey=tv, expected_manifest=em, expected_tree=et)
    except Exception as e:
        print(sanitize_inline(f"[VERIFICATION FAILED] {e}"), file=sys.stderr)
        return 2

    m = res["manifest"]
    a = res["audit"]
    print(sanitize_inline(f"[APACK1 {_trust_banner(a['trust_level'])}] {args.image}"))
    print(sanitize_inline(f"  Pack Name / Edition : {m['name']} | Edition #{m['edition']} | pack_id={m['pack_id']} | Created={m['created_utc']}"))
    print(sanitize_inline(f"  Files / Total Bytes : {len(res['files'])} files | {m['total_bytes']:,} B"))
    print(sanitize_inline(f"  Tree SHA-256        : {a['tree_sha256']}"))
    print(sanitize_inline(f"  Manifest SHA-256    : {a['manifest_sha256']}"))
    print(sanitize_inline(
        f"  Provenance          : Signed={a['signed_ok']} | Links={a['links']} | "
        f"KeyRotation={a['key_rotation_ok']} | Signer={a['vkey']}"
    ))
    print(sanitize_inline(
        f"  Active Pins         : PinnedVK={a['pinned_vkey_match']} | "
        f"PinnedManifest={a['pinned_manifest_match']} | PinnedTree={a['pinned_tree_match']}"
    ))

    if m.get("provenance") and m["provenance"].get("chain"):
        print("  Edition Lineage:")
        for c in m["provenance"]["chain"]:
            print(sanitize_inline(
                f"    Ed #{c['edition']} ({c['date_utc']}) | tree={c['tree_sha256'][:12]}... | "
                f"entry={c['entry_hash'][:12]}... | note={c['note']}"
            ))

    print("  Verified Files:")
    for fm in m["files"]:
        print(sanitize_inline(f"    {fm['sha256'][:12]}...  {fm['size']:>9,d} B  {fm['path']}"))

    if do_unpack:
        sums_out = Path(args.sha256sums_out) if getattr(args, "sha256sums_out", None) else None
        try:
            dest = write_verified_tree(
                res["files"],
                Path(args.out_dir),
                overwrite=args.overwrite,
                write_sha256sums=args.write_sha256sums,
                sha256sums_out=sums_out,
            )
        except Exception as e:
            print(sanitize_inline(f"[UNPACK ERROR] {e}"), file=sys.stderr)
            return 2
        print(sanitize_inline(f"[UNPACKED BIT-EXACT] {len(res['files'])} files -> {dest}"))
        if sums_out is not None or args.write_sha256sums:
            written_sums = sums_out if sums_out is not None else (dest / "APACK1_SHA256SUMS.txt")
            print(sanitize_inline(f"  Checksums written -> {written_sums} (verify via: cd <out-dir> && sha256sum -c <sums-file>)"))
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="/eɪ/eyes/∃! v4.5.3 — APACK1 Multi-File Directory Bundle CLI")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_kg = sub.add_parser("keygen", help="Generate a fresh Ed25519 AEYES-SK / AEYES-VK keypair")
    p_kg.add_argument("--out", default="", help="Optional path to save keypair JSON")

    p_cap = sub.add_parser("capacity", help="Check compressed directory size & image resolution headroom")
    p_cap.add_argument("--src-dir", required=True)
    p_cap.add_argument("--cover", default="", help="Optional specific cover PNG to measure fill%")
    p_cap.add_argument("--include-hidden", action="store_true")

    p_pk = sub.add_parser("pack", help="Seal a directory tree into a lossless PNG (Edition 1 or chained Edition N)")
    p_pk.add_argument("--src-dir", required=True)
    p_pk.add_argument("--cover", required=True, help="Clean master portrait PNG")
    p_pk.add_argument("--out", required=True, help="Output encoded lossless PNG")
    p_pk.add_argument("--name", required=True, help="Bundle title (e.g. 'Project Looking Glass — Portrait 001')")
    p_pk.add_argument("--description", default="")
    p_pk.add_argument("--note", default="Initial edition", help="Edition lineage log note")
    p_pk.add_argument("--pass", dest="passphrase", default="", help="Optional passphrase (empty = Open Access)")
    p_pk.add_argument("--sign-sk", default="", help="Ed25519 AEYES-SK-... signing key")
    p_pk.add_argument("--prev-png", default="", help="Previous edition PNG to extend its hash chain")
    p_pk.add_argument("--prev-pass", default=None, help="Passphrase for --prev-png if different from --pass")
    p_pk.add_argument("--prev-manifest", default="", help="Previous edition manifest JSON to extend its hash chain")
    p_pk.add_argument("--rotate-old-sk", default="", help="Old AEYES-SK-... when rotating to a new --sign-sk")
    p_pk.add_argument("--rotation-reason", default="Scheduled key rotation")
    p_pk.add_argument("--pack-id", default="", help="Optional custom pack_id (auto-generated for Edition 1)")
    p_pk.add_argument("--save-manifest", default="", help="Optional path to save canonical manifest JSON")
    p_pk.add_argument("--include-hidden", action="store_true")

    for name, hlp in (("inspect", "Decrypt & verify APACK1 PNG in memory without writing files"),
                      ("unpack", "Decrypt, verify fail-closed, and extract directory tree bit-exact")):
        p_u = sub.add_parser(name, help=hlp)
        p_u.add_argument("image", help="APACK1 lossless PNG path")
        p_u.add_argument("--pass", dest="passphrase", default="")
        p_u.add_argument("--trusted-vkey", default=None, help="Pinned Ed25519 AEYES-VK-... (empty fails closed)")
        p_u.add_argument("--expected-manifest", default=None, help="Pinned 64-hex Manifest SHA-256")
        p_u.add_argument("--expected-tree", default=None, help="Pinned 64-hex Tree SHA-256")
        if name == "unpack":
            p_u.add_argument("--out-dir", required=True, help="Destination folder for recovered files")
            p_u.add_argument("--overwrite", action="store_true", help="Allow extracting into non-empty folder")
            p_u.add_argument("--write-sha256sums", action="store_true", help="Write APACK1_SHA256SUMS.txt inside out-dir (fails closed if archived path collides)")
            p_u.add_argument("--sha256sums-out", default=None, help="Write verified SHA-256 checksums to an explicit path (recommended outside --out-dir)")

    args = ap.parse_args()
    if args.cmd == "keygen":
        return cmd_keygen(args)
    if args.cmd == "capacity":
        return cmd_capacity(args)
    if args.cmd == "pack":
        return cmd_pack(args)
    if args.cmd == "inspect":
        return cmd_inspect_or_unpack(args, do_unpack=False)
    if args.cmd == "unpack":
        return cmd_inspect_or_unpack(args, do_unpack=True)
    return 2


if __name__ == "__main__":
    sys.exit(main())
