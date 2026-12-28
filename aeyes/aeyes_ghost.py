#!/usr/bin/env python3
"""
/eɪ/eyes/∃! — Step 4.1 Hardened Dual-Key Ghost Vault Engine (AGV1 + SURVIVOR)
============================================================================
v4.1 Hardening (+ LSB Matching ±1 Upgrade):
 - ZERO `assert` statements (100% immune to `python -O`).
 - Neutral Layer A / Layer B terminology.
 - Standard PBKDF2-HMAC-SHA256 + RFC 5869 HKDF-SHA256.
 - XOR-pair sparse graph coloring with zero cross-layer pointers.
 - LSB Matching (±1) pixel embedding via CSPRNG coin flips (blind RS-Analysis
   resistant with identical PSNR and ZERO decoder changes).
 - Optional Dual-DCT SURVIVOR lifeboat for BOTH layers (survives JPEG Q=65 / WebP Q=75).
 - Bounded zlib decompression (32 MB safety limit).
"""

import hashlib, hmac, os, struct, zlib
import numpy as np
from PIL import Image
from aeyes_provenance import (
    hkdf_sha256, safe_decompress, keystream, xor_bytes,
    _perm_from_seed, _bytes_to_bits, _bits_to_bytes, _lsb_match_embed,
    _dct_embed_bytes, _dct_embed_dual_joint, _dct_extract_bytes, _DCT_PAIRS,
    MAX_DECOMPRESSED_BYTES,
)

AGV1_MAGIC = b"AGV1"
PBKDF2_ITERS = 100_000
AGV1_SALT = b"aeyes-agv1-v41-salt"

def _agv1_keys(passphrase: str):
    mk = hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), AGV1_SALT, PBKDF2_ITERS, dklen=32)
    pos_key = hkdf_sha256(mk, b"aeyes-v41", b"agv1-pos", 32)
    enc_key = hkdf_sha256(mk, b"aeyes-v41", b"agv1-enc", 32)
    mac_key = hkdf_sha256(mk, b"aeyes-v41", b"agv1-mac", 32)
    surv_key = hkdf_sha256(mk, b"aeyes-v41", b"agv1-surv", 32)
    return pos_key, enc_key, mac_key, surv_key

def agv1_pack_envelope(payload: bytes, passphrase: str, compress: bool = True, nonce: bytes = None) -> bytes:
    _, enc_key, mac_key, _ = _agv1_keys(passphrase)
    if nonce is None:
        nonce = os.urandom(16)
    flags = 0
    body = payload
    if compress:
        c = zlib.compress(payload, 9)
        if len(c) < len(payload):
            body = c
            flags |= 0x01
    ct = xor_bytes(body, keystream(enc_key, nonce, len(body), b"aeyes-ctr-v41"))
    header = AGV1_MAGIC + bytes([flags]) + nonce + struct.pack(">I", len(ct))
    mac = hmac.new(mac_key, b"AGV1-MAC|" + header + ct, hashlib.sha256).digest()
    return header + ct + mac

def agv1_unpack_envelope(env: bytes, passphrase: str) -> bytes:
    if len(env) < 25 + 32:
        raise ValueError("Truncated AGV1 envelope")
    if env[:4] != AGV1_MAGIC:
        raise ValueError("Invalid AGV1 magic")
    _, enc_key, mac_key, _ = _agv1_keys(passphrase)
    flags = env[4]
    nonce = env[5:21]
    ct_len = struct.unpack(">I", env[21:25])[0]
    header = env[:25]
    ct = env[25:25 + ct_len]
    mac = env[25 + ct_len:25 + ct_len + 32]
    if len(ct) != ct_len or len(mac) != 32:
        raise ValueError("Malformed AGV1 envelope length")
    expected_mac = hmac.new(mac_key, b"AGV1-MAC|" + header + ct, hashlib.sha256).digest()
    if not hmac.compare_digest(mac, expected_mac):
        raise ValueError("AGV1 MAC verification failed")
    body = xor_bytes(ct, keystream(enc_key, nonce, len(ct), b"aeyes-ctr-v41"))
    return safe_decompress(body) if (flags & 0x01) else body

def _solve_xor_graph(edges, base_lsbs):
    """
    Given edges [(u, v, target_xor_bit), ...] and initial LSB array `base_lsbs`,
    2-color connected components via BFS to satisfy lsb[u] ^ lsb[v] == target_xor_bit
    while preserving original LSBs as closely as possible.
    Returns dict {node: new_lsb} or None if an odd-parity cycle exists.
    """
    adj = {}
    for u, v, t in edges:
        if u == v:
            return None
        adj.setdefault(u, []).append((v, t))
        adj.setdefault(v, []).append((u, t))

    assigned = {}
    for start in adj:
        if start in assigned:
            continue
        comp_nodes = []
        queue = [start]
        assigned[start] = int(base_lsbs[start])
        qi = 0
        while qi < len(queue):
            cur = queue[qi]
            qi += 1
            comp_nodes.append(cur)
            for nxt, t in adj[cur]:
                want = assigned[cur] ^ t
                if nxt in assigned:
                    if assigned[nxt] != want:
                        return None
                else:
                    assigned[nxt] = want
                    queue.append(nxt)
    return assigned

def seal_ghost_vault(
    cover_path: str,
    out_path: str,
    payload_a: bytes,
    pass_a: str,
    payload_b: bytes,
    pass_b: str,
    embed_survivor: bool = True,
    survivor_reps: int = 3,
    survivor_payload_a: bytes = None,
    survivor_payload_b: bytes = None,
) -> dict:
    """
    Seal two completely independent payloads under two independent passphrases
    into one lossless PNG (plus optional lossy SURVIVOR Dual-DCT lifeboats).
    """
    if pass_a == pass_b:
        raise ValueError("Layer A and Layer B passphrases must be distinct")

    arr = np.array(Image.open(cover_path).convert("RGB"), dtype=np.uint8)
    pos_a, _, _, surv_a = _agv1_keys(pass_a)
    pos_b, _, _, surv_b = _agv1_keys(pass_b)

    # 1. Optional SURVIVOR DCT layer (only if envelopes fit in non-colliding budget)
    survivor_a_ok = False
    survivor_b_ok = False
    if embed_survivor:
        h, w, _ = arr.shape
        max_slots = (h // 8) * (w // 8) * len(_DCT_PAIRS)
        sa_raw = survivor_payload_a if survivor_payload_a is not None else payload_a
        sb_raw = survivor_payload_b if survivor_payload_b is not None else payload_b
        env_sa = agv1_pack_envelope(sa_raw, pass_a, compress=True)
        env_sb = agv1_pack_envelope(sb_raw, pass_b, compress=True)
        use_a = env_sa if len(env_sa) * 16 * survivor_reps <= int(max_slots * 0.45) else None
        use_b = env_sb if len(env_sb) * 16 * survivor_reps <= int(max_slots * 0.45) else None
        if use_a is not None or use_b is not None:
            arr = _dct_embed_dual_joint(arr, use_a, surv_a, use_b, surv_b, strength=38.0, reps=survivor_reps)
            survivor_a_ok = use_a is not None
            survivor_b_ok = use_b is not None

    # 2. Dual-Key AGV1 XOR-Pair VAULT layer on top (using LSB Matching +/-1)
    flat = arr.reshape(-1).copy()
    n_total = len(flat)
    base_lsbs = flat & 1

    solved = None
    env_a = env_b = None
    overlap_count = 0
    for attempt in range(32):
        env_a = agv1_pack_envelope(payload_a, pass_a, compress=True)
        env_b = agv1_pack_envelope(payload_b, pass_b, compress=True)
        bits_a = _bytes_to_bits(env_a)
        bits_b = _bytes_to_bits(env_b)
        if (len(bits_a) + len(bits_b)) * 2 > n_total:
            raise ValueError("Combined Ghost Vault payloads exceed image LSB capacity")
        pa = _perm_from_seed(pos_a, n_total, len(bits_a) * 2)
        pb = _perm_from_seed(pos_b, n_total, len(bits_b) * 2)
        edges = []
        for i, bit in enumerate(bits_a):
            edges.append((int(pa[2 * i]), int(pa[2 * i + 1]), int(bit)))
        for i, bit in enumerate(bits_b):
            edges.append((int(pb[2 * i]), int(pb[2 * i + 1]), int(bit)))
        solved = _solve_xor_graph(edges, base_lsbs)
        if solved is not None:
            overlap_count = len(set(pa.tolist()) & set(pb.tolist()))
            break

    if solved is None:
        raise RuntimeError("XOR-pair graph failed to resolve after 32 nonce retries")

    if solved:
        g_pos = np.fromiter(solved.keys(), dtype=np.int64, count=len(solved))
        g_bits = np.fromiter(solved.values(), dtype=np.uint8, count=len(solved))
        _lsb_match_embed(flat, g_pos, g_bits)

    out_arr = flat.reshape(arr.shape)
    Image.fromarray(out_arr).save(out_path, format="PNG")
    return {
        "out_path": out_path,
        "layer_a_bytes": len(env_a),
        "layer_b_bytes": len(env_b),
        "overlap_channels": overlap_count,
        "survivor_a": survivor_a_ok,
        "survivor_b": survivor_b_ok,
        "lsb_mode": "matching_pm1",
    }

def open_ghost_vault(img_path: str, passphrase: str, survivor_reps: int = 3) -> dict:
    """
    Attempt to unlock ONE layer from a Ghost Vault using `passphrase`.
    Tries AGV1 VAULT (XOR-pair LSB) first, then falls back to SURVIVOR DCT.
    """
    arr = np.array(Image.open(img_path).convert("RGB"), dtype=np.uint8)
    flat = arr.reshape(-1)
    n_total = len(flat)
    pos_key, _, _, surv_key = _agv1_keys(passphrase)

    # 1. Try AGV1 VAULT
    vault_err = None
    try:
        hdr_pos = _perm_from_seed(pos_key, n_total, 25 * 8 * 2)
        hdr_bits = (flat[hdr_pos[0::2]] & 1) ^ (flat[hdr_pos[1::2]] & 1)
        hdr = _bits_to_bytes(hdr_bits)
        if hdr[:4] != AGV1_MAGIC:
            raise ValueError("No AGV1 magic in VAULT")
        ct_len = struct.unpack(">I", hdr[21:25])[0]
        total_bytes = 25 + ct_len + 32
        if total_bytes * 16 > n_total or ct_len > MAX_DECOMPRESSED_BYTES:
            raise ValueError("Invalid AGV1 length")
        all_pos = _perm_from_seed(pos_key, n_total, total_bytes * 8 * 2)
        all_bits = (flat[all_pos[0::2]] & 1) ^ (flat[all_pos[1::2]] & 1)
        env = _bits_to_bytes(all_bits)
        payload = agv1_unpack_envelope(env, passphrase)
        return {"layer": "GHOST_VAULT", "payload": payload}
    except Exception as e:
        vault_err = str(e)

    # 2. Fallback to SURVIVOR DCT
    try:
        hdr = _dct_extract_bytes(arr, 25, surv_key, reps=survivor_reps)
        if hdr[:4] != AGV1_MAGIC:
            raise ValueError("No AGV1 magic in SURVIVOR")
        ct_len = struct.unpack(">I", hdr[21:25])[0]
        total_bytes = 25 + ct_len + 32
        h, w, _ = arr.shape
        if total_bytes * 16 * survivor_reps > (h // 8) * (w // 8) * len(_DCT_PAIRS):
            raise ValueError("Invalid SURVIVOR length")
        env = _dct_extract_bytes(arr, total_bytes, surv_key, reps=survivor_reps)
        payload = agv1_unpack_envelope(env, passphrase)
        return {"layer": "GHOST_SURVIVOR", "payload": payload}
    except Exception as e:
        raise ValueError(f"Ghost Vault locked (VAULT: {vault_err} | SURVIVOR: {e})")
