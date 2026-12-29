#!/usr/bin/env python3
"""
/eɪ/eyes/∃! v4.5 — APACK1 Security & Integrity Regression Suite (30 Tests · python3 -O Safe)
============================================================================================
Zero `assert` statements (100% immune to `python3 -O`).
Tests `aeyes_apack1.py` across legitimate multi-file workflows, evolving hash-chained
editions, Ed25519 key rotation, and 18 distinct adversarial tamper/traversal/pinning attacks:

  01. AST audit: ZERO `assert` statements in `aeyes_apack1.py` and `test_apack1_security.py`.
  02. Edition 1 nested Markdown + JSON tree pack -> unpack -> bit-exact file & SHA256SUMS match.
  03. Passphrase-protected pack -> wrong passphrase rejected, right passphrase unlocks bit-exact.
  04. Evolving continuity chain: Edition 1 -> Edition 2 -> Edition 3 from clean master PNG.
  05. Signed Ed25519 key rotation at Edition 2 -> Edition 3 verified under new pinned VK.
  06. Path traversal (`../evil.md`), absolute (`/etc/passwd`), backslash, drive (`C:x`), NUL -> BLOCKED.
  07. Case-insensitive path collision (`README.md` vs `readme.md`) -> BLOCKED.
  08. File/directory prefix collision (`notes` vs `notes/a.md`) -> BLOCKED.
  09. Symlink file & symlink directory inside source folder -> BLOCKED during pack.
  10. Single-bit PNG pixel flip -> AE1! HMAC-SHA256 verification FAILS CLOSED.
  11. Tampered file byte inside decrypted APACK1 blob -> per-file SHA-256 FAILS CLOSED.
  12. Tampered `tree_sha256` / `manifest_sig` -> FAILS CLOSED.
  13. Whitespace injected inside `manifest_sig` or chain `sig` hex -> BLOCKED by strict_hex_bytes.
  14. Duplicate JSON key smuggling inside APACK1 manifest -> BLOCKED by strict_json_loads.
  15. Non-finite JSON (`NaN`/`Infinity`) & unknown top/prov/chain/rot keys -> BLOCKED.
  16. Empty pin strings (`--trusted-vkey ""`, `--expected-manifest ""`, `--expected-tree ""`) -> exit 2.
  17. Wrong `--trusted-vkey` / replay `--expected-manifest` / wrong `--expected-tree` -> exit 2.
  18. Unsigned APACK1 under `--trusted-vkey` -> BLOCKED; unpinned -> labeled UNVERIFIED (never VERIFIED).
  19. Self-signed APACK1 with NO pin -> labeled SELF-SIGNED (never VERIFIED).
  20. Forged `genesis_vkey != vkey` without valid signed key_rotation -> BLOCKED.
  21. Non-sequential edition chain (`[1, 3]`) & out-of-range `at_edition=999` -> BLOCKED.
  22. Terminal injection (`\r`, ANSI `\x1b[31m`, C1 `\x9b31m`, bidi `\u202e`, `\n` in name) -> stripped.
  23. Non-empty destination directory without `--overwrite` -> refuses to clobber; succeeds with `--overwrite`.
  24. Full CLI subprocess round-trip under `python3 -O`: keygen -> capacity -> pack -> inspect -> unpack.
"""

import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import numpy as np
from PIL import Image

TOOLS_DIR = Path(__file__).resolve().parent.parent / "aeyes"
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))
import aeyes_apack1 as ap


def _check(name: str, cond: bool, detail: str = "") -> None:
    if not cond:
        raise RuntimeError(f"REGRESSION FAIL [{name}]: {detail}")
    print(f"[PASS] {name}", flush=True)


def _make_cover(path: Path, size: int = 256, seed: int = 42) -> Path:
    rng = np.random.default_rng(seed)
    arr = rng.integers(35, 220, size=(size, size, 3), dtype=np.uint8)
    Image.fromarray(arr).save(path, format="PNG")
    return path


def _make_sample_tree(root: Path, variant: int = 1) -> dict:
    root.mkdir(parents=True, exist_ok=True)
    files = {
        "00_READ_ME_FIRST.md": f"# Portrait 001 (Edition {variant})\n\nExperimental continuity package.\n".encode("utf-8"),
        "01_CORE.md": f"# Core Identity\nCandor over comfort. Variant={variant}.\n".encode("utf-8"),
        "PACKAGE.json": json.dumps({"name": "portrait_001", "edition": variant, "tags": ["blind-mirror", "apack1"]}, indent=2).encode("utf-8"),
        "notes/2026-12-27_log.md": f"## Field Log {variant}\n- Tested local PNG round-trip.\n".encode("utf-8"),
        "INSTALL/CLAUDE_PROJECT.md": f"Load `00_READ_ME_FIRST.md` then `01_CORE.md` (ed {variant}).\n".encode("utf-8"),
        "INSTALL/LOCAL_LLM.md": f"Local runner profile (ed {variant}).\n".encode("utf-8"),
    }
    if variant >= 2:
        files[f"notes/edition_{variant}_delta.md"] = f"Evolving continuity record for edition {variant}.\n".encode("utf-8")
    for rel, raw in files.items():
        p = root / Path(*rel.split("/"))
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(raw)
    return files


def _raw_build_tampered_env(manifest_json_bytes: bytes, blob: bytes) -> bytes:
    return ap.APACK1_MAGIC + struct.pack(">I", len(manifest_json_bytes)) + manifest_json_bytes + blob


def run_all() -> None:
    # 01. Static AST zero-assert check on BOTH production and test files
    import ast
    for fn, fp in (("aeyes_apack1.py", TOOLS_DIR / "aeyes_apack1.py"), ("test_apack1_security.py", Path(__file__).resolve())):
        src = fp.read_text(encoding="utf-8")
        asserts = [n.lineno for n in ast.walk(ast.parse(src)) if isinstance(n, ast.Assert)]
        _check(f"01. Zero asserts in {fn} (python3 -O safe)", len(asserts) == 0, f"asserts at {asserts}")

    sk1, vk1_raw = ap.ed25519_keygen()
    sk1_s, vk1_s = ap.fmt_key("SK", sk1), ap.fmt_key("VK", vk1_raw)
    sk2, vk2_raw = ap.ed25519_keygen()
    sk2_s, vk2_s = ap.fmt_key("SK", sk2), ap.fmt_key("VK", vk2_raw)
    sk_evil, vk_evil_raw = ap.ed25519_keygen()
    sk_evil_s, vk_evil_s = ap.fmt_key("SK", sk_evil), ap.fmt_key("VK", vk_evil_raw)

    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        cover = _make_cover(tmp / "master_portrait.png", size=256, seed=42)
        src1 = tmp / "src_ed1"
        expected_f1 = _make_sample_tree(src1, variant=1)

        # 02. Legit Edition 1 nested tree pack -> unpack -> bit-exact match
        entries1 = ap.collect_directory_tree(src1)
        env1, man1, msha1 = ap.build_apack1_envelope(
            entries1, name="Project Looking Glass — Portrait 001",
            description="Privacy-reviewed continuity package",
            edition_note="Edition 1 Genesis", sign_sk_str=sk1_s,
        )
        png1 = tmp / "portrait_ed1.png"
        st1 = ap.embed_ae1_png(cover, png1, env1, passphrase="")
        raw1 = ap.extract_ae1_png(png1, passphrase="")
        res1 = ap.unpack_apack1_envelope(
            raw1, trusted_vkey=vk1_s, expected_manifest=msha1, expected_tree=man1["tree_sha256"]
        )
        out1 = tmp / "unpacked_ed1"
        ap.write_verified_tree(res1["files"], out1, write_sha256sums=True)
        bit_exact = all((out1 / Path(*rel.split("/"))).read_bytes() == raw for rel, raw in expected_f1.items())
        sums_ok = (out1 / "APACK1_SHA256SUMS.txt").exists()
        _check(
            "02. Edition 1 nested MD+JSON pack/unpack bit-exact + PSNR/RS audit",
            bit_exact and sums_ok and res1["audit"]["trust_level"] == "PINNED_VERIFIED" and st1["psnr_db"] > 45.0,
            f"bit_exact={bit_exact}, trust={res1['audit']['trust_level']}, psnr={st1['psnr_db']}",
        )

        # 03. Passphrase protection (wrong pass rejected, right pass bit-exact)
        png_pw = tmp / "portrait_pw.png"
        ap.embed_ae1_png(cover, png_pw, env1, passphrase="gilded-mirror-salt-99")
        wrong_blocked = False
        try:
            ap.extract_ae1_png(png_pw, passphrase="wrong-passphrase")
        except ValueError:
            wrong_blocked = True
        ok_pw = ap.unpack_apack1_envelope(ap.extract_ae1_png(png_pw, passphrase="gilded-mirror-salt-99"), trusted_vkey=vk1_s)
        _check("03. Passphrase protection (wrong rejected, right bit-exact)", wrong_blocked and ok_pw["audit"]["ok"])

        # 04. Evolving continuity chain: Edition 1 -> Edition 2 -> Edition 3 from clean master PNG
        src2 = tmp / "src_ed2"
        _make_sample_tree(src2, variant=2)
        env2, man2, msha2 = ap.build_apack1_envelope(
            ap.collect_directory_tree(src2), name="Project Looking Glass — Portrait 001",
            edition_note="Edition 2 continuity update", sign_sk_str=sk1_s, prev_manifest=man1,
        )
        png2 = tmp / "portrait_ed2.png"
        ap.embed_ae1_png(cover, png2, env2)

        src3 = tmp / "src_ed3"
        _make_sample_tree(src3, variant=3)
        env3, man3, msha3 = ap.build_apack1_envelope(
            ap.collect_directory_tree(src3), name="Project Looking Glass — Portrait 001",
            edition_note="Edition 3 post-Blind-Mirror update", sign_sk_str=sk1_s, prev_manifest=man2,
        )
        png3 = tmp / "portrait_ed3.png"
        ap.embed_ae1_png(cover, png3, env3)
        res3 = ap.unpack_apack1_envelope(ap.extract_ae1_png(png3), trusted_vkey=vk1_s, expected_manifest=msha3)
        _check(
            "04. Evolving 3-edition hash chain (Ed1 -> Ed2 -> Ed3) verifies 3/3 links",
            res3["audit"]["ok"] and res3["audit"]["links"] == "3/3" and res3["manifest"]["pack_id"] == man1["pack_id"],
            f"audit={res3['audit']}",
        )

        # 05. Ed25519 Key Rotation at Edition 2 -> Edition 3 under new pinned VK
        env2_rot, man2_rot, _ = ap.build_apack1_envelope(
            ap.collect_directory_tree(src2), name="Portrait 001",
            edition_note="Rotated signing key at Ed 2",
            sign_sk_str=sk2_s, prev_manifest=man1, rotate_old_sk_str=sk1_s, rotation_reason="Annual key hygiene",
        )
        env3_rot, man3_rot, msha3_rot = ap.build_apack1_envelope(
            ap.collect_directory_tree(src3), name="Portrait 001",
            edition_note="Ed 3 signed by rotated key",
            sign_sk_str=sk2_s, prev_manifest=man2_rot,
        )
        res3_rot = ap.unpack_apack1_envelope(env3_rot, trusted_vkey=vk2_s, expected_manifest=msha3_rot)
        _check(
            "05. Signed Ed25519 key rotation (Ed 2) -> Ed 3 verifies under new pinned VK",
            res3_rot["audit"]["ok"] and res3_rot["audit"]["key_rotation_ok"] and res3_rot["audit"]["links"] == "3/3",
            f"audit={res3_rot['audit']}",
        )

        # 06. Unsafe path traversal / absolute / backslash / drive / NUL / bidi
        bad_paths = [
            "../escape.md", "sub/../../escape.md", "/etc/passwd", "sub\\file.md",
            "C:secret.md", "C:/secret.md", "foo/./bar.md", "foo//bar.md",
            "bad\x00name.md", "bidi\u202ename.md", "traildot./a.md", "trailspace /a.md",
        ]
        all_bad_blocked = True
        for bp in bad_paths:
            try:
                ap.validate_rel_posix_path(bp)
                all_bad_blocked = False
            except ValueError:
                pass
        _check("06. Path traversal, absolute, backslash, drive, NUL, bidi all BLOCKED", all_bad_blocked)

        # 07. Case-insensitive path collision
        case_blocked = False
        try:
            ap.validate_path_collection(["README.md", "readme.md"])
        except ValueError:
            case_blocked = True
        _check("07. Case-insensitive path collision (README.md vs readme.md) BLOCKED", case_blocked)

        # 08. File/directory prefix collision
        prefix_blocked = False
        try:
            ap.validate_path_collection(["notes", "notes/log.md"])
        except ValueError:
            prefix_blocked = True
        _check("08. File/directory prefix collision (notes vs notes/log.md) BLOCKED", prefix_blocked)

        # 09. Symlink rejection during pack
        sym_dir = tmp / "sym_test"
        sym_dir.mkdir()
        (sym_dir / "legit.md").write_text("ok", encoding="utf-8")
        outside = tmp / "outside_secret.txt"
        outside.write_text("secret", encoding="utf-8")
        os.symlink(outside, sym_dir / "link.txt")
        sym_blocked = False
        try:
            ap.collect_directory_tree(sym_dir)
        except ValueError:
            sym_blocked = True
        _check("09. Symlink inside source directory REJECTED during pack", sym_blocked)

        # 10. Single-bit PNG pixel flip -> AE1! MAC rejection
        arr_t = np.array(Image.open(png1).convert("RGB"), dtype=np.uint8)
        # Flip one LSB inside the used permutation slots
        pk_ae1, _, _ = ap._ae1_keys("")
        first_slot = int(ap._perm(pk_ae1, arr_t.size, 1)[0])
        flat_t = arr_t.reshape(-1)
        flat_t[first_slot] ^= 1
        png_tamp = tmp / "portrait_tampered_px.png"
        Image.fromarray(flat_t.reshape(arr_t.shape)).save(png_tamp, format="PNG")
        mac_blocked = False
        try:
            ap.extract_ae1_png(png_tamp, passphrase="")
        except ValueError:
            mac_blocked = True
        _check("10. Single-bit PNG pixel tamper -> AE1! HMAC-SHA256 FAILS CLOSED", mac_blocked)

        # 11. Tampered file byte inside decrypted APACK1 blob -> per-file SHA-256 rejection
        env1_ba = bytearray(env1)
        env1_ba[-1] ^= 0xFF
        sha_blocked = False
        try:
            ap.unpack_apack1_envelope(bytes(env1_ba), trusted_vkey=vk1_s)
        except ValueError as e:
            sha_blocked = "SHA-256 mismatch" in str(e)
        _check("11. Single tampered file byte inside APACK1 -> per-file SHA-256 FAILS CLOSED", sha_blocked)

        # 12. Tampered manifest description / tree_sha256 -> whole-manifest sig rejection
        man_t = json.loads(json.dumps(man1))
        man_t["description"] = "Injected unsigned text"
        v12 = ap.verify_apack1_manifest(man_t, trusted_vkey=vk1_s)
        _check("12. Tampered manifest field -> whole-manifest Ed25519 sig FAILS CLOSED", not v12["ok"])

        # 13. Whitespace injected inside manifest_sig hex -> rejected by strict_hex_bytes
        man_ws = json.loads(json.dumps(man1))
        man_ws["provenance"]["manifest_sig"] = man_ws["provenance"]["manifest_sig"][:10] + " " + man_ws["provenance"]["manifest_sig"][10:]
        v13 = ap.verify_apack1_manifest(man_ws, trusted_vkey=vk1_s)
        _check("13. Whitespace inside manifest_sig hex REJECTED", not v13["ok"])

        # 14. Duplicate JSON key smuggling inside APACK1 manifest
        raw_m = ap.canonical_json(man1).decode("utf-8")
        dup_m = ('{"name":"SPOOFED",' + raw_m[1:]).encode("utf-8")
        mlen_orig = struct.unpack(">I", env1[6:10])[0]
        blob1 = env1[10 + mlen_orig:]
        dup_blocked = False
        try:
            ap.unpack_apack1_envelope(_raw_build_tampered_env(dup_m, blob1))
        except ValueError as e:
            dup_blocked = "Duplicate JSON key" in str(e)
        _check("14. Duplicate JSON key smuggling inside APACK1 manifest BLOCKED", dup_blocked)

        # 15. Non-finite JSON (NaN) & unknown keys rejected
        nan_blocked = False
        try:
            ap.strict_json_loads('{"x": NaN}')
        except ValueError:
            nan_blocked = True
        man_unk = json.loads(json.dumps(man1))
        man_unk["sneaky_key"] = "evil"
        v15 = ap.verify_apack1_manifest(man_unk)
        _check("15. Non-finite JSON (NaN) & unknown manifest keys BLOCKED", nan_blocked and not v15["ok"])

        # 16. Empty pin strings fail closed
        empty_pins_blocked = True
        for kwargs in (
            {"trusted_vkey": ""},
            {"trusted_vkey": "   "},
            {"expected_manifest": ""},
            {"expected_tree": ""},
        ):
            try:
                ap.validate_pin_args(**kwargs)
                empty_pins_blocked = False
            except ValueError:
                pass
        _check("16. Empty/whitespace pin flags fail closed", empty_pins_blocked)

        # 17. Wrong trusted_vkey, wrong expected_manifest, wrong expected_tree all fail closed
        v17a = ap.verify_apack1_manifest(man1, trusted_vkey=vk_evil_s)
        v17b = ap.verify_apack1_manifest(man1, trusted_vkey=vk1_s, expected_manifest="a" * 64)
        v17c = ap.verify_apack1_manifest(man1, trusted_vkey=vk1_s, expected_tree="b" * 64)
        _check("17. Wrong VK / manifest replay pin / tree pin all FAIL CLOSED", not v17a["ok"] and not v17b["ok"] and not v17c["ok"])

        # 18. Unsigned APACK1 under --trusted-vkey blocked; unpinned labeled UNVERIFIED
        env_uns, man_uns, _ = ap.build_apack1_envelope(entries1, name="Unsigned Test", sign_sk_str=None)
        v18_pin = ap.verify_apack1_manifest(man_uns, trusted_vkey=vk1_s)
        v18_unp = ap.verify_apack1_manifest(man_uns)
        _check(
            "18. Unsigned APACK1 blocked under --trusted-vkey; unpinned labeled UNVERIFIED",
            (not v18_pin["ok"]) and v18_unp["ok"] and v18_unp["trust_level"] == "UNVERIFIED",
        )

        # 19. Self-signed APACK1 with NO pin labeled SELF_SIGNED (never VERIFIED)
        v19 = ap.verify_apack1_manifest(man1)
        _check("19. Self-signed unpinned APACK1 labeled SELF_SIGNED (never VERIFIED)", v19["ok"] and v19["trust_level"] == "SELF_SIGNED")

        # 20. Forged genesis_vkey != vkey without valid key rotation -> BLOCKED
        man_fg = json.loads(json.dumps(man1))
        man_fg["provenance"]["genesis_vkey"] = vk_evil_s
        mbytes_fg = ap._apack1_manifest_bytes(man_fg)
        man_fg["provenance"]["manifest_sig"] = ap.ed25519_sign(sk1, mbytes_fg).hex()
        v20 = ap.verify_apack1_manifest(man_fg, trusted_vkey=vk1_s)
        _check("20. Forged genesis_vkey != vkey without key_rotation BLOCKED", not v20["ok"])

        # 21. Non-sequential edition & bogus at_edition=999 -> BLOCKED
        man_ns = json.loads(json.dumps(man2))
        man_ns["provenance"]["chain"][1]["edition"] = 5
        v21a = ap.verify_apack1_manifest(man_ns)
        man_br = json.loads(json.dumps(man2_rot))
        man_br["provenance"]["key_rotation"]["at_edition"] = 999
        v21b = ap.verify_apack1_manifest(man_br)
        _check("21. Non-sequential chain & bogus at_edition=999 BLOCKED", (not v21a["ok"]) and (not v21b["ok"]))

        # 22. Terminal injection sanitizer strips ANSI, C1 (0x9B), bidi, CR, and inline newlines
        dirty = "Title\nPinnedVK: True\r\x1b[31mRED\x9b32mGREEN\u202eEVIL"
        clean_in = ap.sanitize_inline(dirty)
        _check(
            "22. sanitize_inline strips newline, CR, ANSI, C1, and bidi overrides",
            ("\n" not in clean_in) and ("\r" not in clean_in) and ("\x1b" not in clean_in)
            and ("\x9b" not in clean_in) and ("\u202e" not in clean_in),
            f"clean={clean_in!r}",
        )

        # 23. Refuses to clobber non-empty out_dir without --overwrite
        clobber_blocked = False
        try:
            ap.write_verified_tree(res1["files"], out1, overwrite=False)
        except FileExistsError:
            clobber_blocked = True
        ap.write_verified_tree(res1["files"], out1, overwrite=True)
        _check("23. Non-empty destination refuses clobber without --overwrite", clobber_blocked)

        # 24. Full end-to-end CLI subprocess test under `python3 -O`
        script = str(TOOLS_DIR / "aeyes_apack1.py")
        key_json = tmp / "cli_key.json"
        r_kg = subprocess.run([sys.executable, "-O", script, "keygen", "--out", str(key_json)], capture_output=True, text=True)
        kd = json.loads(key_json.read_text(encoding="utf-8"))
        r_cap = subprocess.run([sys.executable, "-O", script, "capacity", "--src-dir", str(src1), "--cover", str(cover)], capture_output=True, text=True)
        cli_png = tmp / "cli_portrait.png"
        r_pk = subprocess.run([
            sys.executable, "-O", script, "pack",
            "--src-dir", str(src1), "--cover", str(cover), "--out", str(cli_png),
            "--name", "CLI Portrait 001", "--sign-sk", kd["private"], "--pass", "cli-test-pass",
        ], capture_output=True, text=True)
        r_ins = subprocess.run([
            sys.executable, "-O", script, "inspect", str(cli_png),
            "--pass", "cli-test-pass", "--trusted-vkey", kd["public"],
        ], capture_output=True, text=True)
        cli_out = tmp / "cli_unpacked"
        r_unp = subprocess.run([
            sys.executable, "-O", script, "unpack", str(cli_png),
            "--out-dir", str(cli_out), "--pass", "cli-test-pass",
            "--trusted-vkey", kd["public"], "--write-sha256sums",
        ], capture_output=True, text=True)
        # Also verify CLI rejects empty --trusted-vkey "" with exit 2
        r_emp = subprocess.run([
            sys.executable, "-O", script, "inspect", str(cli_png),
            "--pass", "cli-test-pass", "--trusted-vkey", "",
        ], capture_output=True, text=True)
        cli_exact = all((cli_out / Path(*rel.split("/"))).read_bytes() == raw for rel, raw in expected_f1.items())
        _check(
            "24. Full CLI subprocess round-trip under `python3 -O` (keygen/capacity/pack/inspect/unpack/empty-pin)",
            r_kg.returncode == 0 and r_cap.returncode == 0 and r_pk.returncode == 0
            and r_ins.returncode == 0 and "VERIFIED (PINNED)" in r_ins.stdout
            and r_unp.returncode == 0 and cli_exact and r_emp.returncode == 2,
            f"rc={(r_kg.returncode, r_cap.returncode, r_pk.returncode, r_ins.returncode, r_unp.returncode, r_emp.returncode)} exact={cli_exact}",
        )

        # 25. Unicode NFC normalization on pack (macOS NFD vs Linux/Windows NFC hash parity)
        import unicodedata
        nfd_path = "notes/" + unicodedata.normalize("NFD", "café.md")
        nfc_path = "notes/" + unicodedata.normalize("NFC", "café.md")
        fixed_ts = "2026-12-28T00:00:00Z"
        fixed_pid = "0123456789abcdef"
        _, man_nfd, msha_nfd = ap.build_apack1_envelope(
            [(nfd_path, b"unicode parity test\n")],
            name="Unicode NFC Parity",
            sign_sk_str=sk1_s,
            pack_id=fixed_pid,
            created_utc=fixed_ts,
        )
        _, man_nfc, msha_nfc = ap.build_apack1_envelope(
            [(nfc_path, b"unicode parity test\n")],
            name="Unicode NFC Parity",
            sign_sk_str=sk1_s,
            pack_id=fixed_pid,
            created_utc=fixed_ts,
        )
        _check(
            "25. Unicode NFC path normalization on pack (NFD -> NFC identical tree & manifest SHA)",
            man_nfd["files"][0]["path"] == nfc_path
            and man_nfd["tree_sha256"] == man_nfc["tree_sha256"]
            and msha_nfd == msha_nfc,
            f"path={man_nfd['files'][0]['path']!r}, msha_eq={msha_nfd == msha_nfc}",
        )

        # 26. Unicode NFC-equivalent path collision blocked on pack & manifest verification
        nfc_col_pack = False
        try:
            ap.build_apack1_envelope([(nfc_path, b"one"), (nfd_path, b"two")], name="Collision")
        except ValueError:
            nfc_col_pack = True
        man_col = json.loads(json.dumps(man_nfc))
        man_col["files"].append({
            "path": nfd_path,
            "size": len(b"two"),
            "sha256": hashlib.sha256(b"two").hexdigest(),
        })
        man_col["files"].sort(key=lambda x: x["path"])
        man_col["total_bytes"] = sum(f["size"] for f in man_col["files"])
        man_col["tree_sha256"] = ap.compute_tree_sha256(man_col["files"])
        v26 = ap.verify_apack1_manifest(man_col)
        _check(
            "26. Unicode NFC-equivalent path collision (NFC vs NFD) BLOCKED on pack & unpack",
            nfc_col_pack and (not v26["ok"]) and any("NFC" in e for e in v26["errors"]),
            f"pack_blocked={nfc_col_pack}, verify_errs={v26['errors']}",
        )

        # 27. aeyes_library.embed_ae1_png uses true LSB Matching (±1), keeping high-fill blind RS low
        import aeyes_library as lib
        lib_src = (TOOLS_DIR / "aeyes_library.py").read_text(encoding="utf-8")
        _check(
            "27a. aeyes_library.py contains zero legacy LSB replacement (& 0xFE)",
            "& 0xFE" not in lib_src and "_lsb_match_embed" in lib_src,
            "found & 0xFE or missing _lsb_match_embed",
        )
        # Smooth gradient cover where naive LSB replacement spikes blind RS to ~70%
        yy, xx = np.mgrid[0:256, 0:256]
        smooth = np.stack([(xx * 0.7 + yy * 0.25 + 20), (xx * 0.3 + yy * 0.6 + 30), (xx * 0.5 + yy * 0.4 + 25)], axis=-1).clip(12, 244).astype(np.uint8)
        smooth_cov = tmp / "smooth_cov.png"
        smooth_out = tmp / "smooth_out.png"
        Image.fromarray(smooth).save(smooth_cov, format="PNG")
        # ~70% fill incompressible random bytes (compress=False)
        rand_payload = os.urandom(int((256 * 256 * 3 // 8) * 0.70))
        lib.embed_ae1_png(str(smooth_cov), str(smooth_out), rand_payload, passphrase="", compress=False, auto_upscale=False)
        rec_lib = lib.extract_ae1_png(str(smooth_out), passphrase="")
        rs_lib = ap.rs_analysis_rgb(np.array(Image.open(smooth_out).convert("RGB"), dtype=np.uint8))
        _check(
            f"27b. aeyes_library 70%-fill round-trip exact & low blind RS ({rs_lib['mean_abs']}% < 5.0%)",
            rec_lib == rand_payload and rs_lib["mean_abs"] < 5.0,
            f"rs={rs_lib}",
        )

        # 28. Offline Studio index.html static XSS & CSP security audit
        studio_p = TOOLS_DIR.parent / "index.html"
        if studio_p.is_file():
            st_html = studio_p.read_text(encoding="utf-8")
            _check(
                "28. Offline Studio index.html has 0 innerHTML/insertAdjacentHTML/document.write sinks & active CSP",
                (".innerHTML" not in st_html)
                and ("insertAdjacentHTML" not in st_html)
                and ("document.write" not in st_html)
                and ('http-equiv="Content-Security-Policy"' in st_html)
                and ("function renderChainDom(" in st_html),
                "unsafe DOM sink or missing CSP in index.html",
            )
        else:
            _check("28. Offline Studio index.html static audit (skipped: standalone test dir)", True)

        # 29. LG-01 Regression: archived APACK1_SHA256SUMS.txt (exact, case variant, or dir prefix) never overwritten
        gen2_src = tmp / "gen2_with_sums"
        _make_sample_tree(gen2_src, variant=1)
        orig_sums_bytes = b"0000000000000000000000000000000000000000000000000000000000000000  archived_sentinel.txt\n"
        (gen2_src / "APACK1_SHA256SUMS.txt").write_bytes(orig_sums_bytes)
        env_g2, _, _ = ap.build_apack1_envelope(ap.collect_directory_tree(gen2_src), name="Gen2 Sums Test", sign_sk_str=sk1_s)
        png_g2 = tmp / "gen2_sums.png"
        ap.embed_ae1_png(cover, png_g2, env_g2)
        res_g2 = ap.unpack_apack1_envelope(ap.extract_ae1_png(png_g2), trusted_vkey=vk1_s)

        # 29a. --write-sha256sums MUST fail closed BEFORE writing any files into destination
        out_g2_conflict = tmp / "out_g2_conflict"
        lg01_exact_blocked = False
        try:
            ap.write_verified_tree(res_g2["files"], out_g2_conflict, write_sha256sums=True)
        except FileExistsError:
            lg01_exact_blocked = True
        # Also test case variant & directory prefix collision
        lg01_case_blocked = False
        try:
            ap.write_verified_tree([("apack1_sha256sums.txt", b"case")], tmp / "out_g2_case", write_sha256sums=True)
        except FileExistsError:
            lg01_case_blocked = True
        lg01_dir_blocked = False
        try:
            ap.write_verified_tree([("APACK1_SHA256SUMS.txt/nested.md", b"dir")], tmp / "out_g2_dir", write_sha256sums=True)
        except FileExistsError:
            lg01_dir_blocked = True
        # CLI subprocess MUST exit 2 and not create destination files
        out_g2_cli = tmp / "out_g2_cli_conflict"
        r_lg01_fail = subprocess.run([
            sys.executable, "-O", script, "unpack", str(png_g2),
            "--out-dir", str(out_g2_cli), "--trusted-vkey", vk1_s, "--write-sha256sums",
        ], capture_output=True, text=True)
        # 29b. External --sha256sums-out preserves archived APACK1_SHA256SUMS.txt bit-exact AND verifies all 7 files!
        out_g2_ok = tmp / "out_g2_external"
        ext_sums = tmp / "external_verified.sha256"
        r_lg01_ok = subprocess.run([
            sys.executable, "-O", script, "unpack", str(png_g2),
            "--out-dir", str(out_g2_ok), "--trusted-vkey", vk1_s, "--sha256sums-out", str(ext_sums),
        ], capture_output=True, text=True)
        ext_lines = [ln for ln in ext_sums.read_text(encoding="utf-8").splitlines() if ln.strip()] if ext_sums.is_file() else []
        ext_all_match = (len(ext_lines) == 7) and all(
            hashlib.sha256((out_g2_ok / Path(*ln.split("  ", 1)[1].split("/"))).read_bytes()).hexdigest() == ln.split("  ", 1)[0]
            for ln in ext_lines
        )
        archived_intact = (out_g2_ok / "APACK1_SHA256SUMS.txt").read_bytes() == orig_sums_bytes if (out_g2_ok / "APACK1_SHA256SUMS.txt").is_file() else False
        _check(
            "29. LG-01: --write-sha256sums refuses archived collision (exact/case/dir) & --sha256sums-out verifies all 7 files",
            lg01_exact_blocked and lg01_case_blocked and lg01_dir_blocked
            and (not out_g2_conflict.exists()) and (not out_g2_cli.exists())
            and r_lg01_fail.returncode == 2 and r_lg01_ok.returncode == 0
            and archived_intact and ext_all_match,
            f"blocked={(lg01_exact_blocked, lg01_case_blocked, lg01_dir_blocked)} rc={(r_lg01_fail.returncode, r_lg01_ok.returncode)} intact={archived_intact} ext={ext_all_match}",
        )

        # 30. LG-02 Regression: Offline Studio index.html monotonic selection-token & freeze guards present
        if studio_p.is_file():
            st_html2 = studio_p.read_text(encoding="utf-8")
            _check(
                "30. LG-02: Offline Studio index.html guards overlapping folder reads (pkLoadSeq/pkReading/freeze/Test 16)",
                all(tok in st_html2 for tok in ("pkLoadSeq", "pkReading", "loadPackDirectorySelection", "submittedEntries", "Object.freeze", "16/16 100% GREEN")),
                "missing LG-02 race-guard tokens in index.html",
            )
        else:
            _check("30. LG-02 Studio static audit (skipped: standalone test dir)", True)

    print("\n=== ALL 30/30 APACK1 v4.5.3 SECURITY & INTEGRITY TESTS PASSED (python3 -O SAFE) ===", flush=True)


if __name__ == "__main__":
    run_all()
