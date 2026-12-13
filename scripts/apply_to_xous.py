#!/usr/bin/env python3
"""
Inject BaoFROST crates into a clean betrusted-io/xous-core checkout for cloud CI builds.
"""

from __future__ import annotations

import argparse
import pathlib
import re
import shutil


def copy_tree(src: pathlib.Path, dst: pathlib.Path) -> None:
    if dst.exists():
        shutil.rmtree(dst)
    shutil.copytree(
        src,
        dst,
        ignore=shutil.ignore_patterns("target", ".git", "__pycache__"),
    )


def patch_paths_for_xous(baofrost_dir: pathlib.Path, xous_dir: pathlib.Path) -> None:
    # 1. Copy crates into xous-core tree
    copy_tree(baofrost_dir / "baofrost-proto", xous_dir / "apps-dabao" / "baofrost-proto")
    copy_tree(baofrost_dir / "baofrost", xous_dir / "apps-dabao" / "baofrost")
    copy_tree(baofrost_dir / "baofrost-enclave", xous_dir / "services" / "baofrost-enclave")
    copy_tree(baofrost_dir / "baofrost-sandbox", xous_dir / "services" / "baofrost-sandbox")

    # 2. Rewrite relative path dependencies when sitting inside xous-core/services/* or apps-dabao/*
    enclave_cargo = xous_dir / "services" / "baofrost-enclave" / "Cargo.toml"
    enclave_text = enclave_cargo.read_text(encoding="utf-8")
    enclave_text = enclave_text.replace(
        'path = "../baofrost-proto"', 'path = "../../apps-dabao/baofrost-proto"'
    )
    enclave_text = enclave_text.replace('path = "../xous-core/', 'path = "../../')
    enclave_cargo.write_text(enclave_text, encoding="utf-8")

    app_cargo = xous_dir / "apps-dabao" / "baofrost" / "Cargo.toml"
    app_text = app_cargo.read_text(encoding="utf-8")
    app_text = app_text.replace('path = "../xous-core/', 'path = "../../')
    app_cargo.write_text(app_text, encoding="utf-8")

    # 3. Register workspace members in xous-core/Cargo.toml
    root_cargo = xous_dir / "Cargo.toml"
    cargo_text = root_cargo.read_text(encoding="utf-8")
    new_members = [
        '"apps-dabao/baofrost-proto"',
        '"apps-dabao/baofrost"',
        '"services/baofrost-enclave"',
        '"services/baofrost-sandbox"',
    ]
    anchor = '"apps-dabao/dabao-console",'
    if anchor not in cargo_text:
        raise RuntimeError(f"Could not find {anchor} in xous-core/Cargo.toml")
    additions = "\n  ".join(m + "," for m in new_members if m not in cargo_text)
    if additions:
        cargo_text = cargo_text.replace(anchor, f"{anchor}\n  {additions}", 1)
        root_cargo.write_text(cargo_text, encoding="utf-8")

    # 4. Add baofrost-enclave and baofrost-sandbox to dabao's bao_rram_pkgs in xtask/src/main.rs
    xtask_main = xous_dir / "xtask" / "src" / "main.rs"
    xtask_text = xtask_main.read_text(encoding="utf-8")
    pattern = r'(\["xous-ticktimer",\s*"keystore",\s*"xous-log",\s*"xous-names",\s*"usb-bao1x",\s*"bao1x-hal-service")(\])'
    replacement = r'\1, "baofrost-enclave", "baofrost-sandbox"\2'
    updated, count = re.subn(pattern, replacement, xtask_text, count=1)
    if count != 1:
        # Handle multi-line or already-patched gracefully
        if "baofrost-enclave" not in xtask_text:
            raise RuntimeError("Could not patch bao_rram_pkgs in xtask/src/main.rs")
    else:
        xtask_main.write_text(updated, encoding="utf-8")

    print("[apply_to_xous] Successfully injected BaoFROST crates into xous-core.")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--baofrost", type=pathlib.Path, required=True)
    parser.add_argument("--xous", type=pathlib.Path, required=True)
    args = parser.parse_args()
    patch_paths_for_xous(args.baofrost.resolve(), args.xous.resolve())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
