"""
BaoFROST UF2 Flasher for Dabao (Baochip-1x) on Windows.

Supports two ways to flash:
1. Mass-storage UF2 copy (zero extra dependencies):
   Hold PROG, tap RESET (or plug in while holding PROG) so the `BAOCHIP` USB drive mounts,
   then run:
     python host/baoflash.py
2. Optional `reboot` kick via pyserial if BaoFROST is already running and `bootwait` is enabled.
"""

from __future__ import annotations

import argparse
import ctypes
import pathlib
import shutil
import sys
import time
from typing import Optional

ROOT = pathlib.Path(__file__).resolve().parent.parent
DIST_DIR = ROOT / "dist"
DEFAULT_IMAGES = ("loader.uf2", "xous.uf2", "apps.uf2")


def find_baochip_drive(target_label: str = "BAOCHIP") -> Optional[pathlib.Path]:
    """Return root Path (e.g. Path('E:/')) for the mounted BAOCHIP UF2 drive on Windows."""
    if sys.platform != "win32":
        for base in (pathlib.Path("/media"), pathlib.Path("/mnt"), pathlib.Path("/Volumes")):
            if base.exists():
                for candidate in base.rglob(target_label):
                    if candidate.is_dir():
                        return candidate
        return None

    bitmask = ctypes.windll.kernel32.GetLogicalDrives()
    vol_name = ctypes.create_unicode_buffer(261)
    for letter_idx in range(26):
        if bitmask & (1 << letter_idx):
            drive = f"{chr(65 + letter_idx)}:\\"
            ok = ctypes.windll.kernel32.GetVolumeInformationW(
                ctypes.c_wchar_p(drive),
                vol_name,
                ctypes.sizeof(vol_name),
                None,
                None,
                None,
                None,
                0,
            )
            if ok and vol_name.value.strip().upper() == target_label.upper():
                return pathlib.Path(drive)
    return None


def try_serial_reboot() -> bool:
    """If pyserial is installed and a Dabao app port (1D50:6197) is open, request reboot."""
    try:
        import serial
        from serial.tools import list_ports
    except ImportError:
        return False

    for p in list_ports.comports():
        if p.vid == 0x1D50 and p.pid == 0x6197:
            print(f"[baoflash] Found running Dabao app on {p.device}; requesting reboot...")
            try:
                with serial.Serial(p.device, 1_000_000, timeout=0.5) as ser:
                    ser.write(b"reboot\n")
                    ser.flush()
                return True
            except Exception as exc:
                print(f"[baoflash] Serial reboot skipped ({exc})")
    return False


def try_serial_boot_exit() -> bool:
    """If bootloader serial port (1D50:6196) is available, send `boot` to start Xous."""
    try:
        import serial
        from serial.tools import list_ports
    except ImportError:
        return False

    for p in list_ports.comports():
        if p.vid == 0x1D50 and p.pid == 0x6196:
            print(f"[baoflash] Bootloader serial on {p.device}; sending 'boot'...")
            try:
                with serial.Serial(p.device, 1_000_000, timeout=0.5) as ser:
                    ser.write(b"\rboot\r")
                    ser.flush()
                return True
            except Exception:
                return False
    return False


def main() -> int:
    parser = argparse.ArgumentParser(description="Flash BaoFROST UF2 images onto Dabao")
    parser.add_argument(
        "files",
        nargs="*",
        help="UF2 files to flash (defaults to dist/loader.uf2 dist/xous.uf2 dist/apps.uf2)",
    )
    parser.add_argument(
        "--app-only",
        action="store_true",
        help="Flash only dist/apps.uf2 (use only when loader & kernel already match)",
    )
    parser.add_argument(
        "--wait",
        type=int,
        default=30,
        help="Seconds to wait for BAOCHIP drive to appear (default: 30)",
    )
    args = parser.parse_args()

    if args.files:
        uf2_paths = [pathlib.Path(f) for f in args.files]
    elif args.app_only:
        uf2_paths = [DIST_DIR / "apps.uf2"]
    else:
        uf2_paths = [DIST_DIR / name for name in DEFAULT_IMAGES]

    for p in uf2_paths:
        if not p.exists():
            print(f"[baoflash] Missing UF2 artifact: {p}", file=sys.stderr)
            return 1

    drive = find_baochip_drive()
    if drive is None:
        try_serial_reboot()
        print("[baoflash] Waiting for BAOCHIP USB mass storage drive...")
        print("           (On your Dabao board: hold PROG, tap RESET, release PROG)")
        deadline = time.time() + args.wait
        while time.time() < deadline:
            drive = find_baochip_drive()
            if drive is not None:
                break
            time.sleep(0.5)

    if drive is None:
        print("[baoflash] Timed out waiting for BAOCHIP drive.", file=sys.stderr)
        return 1

    print(f"[baoflash] Found BAOCHIP volume at {drive}")
    for uf2 in uf2_paths:
        dest = drive / uf2.name
        size_kb = uf2.stat().st_size / 1024
        print(f"[baoflash] Copying {uf2.name} ({size_kb:.1f} KiB) -> {dest} ...")
        shutil.copyfile(uf2, dest)
        time.sleep(0.3)

    print("[baoflash] UF2 copy complete!")
    time.sleep(0.5)
    if not try_serial_boot_exit():
        print("[baoflash] Press PROG (or RESET) on your Dabao board to boot BaoFROST.")
    else:
        print("[baoflash] Sent boot command. BaoFROST should now be running over USB serial.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
