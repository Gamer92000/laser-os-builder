"""Build an offline Laser rooting bundle. No device access.

The sealed loaders (patched-but-still-signed U-Boot: `access` for RAM upload
over the preloader's legacy USB download, `verity` for the inactive slot's
uboot partition), the stock boot image for that slot (`boot_b`) and the
rooted system image; unlike cannoli there is no recovery import and no
ubivol - see README.md. A Firebreak Laser route consumes the manifest this
writes.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from laser_os.images import STOCK, boot, loaders, sha, verified
from laser_os.system import system


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in (
        "images",
        "adbd",
        "policy",
        "output",
    ):
        parser.add_argument("--" + name, required=True, type=Path)
    parser.add_argument(
        "--port",
        type=Path,
        help="Echo Dot Assist checkout with the built port (DEVICE=laser "
        "scripts/port-bundle.sh): bakes every file of its update bundle and the "
        "port's SELinux domains into the system image",
    )
    parser.add_argument(
        "--qemu",
        type=Path,
        help="qemu-arm for the staged ARM magiskpolicy (a static build; default: "
        "qemu-arm/qemu-arm-static on PATH, then /usr/bin/qemu-arm-static — sudo's "
        "secure_path hides a user-local binary)",
    )
    parser.add_argument("--serial", required=True)
    args = parser.parse_args()
    args.output.mkdir(exist_ok=False, parents=True)
    for name, checksum in STOCK.items():
        verified(args.images / name, checksum)
    loaders(args.images, args.output)
    boot(args.images, args.output)
    system(
        args.images,
        args.adbd,
        args.policy,
        args.output,
        args.port,
        args.qemu,
    )
    manifest = {
        "adb": "keyless",
        "build": "NS6575/8349",
        "format": 1,
        "images": {},
        "product": "laser",
        "serial": args.serial,
    }
    for path in sorted(args.output.glob("*.img")):
        manifest["images"][path.stem] = {
            "sha256": sha(path.read_bytes()),
            "size": path.stat().st_size,
        }
    (args.output / "bundle.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print("Built", args.output)


if __name__ == "__main__":
    main()
