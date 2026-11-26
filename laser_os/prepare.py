"""Download and verify public inputs for the Laser system builder."""

from __future__ import annotations

import argparse
import gzip
import zipfile
from pathlib import Path

from laser_os.cpio import read_cpio
from laser_os.firmware import download, firmware
from laser_os.images import STOCK, require, sha, verified
from laser_os.ota import extract
from laser_os.system import ADBD_SHA, POLICY_SHA

ADBD_URL = "https://dl.google.com/android/repository/sys-img/google_apis/armeabi-v7a-25_r18.zip"
MAGISK_SHA = "e0d32d2123532860f97123d927b1bb86c4e08e6fd8a48bfc6b5bee0afae9ebd5"
MAGISK_URL = (
    "https://github.com/topjohnwu/Magisk/releases/download/v30.7/Magisk-v30.7.apk"
)


def prepare(work: Path, ota: Path | None = None) -> None:
    work.mkdir(exist_ok=True, parents=True)
    images = work / "images"
    images.mkdir(exist_ok=True)
    source = firmware(work, ota)
    # Everything the real OTA payload actually contains and the builder
    # verifies by hash. There is no BL2 key-FIT to extract (no NAND
    # redundant-bootloader slots on laser) and no preloader image.
    extract(update=source, wanted=("lk", "tee", "boot", "system", "uboot"), work=images)
    for name, checksum in STOCK.items():
        verified(images / name, checksum)
    apk = work / "magisk.apk"
    download(MAGISK_URL, apk, MAGISK_SHA)
    with zipfile.ZipFile(apk) as archive:
        policy = archive.read("lib/armeabi-v7a/libmagiskpolicy.so")
    require(sha(policy) == POLICY_SHA, "Unexpected policy executable")
    (work / "magiskpolicy32").write_bytes(policy)
    (work / "magiskpolicy32").chmod(0o755)
    daemon = work / "adbd"
    if not daemon.exists():
        emulator = work / "emulator.zip"
        download(ADBD_URL, emulator)
        with zipfile.ZipFile(emulator) as archive:
            entries = read_cpio(
                gzip.decompress(archive.read("armeabi-v7a/ramdisk.img"))
            )
        data = next(data for name, _, data in entries if name == "sbin/adbd")
        require(sha(data) == ADBD_SHA, "Unexpected emulator adbd")
        daemon.write_bytes(data)
    verified(daemon, ADBD_SHA)
    print("Inputs ready in", work)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument(
        "--ota", type=Path, help="Local 8349 OTA downloaded through FTVDB"
    )
    args = parser.parse_args()
    prepare(args.directory.resolve(), args.ota)
