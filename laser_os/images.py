from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path

from laser_os.fit import Fit
from laser_os.signature import IMAGE, SIG, verify_pss

ASSETS = Path(__file__).resolve().parent
# Stock image sizes read from the pinned 8349 OTA's payload manifest
# ("boot" new_partition_info.size = 10469376 bytes = 0x9fc000; "system"
# = 1048576000 = 0x3e800000, exactly the fastboot-measured system_a/
# system_b partition size). Verified against the real firmware.
BOOT_LIMIT = 0x9FC000
# Offset of the verification key-FIT inside lk.img's EMMC_BOOT container:
# the one FIT magic in the image, and the key whose `key-dev` modulus
# PSS-verifies the stock uboot.img signature (checked at build time).
KEY_FIT = 0x2DBE8
# sha256 of boot.img/lk.img/system.img/uboot.img extracted from the real,
# pinned 8349 OTA's payload.bin and computed directly - not assumed.
STOCK = {
    "boot.img": "771c93d070a19f33928842779f2dabcc42fa50159f5d0dd7fab7ba17b1a32830",
    "lk.img": "7d918c5090ceb7b5ef8730d6410508b6f48bc49eb046877ea107c466f875e457",
    "system.img": "6fe737d5b7334dc894b7da1e3784ae7377e65625c66e695ddf5c0b6a3b59e545",
    "uboot.img": "8de1fafe0771559521175a621abd67ef89c59802f0eecfbddc92cf6834ea08f7",
}


def boot(images: Path, output: Path) -> None:
    """The stock boot image, as the image of the slot that gets the rooted
    system.

    The Firebreak route writes it to `boot_b` beside the `verity` loader,
    so the bundle carries it under that slot's name and needs nothing
    outside itself.
    """
    stock = verified(images / "boot.img", STOCK["boot.img"])
    (output / "boot_b.img").write_bytes(stock)


def loaders(images: Path, output: Path) -> None:
    """Build the sealed loaders: the stock U-Boot FIT with a few patched
    bytes, re-sealed through the archive trick (CVE-2026-46728) so the
    preloader's own key still verifies it.

    Everything was derived from laser's real firmware, not ported blind:
    the key-FIT sits in lk.img at KEY_FIT (its `key-dev` entry - the
    production key despite the name - PSS-verifies the stock uboot.img,
    which is checked here, not assumed).  The recipes patch, with every
    preimage checked:

    - access (RAM upload over the preloader's legacy USB download,
      0e8d:2000, the A0 0A 50 05 handshake lk.img itself carries): the two
      gates the on-device run met, in the dispatcher - the general
      restriction check at 0x44e45d64 (`stp x29, x30, [sp, #-0x20]!;
      mov w29, sp` becomes `movz w0, #0; ret`, so it always reports "not
      restricted" - cannoli's access patch on this build's own binary) -
      and the flash branch's production-lock refusal at 0x44e3c9a0
      (`cbz w0, skip` becomes an unconditional `b`, so `flash` no longer
      stops on `is_locked() && !is_unlocked()`).  It is never written to a
      partition; the stock loader stays in place beside it.
    - verity: the loader for the *other* slot's uboot partition.  The
      stock one decides dm-verity for the system it boots with a single
      function at 0x44e3e86c - `(production eFuse && no unlock_code in
      idme) || !(fos_flags & 0x80)` - and retail units always answer
      "enforcing" (the unlock code is RSA-verified; the kernel's
      android-verity target verifies the hashtree's signature, so a
      re-hashed system is refused as well).  The function has exactly two
      callers: the kernel command line builder and a getvar.  `mov w0,
      #0; ret` turns `ro,enforcing` into `rw,disabled` there and nothing
      else: the environment stays byte-identical, SELinux stays enforcing
      and this loader's own fastboot stays locked.  The environment is
      never touched on purpose: an image is only ever made here.

    A sealed image may never be edited in place: the signed stream does
    not cover `data`, so the RSA signature would still verify while the
    FIT's data hash goes stale - and the preloader checks exactly that
    (refused 3 of 3 after a correct checksum on hardware, 2026-11-26;
    flashed to both uboot slots, such an image bricks the unit).  No
    loader can be boot-tested before it is flashed: a RAM-
    loaded one only ever sits in fastboot (seen on hardware,
    2026-11-26: it resets about 30 s in), which is also why nothing here
    forces a slot from RAM; the slot is chosen by writing the boot-control
    block to misc.
    """
    stock = Fit(verified(images / "uboot.img", STOCK["uboot.img"]))
    lk = verified(images / "lk.img", STOCK["lk.img"])
    require(lk[KEY_FIT : KEY_FIT + 4] == b"\xd0\x0d\xfe\xed", "No key-FIT at KEY_FIT")
    key = Fit(lk[KEY_FIT:])
    # Laser's key-FIT names its production entry `key-dev`; present it
    # under the key-fit name the verifier reads.
    for prop in ("rsa,modulus", "rsa,exponent"):
        key.props[("/signature/key-fit", prop)] = key.props[
            ("/signature/key-dev", prop)
        ]
    require(
        verify_pss(stock, key), "Stock uboot.img does not verify against the lk key"
    )

    original = stock.prop(IMAGE, "data")
    for name in ("access", "verity"):
        recipe = json.loads((ASSETS / "patches" / (name + ".json")).read_text())
        require(
            sha(original) == recipe["stock_payload_sha256"],
            "Unexpected stock U-Boot payload",
        )
        data = bytearray(original)
        for change in recipe["changes"]:
            offset = change["offset"]
            old, new = bytes.fromhex(change["old"]), bytes.fromhex(change["new"])
            require(
                data[offset : offset + len(old)] == old and len(old) == len(new),
                "Patch preimage differs",
            )
            data[offset : offset + len(new)] = new
        require(
            sha(data) == recipe["patched_payload_sha256"],
            "Patched payload checksum differs",
        )
        built = shadow(stock, key, bytes(data))
        require(len(built) <= recipe["image_size"], "FIT exceeds image size")
        (output / (name + ".img")).write_bytes(built)


def rebuild(fit: Fit, edits: list[tuple[int, int, bytes]]) -> bytes:
    structure = bytearray(fit.struct)
    for start, end, value in sorted(edits, reverse=True):
        structure[start:end] = value
    shift = len(structure) - fit.sz
    header = bytearray(fit.data[: fit.so])
    for offset, value in [
        (4, fit.total + shift),
        (12, fit.st + shift),
        (36, len(structure)),
    ]:
        struct.pack_into(">I", header, offset, value)
    return bytes(header) + structure + fit.data[fit.st : fit.total]


def require(condition: bool, message: str) -> None:  # ruff: ignore[boolean-type-hint-positional-argument]
    if not condition:
        raise ValueError(message)


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def shadow(stock: Fit, key: Fit, payload: bytes) -> bytes:
    start, end = stock.nodes[IMAGE]
    selected = bytearray(stock.struct[start:end])
    for node, prop, value in [
        (IMAGE, "data", payload),
        (IMAGE + "/hash-1", "value", hashlib.sha256(payload).digest()),
    ]:
        offset = stock.props[node, prop][2] - start
        selected[offset : offset + len(value)] = value
    a, b, _, _ = stock.props[IMAGE, "data"]
    archive = stock.struct[start:a] + stock.struct[b:end]
    replacement = (
        bytes(selected)
        + struct.pack(">I", 1)
        + b"archive\0"
        + archive
        + struct.pack(">II", 4, 2)
    )
    signature, (a, b) = stock.prop_replace(
        SIG,
        "hashed-nodes",
        stock.prop(SIG, "hashed-nodes").replace(
            b"/images/kernel-1", b"/images/archive/kernel-1"
        ),
    )
    output = rebuild(stock, [(start, end, replacement), (a, b, signature)])
    output += b"\0" * (-len(output) % 4096)
    final = Fit(output)
    require(
        final.signed_stream(SIG) == stock.signed_stream(SIG) and verify_pss(final, key),
        "U-Boot signature changed",
    )
    require(final.prop(IMAGE, "data") == payload, "U-Boot payload changed")
    require(
        final.prop(IMAGE + "/hash-1", "value") == hashlib.sha256(payload).digest(),
        "U-Boot hash changed",
    )
    return output


def verified(path: Path, checksum: str | None) -> bytes:
    data = path.read_bytes()
    require(sha(data) == checksum, f"Checksum mismatch: {path}")
    return data
