# Source provenance

This tooling was developed alongside the Laser rooting route in
[firebreak](https://github.com/Gamer92000/firebreak), adapted from the
[Cannoli OS builder](https://github.com/Gamer92000/cannoli-os-builder)
for the Echo (4th gen)'s eMMC storage. The original BSD-2-Clause notice
is retained in `LICENSE.txt`. The FIT/OTA-payload/PSS-signature code is
structurally device-generic and was carried over unchanged; only
device-specific constants (partition sizes, SHA-256 pins, FIT node
names) were adapted, verified against laser's real, FTVDB-linked 8349
OTA.

The loader recipes were not ported: cannoli's do not fit laser's U-Boot,
and laser's OTA payload has none of the NAND redundant-bootloader slots
cannoli's bundle format depends on. `images.loaders()`,
`laser_os/patches/` and the four-image bundle were derived from laser's
own `uboot.img` and `lk.img`; [VALIDATION.md](VALIDATION.md) records
every step.

Amazon supplies the stock firmware and kernel through the FTVDB-linked
download. Google supplies the emulator ADB daemon; topjohnwu's Magisk
supplies `magiskpolicy`. Their original terms and notices continue to
apply.

The loader FIT construction follows the U-Boot/libfdt signed-region model
and the unsigned `hashed-nodes` issue described in
[CVE-2026-46728](https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2026/46xxx/CVE-2026-46728.json),
same as cannoli-os-builder.
