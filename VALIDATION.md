# Validation

The offline checks are recorded below; what ran on hardware is in the
last two sections.

## Firmware identity (2026-11-21)

The pinned 8349 OTA (FTVDB record for `com.amazon.laser.android.os`,
build 13323246980, SHA-256 `a117deba…f88218f`) was downloaded and its
payload parsed with this repository's own extractor. The extracted
images hash to the `STOCK` constants: `boot.img` `771c93d0…a32830`,
`lk.img` `7d918c50…5e457`, `system.img` `6fe737d5…9e545`, `uboot.img`
`8de1fafe…08f7`. `tee1` and `tee2` carry identical bytes.

## What the system patch expects, checked against the real `system.img`

Read directly from the extracted 1048576000-byte ext4 image (system-as-
root: `/init`, `/init.rc`, `/sepolicy`, `/default.prop`, `/sbin/adbd`
at the filesystem root, `/system` and the `/vendor` symlink beside
them), before the ext4 staging was written:

- `/default.prop` carries `ro.secure=1`, `ro.debuggable=0` and
  `ro.adb.secure=1` exactly once each - what `keyless_adb_props`
  rewrites.
- `/init.fosflags.sh` exists with cannoli's `FOS_FLAGS_ADB_ON`
  condition - what `enable_adb` patches.
- `/fstab.mt8512` mounts `/` from the by-name `system` partition with
  `ro wait,recoveryonly,verify` exactly once - the `verify` the patch
  drops, as cannoli drops it from its squashfs line.
- `/system/etc/hosts` is the stock localhost pair - what
  `disable_updates` appends the OTA hosts to.
- `/system/etc/init/*.rc` carries the Fire OS service definitions the
  `otad`/`update_engine` disable matches.

The fastboot-measured `system_a`/`system_b` partition size (0x3e800000)
equals the stock image size, so the patched image fits both slots
without resizing.

## Device survey through fastboot (2026-11-21, read-only)

One Echo (4th gen), stock 8349, held into fastboot over USB; read-only
`getvar` queries only, nothing flashed, no serial recorded. Fastboot is
served by U-Boot itself (`version 0.4`, `version-bootloader
U-Boot 2019.04-g0a0a16d`, `product laser`, `secure yes`), with
`max-download-size` 0x1e00000 and **slot-count 2, current-slot `_a`**:
`boot_a`/`boot_b`, `uboot_a`/`uboot_b` (0x1000000 / 0x100000),
`system_a`/`system_b` (0x3e800000), `recovery` (0x1000000), `tee1`/
`tee2` (0x500000), `misc` (0x80000), `expdb` (0xa00000), `cache`
(0x2000000), `persist` (0x1000000), `userdata` (0x140780000). The
`lk`/`lk2`/`seccfg`/`nvram`/`proinfo`/`logo` names the stock fstab
lists are not exposed to fastboot.

## Checks

`python3 -m pytest` passes, including the ported cannoli tests: the ADB
flag patch, the keyless `default.prop` rewrite and the strict
update-bundle parser (every malformed case pack never writes refused).

## The access-loader derivation (2026-11-21)

Derived from the real `uboot.img`/`lk.img`, every step checked:

- `lk.img` (192512 bytes, `EMMC_BOOT` container) holds exactly one FIT
  magic, at **0x2dbe8**; its `/signature/key-dev` modulus (2048-bit)
  **PSS-verifies the stock `uboot.img` signature** - the `key-fit` name
  cannoli's verifier reads is aliased to it at build time.
- The stock U-Boot payload (`/images/kernel-1`, AArch64, load
  0x44E00000, 747936 bytes) carries `fastboot command %s is restricted
  on locked hardware` / `restricted command` at +0x985af/+0x985e5.
- The dispatcher at 0x44e3ca88 loads that string only after
  `bl 0x44e45d64` returns nonzero; that function (`stp x29, x30, [sp,
  #-0x20]!; mov x29, sp; ...` checking the lock state and the command
  list) is the restriction gate.
- The first patch (8 bytes at payload +0x45d64) replaces its prologue
  with `movz w0, #0; ret`: preimage, patched-payload SHA-256 and image
  size are pinned in `patches/access.json`. On hardware this lifted the
  dispatcher's `restricted command` refusals - and the flash write then
  met a second gate in the dispatcher's flash branch
  (0x44e3c99c): `is_locked() && !is_unlocked()` refusing with
  `fastboot flash is not allowed on locked production devices`
  (0x44e98519). The second patch (4 bytes at +0x3c9a0) turns that
  branch's `cbz w0, skip` into an unconditional `b`, and the two-patch
  image is what the access recipe pins now.  A third patch followed the
  first full install, in which slot B was flashed and selected and the
  Echo still booted stock: `get_active`, an 8-byte trampoline at +0x1558
  (`mov x0, #0; b 0x44e0110c`, the bcb reader) that the fastboot
  `current-slot` getter and the boot flow both call, pinned to
  `movz w0, #0/#1; ret` in select-a and select-b recipes, cannoli's
  select-loader approach on laser's own binary.  Those recipes are gone
  (2026-11-26): a RAM-loaded loader only ever sits in fastboot, so a slot
  forced inside it decides nothing.  The slot is selected by writing the
  boot-control block to `misc`, which is what the install does last.
- The rebuilt FIT PSS-verifies against the lk key and every
  `signature-1` signed stream is byte-identical to stock; `loaders()`
  re-proves all of this on every build, and its output matched the
  hand-derived image byte for byte (SHA-256 `07798e8b…5163c9`).
- `lk.img` itself carries the legacy MTK download handshake bytes
  (`a0 0a 50 05`, at +0x275f4) and the `0e8d:2000` VID/PID pair, the
  transport the upload rides.

Validated on hardware (2026-11-21, read-only): the preloader exposes the
legacy USB window at power-on, accepts the upload, verifies the shadowed
FIT under its own key, and RAM-loads it. The patched loader answered
fastboot with the right product and serial and the surveyed partition
geometry.

## On hardware (2026-11-26)

One Echo (4th gen) on stock 8349, through the day's separate stage tools
and not through Firebreak's route. The images were this builder's:

- `access.img` (`d7fe66dc…646`) went through the preloader window 8
  times of 8. An image edited after sealing was refused 3 times of 3,
  each after a correct checksum: the stale data hash is what the
  preloader refuses.
- `verity.img` (`48222d2c…1caa`) in `uboot_b`, the stock `boot.img`
  (`771c93d0…2830`) in `boot_b`, the rooted `system_a.img`
  (`3da07b41…294`) in `system_b` as ten sparse pieces of one download
  each, and the boot-control block in `misc`: slot B booted from a cold
  start and again after `adb reboot`, with root adb.
- A RAM-loaded loader only ever sits in fastboot: three images reset at
  31.7, 31.8 and 31.8 s into an attempt to boot.
- Later the same day, the first full build of this tree, with the Echo
  Dot Assist port baked in (`--port`), was flashed by Firebreak's laser
  route (its first end-to-end run) and booted: root USB adb, the port's
  services up, the listener off.

## Not validated

- A unit on a build other than 8349. `tee1`, `tee2` and `lk` are left as
  they are.
- A build with no port baked in, from this tree: the image without the
  port that booted is the previous build's. Its USB adb is the same stock
  USB rc's.
- What the port does after its first boot (setup, Home Assistant): that
  is the port's own record, in echo-dot-assist.

## No-serial follow-up

2026-11-30: the build takes no `--serial` and `bundle.json` carries none.
No Laser image ever took one, so one bundle serves every Echo, and
Firebreak reads the serial from the access loader it starts in the Echo.
Builder tests (59) and lint pass. No bundle has been built with this
change, and no Echo has been rooted by a Firebreak that was given no
serial.
