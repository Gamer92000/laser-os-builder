# Laser OS builder

Build rooted stock Fire OS **NS6575/8349** for the Amazon Echo (4th
Generation), codename Laser, and assemble the four-image bundle
[Firebreak](https://github.com/Gamer92000/firebreak)'s laser route
installs. This is an offline stock-image repacker, not an AOSP ROM build.
It never connects to or flashes a device, and needs no Firebreak checkout
or Python package. No recovery is involved: Firebreak writes the rooted
system to slot B and never writes stock slot A.

## Supported device

| Device | Codename | Stock build | Installation |
| --- | --- | --- | --- |
| Amazon Echo (4th Generation) | laser | NS6575/8349 | [Firebreak guide][install] |

Laser shares cannoli's NS6575/8349 build label but not its storage: the
real OTA payload (`boot`, `lk`, `system`, `tee1`, `tee2`, `uboot`) writes
an **ext4 system-as-root image onto eMMC**, not squashfs onto NAND. The
device reports `boot_a`/`boot_b` (current-slot `_a`),
`system_a`/`system_b` (0x3e800000 each - exactly the stock system image
size) and `uboot_a`/`uboot_b` through fastboot, alongside a dedicated
`recovery` partition; the `lk`/`lk2`/`seccfg` partitions the stock fstab
names are not exposed to fastboot at all (the full read-only survey is in
[VALIDATION.md](VALIDATION.md)).

## Build on x86-64 Linux

Use Python 3.10 or later. Run commands from this repository root. Allow
about 4 GB here: 2 GB of inputs (the 953 MB emulator archive among them,
for one daemon), a 1 GB bundle and a 1 GB scratch copy of the system
image while it is patched.

```sh
sudo apt install python3 unzip e2fsprogs qemu-user util-linux
python3 -m laser_os.prepare "$PWD/work/inputs" \
  --ota /absolute/path/to/update-kindle-laser_mt8512-NS6575_user_8349_0013323246980.bin
```

The firmware entry point is [FTVDB's Laser 8349 record][firmware]; the
preparer resolves its download link and verifies the pinned OTA SHA-256
(`a117deba…f88218f`) before extraction, or takes the same-hash local
file through `--ota`. It also extracts the pinned Magisk v30.7
`magiskpolicy` and the Google emulator `adbd` the build needs. There is
no hardcoded CDN fallback.

```sh
sudo python3 -m laser_os.build \
  --images "$PWD/work/inputs/images" \
  --adbd "$PWD/work/inputs/adbd" \
  --policy "$PWD/work/inputs/magiskpolicy32" \
  --output "$PWD/work/bundle"
```

Use a new output directory. Root is needed to loop-mount the ext4 image
and preserve ownership and SELinux labels: the builder copies the stock
`system.img`, patches it inside a private loop mount (root adb without a
host key, as on every other Echo Dot Assist model; OTA autostart off;
SELinux enforcing with a permissive root domain), unmounts and
`e2fsck`s it, and writes it as `system_a.img` with a `bundle.json`
manifest. The build takes no USB serial: one bundle serves every Echo, and
Firebreak reads the serial from the loader it starts in the Echo. The
image fits both system slots without resizing. Keep the
build's scratch space off a memory-backed `/tmp` on a small machine:
`TMPDIR="$PWD/work/tmp"`.

The root shell is reached over USB adb, as on every other Echo Dot Assist
model: on a rooted unit the stock USB rc brings the gadget up by itself
(seen on hardware), and the TCP listener stays off. Wi-Fi is the port's
business (`--port` below), not the image's.

`--port` bakes the Echo Dot Assist port in, so the image boots headless
instead of rooted stock: add `--port /absolute/path/to/echo-dot-assist`
to the command above. The bake installs **every file of the port's
own update bundle** into `/system/hassmic` - the same set a pushed
update installs - so build that bundle from the tree you are baking,
right before the firmware build:

```sh
cd /absolute/path/to/echo-dot-assist
DEVICE=laser scripts/port-bundle.sh
```

`scripts/port-bundle.sh` takes the release build GitHub made for the
port's commit where there is no Android NDK in `toolchain/`, and builds
it here otherwise (which needs the NDK, and for this model also cmake,
ninja, zig and `make kernel-tools DEVICE=laser`). It signs the bundle
with `secrets/update.key` and makes that key pair when there is none;
back the key up, it signs the port's later updates too.

A stale `build/laser/hassmic.bundle` bakes a stale port; the builder
cannot tell. `hassmic.rc` from the bundle diverts to
`/init.hassmic.rc`, the update key and the SELinux policy come from the
port checkout, which needs the Laser port in it (a checkout with
`devices/laser/`): `build/laser/hassmic.bundle` and `secrets/update.pub`
there are read as regular files, not links.

The policy patch runs the staged ARM `magiskpolicy` under `qemu-arm`.
Sudo's `secure_path` hides a user-local binary, so on a host without the
distro's `qemu-user`/`qemu-user-static` package pass a static build
explicitly:

```sh
  --qemu /absolute/path/to/qemu-arm
```

Follow [Firebreak's Laser installation guide][install] to install it:

```sh
uv run firebreak unlock --device laser \
  --bundle /absolute/path/to/laser-os-builder/work/bundle
```

Run that last command from the Firebreak checkout. It writes the rooted
system, the stock boot image and the `verity` loader to slot B and
selects that slot last; stock slot A is never written, and the guide says
how to return to it.

## The access loader

`images.loaders()` builds `access.img`: the stock `uboot.img` FIT with
one eight-byte patch, re-sealed through the archive trick
(CVE-2026-46728) so the preloader's own key still verifies it. The patch
turns the fastboot dispatcher's restriction check (U-Boot `0x44e45d64`)
into `mov w0, #0; ret` - the loader the preloader RAM-boots reports
"not restricted" for every command, while the stock loader that stays
in the partition keeps refusing writes. Everything was derived from
laser's own firmware: the verification key-FIT sits in `lk.img` at
`0x2dbe8` (its `key-dev` entry PSS-verifies the stock `uboot.img`
signature, checked at build time), and the preloader carries the legacy
`0e8d:2000` USB download handshake the upload rides. The derivation is
recorded in [VALIDATION.md](VALIDATION.md).

The access loader is for RAM upload only. `loaders()` also builds one
more kind:

- `verity.img`: the loader for the **other** slot's `uboot` partition,
  the slot that is not booting, and nowhere else. A retail unit's stock
  loader will not start a system it has not verified, which is what a
  rooted system is; the stock one decides that with the single function
  at `0x44e3e86c`, and `verity.img` is the stock build with that
  function returning 0 - seven bytes, environment untouched. It is the
  one image here that cannot be tried before it is flashed: a RAM-loaded
  loader only ever sits in fastboot. What makes that survivable is the
  rule in `images.loaders` - only sealed images ever, and an image the
  preloader refuses over its download port is never written through
  fastboot.

A bundle is exactly four images and `bundle.json`: `access.img`,
`boot_b.img` (the pinned stock boot image, for the slot that gets the
rooted system), `verity.img` and `system_a.img`. Firebreak's laser route
takes that set and refuses any other; it needs nothing outside the
bundle.

Nothing here writes a partition: these are build outputs. The LK burns
anti-rollback eFuses on loader *updates*; `verity.img` is not one. There
is no `bundle.py` format contract and no slot-B loader set as on cannoli:
the eMMC route needs neither, and the Firebreak Laser route reads this
builder's manifest directly.

## Source layout and checks

- `laser_os/`: input preparation, OTA parsing, stock-image patching.
- `laser_os/root.rc`, `root.rules`: firebreak's root adb import and its policy rules.
- `tests/`: OTA extraction, firmware resolution, ADB patch and bundle-parse checks.

```sh
uv run --with pytest python -m pytest -q
uvx ruff check .
uvx ruff format --check .
```

See [repository conventions](CONVENTIONS.md), [release
process](RELEASING.md), [source provenance](NOTICE.md)
and [validation](VALIDATION.md). Firmware, toolchains and generated
images are excluded from Git. Build artifacts are not automatically
published.

[firmware]: https://ftvdb.com/echo/firmware/com.amazon.laser.android.os/de6d85aee9055e1f5192ee186d11648c-13323246980-fire-os-6-5-7-5-ns6575-8349-2026-10-27/
[install]: https://github.com/Gamer92000/firebreak/blob/main/docs/laser.md
