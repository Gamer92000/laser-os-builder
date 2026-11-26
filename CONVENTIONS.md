# Repository conventions

R0rt1z2's Amazon Echo repositories are the reference for this layout.
The comparison below was checked against his GitHub sources on 2026-11-13
and carried over from the Cannoli OS builder.

| His example | Laser implementation |
| --- | --- |
| [`amonet`][amonet] keeps the unlock chain separate from recovery trees. | Firebreak installs; `laser-os-builder` assembles rooted Fire OS and keeps the OS builder name, as `cannoli-os-builder` does. Laser has no recovery repository: the route writes the rooted system to slot B and keeps stock slot A as the fallback. |
| The amonet README lists devices, codenames and device-specific XDA installation links. | This README lists the supported device/build and links the Firebreak installation guide. No Laser XDA thread exists in this project yet. |
| His [LineageOS release script][ota] uploads artifacts to GitHub Releases and tracks download metadata separately. | Source stays in Git; future release notes will identify source revisions, artifacts and checksums. No release is published by the build command. |

## Device-specific differences

Hardware configuration must remain Laser-specific. His Cronos tree
targets MT8163 with a screen and an amonet boot chain. Laser uses
MT8512, eMMC with an ext4 system-as-root image and two system slots;
Firebreak roots it through the preloader's USB window. Copying Cronos
partition sizes, kernel offsets, display flags or installation commands
would be incorrect; even cannoli's NAND UBI settings do not carry over -
only its builder structure, root adb approach and policy patch chain do,
with the SquashFS staging replaced by an ext4 loop mount.

The OS repository is a stock Fire OS repacker, not a LineageOS device
tree. His LineageOS OTA script is evidence for separating releases from
source, not a compatible build or update implementation for Laser. Its
automatic upload and OTA behavior is not copied. Device-specific build
serials make our completed images local build outputs.

The builder runs on its own; the manifest records the serial, build,
size and hash of what was built. Small FIT/CPIO and OTA helpers remain
vendored so a build does not require an installer checkout or a private
Git package dependency.

## Scope of the comparison

Direct forum access returned 502 during the Cannoli review, so the
comparison uses his GitHub code and documentation. We are following his
observed example, not claiming an XDA-wide mandatory standard. See
[the release process](RELEASING.md) for future publication.

[amonet]: https://github.com/R0rt1z2/amonet/tree/d6179b8a2ba45fb641acc38b1cf3e848e8ff235d
[ota]: https://github.com/R0rt1z2/OTA/blob/e94ec6b117f534eaf2c799fe47d00076b9603cd9/scripts/release.sh
