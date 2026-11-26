# Release process

Building does not publish sources, create a GitHub release or post to
XDA. The model for eventual publication is R0rt1z2's separation of
device sources, downloadable artifacts and
[device-specific installation threads](https://github.com/R0rt1z2/amonet/tree/mt8163-echo-show).

When preparing a public source release, identify the exact source commit,
supported device and stock build, build commands, known limitations and
validation results. Link the matching Firebreak route, Echo Dot Assist
port and FTVDB stock record. Retain existing licenses and credits. Record
changes against the preceding release.

If downloadable artifacts are later released, attach them to the matching
GitHub release with their sizes and SHA-256 checksums; keep them out of
Git. Publish only artifacts intentionally built for distribution. A
bundle's manifest names one USB serial, which Firebreak checks before it
touches USB, and a `--port` bake embeds the builder's own `update.pub`,
so a maintainer's local bundle is not a generic release image.

This describes future publication. No XDA thread or binary release is
claimed by the current source repository.
