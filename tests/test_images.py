import json

import pytest

from laser_os import images
from laser_os.images import ASSETS, boot, loaders, verified


def test_verified_rejects_wrong_checksum(tmp_path):
    path = tmp_path / "boot.img"
    path.write_bytes(b"not the real firmware")
    with pytest.raises(ValueError, match="Checksum mismatch"):
        verified(path, "0" * 64)


def test_boot_is_the_pinned_stock_image(tmp_path, monkeypatch):
    (tmp_path / "boot.img").write_bytes(b"not the real firmware")
    with pytest.raises(ValueError, match="Checksum mismatch"):
        boot(tmp_path, tmp_path)
    stock = bytes(10469376)
    asked = []

    def verified_as_pinned(path, checksum):
        asked.append((path.name, checksum))
        return stock

    monkeypatch.setattr(images, "verified", verified_as_pinned)
    boot(tmp_path, tmp_path)
    assert asked == [("boot.img", images.STOCK["boot.img"])]
    assert (tmp_path / "boot_b.img").read_bytes() == stock


def test_loaders_refuses_unknown_firmware(tmp_path):
    (tmp_path / "uboot.img").write_bytes(b"not the real firmware")
    (tmp_path / "lk.img").write_bytes(b"not the real preloader")
    with pytest.raises(ValueError, match="Checksum mismatch"):
        loaders(tmp_path, tmp_path)


def test_recipes_are_well_formed():
    recipes = sorted((ASSETS / "patches").glob("*.json"))
    assert [path.stem for path in recipes] == ["access", "verity"]
    payloads = set()
    for path in recipes:
        recipe = json.loads(path.read_text())
        assert len(recipe["stock_payload_sha256"]) == 64
        assert len(recipe["patched_payload_sha256"]) == 64
        assert recipe["patched_payload_sha256"] != recipe["stock_payload_sha256"]
        assert 0 < recipe["image_size"] <= 2 * 1024 * 1024
        for change in recipe["changes"]:
            assert isinstance(change["offset"], int)
            old, new = bytes.fromhex(change["old"]), bytes.fromhex(change["new"])
            assert len(old) == len(new) and old != new
        payloads.add(recipe["patched_payload_sha256"])
    assert len(payloads) == len(recipes)
