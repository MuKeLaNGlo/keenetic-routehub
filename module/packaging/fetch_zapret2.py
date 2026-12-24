#!/usr/bin/env python3
"""Fetch and verify pinned upstream bol-van/zapret2 v1.0.9 ARM64 assets for IPK bundling."""

import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import tarfile
import tempfile
import urllib.request

UPSTREAM_TAG = "v1.0.9"
TARBALL_URL = (
    "https://github.com/bol-van/zapret2/releases/download/"
    f"{UPSTREAM_TAG}/zapret2-{UPSTREAM_TAG}-openwrt-embedded.tar.gz"
)
TARBALL_SHA256 = "7a4e11eba9ba0927581db591b5055e56bbca8376f43e7bd2b6a9fa696b753be0"
NFQWS2_MEMBER = f"zapret2-{UPSTREAM_TAG}/binaries/linux-arm64/nfqws2"
NFQWS2_SHA256 = "adfab62bed1d16c8994968413efbfabef399eca09f6f542466d44857eb2f0484"
LUA_COMPAT = 6

LUA_FILES = (
    "zapret-lib.lua.gz",
    "zapret-antidpi.lua.gz",
    "zapret-auto.lua.gz",
    "zapret-obfs.lua.gz",
)

FAKE_FILES = (
    "tls_clienthello_www_google_com.bin",
    "tls_clienthello_google_com_tlsrec.bin",
    "tls_clienthello_vk_com.bin",
    "tls_clienthello_vk_com_kyber.bin",
    "tls_clienthello_iana_org.bin",
    "quic_initial_www_google_com.bin",
    "quic_initial_vk_com.bin",
    "stun.bin",
    "discord-ip-discovery-with-port.bin",
    "zero_256.bin",
)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def verify_arm64_elf(data: bytes) -> None:
    if len(data) < 64 or data[:6] != b"\x7fELF\x02\x01" or data[18:20] != b"\xb7\x00":
        raise ValueError("nfqws2 binary is not a valid Linux ARM64 (EM_AARCH64) ELF64 executable")


def atomic_write_bytes(destination: Path, data: bytes, mode: int) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        dir=destination.parent,
        prefix=f".{destination.name}-",
        delete=False,
    ) as temp:
        partial = Path(temp.name)
    try:
        partial.write_bytes(data)
        partial.chmod(mode)
        partial.replace(destination)
    finally:
        partial.unlink(missing_ok=True)


def download_tarball(url: str, timeout: int = 60) -> bytes:
    request = urllib.request.Request(
        url,
        headers={"User-Agent": "routehub-packager/1.0"},
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.read()


def read_member_bytes(tf: tarfile.TarFile, member_name: str) -> bytes:
    try:
        member = tf.getmember(member_name)
    except KeyError as err:
        raise ValueError(f"missing expected archive member: {member_name}") from err
    if not member.isfile():
        raise ValueError(f"archive member is not a regular file: {member_name}")
    extracted = tf.extractfile(member)
    if extracted is None:
        raise ValueError(f"failed to read archive member: {member_name}")
    data = extracted.read()
    if not data:
        raise ValueError(f"archive member is empty: {member_name}")
    return data


def stage_zapret2(out_dir: Path, tarball_bytes: bytes) -> dict:
    actual_tarball_sha256 = sha256_hex(tarball_bytes)
    if actual_tarball_sha256 != TARBALL_SHA256:
        raise ValueError(
            f"zapret2 tarball SHA-256 mismatch: expected {TARBALL_SHA256}, got {actual_tarball_sha256}"
        )

    out_dir.mkdir(parents=True, exist_ok=True)

    with tarfile.open(fileobj=io.BytesIO(tarball_bytes), mode="r:gz") as tf:
        nfqws2_bytes = read_member_bytes(tf, NFQWS2_MEMBER)
        verify_arm64_elf(nfqws2_bytes)
        actual_nfqws2_sha256 = sha256_hex(nfqws2_bytes)
        if actual_nfqws2_sha256 != NFQWS2_SHA256:
            raise ValueError(
                f"nfqws2 ARM64 SHA-256 mismatch: expected {NFQWS2_SHA256}, got {actual_nfqws2_sha256}"
            )
        atomic_write_bytes(out_dir / "bin" / "nfqws2", nfqws2_bytes, 0o755)

        for lua_name in LUA_FILES:
            lua_member = f"zapret2-{UPSTREAM_TAG}/lua/{lua_name}"
            lua_bytes = read_member_bytes(tf, lua_member)
            if lua_bytes[:2] != b"\x1f\x8b":
                raise ValueError(f"expected gzip-compressed Lua script: {lua_member}")
            atomic_write_bytes(out_dir / "lua" / lua_name, lua_bytes, 0o644)

        for fake_name in FAKE_FILES:
            fake_member = f"zapret2-{UPSTREAM_TAG}/files/fake/{fake_name}"
            fake_bytes = read_member_bytes(tf, fake_member)
            atomic_write_bytes(out_dir / "fake" / fake_name, fake_bytes, 0o644)

    bundle = {
        "upstreamTag": UPSTREAM_TAG,
        "luaCompat": LUA_COMPAT,
        "binarySha256": NFQWS2_SHA256,
        "luaFiles": list(LUA_FILES),
        "blobCount": len(FAKE_FILES),
    }
    atomic_write_bytes(
        out_dir / "bundle.json",
        (json.dumps(bundle, indent=2) + "\n").encode("utf-8"),
        0o644,
    )
    return bundle


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--out",
        type=Path,
        required=True,
        help="destination directory for staged zapret2 assets",
    )
    parser.add_argument(
        "--tarball",
        type=Path,
        default=None,
        help="use a pre-downloaded zapret2-v1.0.9-openwrt-embedded.tar.gz file instead of downloading",
    )
    parser.add_argument(
        "--url",
        default=os.environ.get("ZAPRET2_TARBALL_URL", TARBALL_URL),
        help="override download URL (still verified against pinned SHA-256)",
    )
    options = parser.parse_args()

    if options.tarball is not None:
        tarball_bytes = options.tarball.read_bytes()
    else:
        tarball_bytes = download_tarball(options.url)

    bundle = stage_zapret2(options.out.resolve(), tarball_bytes)
    print(json.dumps(bundle))


if __name__ == "__main__":
    main()
