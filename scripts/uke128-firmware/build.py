#!/usr/bin/env python3
"""One firmware-only build in disposable Linux checkouts. No payload or device access."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import time
import tomllib
import zlib

DEVICE = Path(__file__).resolve().parents[2]
ROOT = DEVICE.parent
PATCH = Path(__file__).resolve().parent
PINS = {
    "UniXNU": "daafee36c6f16d3d0734cf403170e074755ea6cb",
    "sm7675": "e5c8d35c32381613e72d37b5dfdc3d65c923b39e",
    "uefi-uke": "7cceb1800ec452757c1a795e811c2e27d5390813",
    "DarwinBoot": "510e17dcaa750896677a03cbc8eea9a2cdc3616c",
}
MU = "cfb93724a06ff86ff5ba971413368a7809ee42a5"
MENU = "package/UniXNUPkg/Library/UniXNULib/Menu.c"
MENU_ORIGINAL = "55584eaae32fab3c25afe390c785310f7769512a17d5b84c7b7be43d3d50ec5b"
PKG = "Platforms/Xiaomi/ukePkg"
EXPECTED = {
    "Drivers/UkeUsbLogDxe/UkeUsbLogDxe.c": "9be292cb00a2e407afc6c0df7ea0ae877df8d59f10069ce35afd510b5d611f2b",
    "Library/MemoryMapLib/MemoryMapLib.c": "17601ad44bff8627962249a8083eadc96c62954a196743460f1853240c12b281",
    "Include/RAW.inc": "ef7685cfbe84a2da23086f2e9ac592fa44e8e0a22d2ade28f218baea6cceff9c",
    "uke.dsc": "f443833ef3f2f63dda471585447b413a1d0ffe907123a2afe2f595c5a3527fbd",
    "Drivers/UkeProgressDxe/UkeProgressDxe.c": "24b9e1e7c5ddd19520f77246bff7c6b99f6069bf06e1d11cdeaed82967a45e1c",
}
LOADER = "DarwinBootPkg/Driver/DarwinBoot.c"
LOADER_HASH = "20a07927b93a5da923aee0557fa02232e479c96ca18c82f27272979ae2f182ea"
MENU_PATCHED = "a03d0c852dd0b0ef9f5fa24b2f35433396205f226a3bd201a14e0a7680f0efcb"


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def git(repo, *args):
    cmd = ["git", "-C", repo, "-c", "core.autocrlf=false", *args]
    print("+", *cmd, flush=True)
    return subprocess.check_output(cmd, text=True).strip()


def patches(uefi, loader):
    return [(uefi, PATCH / n) for n in ("usb.patch", "reserve.patch", "open-board.patch")] + [
        (loader, DEVICE / "patches/exp-16k/darwinboot-32mb-block.patch")]


def prepare(uefi, loader):
    for repo, patch in patches(uefi, loader):
        git(repo, "apply", "--check", patch)
        git(repo, "apply", patch)
    for rel, expected in EXPECTED.items():
        require(digest((uefi / PKG / rel).read_bytes()) == expected, rel)
    require(digest((loader / LOADER).read_bytes()) == LOADER_HASH, LOADER)
    dsc = (uefi / PKG / "uke.dsc").read_text()
    for name, value in (("VENDOR_HW", 0), ("VENDOR_BUTTONS", 0), ("BUTTONS_DRIVER", 1), ("PMIC_KEYS", 1)):
        require(re.search(rf"(?m)^\s*UKE_{name}\s*=\s*{value}\s*$", dsc), name)
    require("gUkePkgTokenSpaceGuid.PcdUkeUsbHandoff|1" in dsc, "USB handoff")
    require("DarwinBootPkg/Driver/DarwinBoot.inf" in dsc, "loader")
    print("Firmware and loader patch digests verified.")


def public_tree():
    raw = (DEVICE / "firmware/files/Resources/DTBs/uke.dtb").read_bytes()
    require(digest(raw) == "9ddbe691ba6aea70bc05a3b6e7bacb0f7843cf43a8d183e104dbf4553d422dfe", "public DTBs")
    parts = []
    for size in (475426, 474875, 467690, 467970):
        require(struct.unpack_from(">II", raw) == (0xd00dfeed, size), "DTB boundary")
        parts.append(raw[:size])
        raw = raw[size:]
    require(not raw, "trailing bytes")
    require(digest(parts[0]) == "5a4cb7464dfcb98c57eff1de3c9e478e359d05d0c0b1a2c4c9a073cfd6ea65dd", "Cliffs DTB")
    return parts[0]


def context(core, soc, loader, output):
    sys.path.insert(0, str(core / "scripts"))
    from unixnu import cli, config, feeds
    opts = cli.parser().parse_args(["status", "-D", str(DEVICE), "--out", str(output),
                                    "--local-module", f"soc:sm7675={soc}",
                                    "--local-module", f"driver:DarwinBoot={loader}"])
    ctx = config.Context(opts)
    modules = feeds.resolve(ctx)
    require(ctx.soc.path.resolve() == soc.resolve(), "SoC resolution")
    require(modules["driver", "DarwinBoot"].path.resolve() == loader.resolve(), "loader resolution")
    require(ctx.config_name == "uke-macos_defconfig", "wrong profile")
    fw = ctx.board["firmware"]
    require(fw["defines"]["ENABLE_SECUREBOOT"] == "1" and fw["defines"]["MEMORY_PROTECTION"] == "TRUE",
            "firmware protection settings")
    require(not opts.skip_preflight and fw["preflight"] == ["scripts/check-uke.py"], "board preflight")
    ctx.jobs = min(4, ctx.jobs)
    return ctx


def init(repo, names):
    for attempt in range(3):
        try:
            git(repo, "submodule", "update", "--init", "--depth", "1", "--", *names)
            break
        except subprocess.CalledProcessError:
            if attempt == 2:
                raise
            time.sleep(5 * (attempt + 1))
    commits = {}
    for name in names:
        sha = git(repo / name, "rev-parse", "HEAD")
        require(git(repo, "rev-parse", "HEAD:" + name) == sha, name)
        commits[name] = sha
    return commits


def save_checksums(folder):
    lines = [f"{digest(p.read_bytes())}  {p.name}\n" for p in sorted(folder.iterdir())
             if p.name != "SHA256SUMS.txt"]
    (folder / "SHA256SUMS.txt").write_text("".join(lines))


def build(ctx, core, uefi, loader, rev):
    from unixnu import firmware, bootimg
    edk2 = uefi / "Mu_Basecore"
    subs = init(uefi, ["Mu_Basecore", *ctx.board["firmware"]["submodules"]])
    require(subs["Mu_Basecore"] == MU, "Mu_Basecore commit")
    sources = tomllib.loads((core / "feeds.toml").read_text())["source"]
    mu = next(s for s in sources if s["name"] == "edk2")
    require(mu["commit"] == MU, "unexpected Mu feed")
    nested = init(edk2, mu["submodules"])
    menu = core / MENU
    require(digest(menu.read_bytes()) == MENU_ORIGINAL, "unexpected UniXNU menu source")
    menu_patch = PATCH / "confirm-power-scan-suspend.patch"
    git(core, "apply", "--check", menu_patch)
    git(core, "apply", menu_patch)
    menu_sha256 = digest(menu.read_bytes())
    require(menu_sha256 == MENU_PATCHED, "Power-key confirmation patch")
    prepare(uefi, loader)
    for sub in ("drivers", "scripts", "build/uke"):
        (ctx.tree / sub).mkdir(parents=True, exist_ok=True)
    (ctx.tree / "package").symlink_to(core / "package", target_is_directory=True)
    (ctx.tree / "drivers/DarwinBoot").symlink_to(loader, target_is_directory=True)
    shutil.copyfile(DEVICE / "scripts/check-uke.py", ctx.tree / "scripts/check-uke.py")
    dtb = ctx.tree / "build/uke/uke.dtb"
    dtb.write_bytes(public_tree())
    fd = firmware.build(ctx, {}, uefi, edk2, "DEBUG")
    check = json.loads((dtb.parent / "check.json").read_text())
    require(not check["static_errors"] and check["source_reservations"] >= 42, "reserved memory")
    require(fd.stat().st_size == 0x500000, "FD size")
    out = ROOT / "artifact"
    out.mkdir()
    shutil.copyfile(fd, out / "SILICIUM_UEFI.fd")
    info = dict(device=rev, sources=PINS, submodules=subs, mu_submodules=nested, board_check=check,
                defines=ctx.board["firmware"]["defines"], patched=EXPECTED, loader=LOADER_HASH,
                confirmation_fix=dict(source=MENU, original_sha256=MENU_ORIGINAL,
                                      fixed_sha256=menu_sha256, patch_sha256=digest(menu_patch.read_bytes())),
                fd_sha256=digest(fd.read_bytes()), hardware_tested=False, contains_os=False)
    (out / "firmware.json").write_text(json.dumps(info, indent=2) + "\n")
    save_checksums(out)
    # Test a boot container in scratch space; do not publish a boot image or any payload.
    trial = bootimg.build(ctx, uefi, fd, dtb, output=ctx.work / "scratch/boot.img")
    data = trial.read_bytes()
    require(struct.unpack_from("<I", data, 40)[0] == 4 and struct.unpack_from("<I", data, 12)[0] == 0,
            "expected v4 with an empty ramdisk")
    stream = zlib.decompressobj(31)
    body = stream.decompress(data[4096:4096 + struct.unpack_from("<I", data, 8)[0]])
    require(stream.eof and body[192:] == fd.read_bytes(), "shim + FD")
    require(digest(body[:192]) == "3ff32b64e634d4df2476dec4b246d755408bb1ea161a0b45e7917dff6761083c",
            "shim differs")
    (out / "shim.bin").write_bytes(body[:192])
    (out / "boot.dtb").write_bytes(stream.unused_data)
    shutil.copyfile(trial.parent / "boot.json", out / "boot.json")
    save_checksums(out)
    print("PASS: FD and temporary boot container round-trip; no hardware test.")


def main():
    for name, pin in PINS.items():
        require(git(ROOT / name, "rev-parse", "HEAD") == pin, name)
    rev = git(DEVICE, "rev-parse", "HEAD")
    core, soc, uefi, loader = [ROOT / name for name in PINS]
    ctx = context(core, soc, loader, ROOT / "work")
    try:
        build(ctx, core, uefi, loader, rev)
    except Exception:
        for name in ("firmware-preflight.log", "basetools.log", "firmware.log"):
            path = ctx.logs / name
            if path.is_file():
                print(name, *path.read_text(errors="replace").splitlines()[-75:], sep="\n")
        raise


if __name__ == "__main__":
    main()
