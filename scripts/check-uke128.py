#!/usr/bin/env python3
"""Offline Xiaomi Pad 7 (uke) storage contract. Never opens a physical device."""
import argparse
import hashlib
import json
import re
import struct
import tomllib
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GIB = 1 << 30
BLOCK = 4096
FIRST, LAST = 0x2D3000, 0x1D497FA
NAMES = ("OS", "SystemOS", "App")
ROOT_BYTES = 17603493888
DATA_GIB = 87


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def geometry(first, last, img, gib):
    # NativeUfs.cpp: reserveBlocks + native_ufs_store_open.
    # UniXNU/scripts/seed-data-grow.py: store_blocks.
    pages = gib * GIB // BLOCK
    bitmap = (pages + 8 * BLOCK - 1) // (8 * BLOCK)
    start = last - first + 1 - GIB // BLOCK - (pages + bitmap + 1)
    remaining = start * BLOCK - ((img + BLOCK - 1) // BLOCK + 1024) * BLOCK
    require(remaining >= GIB, "less than 1 GiB free after root, 4 MiB guard, store and 1 GiB reserve")
    return dict(bitmap_blocks=bitmap, data_header_relative_lba=start,
                free_after_guard=remaining, log_absolute_lba=last+1-8192)


def check_board(b):
    u, p = b["userdata"], b["payload"]
    a, r = p["adt"], p["runtime"]
    require([b["board"][x] for x in ("name","soc","os_profile")] ==
            ["uke","SM7675","macos-27.3-uke"], "wrong device or profile")
    require((u["first_lba"],u["last_lba"],u["lba_bytes"]) == (FIRST,LAST,BLOCK), "wrong 128 GB GPT")
    require(tuple(s["name"] for s in u["windows"]) == NAMES and
            tuple(s["name"] for s in u["objects"]) == tuple(n+".vroot" for n in NAMES)
            and b["root"]["tables_in_userdata"] is True, "required v2 windows/tables missing")
    require(b["package"]["defconfig"]["macos-27.3-uke"] == "uke-macos_defconfig", "wrong defconfig")
    require(r["build"] == "26C5035r" and r["data_gib"] == DATA_GIB and r["enabled"] is False
            and r["skip_setup"] is False, "wrong Data target or runtime enabled")
    require(p["dram_base"] == p["dram_size"] == "0x80000000" and
            a["owned_memory_size"] == "0x130000000" and a["loader_inputs"] is True and
            min(a["owned_memory_excluded_ranges"],a["owned_memory_outside_ranges"]) >= 64,
            "universal memory contract changed")
    args = " ".join(p["kernel_args"])
    require(len(args.encode()) <= 1000, "boot arguments too long")
    require(not any(x.split("=")[0] in {"data-reset","memory-window-high","log-reserve",
                "uke-log-first","uke-log-last"} for x in args.split()), "unexpected reset/memory/log override")
    layout = geometry(FIRST, LAST, ROOT_BYTES, DATA_GIB)
    require(layout["data_header_relative_lba"] == 4678978, "unexpected Data header position")
    return dict(profile=b["board"]["os_profile"], data_target_gib=DATA_GIB,
                userdata_bytes=(LAST-FIRST+1)*BLOCK, args_bytes=len(args.encode()), **layout)


def seed_check(path, config):
    require(path.is_file() and 32 <= path.stat().st_size <= 128*1024*1024, "invalid seed file")
    b = path.read_bytes()
    magic,version,page,size,count,unused = struct.unpack_from("<8sIIQII", b)
    require((magic,version,page,size) == (b"DBRDISK1",1,BLOCK,DATA_GIB*GIB), "incompatible DBR geometry")
    cur = 32 + count*16
    require(0 < count and cur <= len(b), "invalid DBR extent count")
    end, ids = 0, set()
    for i in range(count):
        off,n = struct.unpack_from("<QQ", b, 32+i*16)
        require(n > 0 and off >= end and off+n <= size and cur+n <= len(b)
                and not (off % BLOCK or n % BLOCK), "invalid DBR extent")
        for at in range(cur,cur+n,BLOCK):
            if b[at+32:at+36] == b"APSB":
                ids.add(str(uuid.UUID(bytes=b[at+240:at+256])).upper())
        end,cur = off+n,cur+n
    expected = re.findall(r'^CONFIG_XNU_OWNER_DATA_VOLUME_UUID="([^"]+)"', config, re.M)
    require(cur == len(b) and len(expected)==1 and ids==set(expected), "seed volume UUID mismatch or extra data")
    return dict(extents=count, volume_matches=True, sha256=hashlib.sha256(b).hexdigest())


def root_check(path, record):
    require(path.is_file() and path.stat().st_size==record["image_bytes"]==ROOT_BYTES and
            record["partition_bytes"]==(LAST-FIRST+1)*BLOCK, "root size mismatch")
    whole = hashlib.sha256()
    with path.open("rb") as f:
        h = f.read(BLOCK)
        require(struct.unpack_from("<8sIIQ",h)==(b"SHNGROOT",2,6,ROOT_BYTES), "not a complete v2 image")
        require(hashlib.sha256(h[:4064]).digest()==h[4064:] and
                hashlib.sha256(h).hexdigest()==record["manifest_sha256"], "manifest mismatch")
        whole.update(h)
        pos = BLOCK
        def consume(n):
            dd = hashlib.sha256()
            while n:
                buf = f.read(min(n, 8*1024*1024))
                require(buf,"truncated image")
                whole.update(buf)
                dd.update(buf)
                n -= len(buf)
            return dd.hexdigest()
        entries = record["windows"]+record["objects"]
        require(len(entries)==6 and len(record["windows"])==3,"not three windows and three tables")
        for i,e in enumerate(entries):
            name,off,n,unit,flags,digest = struct.unpack_from("<32sQQII32s",h,24+i*128)
            key = NAMES[i%3]
            label = key if i<3 else key+".vroot"
            require((unit,flags)==((512,1) if i<3 else (BLOCK,3)) and name.rstrip(b"\0").decode()==label==e["name"]
                    and (off,n)==(e["offset"],e["size"]) and off >= pos and off%BLOCK==0 and n>0
                    and off+n<=ROOT_BYTES and n%unit==0, "bad manifest entry: "+label)
            consume(off-pos)
            require(consume(n)==digest.hex()==e["sha256"], "data mismatch: "+label)
            pos = off+n
            table = record["tables"][key]
            if i<3:
                policy = json.loads((ROOT/"scripts/policies/26C5035r"/key/"verification.json").read_text())
                require(n==policy["image_bytes"] and digest.hex()==policy["image_sha256"]==table["signed_image_sha256"],
                        "image does not match board record: "+key)
            else:
                require(n==table["bytes"] and digest.hex()==table["sha256"], "table mismatch: "+key)
            print("SHA256 OK",label,n,digest.hex(),flush=True)
        consume(ROOT_BYTES-pos)
        require(not f.read(1) and whole.hexdigest()==record["image_sha256"], "root digest mismatch")
    return whole.hexdigest()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--seed",type=Path)
    p.add_argument("--image",type=Path)
    p.add_argument("--record",type=Path)
    opts=p.parse_args()
    if bool(opts.image)!=bool(opts.record):
        p.error("use --image and --record together")
    result=check_board(tomllib.loads((ROOT/"board.toml").read_text("utf-8")))
    if opts.seed:
        result["seed"]=seed_check(opts.seed,(ROOT/"configs/uke-macos_defconfig").read_text("utf-8"))
    if opts.image:
        result["root_sha256"]=root_check(opts.image,json.loads(opts.record.read_text("utf-8-sig")))
    print(json.dumps(result, indent=2))
    print("OFFLINE ONLY: no boot, device I/O, or signature trust assessment")


if __name__=="__main__":
    main()
