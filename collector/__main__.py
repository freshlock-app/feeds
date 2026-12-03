"""python3 -m collector build --out out [--key PATH] [--cache .cache] [--offline]

Downloads (or, with --offline, reuses) NVD, CISA KEV, EPSS and cvelistV5 data and writes signed shards.
Set NVD_API_KEY for ten times faster NVD downloads.
"""
import argparse
import os
import sys
import time
from pathlib import Path

from . import build, sign, sources


def log(message):
    print(message, flush=True)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="collector")
    parser.add_argument("command", choices=["build", "key"])
    parser.add_argument("--out", default="out")
    parser.add_argument("--cache", default=".cache")
    parser.add_argument("--key", default="~/.freshlock/feeds-dev-ed25519.pem")
    parser.add_argument("--offline", action="store_true", help="build from the cached downloads only")
    args = parser.parse_args(argv)
    key = Path(args.key).expanduser()
    if args.command == "key":
        print(sign.ensure_key(key).hex())
        return 0
    cache = Path(args.cache)
    cache.mkdir(parents=True, exist_ok=True)
    began = time.time()
    nvd = sources.NVD(cache, api_key=os.environ.get("NVD_API_KEY"), log=log)
    if args.offline:
        kev = sources.parse_kev((cache / "kev.json").read_bytes())
        epss = sources.parse_epss((cache / "epss.csv.gz").read_bytes())
    else:
        nvd.sync()
        kev, epss = sources.fetch_kev(cache), sources.fetch_epss(cache)
    items = nvd.items()
    shards = build.build(items, kev, epss, sources.CVEList(cache, offline=args.offline, log=log))
    manifest = build.write(shards, Path(args.out), key)
    sizes = sorted(((Path(args.out) / "shards" / f"{p}.json").stat().st_size, p) for p in manifest["shards"])
    vendors = {v for s in shards.values() for v in s["vendors"]}
    products = {(v, p) for s in shards.values() for v, e in s["vendors"].items() for p in e["products"]}
    cves = {c["id"] for s in shards.values() for e in s["vendors"].values()
            for p in e["products"].values() for c in p["cves"]}
    print(f"NVD records read: {len(items)}; KEV: {len(kev)}; EPSS: {len(epss)}")
    print(f"CVEs kept: {len(cves)}; products: {len(products)}; vendors: {len(vendors)}; shards: {len(sizes)}")
    print(f"bytes: {sum(s for s, _ in sizes)}; median shard: {sizes[len(sizes) // 2][0]}; "
          f"largest: {sizes[-1][1]} {sizes[-1][0]}")
    print(f"public key: {sign.ensure_key(key).hex()}; took {time.time() - began:.0f} s")
    return 0


if __name__ == "__main__":
    sys.exit(main())
