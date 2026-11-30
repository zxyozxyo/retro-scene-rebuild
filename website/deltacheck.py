"""Which large diffs carry no compressed file data? -> delta_clear.json

A .rsr diff patches the replayed volumes into the original ones. The public
export allows only small diffs (export.DELTA_MAX) unless the diff is proven to
touch nothing but RAR headers, comments and recovery records. This proves it
from the release.srr inside the .rsr itself: the .srr keeps every original
volume's block headers, so each volume's layout (where the headers are, where
the packed file data lies) is known without the original files. Every byte a
diff writes or removes is placed in that layout; a single byte inside packed
file data, past the known layout, or in a volume whose layout does not add up
to its real size keeps the release withheld.

Only reads the store. Writes delta_clear.json (old copy kept as .bak).

usage: python deltacheck.py [--only NAME ...] [--dry]
"""
import argparse, hashlib, json, sqlite3, struct, sys, zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import export  # noqa: E402

D2, D3 = b"RSRD2\x00", b"RSRD3\x00"


def srr_layouts(b: bytes) -> dict:
    """{volume name: [(start, end, kind)]} in original-volume offsets."""
    out, cur, vpos, i = {}, None, 0, 0
    while i + 7 <= len(b):
        _c, typ, flags, size = struct.unpack_from("<HBHH", b, i)
        if size < 7:
            break
        add = struct.unpack_from("<I", b, i + 7)[0] if flags & 0x8000 and size >= 11 else 0
        if typ == 0x71:                                  # SRR: next RAR volume
            nl = struct.unpack_from("<H", b, i + 7)[0]
            cur = b[i + 9:i + 9 + nl].decode("utf-8", "replace").replace("\\", "/").split("/")[-1]
            out[cur], vpos = [], 0
            i += size
            continue
        if typ < 0x72 or cur is None:                    # SRR's own blocks (data kept)
            i += size + add
            continue
        if typ > 0x7B:
            break
        kind = "data"
        sub = b""
        if typ == 0x7A and size >= 32:
            nl = struct.unpack_from("<H", b, i + 26)[0]
            sub = b[i + 32:i + 32 + nl]
        out[cur].append((vpos, vpos + size, "header"))
        if add:
            if typ == 0x74:
                kind = "filedata"
            elif typ == 0x78 or sub == b"RR":
                kind = "recovery"
            elif sub == b"CMT":
                kind = "comment"
            elif sub == b"AV" or typ == 0x79:
                kind = "av"
            else:
                kind = "other"
            out[cur].append((vpos + size, vpos + size + add, kind))
        vpos += size + add
        j = i + size
        kept = False
        if add and typ != 0x74 and typ != 0x78 and sub != b"RR":
            # pyReScene keeps a comment's data; look whether a header follows
            if j + 7 <= len(b):
                t2, s2 = b[j + 2], struct.unpack_from("<H", b, j + 5)[0]
                kept = not (0x69 <= t2 <= 0x7B and s2 >= 7)
        i = j + (add if kept else 0)
    return out


def changed(patch: bytes, prod_len: int):
    """[(start, end)] ranges of the ORIGINAL a patch writes; deletions as (p, p)."""
    r = []
    if patch.startswith(D3):
        i = len(D3)
        n = int.from_bytes(patch[i:i + 4], "little"); i += 4
        pos = out = 0
        for _ in range(n):
            at = int.from_bytes(patch[i:i + 8], "little")
            dl = int.from_bytes(patch[i + 8:i + 12], "little")
            il = int.from_bytes(patch[i + 12:i + 16], "little")
            i += 16 + il
            out += at - pos
            r.append((out, out + il))
            out += il
            pos = at + dl
        return r
    if patch.startswith(D2):
        i = len(D2)
        p = int.from_bytes(patch[i:i + 8], "little")
        ln = int.from_bytes(patch[i + 16:i + 20], "little")
        return [(p, p + ln)]
    i = 0
    while i < len(patch):
        off = int.from_bytes(patch[i:i + 8], "little")
        ln = int.from_bytes(patch[i + 8:i + 12], "little")
        i += 12 + ln
        r.append((off, off + ln))
    return r


def place(rngs, lay, total):
    """{kind: bytes} for the given original ranges in one layout."""
    hit = {}
    for a, e in rngs:
        if a == e:                                       # a deletion point
            k = next((k for s, t, k in lay if s <= a < t), "past-end" if a > total else "header")
            if k == "filedata":
                hit[k] = hit.get(k, 0) + 1
            continue
        for s, t, k in lay:
            o = min(e, t) - max(a, s)
            if o > 0:
                hit[k] = hit.get(k, 0) + o
        if e > total:
            hit["past-end"] = hit.get("past-end", 0) + e - max(a, total)
    return hit


def check(rsr: Path) -> tuple[bool, str]:
    z = zipfile.ZipFile(rsr)
    man = json.loads(z.read("manifest.json"))
    if "release.srr" not in z.namelist():
        return False, "no release.srr"
    lays = srr_layouts(z.read("release.srr"))
    tot = {}
    for si, st in enumerate(man.get("sets", [])):
        vols = st.get("volumes") or []
        if not any(v.get("delta") for v in vols):
            continue
        if st.get("format") not in ("RAR4",):
            return False, f"set {si}: {st.get('format')} not checked"
        lv = []
        for v in vols:
            lay = lays.get(v["name"])
            if lay is None:
                return False, f"{v['name']}: not in release.srr"
            end = lay[-1][1] if lay else 0
            if end != v["size"]:
                return False, f"{v['name']}: srr layout {end:,} B != volume {v['size']:,} B"
            lv.append(lay)
        for idx, v in enumerate(vols):
            if not v.get("delta"):
                continue
            patch = z.read(v["delta"])
            if v["delta"].endswith("_joined.bin"):      # offsets in the joined stream
                lay, base = [], 0
                for vv, l in zip(vols, lv):
                    lay += [(s + base, t + base, k) for s, t, k in l]
                    base += vv["size"]
                total = base
            else:
                lay, total = lv[idx], v["size"]
            for k, n in place(changed(patch, total), lay, total).items():
                tot[k] = tot.get(k, 0) + n
    bad = {k: n for k, n in tot.items() if k in ("filedata", "past-end", "other")}
    desc = ", ".join(f"{k} {n:,} B" for k, n in sorted(tot.items()))
    return not bad, desc or "no diff bytes"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", nargs="*")
    ap.add_argument("--dry", action="store_true")
    a = ap.parse_args()
    con = sqlite3.connect(f"file:{export.DB}?mode=ro", uri=True)
    rows = con.execute("select name, rsr_path from releases").fetchall()
    con.close()
    clearf = HERE / "delta_clear.json"
    data = json.loads(clearf.read_text(encoding="utf-8"))
    clear = data.setdefault("clear", {})
    ok = no = 0
    for name, path in rows:
        if a.only and name not in a.only:
            continue
        try:
            z = zipfile.ZipFile(path)
            big = sum(i.file_size for i in z.infolist() if i.filename.startswith("deltas/"))
        except (OSError, zipfile.BadZipFile):
            continue
        if big <= export.DELTA_MAX:
            continue
        good, why = check(Path(path))
        print(f"{'CLEAR' if good else 'KEEP '}  {name}  [{why}]", flush=True)
        if good:
            h = hashlib.sha256(Path(path).read_bytes()).hexdigest()
            clear[name] = h
            ok += 1
        else:
            no += 1
    print(f"clear {ok}  withheld {no}")
    if not a.dry:
        bak = clearf.with_suffix(".json.bak")
        bak.write_bytes(clearf.read_bytes())
        data["note"] = ("Releases whose diffs (>4 KB) touch only RAR headers, comments and recovery "
                        "records of the original volumes, placed from the release.srr inside the .rsr "
                        "(no packed file data). Keyed by the .rsr SHA-256 it was checked against. "
                        "Made by deltacheck.py.")
        clearf.write_text(json.dumps(data, indent=1, sort_keys=True), encoding="utf-8")


if __name__ == "__main__":
    main()
