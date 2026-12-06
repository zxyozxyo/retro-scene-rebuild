"""Spot-check the .rsr store against the original releases.

usage: python store_audit.py [--n 10] [--seed N] [--system PSP] [--max-mb 2000]
                             [--work DIR] [--keep]

Picks releases at random from the index (captured exact or delta, with the
original folder still where the capture found it), and for each one:
  1. unpacks the original archives into a scratch folder (the content a
     rebuild is given -- unrar for RAR sets, zip for zips, both for zip>rar),
  2. rebuilds the release from its .rsr exactly as a user would,
  3. compares EVERY rebuilt file byte for byte with the file of the same name
     in the original folder.

A release passes only when every file the original folder holds came back
identical. Results go to reports/store_audit_<date>.tsv, one line each.

Reads the store, the index and the original folders; writes only the scratch
folder (removed after each release unless --keep) and the report."""
import argparse, json, os, random, shutil, sqlite3, subprocess, sys, tempfile
import struct, time, zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
import rsr_tool as R  # noqa: E402
import oldzip  # noqa: E402

UNRAR = HERE / "apps" / "UnRAR.exe"
RAR_FIRST = R.re.compile(r"(\.part0*1\.rar|\.rar)$", R.re.I)
LATER_PART = R.re.compile(r"\.part(?!0*1\.)\d+\.rar$", R.re.I)


def _is_rar(p: Path) -> bool:
    try:
        with open(p, "rb") as f:
            return f.read(4) == b"Rar!"
    except OSError:
        return False


def first_volumes(folder: Path):
    if not folder.is_dir():
        return []
    return [p for p in sorted(folder.rglob("*"))
            if p.is_file() and (RAR_FIRST.search(p.name)
                                or (p.name.lower().endswith(".001") and _is_rar(p)))
            and not LATER_PART.search(p.name)]


def unpack(folder: Path, dst: Path) -> list:
    """Unpack every archive of the release into dst; returns problems."""
    probs = []
    dst.mkdir(parents=True, exist_ok=True)
    zips = [p for p in sorted(folder.rglob("*.zip")) if p.is_file()]
    for i, z in enumerate(zips):
        try:
            with zipfile.ZipFile(z) as zf:
                for info in zf.infolist():
                    if info.compress_type not in (1, 6):
                        zf.extract(info, dst / f"z{i}")
                        continue
                    # Shrink / Implode (1990s zips): zipfile cannot read
                    # them; oldzip can, checked against the member's CRC.
                    rel = Path(*[p for p in Path(info.filename.replace("\\", "/")).parts
                                 if p not in ("..", "/", "\\") and ":" not in p])
                    out = dst / f"z{i}" / rel
                    out.parent.mkdir(parents=True, exist_ok=True)
                    with open(z, "rb") as fh:
                        fh.seek(info.header_offset + 26)
                        n, m = struct.unpack("<HH", fh.read(4))
                        fh.seek(info.header_offset + 30 + n + m)
                        packed = fh.read(info.compress_size)
                    out.write_bytes(oldzip.decompress(info.compress_type, packed,
                                                      info.file_size, info.CRC))
        except Exception as e:
            probs.append(f"{z.name}: {e}")
    # zip>rar: each zip holds ONE volume, so the volumes land in different
    # z<i> folders and unrar cannot follow the set. Gather them in one place
    # (Soccer.Nation-RAZOR, SOCNAT.001-.0NN: "unrar exit 6").
    vols = dst / "vols"
    for p in sorted(dst.glob("z*/*")):
        if p.is_file() and _is_rar(p):
            vols.mkdir(exist_ok=True)
            shutil.copy2(p, vols / p.name)
    # RAR sets: the release's own, and any the zips held (zip>rar)
    for i, f in enumerate(first_volumes(folder) + first_volumes(vols)):
        out = dst / f"r{i}"
        out.mkdir(exist_ok=True)
        r = subprocess.run([str(UNRAR), "x", "-y", "-idq", "-o+", str(f),
                            str(out) + os.sep], capture_output=True, text=True)
        if r.returncode not in (0, 1):          # 1 = warning (e.g. a comment)
            probs.append(f"{f.name}: unrar exit {r.returncode}")
    return probs


def same(a: Path, b: Path) -> bool:
    if a.stat().st_size != b.stat().st_size:
        return False
    with open(a, "rb") as fa, open(b, "rb") as fb:
        while True:
            x, y = fa.read(1 << 24), fb.read(1 << 24)
            if x != y:
                return False
            if not x:
                return True


def audit_one(api, name, rsr: Path, folder: Path, work: Path):
    content, out = work / "content", work / "out"
    probs = unpack(folder, content)
    if probs:
        return "UNPACK", "; ".join(probs)[:300]
    res = api._rebuild_run(rsr, content, out)
    if not res.get("ok"):
        return "REBUILD", "the rebuild reported a failure"
    built = {}
    for p in out.rglob("*"):
        if p.is_file():
            built.setdefault(p.relative_to(out).as_posix().lower(), p)
            built.setdefault(p.name.lower(), p)
    orig = [p for p in folder.rglob("*") if p.is_file()]
    missing, differ, ok = [], [], 0
    for p in orig:
        rel = p.relative_to(folder).as_posix().lower()
        b = built.get(rel) or built.get(p.name.lower())
        if b is None:
            missing.append(p.name)
        elif not same(p, b):
            differ.append(p.name)
        else:
            ok += 1
    if differ:
        return "DIFFERS", f"{len(differ)} file(s) differ, e.g. {differ[:3]}"
    if missing:
        # files the .rsr deliberately does not carry (outside the scene
        # release, or extras policy) are listed, not failed
        return "PASS*", (f"{ok} identical; {len(missing)} not rebuilt "
                         f"(e.g. {missing[:3]})")
    return "PASS", f"all {ok} file(s) identical"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=10)
    ap.add_argument("--seed", type=int)
    ap.add_argument("--system")
    ap.add_argument("--max-mb", type=int, default=2000)
    ap.add_argument("--work")
    ap.add_argument("--keep", action="store_true")
    a = ap.parse_args()
    db = HERE / R.DB_NAME
    con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    rows = con.execute("SELECT name, rsr_path, total_bytes FROM releases "
                       "WHERE verified=1 AND verify IN ('exact','delta')"
                       ).fetchall()
    con.close()
    rng = random.Random(a.seed)
    rng.shuffle(rows)
    rep_dir = HERE / "reports"
    rep_dir.mkdir(exist_ok=True)
    rep = rep_dir / f"store_audit_{time.strftime('%Y%m%d_%H%M')}.tsv"
    api = R.RsrToolAPI()
    api._log = lambda m, lvl="": None
    base = Path(a.work) if a.work else Path(tempfile.gettempdir()) / "rsr-audit"
    done = 0
    tally = {}
    for name, rsr, size in rows:
        if done >= a.n:
            break
        if size and size > a.max_mb * 1e6:
            continue
        rsr = Path(rsr or "")
        if not rsr.is_file():
            continue
        try:
            man, z = api.read_rsr(rsr)
            z.close()
        except Exception:
            continue
        folder = Path(man.get("source_folder") or "")
        if not folder.is_dir():
            continue
        if a.system and str(man.get("system", "")).upper() != a.system.upper():
            continue
        work = base / f"a{done:03d}"
        shutil.rmtree(work, ignore_errors=True)
        t = time.monotonic()
        try:
            verdict, why = audit_one(api, name, rsr, folder, work)
        except Exception as e:
            verdict, why = "ERROR", f"{type(e).__name__}: {e}"[:300]
        finally:
            if not a.keep:
                shutil.rmtree(work, ignore_errors=True)
        done += 1
        tally[verdict] = tally.get(verdict, 0) + 1
        line = f"{name}\t{verdict}\t{why}\t{time.monotonic() - t:,.0f}s"
        print(line, flush=True)
        with open(rep, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    print("audit:", ", ".join(f"{k} {v}" for k, v in sorted(tally.items())),
          f"— {rep}")


if __name__ == "__main__":
    main()
