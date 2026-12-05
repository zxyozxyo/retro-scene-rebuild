"""One command for a website update: check, export, place, build, compare,
and (only when asked) deploy.

usage:
    python website/update_site.py              # build + report, no upload
    python website/update_site.py --deploy     # ... then upload and swap
    python website/update_site.py --report-only  # compare an already built site_new

Steps (each one's output is logged to <root>/update_<date>.log):
  1. deltacheck.py   large diffs that touch only headers/comments/recovery
                     records -> delta_clear.json (old copy kept as .bak)
  2. export.py       public export into <root>/export_new
  3. dat_stats.py    DAT placement + progress figures for the new export
  4. build_site.py   static site into <root>/site_new
  5. report          what changes against the live copy (<root>/site):
                     pages and release files added / removed / changed,
                     public and listed counts before and after
  6. --deploy        upload ONLY added/changed files over SSH into a
                     hard-linked copy of the live tree (/srv/site_new),
                     delete what is gone, check every file's SHA-256 on the
                     server against the local build, then swap it live and
                     keep the old tree as /srv/site_old_<date>. Locally
                     site -> site_old_<date>, site_new -> site (same for
                     export), so the next report compares against what is
                     live.

Nothing in the store or the index is written. Reads the store; writes only
under <root> and website/delta_clear.json."""
import argparse, datetime, hashlib, json, os, shutil, subprocess, sys, time
from pathlib import Path

HERE = Path(__file__).resolve().parent
TOOL = HERE.parent
ROOT = Path(r"B:\User\ClaudeCode\RetroSceneRebuild")
DATS = TOOL / "!DATS" / "RomVault" / "DatRoot"
BAD = Path(r"D:\!RSR\!BAD-ARCHIVES")
HOST = "root@2.29.189.13"
KEY = Path.home() / ".ssh" / "retroscene_ed25519"
LIVE = "/srv/site"
# Git's GNU tar: Windows' own tar.exe (bsdtar) comes first on PATH and has
# no --force-local, which a B:/ path needs (the colon reads as a host).
_GIT_TAR = Path(r"C:\Program Files\Git\usr\bin\tar.exe")
GNU_TAR = str(_GIT_TAR) if _GIT_TAR.is_file() else "tar"
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

STAMP = datetime.datetime.now().strftime("%Y%m%d_%H%M")
LOG = None


def log(msg):
    line = f"{time.strftime('%H:%M:%S')} {msg}"
    print(line, flush=True)
    if LOG:
        with open(LOG, "a", encoding="utf-8") as f:
            f.write(line + "\n")


def run(step, argv):
    log(f"── {step}: {' '.join(str(a) for a in argv[1:])}")
    t = time.monotonic()
    with open(LOG, "a", encoding="utf-8") as f:
        r = subprocess.run(argv, stdout=f, stderr=subprocess.STDOUT,
                           cwd=str(TOOL))
    if r.returncode:
        log(f"✗ {step} failed (exit {r.returncode}) — see {LOG}; stopping, "
            "nothing uploaded.")
        sys.exit(1)
    log(f"   {step} done in {time.monotonic() - t:,.0f}s")


def tree(root: Path) -> dict:
    """{relative posix path: (size, mtime)} of every file."""
    out = {}
    for dp, _dn, fn in os.walk(root):
        for n in fn:
            p = Path(dp) / n
            st = p.stat()
            out[p.relative_to(root).as_posix()] = (st.st_size, st.st_mtime)
    return out


def sha(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def same_file(a: Path, b: Path, sa, sb) -> bool:
    if sa[0] != sb[0]:
        return False
    try:
        if os.path.samefile(a, b):          # hard-linked .rsr (--link builds)
            return True
    except OSError:
        pass
    with open(a, "rb") as fa, open(b, "rb") as fb:
        while True:
            x, y = fa.read(1 << 20), fb.read(1 << 20)
            if x != y:
                return False
            if not x:
                return True


def compare(old: Path, new: Path):
    to, tn = tree(old) if old.is_dir() else {}, tree(new)
    added = sorted(set(tn) - set(to))
    removed = sorted(set(to) - set(tn))
    changed = sorted(p for p in set(tn) & set(to)
                     if not same_file(old / p, new / p, to[p], tn[p]))
    return added, removed, changed, tn


def counts(export: Path) -> dict:
    out = {"public": 0, "listed": 0}
    cat = export / "catalog"
    if not cat.is_dir():
        return out
    for f in cat.glob("*.jsonl"):
        for line in f.read_text("utf-8").splitlines():
            try:
                r = json.loads(line)
            except ValueError:
                continue
            out["public" if r.get("public") else "listed"] += 1
    return out


def report(site_old, site_new, exp_old, exp_new):
    log("── comparing the new build with the live copy")
    added, removed, changed, tn = compare(site_old, site_new)

    def kind(p):
        return ("release file" if p.startswith("files/") else
                "page" if p.endswith(".html") else "other")
    lines = []
    for title, lst in (("added", added), ("removed", removed),
                       ("changed", changed)):
        by = {}
        for p in lst:
            by[kind(p)] = by.get(kind(p), 0) + 1
        lines.append(f"   {title:8} {len(lst):6,}  "
                     + ", ".join(f"{n:,} {k}(s)" for k, n in sorted(by.items())))
    for l in lines:
        log(l)
    co, cn = counts(exp_old), counts(exp_new)
    log(f"   releases with a download: {co['public']:,} -> {cn['public']:,}"
        f"   listed only: {co['listed']:,} -> {cn['listed']:,}")
    rep = site_new.parent / f"update_{STAMP}_changes.txt"
    with open(rep, "w", encoding="utf-8") as f:
        for title, lst in (("ADDED", added), ("REMOVED", removed),
                           ("CHANGED", changed)):
            f.write(f"== {title} ({len(lst)})\n")
            for p in lst:
                f.write(p + "\n")
    log(f"   full list: {rep}")
    return added, removed, changed, tn


def ssh(cmd, inp=None, check=True):
    r = subprocess.run(["ssh", "-i", str(KEY), "-o", "BatchMode=yes", HOST, cmd],
                       input=inp, capture_output=True)
    if check and r.returncode:
        log(f"✗ ssh failed ({r.returncode}): {cmd}\n{r.stderr.decode(errors='replace')[-800:]}")
        sys.exit(1)
    return r.stdout.decode("utf-8", "replace")


def remote_hashes(where: str) -> dict:
    out = {}
    for line in ssh(f"cd {where} && find . -type f -print0 | xargs -0 -r sha256sum").splitlines():
        h, _, p = line.partition("  ")
        out[p[2:] if p.startswith("./") else p] = h
    return out


def deploy(site_new: Path, tn):
    # What to send is measured against the SERVER, not the local copy of
    # the last build: whatever the live tree really holds, only what differs
    # goes up, and the check after it compares every file anyway.
    log("── hashing the new build and the live site")
    local = {p: sha(site_new / p) for p in tn}
    live = remote_hashes(LIVE)
    added = sorted(set(local) - set(live))
    removed = sorted(set(live) - set(local))
    changed = sorted(p for p in set(local) & set(live) if local[p] != live[p])
    log(f"   against the server: {len(added):,} new, {len(changed):,} changed, "
        f"{len(removed):,} gone")
    if not (added or removed or changed):
        log("nothing differs from the live site — nothing to deploy.")
        return False
    log("── deploy: hard-linked copy of the live tree on the server")
    ssh(f"rm -rf {LIVE}_new && cp -al {LIVE} {LIVE}_new")
    if removed:
        log(f"   removing {len(removed):,} file(s) that are gone")
        lst = "\0".join(removed).encode()
        ssh(f"cd {LIVE}_new && xargs -0 rm -f --", inp=lst)
    up = added + changed
    if up:
        # changed files must not write THROUGH a hard link into the live
        # tree: remove first, then the tar extracts a fresh file
        if changed:
            ssh(f"cd {LIVE}_new && xargs -0 rm -f --",
                inp="\0".join(changed).encode())
        size = sum(tn[p][0] for p in up)
        log(f"   uploading {len(up):,} file(s), {size / 1e6:,.1f} MB")
        lst = site_new.parent / f"update_{STAMP}_upload.txt"
        lst.write_text("\n".join(up) + "\n", encoding="utf-8")
        tar = subprocess.Popen([GNU_TAR, "--force-local", "cf", "-", "-C", str(site_new).replace("\\", "/"),
                                "-T", str(lst).replace("\\", "/")],
                               stdout=subprocess.PIPE)
        r = subprocess.run(["ssh", "-i", str(KEY), "-o", "BatchMode=yes", HOST,
                            f"tar xf - -C {LIVE}_new"], stdin=tar.stdout)
        tar.wait()
        if r.returncode or tar.returncode:
            log("✗ upload failed — the live site is untouched; "
                f"{LIVE}_new left for a look.")
            sys.exit(1)
    log("── checking every file's SHA-256 on the server against the build")
    remote = remote_hashes(f"{LIVE}_new")
    if set(remote) != set(tn):
        miss = sorted(set(tn) - set(remote))[:5]
        extra = sorted(set(remote) - set(tn))[:5]
        log(f"✗ file lists differ (missing {miss}, extra {extra}) — not swapped.")
        sys.exit(1)
    bad = [p for p in tn if local[p] != remote[p]]
    if bad:
        log(f"✗ {len(bad)} file(s) differ on the server, e.g. {bad[:3]} — not swapped.")
        sys.exit(1)
    log(f"   all {len(tn):,} files match")
    old = f"{LIVE}_old_{STAMP}"
    ssh(f"mv {LIVE} {old} && mv {LIVE}_new {LIVE}")
    log(f"✓ live. The previous site is kept as {old} on the server.")
    return True


def main():
    global LOG
    ap = argparse.ArgumentParser()
    ap.add_argument("--deploy", action="store_true")
    ap.add_argument("--report-only", action="store_true")
    ap.add_argument("--workers", type=int, default=6)
    ap.add_argument("--root", default=str(ROOT))
    a = ap.parse_args()
    root = Path(a.root)
    LOG = root / f"update_{STAMP}.log"
    exp_new, site_new = root / "export_new", root / "site_new"
    exp_old, site_old = root / "export", root / "site"
    py = [sys.executable, "-I"]
    if not a.report_only:
        for d in (exp_new, site_new):
            if d.exists():
                log(f"   clearing the previous unfinished build {d}")
                shutil.rmtree(d)
        run("deltacheck", py + [str(HERE / "deltacheck.py")])
        run("export", py + [str(HERE / "export.py"), str(exp_new),
                            "--workers", str(a.workers)])
        run("dat_stats", py + [str(HERE / "dat_stats.py"), str(exp_new),
                               "--dats", str(DATS), "--bad", str(BAD)])
        # no --link: the build is what gets uploaded
        run("build_site", py + [str(HERE / "build_site.py"), str(exp_new),
                                str(site_new)])
    added, removed, changed, tn = report(site_old, site_new, exp_old, exp_new)
    if not a.deploy:
        log("dry run — nothing uploaded. Add --deploy to put it live.")
        return
    if not deploy(site_new, tn):
        return
    for d_old, d_new in ((site_old, site_new), (exp_old, exp_new)):
        if d_old.exists():
            d_old.rename(d_old.with_name(f"{d_old.name}_old_{STAMP}"))
        d_new.rename(d_old)
    log(f"   local copies rotated: site/export are now what is live "
        f"(previous kept as *_old_{STAMP}).")


if __name__ == "__main__":
    main()
