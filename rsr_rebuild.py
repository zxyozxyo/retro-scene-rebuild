r"""Rebuild scene releases from .rsr files, from the command line.

The same rebuild the RSR Scanner window runs (Rebuild -> Single / Batch),
for people who would rather script it or have no use for a window.

usage:
  .venv\Scripts\python rsr_rebuild.py single <release.rsr> <your files folder> <output folder>
  .venv\Scripts\python rsr_rebuild.py batch  <your files folder> <output folder> [--no-site]
  .venv\Scripts\python rsr_rebuild.py check

single  rebuild one release from its .rsr (downloaded from
        retroscenerebuild.com or your own store). The files folder holds
        your copies of the release's files -- names do not matter, contents
        do.
batch   find every release your files belong to and rebuild each into its
        own folder under the output. Releases this PC never captured are
        looked up on retroscenerebuild.com by their files (--no-site: only
        your own store).
check   list the archiver builds the rebuilds need and which are missing.

Every rebuilt volume is checked against the original hashes. Exit code 0
when everything rebuilt and matched, 1 otherwise. Nothing in the files
folder is changed."""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

MARK = {"ok": "✓ ", "err": "✗ ", "warn": "! ", "info": "", "dim": "  "}


def main(argv) -> int:
    if not argv or argv[0] in ("-h", "--help", "help"):
        print(__doc__)
        return 0
    import rsr_tool as R
    api = R.RsrToolAPI()
    api._log = lambda m, lvl="": print(MARK.get(lvl, "") + str(m), flush=True)
    cmd = argv[0]
    if cmd == "check":
        r = api.check_packers()
        return 0 if r.get("ok") and not r.get("missing") else 1
    if cmd == "single" and len(argv) == 4:
        rsr, content, out = (Path(a) for a in argv[1:])
        if not rsr.is_file():
            print(f"✗ no such .rsr: {rsr}")
            return 1
        if not content.is_dir():
            print(f"✗ files folder not found: {content}")
            return 1
        if out.resolve() == content.resolve():
            print("✗ the output folder must not be the files folder")
            return 1
        res = api._rebuild_run(rsr, content, out)
        return 0 if res.get("ok") else 1
    if cmd == "batch" and len(argv) >= 3:
        content, out = Path(argv[1]), Path(argv[2])
        if not content.is_dir():
            print(f"✗ files folder not found: {content}")
            return 1
        if out.resolve() == content.resolve():
            print("✗ the output folder must not be the files folder")
            return 1
        use_site = "--no-site" not in argv[3:]
        meta = api.get_settings().get("meta_systems") or []
        before = getattr(api, "_batch_failed", None)
        api._running = True
        try:
            api._rebuild_batch_run(content, out, False, bool(meta), True,
                                   False, meta_systems=meta,
                                   use_site=use_site)
        finally:
            api._running = False
        failed = getattr(api, "_batch_failed", before)
        return 1 if failed else 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
