"""Syntax-check the inline <script> blocks of every gui/*.html with Node.

usage: python tests/check_gui_js.py [file.html ...]

One syntax error in a page script stops the whole window: on 2026-12-05 a
line break inside a string blanked every panel of the RSR Scanner. Run this
after any change under gui/. Needs Node (node --check); exits 1 on an error."""
import re, shutil, subprocess, sys, tempfile
from pathlib import Path

GUI = Path(__file__).resolve().parent.parent / "gui"
NODE = shutil.which("node") or r"C:\Program Files\nodejs\node.exe"


def main(argv) -> int:
    if not Path(NODE).is_file() and not shutil.which("node"):
        print("node not found — install Node.js to run this check")
        return 2
    files = [Path(a) for a in argv] or sorted(GUI.glob("*.html"))
    bad = 0
    for f in files:
        before = bad
        html = f.read_text("utf-8")
        blocks = re.findall(r"<script(?![^>]*\bsrc=)[^>]*>(.*?)</script>",
                            html, re.S | re.I)
        for i, js in enumerate(blocks):
            with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False,
                                             encoding="utf-8") as t:
                t.write(js)
            r = subprocess.run([NODE, "--check", t.name],
                               capture_output=True, text=True)
            Path(t.name).unlink(missing_ok=True)
            if r.returncode:
                bad += 1
                msg = (r.stderr or r.stdout).strip().splitlines()
                print(f"✗ {f.name} script {i + 1}:")
                for line in msg[:6]:
                    print("   " + line)
        if blocks:
            print(f"{'✓' if bad == before else '✗'} {f.name}: {len(blocks)} script(s) checked")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.exit(main(sys.argv[1:]))
