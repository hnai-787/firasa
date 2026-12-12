"""Assemble release files from a PyInstaller build. Used by .github/workflows/release.yml and for local builds.

python packaging/make_release.py windows-zip DIST_DIR OUT_DIR
python packaging/make_release.py appdir DIST_DIR APPDIR
python packaging/make_release.py checksums OUT_DIR
python packaging/make_release.py fetch URL SHA256 DEST
"""

import hashlib
import shutil
import sys
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from firasa import __version__  # noqa: E402

FIXED_TIME = (2026, 1, 1, 0, 0, 0)  # constant timestamps keep the zip byte-for-byte reproducible from the same build


def windows_zip(dist, out):
    app = Path(dist) / "FiRasa"
    if not (app / "FiRasa.exe").is_file():
        raise SystemExit(f"No PyInstaller build at {app}")
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    target = out / f"FiRasa-{__version__}-windows-x64.zip"
    extras = {"README-FIRST.txt": ROOT / "packaging" / "README-FIRST.txt", "LICENSE.txt": ROOT / "LICENSE"}
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for name, src in extras.items():
            add(z, src, f"FiRasa/{name}")
        for f in sorted(p for p in app.rglob("*") if p.is_file()):
            add(z, f, "FiRasa/" + f.relative_to(app).as_posix())
    print(target)
    return target


def add(z, src, arcname):
    info = zipfile.ZipInfo(arcname, FIXED_TIME)
    info.compress_type = zipfile.ZIP_DEFLATED
    info.external_attr = 0o644 << 16
    z.writestr(info, Path(src).read_bytes())


def appdir(dist, target):
    """Lay out an AppDir for appimagetool: the PyInstaller folder under usr/lib/firasa plus desktop metadata."""
    app, target = Path(dist) / "FiRasa", Path(target)
    if not (app / "FiRasa").is_file():
        raise SystemExit(f"No PyInstaller build at {app}")
    if target.exists():
        shutil.rmtree(target)
    shutil.copytree(app, target / "usr" / "lib" / "firasa", symlinks=True)
    (target / "AppRun").write_text('#!/bin/sh\nHERE="$(dirname "$(readlink -f "$0")")"\nexec "$HERE/usr/lib/firasa/FiRasa" "$@"\n')
    (target / "AppRun").chmod(0o755)
    (target / "firasa.desktop").write_text(
        "[Desktop Entry]\nType=Application\nName=FiRasa\nComment=Spot the copy: evil-twin Wi-Fi scanner\n"
        "Exec=FiRasa\nIcon=firasa\nTerminal=true\nCategories=Network;Security;\n"
    )
    shutil.copy(ROOT / "packaging" / "icons" / "firasa.png", target / "firasa.png")
    shutil.copy(ROOT / "packaging" / "README-FIRST.txt", target / "usr" / "lib" / "firasa" / "README-FIRST.txt")
    print(target)


def checksums(out):
    out = Path(out)
    lines = [
        f"{hashlib.sha256(f.read_bytes()).hexdigest()}  {f.name}"
        for f in sorted(out.iterdir())
        if f.is_file() and f.name != "SHA256SUMS.txt"
    ]
    (out / "SHA256SUMS.txt").write_text("\n".join(lines) + "\n")
    print("\n".join(lines))


def fetch(url, sha256, dest):
    """Download a build tool and refuse it unless it matches the pinned SHA-256."""
    if not url.startswith("https://github.com/AppImage/"):
        raise SystemExit("Only pinned AppImage project tools are fetched")
    with urllib.request.urlopen(url, timeout=120) as r:
        data = r.read()
    got = hashlib.sha256(data).hexdigest()
    if got != sha256:
        raise SystemExit(f"Checksum mismatch for {url}: expected {sha256}, got {got}")
    Path(dest).write_bytes(data)
    Path(dest).chmod(0o755)
    print(f"{dest}: sha256 OK")


if __name__ == "__main__":
    cmd, *args = sys.argv[1:]
    {"windows-zip": windows_zip, "appdir": appdir, "checksums": checksums, "fetch": fetch}[cmd](*args)
