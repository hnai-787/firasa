#!/bin/sh
# Build the Linux AppImage. Runs inside the pinned Debian 11 (glibc 2.31) Python image, so the result also runs
# on older distributions:
#   docker run --rm -v "$PWD:/src" -w /src python:3.12-slim-bullseye@sha256:<digest> sh packaging/build_appimage.sh OUT_DIR
set -eu
OUT="${1:-dist-release}"
APPIMAGETOOL_URL=https://github.com/AppImage/appimagetool/releases/download/1.9.1/appimagetool-x86_64.AppImage
APPIMAGETOOL_SHA256=ed4ce84f0d9caff66f50bcca6ff6f35aae54ce8135408b3fa33abfc3cb384eb0
RUNTIME_URL=https://github.com/AppImage/type2-runtime/releases/download/20251108/runtime-x86_64
RUNTIME_SHA256=2fca8b443c92510f1483a883f60061ad09b46b978b2631c807cd873a47ec260d

WORK="$(mktemp -d)"
apt-get update -qq && apt-get install -y -qq --no-install-recommends binutils file >/dev/null
python -m pip install -q --root-user-action=ignore --no-cache-dir --require-hashes -r packaging/requirements-app-linux.lock
python -m PyInstaller --noconfirm --clean --log-level WARN --distpath "$WORK/dist" --workpath "$WORK/build" packaging/firasa.spec
python packaging/make_release.py appdir "$WORK/dist" "$WORK/FiRasa.AppDir"
python packaging/make_release.py fetch "$APPIMAGETOOL_URL" "$APPIMAGETOOL_SHA256" "$WORK/appimagetool"
python packaging/make_release.py fetch "$RUNTIME_URL" "$RUNTIME_SHA256" "$WORK/runtime"
VERSION="$(python -c 'import firasa; print(firasa.__version__)')"
mkdir -p "$OUT"
# No FUSE inside containers: run appimagetool from its extracted contents. The runtime file avoids any download.
ARCH=x86_64 APPIMAGE_EXTRACT_AND_RUN=1 "$WORK/appimagetool" --no-appstream --runtime-file "$WORK/runtime" \
  "$WORK/FiRasa.AppDir" "$OUT/FiRasa-$VERSION-x86_64.AppImage"
APPIMAGE_EXTRACT_AND_RUN=1 "$OUT/FiRasa-$VERSION-x86_64.AppImage" --data-dir "$WORK/selftest" --check
rm -rf "$WORK"
