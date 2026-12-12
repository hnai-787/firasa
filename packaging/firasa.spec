# PyInstaller build for the portable FiRasa app (Windows folder zip, Linux AppImage payload).
# Build from the repository root:  pyinstaller --noconfirm --clean packaging/firasa.spec
# PyInstaller cannot cross-compile: build the Windows app on Windows and the Linux app on Linux.
import re
import sys
from pathlib import Path

from PyInstaller.utils.hooks import collect_submodules

ROOT = Path(SPECPATH).parent
VERSION = re.search(r'__version__ = "([^"]+)"', (ROOT / "firasa" / "__init__.py").read_text()).group(1)
ICON = str(ROOT / "packaging" / "icons" / ("firasa.ico" if sys.platform == "win32" else "firasa.png"))

# The web UI files are read through importlib.resources, so they ship inside the firasa package folder.
datas = [
    (str(ROOT / "firasa" / "ui.html"), "firasa"),
    (str(ROOT / "firasa" / "favicon.svg"), "firasa"),
    (str(ROOT / "firasa" / "static" / "app.css"), "firasa/static"),
    (str(ROOT / "firasa" / "static" / "app.js"), "firasa/static"),
    (str(ROOT / "LICENSE"), "."),
]

version_file = None
if sys.platform == "win32":
    from PyInstaller.utils.win32.versioninfo import (
        FixedFileInfo, StringFileInfo, StringStruct, StringTable, VarFileInfo, VarStruct, VSVersionInfo,
    )

    nums = tuple(int(x) for x in (VERSION.split(".") + ["0"] * 4)[:4])
    version_file = VSVersionInfo(
        ffi=FixedFileInfo(filevers=nums, prodvers=nums),
        kids=[
            StringFileInfo([StringTable("040904B0", [
                StringStruct("CompanyName", "The FiRasa authors"),
                StringStruct("FileDescription", "FiRasa evil-twin scanner"),
                StringStruct("FileVersion", VERSION),
                StringStruct("InternalName", "FiRasa"),
                StringStruct("LegalCopyright", "MIT licence"),
                StringStruct("OriginalFilename", "FiRasa.exe"),
                StringStruct("ProductName", "FiRasa"),
                StringStruct("ProductVersion", VERSION),
            ])]),
            VarFileInfo([VarStruct("Translation", [1033, 1200])]),
        ],
    )

a = Analysis(
    [str(ROOT / "packaging" / "firasa_app.py")],
    pathex=[str(ROOT)],
    datas=datas,
    # uvicorn picks its loop and protocol modules by name at runtime.
    hiddenimports=collect_submodules("uvicorn") + collect_submodules("firasa"),
    excludes=["tkinter", "pytest", "httpx", "uvloop", "httptools", "watchfiles", "websockets", "PIL"],
    noarchive=False,
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="FiRasa",
    console=True,  # the console window is the "FiRasa is running; close to stop" control
    icon=ICON,
    version=version_file,
    upx=False,
)
coll = COLLECT(exe, a.binaries, a.datas, name="FiRasa", upx=False)
