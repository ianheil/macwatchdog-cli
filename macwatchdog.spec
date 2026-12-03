# PyInstaller spec: builds a self-contained onedir macwatchdog for bundling
# inside macWatchdog.app/Contents/Resources. Build with ./build-binary.sh.
from PyInstaller.utils.hooks import collect_submodules

a = Analysis(
    ["pyinstaller_entry.py"],
    pathex=["."],
    datas=[("macwatchdog/VERSION", "macwatchdog")],
    hiddenimports=collect_submodules("macwatchdog"),
    excludes=["tkinter", "unittest", "pydoc", "doctest", "test"],
    noarchive=False,
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz,
    a.scripts,
    exclude_binaries=True,
    name="macwatchdog",
    console=True,
    strip=False,
    upx=False,
    target_arch=None,
)
coll = COLLECT(exe, a.binaries, a.datas, strip=False, upx=False, name="macwatchdog")
