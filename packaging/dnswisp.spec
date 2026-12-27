# PyInstaller build definition for the single-file Linux release.
#
# Build from the repository root:
#   pyinstaller --clean --noconfirm packaging/dnswisp.spec
#
# Produces dist/dnswisp (one-file executable, templates and static assets
# embedded).  Build on the oldest supported glibc baseline you intend to
# support; the result is not statically linked.

import os

from PyInstaller.utils.hooks import collect_submodules

ROOT = os.path.abspath(os.path.join(SPECPATH, ".."))

datas = [
    (os.path.join(ROOT, "dnswisp", "templates"), os.path.join("dnswisp", "templates")),
    (os.path.join(ROOT, "dnswisp", "static"), os.path.join("dnswisp", "static")),
]

hiddenimports = collect_submodules("dns.rdtypes") + ["argon2_cffi_bindings"]

a = Analysis(
    [os.path.join(ROOT, "packaging", "entrypoint.py")],
    pathex=[ROOT],
    binaries=[],
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["tkinter"],
    noarchive=False,
    optimize=1,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="dnswisp",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
