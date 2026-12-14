# -*- mode: python ; coding: utf-8 -*-
import os
from pathlib import Path
from PyInstaller.utils.hooks import copy_metadata

root = Path(SPECPATH)
oqs_root = Path(os.environ.get("OQS_INSTALL_PATH") or Path.home() / "_oqs")
oqs_dll = oqs_root / "bin" / "oqs.dll"
if not oqs_dll.is_file():
    raise FileNotFoundError(f"找不到 {oqs_dll}，请将 OQS_INSTALL_PATH 指向含 bin 的 liboqs 安装目录")

a = Analysis(
    [str(root / "加密程序v1.3.py")],
    pathex=[str(root)],
    binaries=[(str(oqs_dll), "bin")],
    datas=[(str(root / "untitled.ui"), ".")] + copy_metadata("liboqs-python"),
    runtime_hooks=[str(root / "rthook_oqs.py")],
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz, a.scripts, a.binaries, a.datas, [],
    name="加密程序v1.3",
    console=False,
    upx=False,
)
