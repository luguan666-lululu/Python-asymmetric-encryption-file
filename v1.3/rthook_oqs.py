"""在应用导入 oqs 之前，固定使用单文件包内的 Windows DLL。"""

def _load_bundled_oqs():
    import ctypes
    import os
    import sys
    from pathlib import Path

    root = Path(sys._MEIPASS)
    dll = root / "bin" / "oqs.dll"
    # 提前加载，DLL 缺失或无法加载时直接报错，避免进入在线编译流程。
    bundled = ctypes.WinDLL(str(dll))
    old_path = os.environ.get("PATH", "")
    os.environ["OQS_INSTALL_PATH"] = str(root)
    try:
        # liboqs-python 0.17.0 会优先使用 find_library 搜索 PATH。
        os.environ["PATH"] = str(dll.parent)
        import oqs
    finally:
        os.environ["PATH"] = old_path

    if oqs.oqs.native()._handle != bundled._handle:
        raise RuntimeError("未加载随程序提供的 oqs.dll")
    with oqs.KeyEncapsulation("HQC-5") as kem:
        if (kem.details["version"], kem.length_public_key, kem.length_secret_key,
                kem.length_ciphertext, kem.length_shared_secret) != ("v5.1.0", 7237, 32, 14421, 32):
            raise RuntimeError("HQC-5 版本或参数不匹配")


_load_bundled_oqs()
del _load_bundled_oqs
