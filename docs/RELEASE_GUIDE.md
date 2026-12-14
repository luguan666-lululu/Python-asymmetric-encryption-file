# 源码运行与打包

请分开保存各版本的源码、依赖、密钥和密文。以下命令适用于 Windows x64 的 PowerShell。

## v1.3 实验版

使用 Python 3.15.2。需要 [liboqs 0.17.0](https://github.com/open-quantum-safe/liboqs/releases/tag/0.17.0) 的原生共享库，且应启用 HQC-5。仅安装 [liboqs-python](https://github.com/open-quantum-safe/liboqs-python) 会获得 Python 绑定。首次导入时如果找不到 DLL，绑定可能尝试联网下载和编译。

### 准备原生库

如果已安装，将 `OQS_INSTALL_PATH` 指向含有 `bin\oqs.dll` 的安装根目录。未设置时本项目的打包配置从 `$HOME\_oqs` 查找。避免在 PATH 中混用其他版本。

如需从源码构建，请先安装 Git、CMake 和支持 x64 C/C++ 的 Visual Studio 构建工具。在仓库外的工作目录运行以下命令，使用独立安装目录。

```powershell
$env:OQS_INSTALL_PATH = Join-Path $HOME 'liboqs-0.17.0'
git clone --depth 1 --branch 0.17.0 https://github.com/open-quantum-safe/liboqs.git liboqs-src
cmake -S liboqs-src -B liboqs-build -A x64 -DBUILD_SHARED_LIBS=ON -DCMAKE_WINDOWS_EXPORT_ALL_SYMBOLS=TRUE "-DCMAKE_INSTALL_PREFIX=$env:OQS_INSTALL_PATH"
cmake --build liboqs-build --config Release --target install
```

### 启动与打包

在同一个 PowerShell 窗口回到本仓库根目录。重新打开窗口后，如使用自定义安装目录，请重新设置环境变量。

```powershell
Set-Location .\v1.3
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -c "import oqs; print(oqs.oqs_version(), oqs.oqs_python_version()); print(oqs.KeyEncapsulation('HQC-5').details)"
.\.venv\Scripts\python.exe .\加密程序v1.3.py
```

检查两个版本号均为 0.17.0，HQC-5 报告 v5.1.0，公钥、私钥、封装密文、共享秘密分别为 7237、32、14421、32 字节。

关闭程序后，在 v1.3 目录中执行

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements-build.txt
.\.venv\Scripts\python.exe -m PyInstaller --distpath dist-hqc --workpath build-hqc PAEF-HQC.spec
```

输出为 `dist-hqc\加密程序v1.3.exe`。配置会打包界面、原生 DLL 和绑定的版本信息，由 `rthook_oqs.py` 在程序导入加密模块前加载并检查 HQC 参数。不要把运行后产生的密钥或密文随程序分发。请自行核对第三方组件的再分发许可。

## v1.2

使用 Python 3.14，进入 v1.2 目录，运行：

```powershell
python -m pip install -r requirements-build.txt
python 加密程序v1.2.py
```

打包：

```powershell
pyinstaller --onefile --add-data "untitled.ui;." 加密程序v1.2.py
```

输出为 dist/加密程序v1.2.exe。

## v1.1

使用 Python 3.14，进入 v1.1 目录，运行：

```powershell
python -m pip install -r requirements-build.txt
python 加密程序v1.1.py
```

打包：

```powershell
pyinstaller --onefile --add-data "untitled.ui;." 加密程序v1.1.py
```

输出为 dist/加密程序v1.1.exe。

## 发布文件

仓库保留正式源码、UI、依赖清单、说明和原有许可证，不提交实际密钥、通信密文、测试文件、缓存及构建输出。

[v1.3 预发布页](https://github.com/luguan666-lululu/Python-asymmetric-encryption-file/releases/tag/v1.3) 提供 `PAEF-v1.3-Windows-x64.exe` 和第三方许可清单。可执行文件与源码分开存放。旧版发布附件保持原样。
