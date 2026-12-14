# 后量子文件与消息加密工具 · v1.3 实验版

使用 Python 与 PyQt6 在本机加密文件和文本消息，密文由通信双方自行传输。项目用于学习和协议实验，未经独立安全审计。请先用测试数据验证完整的收发流程。详见 [安全说明](SECURITY.md)。

**升级前请保留旧程序、密钥和密文。** v1.3 更换了 HQC 实现、会话密钥派生和密文格式。双方请使用相同版本，在新目录生成密钥并重新核验公钥。历史数据请使用对应旧版本和原密钥处理。

| 版本 | 运行环境 | 主要区别 |
| --- | --- | --- |
| [v1.3 实验版](v1.3/) | Python 3.15.2、cryptography 51.0.1 | liboqs 的 HQC-5 v5.1.0、HKDF-SHA3-512、4 MiB 文件分块 |
| [v1.2](v1.2/) | Python 3.14.7、cryptography 50.0.2 | pqcrypto 的 HQC-256、16 MiB 文件分块 |
| [v1.1](v1.1/) | Python 3.14.7、cryptography 50.0.2 | Classic McEliece-8192128、24 MiB 文件分块 |

[更新记录](CHANGELOG.md) · [迁移与旧版兼容性](docs/UPGRADE_GUIDANCE.md) · [构建说明](docs/RELEASE_GUIDE.md) · [历史发布](https://github.com/luguan666-lululu/Python-asymmetric-encryption-file/releases)

## Windows x64 直接运行

[下载 Windows x64 单文件程序](https://github.com/luguan666-lululu/Python-asymmetric-encryption-file/releases/download/v1.3/PAEF-v1.3-Windows-x64.exe) · [v1.3 发布页](https://github.com/luguan666-lululu/Python-asymmetric-encryption-file/releases/tag/v1.3) · [第三方许可与组件清单](https://github.com/luguan666-lululu/Python-asymmetric-encryption-file/releases/download/v1.3/THIRD-PARTY-NOTICES.txt)

在 Windows 11 x64 上测试。下载 `PAEF-v1.3-Windows-x64.exe`（49.84 MiB），将它放在单独的可写目录中使用。EXE 内含 CPython、Qt、Python 运行依赖、界面文件和 `oqs.dll`，无需单独安装 Python、OpenSSL、liboqs 或构建工具。启动时需有可写的临时目录。启用私钥密码保护时，Argon2id 单次派生约需 512 MiB 内存。

**此 EXE 未进行 Windows 代码签名。** 可在下载目录执行以下 PowerShell 命令，将结果与下方 SHA-256 比较。不要运行摘要不一致的文件。

```powershell
(Get-FileHash -Algorithm SHA256 -LiteralPath '.\PAEF-v1.3-Windows-x64.exe').Hash
```

```text
6a53b9461c051de70d66cdb62c6f7680f86cd3006a68c8e1317b0fe9c97e9562
```

## v1.3 完整依赖

下表列出本次 Windows x64 环境的版本。按源码运行需要前四行，重新打包还需安装构建依赖。Python 标准库随 CPython 提供。

| 用途 | 组件与版本 |
| --- | --- |
| 解释器 | CPython 3.15.2 x64 |
| 原生共享库 | [liboqs 0.17.0](https://github.com/open-quantum-safe/liboqs/releases/tag/0.17.0)，启用 HQC-5 v5.1.0，提供 `bin\oqs.dll` |
| Python 直接依赖 | `cryptography==51.0.1`、`pycryptodome==4.6.0`、`PyQt6==6.11.0`、`pathvalidate==3.3.1`、`liboqs-python==0.17.0` |
| Python 间接依赖 | `cffi==2.1.1`、`pycparser==3.11`、`PyQt6-sip==13.13.0`、`PyQt6-Qt6==6.11.2` |
| 打包工具 | `PyInstaller==6.22.3`、`pyinstaller-hooks-contrib==2026.8` |
| 打包工具的其余依赖 | `altgraph==0.17.5`、`packaging==26.3`、`pefile==2024.8.26`、`pywin32-ctypes==0.2.3`、`setuptools==84.2.1` |
| 仅自行编译 liboqs 时需要 | Git、CMake、Visual Studio 的 MSVC x64 C/C++ 工具链和 Windows SDK |

`Crypto` 模块由 `pycryptodome` 提供。v1.3 不需要安装旧版的 `pqcrypto`。本次环境中，CPython 的 ssl 模块使用 OpenSSL 3.5.9，cryptography 使用 OpenSSL 4.1.1。EXE 也包含 Qt 6.11.2、libffi 和所需的 MSVC 运行时文件。详细 DLL 列表见[组件清单](https://github.com/luguan666-lululu/Python-asymmetric-encryption-file/releases/download/v1.3/THIRD-PARTY-NOTICES.txt)。

### 从源码运行

先[准备原生 liboqs](docs/RELEASE_GUIDE.md)。`pip` 安装的 `liboqs-python` 只提供绑定。请将 `oqs.dll` 放在 `$HOME\_oqs\bin`，或将 `OQS_INSTALL_PATH` 设为包含 `bin` 子目录的安装根目录。找不到 DLL 时，绑定可能尝试联网编译。请避免 PATH 中有其他版本的同名 DLL。

从仓库根目录打开 PowerShell，确认 `python` 指向 64 位 Python 3.15.2。以下命令会使用[锁定的运行依赖](v1.3/requirements.txt)创建本地环境。

```powershell
Set-Location .\v1.3
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pip check
.\.venv\Scripts\python.exe -c "import oqs; print(oqs.oqs_version(), oqs.oqs_python_version()); print(oqs.KeyEncapsulation('HQC-5').details)"
.\.venv\Scripts\python.exe .\加密程序v1.3.py
```

### 重新打包

关闭程序，仍在 `v1.3` 目录执行。构建清单[包含全部运行依赖](v1.3/requirements-build.txt)。输出为 `dist-hqc\加密程序v1.3.exe`。发布附件仅调整了文件名。重新构建的二进制摘要可能不同。

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements-build.txt
.\.venv\Scripts\python.exe -m PyInstaller --distpath dist-hqc --workpath build-hqc PAEF-HQC.spec
```

## Alice 与 Bob 如何交换消息和文件

**输入的是对方名称：本地“对方名称——私钥”属于自己，“对方名称——公钥”属于对方。不要发送私钥。**

### 1. 各自生成密钥

Alice 输入 `Bob`，生成 `Bob——私钥` 和 `Bob——公钥`，刚生成时两者都属于 Alice。Bob 在自己的电脑输入 `Alice`，生成自己的密钥。

生成时可选密码保护。密码区分大小写，支持中文和空格，忘记密码没有恢复机制。

**选择保护后在任一密码输入框取消，v1.3 会提示并保存未加密私钥。** 请确认两次密码输入均已完成。

### 2. 交换公钥

先备份刚生成的自己的公钥，再通过可信渠道交换。Alice 将收到的 Bob 公钥保存为 `Bob——公钥`，Bob 将收到的 Alice 公钥保存为 `Alice——公钥`，替换各自目录中的同名公钥文件。私钥始终保留在本机。

| 使用者 | 私钥文件 | 公钥文件 |
| --- | --- | --- |
| Alice | Bob——私钥：Alice 自己的私钥 | Bob——公钥：Bob 的公钥 |
| Bob | Alice——私钥：Bob 自己的私钥 | Alice——公钥：Alice 的公钥 |

首次交换或更换公钥时，请在第一次通信前，通过独立可信渠道将收到的公钥文件的 SHA3-256 摘要与对方生成密钥时显示的指纹核对。使用后公钥文件中的顺序状态会变化。建议每个通信对象使用独立生成的一组密钥。

### 3. 加密

在“文件加密”页选择文件，或在相邻的“消息加密”页输入文字；输入对方名称后加密。中文、换行和表情均可作为消息。

两者都保存为当前工作目录下的 `文件——密文`。完成后再把这个文件发送给对方。已有同名密文时会询问覆盖；**确认后旧密文可能已被覆盖，即使本次加密失败也不保证恢复**。需要保留的旧密文请先改名或移走。

消息按 UTF-8 编码后的字节数限制：**最多 96,398,207 字节**。较大内容请使用文件加密。消息密文接收上限为 100 MiB，短消息密文也会占用约 3.07 MiB。

### 4. 解密

把收到的密文命名为 `文件——密文`，放在当前工作目录。在“解密”页输入发送方名称，程序自动识别类型：文件恢复原始名称输出；消息显示在同一页面。

私钥有密码时会要求输入。顺序不一致会提示，可选择继续；即使继续，密文仍需通过认证。

## v1.3 实现概览

| 用途 | 实现 |
| --- | --- |
| 会话秘密 | ML-KEM-1024 与 liboqs 的 HQC-5，各封装一次 |
| 对称密钥 | HKDF-SHA3-512 派生两把加密密钥、基础 nonce 与填充认证密钥 |
| 数据加密 | AES-256-GCM → ChaCha20-Poly1305；序号作为 AAD |
| 会话认证 | ML-DSA-87、SLH-DSA-SHAKE-256f，认证包含共享秘密、封装密文和盐等信息的摘要 |
| 文件处理 | 4 MiB 分块，读盘、密码运算、写盘流水线 |
| 长度填充 | 文件按大小分档，文件名区域固定大小；短消息固定大小，长消息追加小于 8 MiB 的随机填充 |
| 填充认证 | 文件名区域及尾部填充使用 Poly1305 校验 |
| 私钥保护 | Argon2id：512 MiB、4 次迭代、4 lanes；ChaCha20-Poly1305 → Cobblestone256 |

文件和消息共用发送/接收顺序状态，公钥和私钥文件会随使用更新。文件密码运算仍按记录依次执行，流水线重叠读盘、运算与写盘。

## 安全与使用边界

- 必须可信交换公钥，并保护终端、程序及本地密钥绑定。
- 顺序检查是提醒，允许继续，不是严格防重放。崩溃、读写失败及恢复旧备份可能使状态失步。
- 长度填充可模糊原始长度，密文大小仍会泄露范围；整个密文格式并非随机字节不可区分。
- 无前向保密。接收方完整长期解封装私钥泄漏后，录制的历史密文可被解开。
- 数字签名认证会话秘密摘要，不能描述为发送方对具体正文提供独立、可向第三方证明的数字签名。
- 不承诺整个程序严格常数时间、消除全部秘密内存副本或通过独立安全审计。

详见 [安全说明](SECURITY.md) 与 [v1.3 测试范围](docs/VALIDATION_v1.3.md)。

## 许可证

项目自有源码采用 [Apache License 2.0](LICENSE)。Windows 组合程序包含 GPLv3 版 PyQt6，组合程序按 GPLv3 分发。各组件保留各自许可，详见[许可文本和对应源码入口](https://github.com/luguan666-lululu/Python-asymmetric-encryption-file/releases/download/v1.3/THIRD-PARTY-NOTICES.txt)。

