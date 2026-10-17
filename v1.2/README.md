# v1.2

## 版本推荐与 cryptography 51 兼容性

**新使用建议选择 v1.2，v1.1 主要保留用于处理旧数据。**

- **McEliece 风险：** v1.1 使用的 Classic McEliece 近期出现新的 Holdout 类分析及条件攻击成本估算，其参数安全裕量存在新的不确定性；v1.2 已将它替换为 HQC-256。这不等于已实际破解本程序或其中的 ML-KEM 混合方案。参见[研究论文](https://eprint.iacr.org/2026/1786)。
- **v1.1 与 51：** cryptography 51 已公告拒绝输入输出重叠的 `_into` 调用。v1.1 当前文件加解密的原地缓冲区路径会触发这一限制，不兼容该项变更；处理历史数据时保留已验证的 50.0.2 环境。
- **v1.2 与 51：** v1.2 已分离输入输出缓冲区，预计可兼容这项变更；已在 50.0.2 上通过地址重叠拒绝检查，但尚未完成 51 正式版的完整回归。当前依赖仍固定为已验证的 50.0.2。参见[官方更新说明](https://cryptography.io/en/latest/changelog/)。

更详细的范围说明见[版本选择与依赖兼容](https://github.com/luguan666-lululu/Python-asymmetric-encryption-file/blob/main/docs/UPGRADE_GUIDANCE.md)。

当前版本的文件与消息加密程序，使用方法见[仓库首页](../README.md)，安全边界见[安全说明](../SECURITY.md)。

## 运行

使用 Python 3.14，在本目录执行：

```powershell
python -m pip install -r requirements.txt
python 加密程序v1.2.py
```

UI、密钥及输入密文按当前工作目录读取，因此先进入本目录再启动。

## 打包

安装 requirements-build.txt 中的依赖后，在本目录执行：

```powershell
pyinstaller --onefile --add-data "untitled.ui;." 加密程序v1.2.py
```

输出为 dist/加密程序v1.2.exe。
