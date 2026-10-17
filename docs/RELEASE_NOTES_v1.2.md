# v1.2 — HQC、填充认证与缓冲区优化

## 版本推荐与 cryptography 51 兼容性

**新使用建议选择 v1.2，v1.1 主要保留用于处理旧数据。**

- **McEliece 风险：** v1.1 使用的 Classic McEliece 近期出现新的 Holdout 类分析及条件攻击成本估算，其参数安全裕量存在新的不确定性；v1.2 已将它替换为 HQC-256。这不等于已实际破解本程序或其中的 ML-KEM 混合方案。参见[研究论文](https://eprint.iacr.org/2026/1786)。
- **v1.1 与 51：** cryptography 51 已公告拒绝输入输出重叠的 `_into` 调用。v1.1 当前文件加解密的原地缓冲区路径会触发这一限制，不兼容该项变更；处理历史数据时保留已验证的 50.0.2 环境。
- **v1.2 与 51：** v1.2 已分离输入输出缓冲区，预计可兼容这项变更；已在 50.0.2 上通过地址重叠拒绝检查，但尚未完成 51 正式版的完整回归。当前依赖仍固定为已验证的 50.0.2。参见[官方更新说明](https://cryptography.io/en/latest/changelog/)。

更详细的范围说明见[版本选择与依赖兼容](https://github.com/luguan666-lululu/Python-asymmetric-encryption-file/blob/main/docs/UPGRADE_GUIDANCE.md)。

发布 v1.2 源码，并保留 v1.1 源码目录。

- 会话封装改为 ML-KEM-1024 + HQC-256，各两次；保留 ML-DSA-87 + SLH-DSA-SHAKE-256f。
- 文件按 16 MiB 分块，分离输入输出缓冲区，使用 `_into` 和读/运算/写流水线。
- 文件分档填充，文件名区域和尾部填充使用 Poly1305 校验；长消息增加小于 8 MiB 的随机填充。
- 消息 UTF-8 明文最多 96,382,281 字节，密文最多 100 MiB；修复超限提示及密钥生成失败恢复、清理名称问题。
- 更新 UI、README、安全说明和直接依赖记录。

## 运行与打包

在 v1.2 目录使用 Python 3.14，安装 requirements.txt 后运行加密程序v1.2.py。安装 requirements-build.txt 后可打包：

```powershell
pyinstaller --onefile --add-data "untitled.ui;." 加密程序v1.2.py
```

v1.1 同样使用该命令，将入口名改为加密程序v1.1.py；其旧打包配置文件已经移除。本次不附新构建的 exe。

## 使用注意

双方统一版本，重新生成并可信交换公钥。没有自动迁移旧密钥、旧密文，历史数据使用对应旧程序和旧密钥。

确认覆盖旧密文后，加密失败也不保证保留旧文件。顺序检查允许继续，不严格防重放；无前向保密，不承诺整个程序严格常数时间或彻底清除秘密内存。项目未经过独立安全审计，详见 README 和 SECURITY.md。
