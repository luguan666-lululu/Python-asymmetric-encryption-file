# v1.3 实验版

[下载 Windows x64 单文件程序](https://github.com/luguan666-lululu/Python-asymmetric-encryption-file/releases/download/v1.3/PAEF-v1.3-Windows-x64.exe) · [v1.3 发布页](https://github.com/luguan666-lululu/Python-asymmetric-encryption-file/releases/tag/v1.3) · [第三方许可与组件清单](https://github.com/luguan666-lululu/Python-asymmetric-encryption-file/releases/download/v1.3/THIRD-PARTY-NOTICES.txt)

直接运行 EXE 无需另装 Python 和 liboqs。详见[完整依赖与 SHA-256 校验方法](../README.md#v13-完整依赖)及[下载说明](../README.md#windows-x64-直接运行)。

源码环境使用 Windows x64、Python 3.15.2 和原生 liboqs 0.17.0。请先阅读[安装与打包说明](../docs/RELEASE_GUIDE.md)，再按[收发示例](../README.md)使用临时数据验证。

- 双方需重新生成并核验公钥，不能直接使用 v1.1 或 v1.2 的密钥、密文。
- **取消密码输入会保存未加密私钥。** 请勿发送私钥，也不要上传整个运行目录。
- 若要保留已有的 `文件——密文`，请在下一次加密前将它移走或改名。

[安全边界](../SECURITY.md) · [测试范围](../docs/VALIDATION_v1.3.md) · [更新记录](../CHANGELOG.md)
