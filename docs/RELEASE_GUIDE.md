# 源码运行与打包

使用 Python 3.14，在对应版本目录安装依赖、运行和打包。不要混用不同版本的源码、UI 或密钥。

## v1.2

进入 v1.2 目录，运行：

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

进入 v1.1 目录，运行：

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

本轮发布提供源码和上述打包命令，没有生成新的 exe。已发布旧附件保持原样；源码回归通过不等于重新验证了打包后的 exe。
