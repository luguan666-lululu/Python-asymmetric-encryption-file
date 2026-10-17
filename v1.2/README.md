# v1.2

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
