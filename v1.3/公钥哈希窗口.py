"""显示可复制的公钥哈希；在已有 QApplication 的 GUI 线程调用。"""

from PyQt6.QtGui import QFontDatabase
from PyQt6.QtWidgets import (
    QApplication,
    QDialog,
    QHBoxLayout,
    QLabel,
    QPlainTextEdit,
    QPushButton,
    QVBoxLayout,
)


def show_public_key_hash(hash_value: str | bytes, parent=None):
    """显示完整哈希。字符串按原编码显示，原始 bytes 转为十六进制。"""
    if isinstance(hash_value, bytes):
        text = hash_value.hex()
    elif isinstance(hash_value, str):
        text = hash_value.strip()
    else:
        raise TypeError("hash_value 必须是 str 或 bytes")

    if not text:
        raise ValueError("公钥哈希不能为空")
    if QApplication.instance() is None:
        raise RuntimeError("请先创建 QApplication，再显示公钥哈希")

    dialog = QDialog(parent)
    dialog.setWindowTitle("公钥哈希")
    dialog.resize(720, 250)
    font = dialog.font()
    font.setPointSize(14)
    dialog.setFont(font)

    layout = QVBoxLayout(dialog)
    layout.addWidget(QLabel("密钥写入成功，公钥sha3_256值："))

    editor = QPlainTextEdit()
    editor.setReadOnly(True)
    editor.setPlainText(text)
    mono = QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont)
    mono.setPointSize(14)
    editor.setFont(mono)
    layout.addWidget(editor)
    layout.addWidget(QLabel("请在可信信道核对哈希值，可选中后按 Ctrl+C，或点击下方按钮复制完整哈希。"))

    buttons = QHBoxLayout()
    buttons.addStretch()
    copy_button = QPushButton("复制哈希")
    close_button = QPushButton("关闭")
    buttons.addWidget(copy_button)
    buttons.addWidget(close_button)
    layout.addLayout(buttons)

    def copy_hash():
        QApplication.clipboard().setText(text)
        copy_button.setText("已复制")

    copy_button.clicked.connect(copy_hash)
    close_button.clicked.connect(dialog.accept)
    dialog.exec()
