# -*- coding: utf-8 -*-
"""SQLite 备份的可选 AES-GCM 加密。

密钥保存在 `.env.local` 的 `BACKUP_KEY`（64 位十六进制）。启用后备份文件为
`ai_security_*.db.enc`，数据库中不再保留明文备份。

命令行还原：
    python server/backup_crypto.py decrypt backups/ai_security_xxx.db.enc restored.db
"""
import argparse
import os
import secrets
import sys

MAGIC = b"AIBAK1"
NONCE_LEN = 12


def _load_config():
    # 以脚本方式运行时，确保能导入同目录的 config
    here = os.path.dirname(os.path.abspath(__file__))
    if here not in sys.path:
        sys.path.insert(0, here)
    import config
    return config


def get_key(create=True):
    key_hex = (os.environ.get("BACKUP_KEY") or "").strip()
    if key_hex:
        try:
            key = bytes.fromhex(key_hex)
            if len(key) == 32:
                return key
        except Exception:
            pass
    if not create:
        raise RuntimeError("未配置 BACKUP_KEY，无法解密备份")
    key_hex = secrets.token_hex(32)
    try:
        cfg = _load_config()
        cfg.save_env_local({"BACKUP_KEY": key_hex})
    except Exception as e:
        # 密钥无法持久化时宁可不加密（保留 600 明文备份），避免重启后无法解密
        raise RuntimeError("无法保存 BACKUP_KEY 到 .env.local：" + str(e))
    os.environ["BACKUP_KEY"] = key_hex
    return bytes.fromhex(key_hex)


def encrypt_file(src, dst=None):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    dst = dst or (src + ".enc")
    with open(src, "rb") as f:
        plain = f.read()
    nonce = secrets.token_bytes(NONCE_LEN)
    cipher = AESGCM(get_key(create=True)).encrypt(nonce, plain, MAGIC)
    with open(dst, "wb") as f:
        f.write(MAGIC + nonce + cipher)
    try:
        os.chmod(dst, 0o600)
    except Exception:
        pass
    return dst


def decrypt_file(src, dst):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    with open(src, "rb") as f:
        blob = f.read()
    if not blob.startswith(MAGIC) or len(blob) <= len(MAGIC) + NONCE_LEN:
        raise ValueError("不是有效的加密备份文件")
    nonce = blob[len(MAGIC):len(MAGIC) + NONCE_LEN]
    cipher = blob[len(MAGIC) + NONCE_LEN:]
    plain = AESGCM(get_key(create=False)).decrypt(nonce, cipher, MAGIC)
    with open(dst, "wb") as f:
        f.write(plain)
    try:
        os.chmod(dst, 0o600)
    except Exception:
        pass
    return dst


def main(argv=None):
    parser = argparse.ArgumentParser(description="AI 安全平台备份加解密")
    sub = parser.add_subparsers(dest="cmd", required=True)
    pe = sub.add_parser("encrypt")
    pe.add_argument("src")
    pe.add_argument("dst", nargs="?")
    pd = sub.add_parser("decrypt")
    pd.add_argument("src")
    pd.add_argument("dst")
    args = parser.parse_args(argv)
    if args.cmd == "encrypt":
        print(encrypt_file(args.src, args.dst))
    else:
        print(decrypt_file(args.src, args.dst))


if __name__ == "__main__":
    main()
