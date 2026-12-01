# -*- coding: utf-8 -*-
"""
全局配置文件
"""
import os

# 项目根目录（server 的上一级）
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _load_local_env():
    """加载项目根目录上一级的 .env.local（KEY=VALUE），用于存放敏感凭据，
    使其不落入数据库/仓库。已存在的环境变量优先，不覆盖。"""
    path = os.path.join(BASE_DIR, ".env.local")
    if not os.path.isfile(path):
        return
    try:
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                k, v = k.strip(), v.strip().strip(chr(34)).strip(chr(39))
                if k:
                    # 以 .env.local（界面保存的凭据）为准，避免进程继承的旧值覆盖
                    os.environ[k] = v
    except Exception:
        pass


def save_env_local(kv):
    """把键值写回 .env.local（保留其它行），用于界面修改密钥后立即生效且不落数据库。"""
    path = os.path.join(BASE_DIR, ".env.local")
    lines = []
    if os.path.isfile(path):
        try:
            with open(path, "r", encoding="utf-8") as f:
                lines = f.read().splitlines()
        except Exception:
            lines = []
    remain = dict(kv or {})
    out = []
    for line in lines:
        st = line.strip()
        if st and not st.startswith("#") and "=" in st:
            k = st.split("=", 1)[0].strip()
            if k in remain:
                out.append(k + "=" + str(remain.pop(k)))
                continue
        out.append(line)
    for k, v in remain.items():
        out.append(str(k) + "=" + str(v))
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(chr(10).join(out) + chr(10))
    try:
        os.chmod(path, 0o600)   # 仅当前用户可读写（Linux 生效；Windows 忽略）
    except Exception:
        pass


_load_local_env()

# 数据库文件
DB_PATH = os.path.join(BASE_DIR, "ai_security.db")

# 上传目录（漏洞截图）
UPLOAD_DIR = os.path.join(BASE_DIR, "uploads")
os.makedirs(UPLOAD_DIR, exist_ok=True)

# 允许上传的图片后缀
ALLOWED_IMAGE_EXT = {".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp"}
MAX_UPLOAD_SIZE = 10 * 1024 * 1024  # 10MB

# 服务监听（0.0.0.0 以便 VMnet 内的 CyberStrikeAI 虚拟机可访问本机目标站点）
HOST = os.environ.get("HOST", "127.0.0.1")
PORT = int(os.environ.get("PORT", "5000"))

# 扫描超时（秒）
SCAN_TIMEOUT = 3
# 常见 HTTP 敏感路径
SENSITIVE_PATHS = [
    "/admin", "/admin/", "/api", "/api-docs", "/docs",
    "/swagger.json", "/swagger/", "/v2/api-docs",
    "/.env", "/.git/config", "/.git/HEAD",
    "/actuator", "/actuator/health", "/config",
    "/backup", "/db", "/phpinfo.php", "/server-status",
]
# 常见端口
COMMON_PORTS = [80, 443, 8080, 8443, 3000, 5000, 8000, 9000, 9090]

# 大模型服务商预设
LLM_PROVIDERS = {
    "deepseek": {
        "label": "DeepSeek",
        "base_url": "https://api.deepseek.com/v1",
        "model": "deepseek-chat",
    },
    "doubao": {
        "label": "豆包(火山方舟)",
        "base_url": "https://ark.cn-beijing.volces.com/api/v3",
        "model": "doubao-pro-4k",
    },
    "qwen": {
        "label": "通义千问(阿里百炼)",
        "base_url": "https://dashscope.aliyuncs.com/compatible-mode/v1",
        "model": "qwen-plus",
    },
    "yuanbao": {
        "label": "腾讯元宝",
        "base_url": "https://hunyuan.tencent.com/v1",
        "model": "hunyuan-pro",
    },
}
