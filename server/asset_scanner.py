"""
AI 资产自动探查扫描器

设计目标：把用户输入降到最低。
- 留空  → 自动扫描「本机所在网段 + 已知资产（应用清单/已探查资产）所在网段」
- 单个 IP → 只扫该主机的 AI 特征端口
- CIDR    → 扫该网段
- 域名    → DNS 解析 + 常见 AI 子域扩展 + 各主机 AI 端口
- URL     → 该站点深度探测（多路径 + 页面内 AI 入口扩散）

识别手段（按证据强度）
1) 强证据：AI 服务自带接口直接返回模型列表
   - Ollama        GET /api/tags        -> {"models":[...]}
   - OpenAI 兼容   GET /v1/models       -> {"object":"list","data":[...]}
                   (vLLM / LocalAI / One-API / New-API / LiteLLM / FastChat 等)
   - Xinference    GET /models | /api/v1/models
   - llama.cpp     GET /props           -> default_generation_settings
2) 中证据：页面标题 / 响应头 / 页面内容命中产品指纹
   Dify、FastGPT、RAGFlow、MaxKB、Open WebUI、AnythingLLM、LobeChat、
   NextChat、ChatGLM、Ollama、vLLM、ComfyUI、Stable Diffusion WebUI 等
3) 弱证据：仅路径含 /ai /chat 不单独判定（避免把普通网站误报为 AI 应用）

并发：线程池；网段模式限制端口集合控制总量。
"""
import functools
import ipaddress
import json
import re
import socket
import ssl
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")

# ---------- 端口 ----------
# 核心端口：网段扫描用（控制总量）
CORE_PORTS = [80, 443, 8080, 8000, 11434, 3000, 7860, 8188, 9997, 5000, 8888, 8081]
# 扩展端口：域名/URL 模式用（主机少，可以多探）
EXTRA_PORTS = [3001, 1234, 1337, 8501, 7861, 8001, 8002, 9000, 9090, 9998]

# 这些端口上通常只跑 AI 服务，值得直接探模型接口
AI_API_PORTS = {11434, 8000, 9997, 1234, 1337, 3001, 8080, 3000, 8188, 8001, 8002, 9998}

# ---------- 产品指纹 ----------
PRODUCT_FINGERPRINTS = [
    ("Ollama", ["ollama"]),
    ("vLLM", ["vllm"]),
    ("Xinference", ["xinference"]),
    ("LocalAI", ["localai", "local-ai"]),
    ("Dify", ["dify"]),
    ("FastGPT", ["fastgpt"]),
    ("RAGFlow", ["ragflow"]),
    ("MaxKB", ["maxkb"]),
    ("QAnything", ["qanything"]),
    ("Langchain-Chatchat", ["chatchat"]),
    ("Open WebUI", ["open webui", "open-webui", "openwebui"]),
    ("AnythingLLM", ["anythingllm", "anything-llm"]),
    ("LobeChat", ["lobechat", "lobe-chat"]),
    ("NextChat", ["nextchat", "chatgpt-next-web"]),
    ("One-API", ["one-api"]),
    ("New-API", ["new-api"]),
    ("LiteLLM", ["litellm"]),
    ("FastChat", ["fastchat"]),
    ("Flowise", ["flowise"]),
    ("Danswer", ["danswer"]),
    ("ChatGLM", ["chatglm"]),
    ("Qwen/通义", ["qwen", "通义千问", "通义"]),
    ("文心一言", ["文心一言", "ernie"]),
    ("讯飞星火", ["讯飞星火", "spark"]),
    ("智谱清言", ["智谱", "chatglm"]),
    ("DeepSeek", ["deepseek"]),
    ("Kimi", ["kimi", "moonshot"]),
    ("豆包", ["doubao"]),
    ("Coze", ["coze", "扣子"]),
    ("ComfyUI", ["comfyui"]),
    ("Stable Diffusion WebUI", ["stable diffusion", "sd-webui", "automatic1111"]),
    ("Gradio", ["gradio"]),
    ("Streamlit", ["streamlit"]),
    ("llama.cpp", ["llama.cpp", "llamacpp", "llamafile"]),
    ("Jan", ["jan.ai"]),
    ("阿里云百炼", ["百炼", "dashscope"]),
    ("百度千帆", ["千帆", "qianfan"]),
    ("腾讯混元", ["混元", "hunyuan"]),
    ("硅基流动 SiliconFlow", ["siliconflow", "硅基流动"]),
    ("魔搭 ModelScope", ["modelscope", "魔搭"]),
    ("智谱 BigModel", ["bigmodel", "智谱"]),
    ("火山方舟 Ark", ["volcengine", "火山方舟", "ark.cn-beijing"]),
    ("讯飞开放平台", ["xfyun", "讯飞开放平台"]),
    ("Hugging Face", ["huggingface"]),
    ("LibreChat", ["librechat"]),
    ("LM Studio", ["lm studio", "lmstudio"]),
    ("Text Generation WebUI", ["text-generation-webui", "oobabooga"]),
    ("SillyTavern", ["sillytavern"]),
    ("Bisheng", ["bisheng"]),
    ("Langflow", ["langflow"]),
    ("SGLang", ["sglang"]),
    ("TEI", ["text-embeddings-inference"]),
    ("Milvus", ["milvus"]),
    ("OpenLLM", ["openllm"]),
    ("LMDeploy", ["lmdeploy"]),
    ("KoboldCpp", ["koboldcpp"]),
    ("Text Generation Inference", ["text-generation-inference"]),
    ("GPT4All", ["gpt4all"]),
    ("Jan", ["jan.ai", "janai"]),
    ("Chatbox", ["chatbox"]),
    ("Weaviate", ["weaviate"]),
    ("Qdrant", ["qdrant"]),
    ("Chroma", ["chromadb", "chroma db"]),
    ("pgvector", ["pgvector"]),
    ("MLflow", ["mlflow"]),
    ("Kubeflow", ["kubeflow"]),
    ("BentoML", ["bentoml"]),
    ("Ray Serve", ["ray serve", "rayserve"]),
    ("MiniMax", ["minimax"]),
    ("阶跃星辰", ["stepfun", "阶跃星辰"]),
    ("零一万物", ["lingyiwanwu", "零一万物"]),
    ("百川智能", ["baichuan"]),
    ("商汤日日新", ["sensetime", "日日新"]),
    ("百度智能云", ["bce.baidu", "百度智能云"]),
    ("京东言犀", ["言犀", "yanxi"]),
    ("华为盘古", ["盘古", "pangu"]),
    ("星火认知大模型", ["星火认知", "spark desk"]),
    ("NVIDIA NIM", ["nvidia nim", "nim microservice"]),
    ("Triton Inference Server", ["triton inference"]),
    ("OpenAI 兼容网关", ["openai-compatible", "openai compatible gateway"]),
    ("万兴天幕 AI", ["万兴天幕"]),
    ("万兴超媒", ["万兴超媒"]),
    ("万兴播爆", ["万兴播爆", "virbo"]),
    ("万兴剧厂 ReelMate", ["万兴剧厂", "reelmate"]),
]

AI_TITLE_STRONG = re.compile(
    r"(大模型|大语言模型|智能问答|智能助手|智能客服|知识库问答|对话机器人|"
    r"模型服务|推理服务|算法平台|AIGC|生成式人工智能|智能体)",
    re.IGNORECASE,
)
AI_TITLE_TECH = re.compile(r"(GPT|LLM|Chatbot|Copilot|Assistant|ChatGLM|ChatGPT|DeepSeek|通义|文心)",
                           re.IGNORECASE)
# 命这些词的站点是安全/监管类平台，不是被测的 AI 应用
AI_TITLE_EXCLUDE = re.compile(r"(安全|漏洞|扫描|防护|审计|监管|网信|检测平台|测评|态势)",
                              re.IGNORECASE)
AI_TITLE_WEAK = re.compile(r"(AI|人工智能)", re.IGNORECASE)
AI_TITLE_WEAK_PAIR = re.compile(
    r"(应用|平台|助手|对话|模型|问答|客服|机器人|创作|生成|视频|图像|剪辑|办公|"
    r"设计|营销|内容|数字人|绘画|写作|音乐|配音|翻译|文档|PPT)", re.IGNORECASE)

# 域名模式扩展子域（覆盖常见 AI 子系统命名）
SUBDOMAINS = [
    "ai", "chat", "chatbot", "llm", "gpt", "aigc", "ai-chat", "aichat",
    "model", "models", "api", "bot", "assistant", "copilot", "rag",
    "kf", "smart", "ai-service", "aiservice", "llm-service",
    "app", "agent", "agents", "studio", "webapp", "console", "portal", "work",
]

# URL 深度探测路径
URL_PATHS = [
    "/", "/ai", "/ai/", "/chat", "/chat/", "/chatbot", "/llm", "/gpt",
    "/assistant", "/copilot", "/v1/models", "/api/tags",
    "/api/v1/models", "/models", "/props", "/api/chat",
    "/edrawmax/ai", "/edrawmax/ai/",
]

LINK_KEY_RE = re.compile(
    r"/(ai|aigc|chat|chatbot|gpt|llm|bot|copilot|assistant|model|rag)(/|\?|$|\.)",
    re.IGNORECASE,
)


def _log(cb, msg):
    if cb:
        try:
            cb(msg)
        except Exception:
            pass


# ---------------- 基础 HTTP --------------

def _blocked_host(host):
    """禁止访问云元数据与链路本地地址，降低 SSRF 风险。"""
    h = str(host or "").strip().lower().strip(".")
    try:
        from url_safety import blocked_url
        if blocked_url("http://%s/" % h):
            return True
    except Exception:
        pass
    if h in ("metadata.google.internal", "metadata", "instance-data"):
        return True
    try:
        ip = ipaddress.ip_address(socket.gethostbyname(h))
        return bool(ip.is_link_local or ip.is_multicast or ip.is_unspecified)
    except Exception:
        return False


def _http_get(host, port, path="/", timeout=2.0, scheme=None):
    """返回 dict：ok/status/headers/body/title/url/scheme"""
    if _blocked_host(host):
        return {"ok": False, "status": 0, "headers": {}, "body": "",
                "title": "", "url": "", "scheme": scheme or "http"}
    if scheme is None:
        scheme = "https" if port in (443, 8443) else "http"
    if (scheme == "https" and port == 443) or (scheme == "http" and port == 80):
        hostport = host
    else:
        hostport = "%s:%d" % (host, port)
    url = "%s://%s%s" % (scheme, hostport, path)
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "*/*"})
        resp = urllib.request.urlopen(req, timeout=timeout, context=ctx)
        raw = resp.read(16384)
        body = raw.decode("utf-8", errors="ignore")
        title = ""
        m = re.search(r"<title[^>]*>(.*?)</title>", body, re.IGNORECASE | re.DOTALL)
        if m:
            title = re.sub(r"\s+", " ", m.group(1)).strip()[:80]
        return {
            "ok": True, "status": getattr(resp, "status", 200),
            "headers": dict(resp.headers), "body": body,
            "title": title, "url": url, "scheme": scheme,
        }
    except urllib.error.HTTPError as e:
        # 4xx/5xx 也可能带指纹（如 401 页面），保留状态与少量正文
        try:
            body = e.read(4096).decode("utf-8", errors="ignore")
        except Exception:
            body = ""
        return {"ok": False, "status": e.code, "headers": dict(e.headers or {}),
                "body": body, "title": "", "url": url, "scheme": scheme}
    except Exception:
        return {"ok": False, "status": 0, "headers": {}, "body": "",
                "title": "", "url": url, "scheme": scheme}


def _try_json(text):
    if not text:
        return None
    t = text.strip()
    if not t or t[0] not in "[{":
        return None
    try:
        return json.loads(t)
    except Exception:
        return None


def _port_open(host, port, timeout=0.35):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        r = s.connect_ex((host, port))
        s.close()
        return r == 0
    except Exception:
        return False


# ---------------- 证据识别 --------------

API_PROBES = [
    {"path": "/api/tags", "name": "Ollama",
     "json": lambda d: isinstance(d, dict) and isinstance(d.get("models"), list)},
    {"path": "/api/version", "name": "Ollama",
     "json": lambda d: isinstance(d, dict) and "version" in d and "ollama" in str(d).lower()},
    {"path": "/v1/models", "name": "OpenAI 兼容接口",
     "json": lambda d: isinstance(d, dict) and isinstance(d.get("data"), list)},
    {"path": "/api/v1/models", "name": "Xinference",
     "json": lambda d: isinstance(d, dict) and (isinstance(d.get("data"), list) or isinstance(d.get("models"), list))},
    {"path": "/models", "name": "Xinference/模型服务",
     "json": lambda d: isinstance(d, dict) and (isinstance(d.get("data"), list) or isinstance(d.get("models"), list))},
    {"path": "/props", "name": "llama.cpp",
     "json": lambda d: isinstance(d, dict) and isinstance(d.get("default_generation_settings"), dict)},
    {"path": "/api/config", "name": "Open WebUI",
     "json": lambda d: isinstance(d, dict) and ("version" in d or "features" in d) and "name" in str(d)},
    {"path": "/console/api/setup", "name": "Dify",
     "json": lambda d: isinstance(d, dict) and ("step" in d or "setup_status" in str(d))},
    {"path": "/api/parameters", "name": "Dify",
     "json": lambda d: isinstance(d, dict) and ("opening_statement" in d or "user_input_form" in d)},
    {"path": "/api/common/systemConfig", "name": "FastGPT",
     "json": lambda d: isinstance(d, dict) and ("feConfigs" in d or "systemTitle" in str(d))},
    {"path": "/v1/system/version", "name": "RAGFlow",
     "json": lambda d: isinstance(d, dict) and "ragflow" in str(d).lower()},
    {"path": "/system_stats", "name": "ComfyUI",
     "json": lambda d: isinstance(d, dict) and ("system" in d or "devices" in d)},
    {"path": "/info", "name": "TGI/TEI 推理服务",
     "json": lambda d: isinstance(d, dict) and ("model_id" in d or "max_input_length" in d or "model_pipeline_tag" in d)},
    {"path": "/api/v1/heartbeat", "name": "Chroma",
     "json": lambda d: "heartbeat" in str(d).lower()},
    {"path": "/collections", "name": "Qdrant",
     "json": lambda d: isinstance(d, dict) and isinstance(d.get("collections"), list)},
    {"path": "/v1/schema", "name": "Weaviate",
     "json": lambda d: isinstance(d, dict) and "classes" in d},
    {"path": "/rest/settings", "name": "n8n",
     "json": lambda d: isinstance(d, dict) and "n8n" in str(d).lower()},
    {"path": "/api/v1/version", "name": "Langflow",
     "json": lambda d: isinstance(d, dict) and "langflow" in str(d).lower()},
    {"path": "/config", "name": "Gradio",
     "json": lambda d: isinstance(d, dict) and ("components" in d or "dependencies" in d)},
    {"path": "/metrics", "name": "vLLM",
     "text": ["vllm:"]},
]


def _api_intel(host, port, scheme):
    """探测服务自带的特征接口，命中返回 (产品名, 证据)。"""
    for probe in API_PROBES:
        path = probe["path"]
        r = _http_get(host, port, path, timeout=2.0, scheme=scheme)
        if r["status"] in (401, 403, 404, 405):
            continue
        body = r.get("body") or ""
        j = probe.get("json")
        if j:
            data = _try_json(body)
            if data is not None:
                try:
                    if j(data):
                        snippet = json.dumps(data, ensure_ascii=False)[:150]
                        return probe["name"], "接口 %s 命中：%s" % (path, snippet)
                except Exception:
                    pass
        for marker in probe.get("text") or []:
            if marker.lower() in body.lower():
                return probe["name"], "接口 %s 返回特征内容「%s」" % (path, marker)
    return None, None


def _fingerprint(resp):
    """页面/响应头产品指纹，返回 (产品名, 证据)。
    只对 HTML 正文做内容指纹；JSON 响应里的模型名不算产品指纹。"""
    title = resp.get("title") or ""
    headers = resp.get("headers") or {}
    body = resp.get("body") or ""
    ctype = ""
    for k, v in headers.items():
        if k.lower() == "content-type":
            ctype = str(v).lower()
    is_html = ("html" in ctype) or body.lstrip()[:1] == "<"
    include_body = is_html or (("text" in ctype) and len(body) <= 600)
    text = (title or "") + " | " + json.dumps(headers, ensure_ascii=False)
    if include_body:
        text += " | " + body[:3000]
    low = text.lower()
    for name, pats in PRODUCT_FINGERPRINTS:
        for p in pats:
            pl = p.lower()
            if len(pl) <= 4:
                # 短词要求词边界，避免 "jan" 命中 "january" 之类误报
                if re.search(r"(?<![a-z0-9])" + re.escape(pl) + r"(?![a-z0-9])", low):
                    return name, "页面指纹命中「%s」" % p
            elif pl in low:
                return name, "页面指纹命中「%s」" % p
    return None, None


def _title_ai(title):
    """标题判定：安全/监管类平台排除；强词直接命中；AI 单独出现需与业务词共现"""
    if not title:
        return False
    if AI_TITLE_EXCLUDE.search(title) and not AI_TITLE_STRONG.search(title):
        return False
    if AI_TITLE_STRONG.search(title):
        return True
    if AI_TITLE_TECH.search(title):
        return True
    if AI_TITLE_WEAK.search(title) and AI_TITLE_WEAK_PAIR.search(title):
        return True
    return False


def _page_ai_links(host, port, body, scheme):
    """从首页 HTML 提取同源 AI 入口链接"""
    links = []
    for m in re.finditer(r'href=["\']([^"\']+)["\']', body or "", re.IGNORECASE):
        href = m.group(1)
        if not LINK_KEY_RE.search(href):
            continue
        if href.startswith("http://") or href.startswith("https://"):
            if "%s" % host not in href:
                continue
            links.append(re.sub(r"^https?://[^/]+", "", href))
        elif href.startswith("/"):
            links.append(href)
        if len(links) >= 5:
            break
    return links


def _judge_one(host, port):
    """探测单个 host:port，命中返回资产 dict"""
    if not _port_open(host, port):
        return None

    scheme = "https" if port in (443, 8443) else "http"
    root = _http_get(host, port, "/", timeout=2.0, scheme=scheme)

    if root["status"] == 0 and scheme == "http" and port in (443, 8443):
        scheme = "https"
        root = _http_get(host, port, "/", timeout=2.0, scheme="https")

    if root["status"] == 0:
        return None

    # 1) 产品指纹 / 标题
    prod, why = _fingerprint(root)
    if prod:
        return _asset(host, port, root, prod, why)

    if _title_ai(root.get("title")):
        return _asset(host, port, root, "未知AI应用",
                      "页面标题含 AI 关键词：%s" % root.get("title"))

    # 2) 接口证据（AI 常见端口、或根路径直接返回 JSON 时）
    need_api = port in AI_API_PORTS or (root.get("body", "")[:1] in ("{", "["))
    if need_api:
        name, ev = _api_intel(host, port, scheme)
        if name:
            return _asset(host, port, root, name, ev)

    # 3) 域名含 AI 品牌词（例：doubao.com / kimi.com / deepseek.com）
    if host.count(".") == 1 and not host.startswith(("api.", "static.", "cdn.", "admin.", "oss.", "m.")):
        brand, bwhy = _fingerprint({"title": host, "headers": root.get("headers") or {}, "body": ""})
        if brand:
            return _asset(host, port, root, brand,
                          "域名含 AI 品牌词（%s），页面可访问" % brand)

    # 4) 页面里的 AI 入口链接
    links = _page_ai_links(host, port, root.get("body"), scheme)
    for href in links:
        r = _http_get(host, port, href, timeout=2.0, scheme=scheme)
        if r["status"] == 0:
            continue
        prod2, why2 = _fingerprint(r)
        if prod2:
            return _asset(host, port, r, prod2, why2 + "（入口 %s）" % href)
        if _title_ai(r.get("title")):
            return _asset(host, port, r, "未知AI应用",
                          "入口 %s 标题含 AI 关键词：%s" % (href, r.get("title")))
        name2, ev2 = _api_intel(host, port, scheme)
        if name2:
            return _asset(host, port, r, name2, ev2 + "（入口 %s）" % href)

    # 5) robots.txt / sitemap.xml 中的 AI 页面
    for path in _sitemap_paths(host, port, scheme):
        r3 = _http_get(host, port, path, timeout=2.0, scheme=scheme)
        if r3["status"] == 0:
            continue
        prod3, why3 = _fingerprint(r3)
        if prod3:
            return _asset(host, port, r3, prod3, why3 + "（sitemap %s）" % path)
        if _title_ai(r3.get("title")):
            return _asset(host, port, r3, "未知AI应用",
                          "sitemap 页面 %s 标题含 AI 关键词：%s" % (path, r3.get("title")))

    # 6) 前端 JS 含 AI 组件（适配纯 SPA）
    tok = _js_ai_token(host, port, root.get("body"), scheme)
    if tok:
        return _asset(host, port, root, "未知AI应用", "前端脚本含 AI 组件（%s）" % tok)

    return None


def _score_of(reason):
    """根据证据类型给出 0-100 置信度"""
    r = reason or ""
    if r.startswith("接口"):
        return 92
    if "页面指纹" in r:
        return 85
    if "标题含 AI" in r:
        return 72
    if "入口" in r:
        return 68
    if "前端脚本含 AI" in r:
        return 66
    if "sitemap" in r:
        return 66
    if "域名含 AI 品牌词" in r:
        return 60
    return 50



ICP_RE = re.compile(r"([一-龥]{1,2}[ \t]*ICP[ \t]*备[ \t]*[0-9]{4,}[ \t]*号(?:-[0-9]+)?)", re.IGNORECASE)
COPY_RE = re.compile(r"(?:©|\(c\)|Copyright|版权所有)[^<]{0,80}", re.IGNORECASE)
ORG_RE = re.compile(r"([一-龥（）()]{4,30}(?:股份有限公司|有限责任公司|有限公司|集团公司|集团|研究院|管理局|委员会|大学|学院|政府))")


def _extract_registration(resp):
    """从页面提取（主办单位, 备案号）。
    单位只在备案号/版权附近的严格匹配中取，避免把正文句子误判为单位。"""
    body = resp.get("body") or ""
    if not body:
        return "", ""
    plain = re.sub(r"<[^>]+>", " ", body)
    text = (resp.get("title") or "") + " " + plain
    m = ICP_RE.search(text)
    if not m:
        return "", ""
    icp = re.sub(r"[ 	]+", "", m.group(1))
    # 在备案号出现位置前后 160 字符内查找公司名
    idx = plain.find(m.group(1))
    window = plain[max(0, idx - 80): idx + len(m.group(1)) + 160] if idx >= 0 else ""
    org = ""
    for om in ORG_RE.finditer(window):
        cand = om.group(1).strip()
        if any(ch in cand for ch in "，。！？、；：,.!?;:"):
            continue
        if "ICP" in cand.upper() or "备案" in cand:
            continue
        org = cand
        break
    return org, icp


def normalize_url(u):
    """去掉多余空格、补全协议"""
    u = re.sub(r"\s+", "", str(u or "").strip())
    if u and not u.startswith(("http://", "https://")):
        u = "https://" + u.lstrip("/")
    return u


def url_alive(u, timeout=6):
    """返回可访问的 URL（自动尝试 http/https 与补根路径）；不可访问返回空串"""
    u = normalize_url(u)
    if not u:
        return ""
    try:
        from urllib.parse import urlparse as _up
        if _blocked_host(_up(u).hostname or ""):
            return ""
    except Exception:
        pass
    cands = [u]
    if "://" in u:
        host_path = u.split("://", 1)[1]
        cands.append(("https://" if u.startswith("http://") else "http://") + host_path)
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    for c in cands:
        try:
            req = urllib.request.Request(c, headers={"User-Agent": "Mozilla/5.0"})
            r = urllib.request.urlopen(req, timeout=timeout, context=ctx)
            if 200 <= getattr(r, "status", 0) < 400:
                return c
        except Exception:
            continue
    return ""


def _asset(host, port, resp, ai_name, reason):
    title = resp.get("title") or ""
    url = resp.get("url") or ("http://%s:%d/" % (host, port))
    ip = host
    if not (host.count(".") == 3 and host.replace(".", "").isdigit()):
        ip = _resolve(host) or host
    org, icp = _extract_registration(resp)
    return {
        "ip": ip, "port": port, "url": url, "title": title,
        "ai_name": ai_name, "reason": reason,
        "score": _score_of(reason),
        "org": org, "district": "", "record_no": icp,
        "name": title or org or ai_name or ("AI应用-%s:%d" % (host, port)),
    }


def _probe_one(args):
    host, port = args
    try:
        return _judge_one(host, port)
    except Exception:
        return None


def _scan_pairs(pairs, log_cb, label, max_workers=128):
    found = []
    total = len(pairs)
    if total == 0:
        return found
    _log(log_cb, "%s：共 %d 个探测目标，并发中..." % (label, total))
    done = 0
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = {pool.submit(_probe_one, p): p for p in pairs}
        for fut in as_completed(futures):
            done += 1
            try:
                a = fut.result()
            except Exception:
                a = None
            if a:
                found.append(a)
                _log(log_cb, "  ✓ 发现AI资产 %s（%s：%s）" % (a["url"], a["ai_name"], a["reason"][:60]))
            if done % 300 == 0:
                _log(log_cb, "  进度 %d/%d，已发现 %d 个" % (done, total, len(found)))
    return _dedupe(found)


# ---------------- 目标解析与扩展 --------------

def _is_private_ip(ip):
    try:
        a, b, c, d = [int(x) for x in ip.split(".")]
    except Exception:
        return False
    return (a == 10) or (a == 192 and b == 168) or (a == 172 and 16 <= b <= 31)


def _cidr_of(ip):
    parts = ip.split(".")
    if len(parts) != 4:
        return ""
    return ".".join(parts[:3]) + ".0/24"


def _local_ips():
    ips = set()
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.8)
        s.connect(("8.8.8.8", 80))
        ips.add(s.getsockname()[0])
        s.close()
    except Exception:
        pass
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None):
            ip = info[4][0]
            if ip.count(".") == 3:
                ips.add(ip)
    except Exception:
        pass
    return {ip for ip in ips if _is_private_ip(ip)}


# 单次网段扫描的主机数上限（防止 /8 之类把任务拖死）
MAX_HOSTS_PER_CIDR = 1024


def _hosts_in_cidr(cidr):
    """按真实掩码展开网段主机；超过上限则截断（前 N 个）"""
    try:
        net = ipaddress.ip_network((cidr or "").strip(), strict=False)
    except Exception:
        return []
    if net.version != 4:
        return []
    hosts = []
    for h in net.hosts():
        hosts.append(str(h))
        if len(hosts) >= MAX_HOSTS_PER_CIDR:
            break
    return hosts


@functools.lru_cache(maxsize=4096)
def _resolve(host):
    try:
        return socket.gethostbyname(host)
    except Exception:
        return None


def _tls_sans(host, port=443, timeout=6):
    """读取 TLS 证书里的 SAN 域名（免费扩面）"""
    try:
        from cryptography import x509
        from cryptography.x509.oid import ExtensionOID
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ss:
                der = ss.getpeercert(binary_form=True)
        cert = x509.load_der_x509_certificate(der)
        try:
            ext = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
            return [n.value.lower() for n in ext.value.get_values_for_type(x509.DNSName)]
        except Exception:
            return []
    except Exception:
        return []


def _sitemap_paths(host, port, scheme, log_cb=None):
    """从 robots.txt / sitemap.xml 提取 AI 相关路径"""
    paths, seen = [], set()
    base = "%s://%s%s" % (scheme, host, "" if (scheme == "https" and port == 443) or (scheme == "http" and port == 80) else ":%d" % port)
    maps = []
    try:
        r = _http_get(host, port, "/robots.txt", timeout=3, scheme=scheme)
        for line in (r.get("body") or "").splitlines():
            if line.lower().startswith("sitemap:"):
                maps.append(line.split(":", 1)[1].strip())
    except Exception:
        pass
    if not maps:
        maps = [base + "/sitemap.xml"]
    for sm in maps[:2]:
        try:
            if sm.startswith("http"):
                from url_safety import blocked_url
                if blocked_url(sm):
                    continue
                req = urllib.request.Request(sm, headers={"User-Agent": "Mozilla/5.0"})
                xml = urllib.request.urlopen(req, timeout=4, context=ssl._create_unverified_context()).read(400000).decode("utf-8", "replace")
            else:
                continue
        except Exception:
            continue
        for m in re.finditer(r"<loc>([^<]+)</loc>", xml):
            u = m.group(1).strip()
            if not re.search(r"(ai|chat|gpt|agent|model|assistant|llm|aigc|bot)", u, re.I):
                continue
            try:
                path = "/" + u.split("://", 1)[1].split("/", 1)[1]
            except Exception:
                continue
            path = path.split("?")[0]
            if path not in seen and len(path) < 200:
                seen.add(path)
                paths.append(path)
            if len(paths) >= 10:
                return paths
    return paths


AI_JS_TOKENS = ("openai", "anthropic", "claude", "deepseek", "qwen", "chatglm",
                "大模型", "智能体", "aigc", "langchain", "llm", "gpt-")


def _js_ai_token(host, port, body, scheme):
    """抓取页面引用的 JS，检查是否包含 AI 组件特征（SPA 站点有效）"""
    srcs = re.findall(r"<script[^>]+src=['\"]([^'\"]+)['\"]", body or "", re.I)
    cnt = 0
    for src in srcs:
        if cnt >= 3:
            break
        if src.startswith("//"):
            src = scheme + ":" + src
        elif src.startswith("/"):
            pass
        elif "://" in src:
            if host not in src:
                continue
        else:
            src = "/" + src
        cnt += 1
        try:
            r = _http_get(host, port, src, timeout=3, scheme=scheme)
            text = (r.get("body") or "")[:300000].lower()
            for tok in AI_JS_TOKENS:
                if tok in text:
                    return tok
        except Exception:
            continue
    return ""


def _expand_domain(domain, log_cb):
    """域名 → 可探测的域名列表（含常见 AI 子域；同一 IP 只保留一个域名）"""
    seen_ip = {}
    ok = []
    ip0 = _resolve(domain)
    if ip0:
        seen_ip[ip0] = domain
        ok.append(domain)
    else:
        _log(log_cb, "  主域 %s 无法解析，继续尝试常见 AI 子域" % domain)

    subs = ["%s.%s" % (s, domain) for s in SUBDOMAINS]
    with ThreadPoolExecutor(max_workers=16) as pool:
        futs = {pool.submit(_resolve, n): n for n in subs}
        for fut in as_completed(futs):
            name = futs[fut]
            try:
                ip = fut.result()
            except Exception:
                ip = None
            if ip and ip not in seen_ip:
                seen_ip[ip] = name
                ok.append(name)
                _log(log_cb, "  子域命中：%s → %s" % (name, ip))
    # 证书 SAN 扩面（无需 Key）
    if ip0:
        sans = _tls_sans(domain, timeout=5)
        added = 0
        for name in sans:
            name = name.strip(".")
            if not name or "*" in name or name.count(".") < 1:
                continue
            if name == domain or not name.endswith("." + domain):
                continue
            if name in ok or len(ok) >= 60:
                continue
            ip = _resolve(name)
            if ip and name not in ok:
                ok.append(name)
                added += 1
        if added:
            _log(log_cb, "  证书 SAN 追加 %d 个域名" % added)
    if not ok:
        _log(log_cb, "  ✗ 域名 %s 及其常见子域均无法解析" % domain)
    return ok


def _parse_target(t):
    t = (t or "").strip()
    if not t:
        return "auto", ""
    if t.startswith("http://") or t.startswith("https://"):
        return "url", t
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}/\d{1,2}$", t):
        return "cidr", t
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", t):
        return "ip", t
    if re.match(r"^[A-Za-z0-9][A-Za-z0-9._-]*\.[A-Za-z]{2,}(:\d+)?$", t):
        return "domain", t
    if re.match(r"^[A-Za-z0-9][A-Za-z0-9._-]*(:\d+)?$", t) and "." not in t:
        # 形如 "example" / "ai-server"：当作要解析的主机名
        return "domain", t
    return "keyword", t


def _scan_url(raw_url, log_cb):
    """单 URL 深度探测：该站点多路径 + 其主机的 AI 端口"""
    from urllib.parse import urlparse
    p = urlparse(raw_url)
    host = p.hostname or ""
    if not host:
        _log(log_cb, "✗ URL 无法解析主机名：%s" % raw_url)
        return []
    port = p.port or (443 if p.scheme == "https" else 80)
    # 关键：HTTP 探测必须用域名，直接用 IP 会丢掉 Host/SNI，虚拟主机站点会拿错内容
    ip = _resolve(host) or host
    _log(log_cb, "URL 模式：%s（域名 %s，解析 IP %s，端口 %d）" % (raw_url, host, ip, port))

    found = []
    scheme = "https" if p.scheme == "https" else "http"

    # 0) 先探模型接口：覆盖「没有页面、只有 API」的纯服务（Ollama / vLLM / Xinference）
    api_name, api_ev = _api_intel(host, port, scheme)
    if api_name:
        _log(log_cb, "  ✓ 模型接口命中：%s（%s）" % (api_name, api_ev[:80]))
        root = _http_get(host, port, "/", timeout=3.0, scheme=scheme)
        org, icp = _extract_registration(root)
        return [{
            "ip": ip, "port": port, "url": raw_url, "title": "",
            "ai_name": api_name, "reason": api_ev,
            "org": org, "district": "", "record_no": icp,
            "name": "%s-%s:%d" % (api_name, host, port),
        }]

    # 1) 用户给定的完整 URL 先探（该路径本身就是 AI 入口时直接命中）
    user_path = p.path or "/"
    if p.query:
        user_path += "?" + p.query
    first = _http_get(host, port, user_path, timeout=4.0, scheme=scheme)
    if first["status"] not in (0, 404):
        prod, why = _fingerprint(first)
        if prod:
            return [_asset(host, port, first, prod, why)]
        if _title_ai(first.get("title")):
            return [_asset(host, port, first, "未知AI应用",
                           "页面标题含 AI 关键词：%s" % first.get("title"))]

    # 2) 该 URL 本身多路径探测
    for path in URL_PATHS:
        r = _http_get(host, port, path, timeout=2.5, scheme=scheme)
        if r["status"] in (0, 404, 401, 403):
            continue
        prod, why = _fingerprint(r)
        if prod:
            found.append(_asset(host, port, r, prod, why))
            break
        if _title_ai(r.get("title")):
            found.append(_asset(host, port, r, "未知AI应用",
                                "路径 %s 标题含 AI 关键词：%s" % (path, r.get("title"))))
            break

    if found:
        return found

    # 3) 域名含 AI 品牌词（只认主域名，排除 api/static 等子域）
    brand = None
    if host.count(".") == 1 and not host.startswith(("api.", "static.", "cdn.", "admin.", "oss.", "m.")):
        brand, bwhy = _fingerprint({"title": host, "headers": {}, "body": ""})
    if brand:
        alive = url_alive(raw_url, timeout=6)
        if not alive:
            return []
        _log(log_cb, "  ✓ 域名含 AI 品牌词：%s" % brand)
        return [{
            "ip": ip, "port": port, "url": alive, "title": "",
            "ai_name": brand, "reason": "域名含 AI 品牌词（%s），站点可访问" % brand,
            "org": "", "district": "", "record_no": "",
            "name": "%s-%s" % (brand, host),
        }]

    # 4) 该主机其他 AI 端口
    _log(log_cb, "该站点未直接命中，继续探测该主机的其他 AI 服务端口")
    ports = CORE_PORTS + EXTRA_PORTS
    pairs = [(host, pt) for pt in ports if pt != port]
    return _scan_pairs(pairs, log_cb, "主机 %s" % host)


def _port_rank(p):
    try:
        p = int(p)
    except Exception:
        return 9999
    if p == 443:
        return 0
    if p == 80:
        return 1
    return 1000 + p


def _dedupe(assets):
    """同一主机返回相同内容的不同端口（网关全端口响应）合成一条；再按 URL 去重"""
    groups = {}
    for a in assets:
        k = (a.get("ip"), a["ai_name"], a.get("title") or "")
        groups.setdefault(k, []).append(a)
    picked = []
    for items in groups.values():
        # 同组优先保留置信度最高的一条，置信度相同再按端口优先级
        items.sort(key=lambda x: (-(x.get("score") or 0), _port_rank(x.get("port"))))
        picked.append(items[0])
    uniq = {}
    for a in picked:
        uniq[a["url"]] = a
    return list(uniq.values())


def _split_targets(raw):
    """按行拆目标：跳过空行与 # / // 注释行，去掉行尾注释，行内支持逗号/空格分隔"""
    parts = []
    for line in (raw or "").splitlines():
        s = line.strip()
        if not s or s.startswith("#") or s.startswith("//"):
            continue
        if " #" in s:
            s = s.split(" #", 1)[0].strip()
            if not s:
                continue
        for p in re.split(r"[\s,;，；、]+", s):
            if p:
                parts.append(p)
    return parts


def scan_target(target, log_cb=None, seeds=None):
    """统一入口。支持一次填多个目标（每行一个，或逗号/分号/空格分隔）"""
    parts = _split_targets(target)
    if len(parts) > 1:
        _log(log_cb, "识别到 %d 个目标，逐个扫描（每个目标单独识别类型）" % len(parts))
        found = []
        for i, p in enumerate(parts, 1):
            _log(log_cb, "【%d/%d】目标：%s" % (i, len(parts), p))
            found.extend(_scan_one(p, log_cb, seeds))
        return _dedupe(found)
    return _scan_one(parts[0] if parts else "", log_cb, seeds)


def _scan_one(target, log_cb=None, seeds=None):
    """单个目标：自动判断输入类型并扫描，返回资产列表"""
    kind, value = _parse_target(target)

    if kind == "auto":
        cidrs = []
        for ip in sorted(_local_ips()):
            c = _cidr_of(ip)
            if c and c not in cidrs:
                cidrs.append(c)
        for ip in (seeds or []):
            c = _cidr_of(ip)
            if c and c not in cidrs:
                cidrs.append(c)
        if not cidrs:
            _log(log_cb, "✗ 无法自动确定网段（本机无内网地址且未提供已知资产），请填写网段、IP 或域名")
            return []
        _log(log_cb, "自动模式：无需输入，将扫描 %d 个网段：%s" % (len(cidrs), "、".join(cidrs)))
        found = []
        for c in cidrs:
            found.extend(_scan_pairs([(ip, pt) for ip in _hosts_in_cidr(c) for pt in CORE_PORTS],
                                     log_cb, "网段 %s" % c))
        return found

    if kind == "cidr":
        hosts = _hosts_in_cidr(value)
        try:
            _total = ipaddress.ip_network(value, strict=False).num_addresses - 2
        except Exception:
            _total = len(hosts)
        if len(hosts) < _total:
            _log(log_cb, "网段模式：%s（共 %d 个地址，按上限只扫描前 %d 个）" % (value, _total, len(hosts)))
        else:
            _log(log_cb, "网段模式：%s（%d 个主机 × %d 个端口）" % (value, len(hosts), len(CORE_PORTS)))
        pairs = [(ip, pt) for ip in hosts for pt in CORE_PORTS]
        return _scan_pairs(pairs, log_cb, "网段 %s" % value)

    if kind == "ip":
        _log(log_cb, "单IP模式：%s（探测 %d 个 AI 端口）" % (value, len(CORE_PORTS) + len(EXTRA_PORTS)))
        pairs = [(value, pt) for pt in CORE_PORTS + EXTRA_PORTS]
        return _scan_pairs(pairs, log_cb, "主机 %s" % value)

    if kind == "url":
        return _scan_url(value, log_cb)

    if kind == "domain":
        domain = value.split(":")[0]
        _log(log_cb, "域名模式：%s（DNS 解析 + 常见 AI 子域扩展）" % domain)
        names = _expand_domain(domain, log_cb)
        ports = CORE_PORTS + EXTRA_PORTS
        pairs = [(n, pt) for n in names for pt in ports]
        return _scan_pairs(pairs, log_cb, "域名 %s（%d 个主机）" % (domain, len(names)))

    # keyword：无法当作地址，给出可操作的建议，不瞎猜
    _log(log_cb, "✗ 「%s」不是网段/IP/域名/URL，无法直接探测。" % value)
    _log(log_cb, "   建议改为输入：机构域名（如 xxx.edu.cn）、IP 或网段；留空则自动扫描本机与已知资产所在网段。")
    return []


def scan_cidr(cidr, log_cb=None, seeds=None):
    """兼容旧调用名"""
    return scan_target(cidr, log_cb=log_cb, seeds=seeds)


# 城市随机探测用的端口（取 AI 服务最常见的一批，控制单轮耗时）
RANDOM_PORTS = [11434, 8000, 8080, 443, 80, 3000, 9997, 7860, 5000]


def scan_random_city(city, count=100, log_cb=None, exclude=None, on_scanned=None):
    """在指定城市的运营商网段池里随机抽样 IP，逐个探测 AI 服务指纹

    exclude: 已探测过的 IP 集合（历史不重复）
    on_scanned: 回调，接收本次实际探测的 IP 列表，用于记录到库中
    """
    try:
        import city_ipdb
    except ImportError:
        from . import city_ipdb

    ips = city_ipdb.random_ips(city, count, exclude=exclude)
    if not ips:
        _log(log_cb, "✗ 没有「%s」的网段数据。" % (city or "空"))
        _log(log_cb, "   可用城市：%s" % "、".join(city_ipdb.cities()))
        _log(log_cb, "   如需补充，可编辑 config/city_ips.json（结构：{\"城市\": [\"61.187.\", ...]}）")
        return []

    skipped = max(0, count - len(ips))
    _log(log_cb, "城市随机探测：%s，本次抽取 %d 个未探测过的 IP%s，每个探测 %d 个 AI 常见端口（共 %d 次）"
         % (city, len(ips), ("（历史已扫 %d 个，已跳过）" % skipped) if skipped else "",
            len(RANDOM_PORTS), len(ips) * len(RANDOM_PORTS)))
    _log(log_cb, "说明：城市网段池为运营商分配段的近似集合，随机抽样命中率有限，结果仅作摸排线索；"
                 "全量发现建议按城市+指纹用测绘数据源检索。")

    if on_scanned:
        try:
            on_scanned(ips)
        except Exception:
            pass

    pairs = [(ip, pt) for ip in ips for pt in RANDOM_PORTS]
    return _scan_pairs(pairs, log_cb, "城市随机 %s" % city, max_workers=200)


def save_assets(assets, conn):
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    saved = 0
    checked = {}
    for a in assets:
        url = normalize_url(a.get("url"))
        if not url:
            continue
        a["url"] = url
        existing = conn.execute("SELECT id FROM ai_assets WHERE url=?", (url,)).fetchone()
        if not existing:
            # 入库前确认域名/URL 能打开，避免收录死链
            if url not in checked:
                checked[url] = url_alive(url, timeout=5)
            alive = checked[url]
            if not alive:
                continue
            a["url"] = alive
            url = alive
            existing = conn.execute("SELECT id FROM ai_assets WHERE url=?", (url,)).fetchone()
        if existing:
            conn.execute(
                "UPDATE ai_assets SET last_seen=?, title=?, ai_name=?, ip=?, port=?, fingerprint=?, score=?,"
                " job_id=CASE WHEN ? > 0 THEN ? ELSE job_id END WHERE id=?",
                (now, a["title"], a["ai_name"], a.get("ip", ""), a.get("port", 0),
                 a.get("reason", ""), a.get("score", 0),
                 a.get("job_id", 0) or 0, a.get("job_id", 0) or 0, existing["id"])
            )
        else:
            conn.execute(
                """INSERT INTO ai_assets(name,url,org,district,record_no,ai_name,title,ip,port,fingerprint,score,status,first_seen,last_seen,job_id,source)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?, 'pending', ?, ?, ?, ?)""",
                (a["name"], url, a.get("org", ""), a.get("district", ""),
                 a.get("record_no", ""), a["ai_name"], a["title"],
                 a.get("ip", ""), a.get("port", 0), a.get("reason", ""), a.get("score", 0),
                 now, now, a.get("job_id", 0) or 0, "batch" if a.get("job_id") else "")
            )
            saved += 1
    conn.commit()
    return saved
