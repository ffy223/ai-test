# AI 安全检测平台（个人版）

> 作者：**ffy223**　|　AI 资产测绘 + 大模型安全检测 + CyberStrikeAI 接入

一个本地化的大模型 / AI 应用资产测绘与安全检测工具，个人自用版本。覆盖资产台账、批量测绘、漏洞检测、报告输出，并可选接入 CyberStrikeAI 做 AI Agent 深度扫描。

> ⚠️ 仅用于你本人拥有或已获得明确书面授权的系统。禁止用于未授权扫描、攻击或数据获取。

## 使用说明

- 图文使用说明：[docs/使用说明.md](docs/使用说明.md)
- Word 版（含截图）：[docs/AI安全检测平台个人版-使用说明.docx](docs/AI安全检测平台个人版-使用说明.docx)

文档截图使用演示数据（`example.com`、示例单位等），不代表真实资产或扫描结果。

## 功能

- **应用资产台账**：应用名称、URL、责任单位、省市区县、备案号、联系人、应用类型、端口、指纹、漏洞数；支持 Excel 导入/导出、分页、资产详情与变更历史。
- **批量测绘**：域名/IP/网段/URL 批量测绘，自动识别 AI 应用；支持同单位域名扩展、同 IP 旁站扩展、证书 SAN 扩展、sitemap AI 路径发现、前端 JS 组件识别、导出测绘结果。
- **信息收集**：子域枚举（certspotter / rapiddns / hackertarget / crt.sh）、FOFA（可选 Key）、App Store 检索、小程序登记、ICP 反查、同 IP 反查。
- **备案库检索**：导入公开算法备案清单 PDF/Word/Excel，按单位、应用、城市检索；内置扩充采集（中央网信办公告附件）。
- **漏洞检测**：网络 / API / 内容三层检测，CyberStrikeAI 接入，批量检测与一键复测，漏洞生命周期与基线（确认、整改、复测、关闭、误报）。
- **报告**：批次 / 单位 / 全部漏洞报告，逐条 Word 打包 ZIP，Excel 清单，AI 综述与 AI 复核（需配置大模型）。
- **安全基线**：登录限速、密码哈希、会话吊销、安全响应头、上传鉴权、SSRF 防护。

## 快速开始

```bash
# 1. 安装依赖
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt

# 2. 配置管理员密码（首次启动也可自动生成随机密码并打印到控制台）
cp .env.example .env.local
# 编辑 .env.local，至少填写 ADMIN_PASSWORD 与 SECRET_KEY

# 3. 启动
python server/app.py
```

打开 http://127.0.0.1:5000 ，用 `admin` + 你配置的密码登录。

### 环境变量（.env.local）

| 变量 | 说明 |
|---|---|
| `ADMIN_PASSWORD` | 管理员密码（首次启动初始化哈希；之后改密码走页面"个人信息"） |
| `SECRET_KEY` | 会话签名密钥，建议 32 位以上随机串 |
| `HOST` / `PORT` | 监听地址与端口，默认 127.0.0.1:5000 |
| `LLM_API_KEY` / `LLM_BASE_URL` / `LLM_MODEL` | OpenAI 兼容大模型接口（AI 检测、综述、复核） |
| `CS_BASE_URL` / `CS_USERNAME` / `CS_PASSWORD` | CyberStrikeAI 地址与账号（可选） |
| `FOFA_KEY` / `FOFA_EMAIL` | FOFA 查询（可选） |
| `COOKIE_SECURE` | 部署 HTTPS 时设为 1 |

> 密钥只读取 `.env.local`（已在 `.gitignore` 中），不会进入数据库或 Git。

## 接入 CyberStrikeAI（可选，外部服务）

本仓库**不包含** CyberStrikeAI 源码或部署文件，只保留接入客户端（`server/cyberstrike_client.py`）。CyberStrikeAI 是独立部署的第三方开源项目：

- 上游：<https://github.com/Ed1s0nZ/CyberStrikeAI>（Apache-2.0）
- 建议固定上游 release/tag 或 commit，并在部署记录中注明版本，便于升级与回滚。
- 如需在本仓库锁定版本，可使用 submodule（只保存指针，不复制源码）：

  ```bash
  git submodule add https://github.com/Ed1s0nZ/CyberStrikeAI.git third_party/CyberStrikeAI
  ```

  按 Apache-2.0 再分发时请保留上游 LICENSE/NOTICE。

### 网络与部署要求

- 本平台需要能访问 CyberStrikeAI 的 HTTPS 端口（默认 `https://<host>:8080`；自签名证书由客户端跳过校验）。
- CyberStrikeAI 需要能访问被扫描目标。
- 公网 CyberStrikeAI 无法访问 `127.0.0.1`/内网目标。需要：
  - 把应用 URL 改为公网可达的隧道/映射地址；或
  - 配置 VPN/隧道后，在「系统设置」勾选「允许公网 CyberStrike 扫描内网/本机目标」。
- 本机/内网部署 CyberStrikeAI 时，可在设置页填写「本机目标镜像地址」，把 `127.0.0.1`/`localhost` 改写成虚拟机可访问的宿主地址；公网实例请留空。

### 平台内配置

「系统设置 → CyberStrikeAI 漏洞扫描平台配置」：

| 项 | 说明 |
|---|---|
| 服务地址 | `https://<host>:8080`，不要带路径 |
| 管理账号/密码 | 密码写入 `.env.local` 的 `CS_PASSWORD`，不落数据库 |
| 单次扫描超时 | 60~1800 秒 |
| 快速模式 | 限制扫描范围与工具轮次，适合批量 |
| 本机目标镜像地址 | 仅本机/内网部署时使用；公网实例留空 |
| 允许公网扫描内网目标 | 默认关闭；仅在已配置 VPN/隧道时开启 |

扫描在后台任务中执行：单站点扫描与手动同步均可在关闭页面后继续，前端通过任务状态/日志轮询结果。结果按本次 `conversation_id` 精确回拉；Agent 未完成时保留已导入的部分结果，但不做“已修复”判定。

### 不要提交的内容

CyberStrikeAI 部署目录中的 `config.yaml`（含 API Key）、`data/conversations.db`、`chat_uploads/`、`tmp/`、日志与二进制**不要提交到本仓库**。本仓库 `.gitignore` 已排除本地数据库、日志、上传文件与 `.env.local`。

## 目录结构

```
ai-test-personal/
├── server/                 # Flask 后端
│   ├── app.py              # 主程序与路由
│   ├── models.py           # 数据访问
│   ├── database.py         # 建表/迁移
│   ├── asset_scanner.py    # 资产测绘
│   ├── scanner.py          # 网络漏洞检测
│   ├── api_security.py     # API 安全检测
│   ├── content_security.py # 内容安全检测
│   ├── cyberstrike_client.py # CyberStrikeAI 接入
│   ├── osint.py / ownership.py / nominate.py
│   └── report_exporter.py  # Word/Excel 报告
├── templates/              # Jinja2 页面
├── static/                 # 前端静态资源
├── db_init.sql             # 数据表与种子数据
├── deploy/                 # systemd / nginx / gunicorn 示例
├── tests/                  # 离线/接口测试（无需启动 CyberStrike）
├── .env.example
└── requirements.txt
```

## 运行测试

```bash
python -m unittest discover -s tests -v
```

测试使用临时数据库与本地假 CyberStrike 服务，不会访问真实目标，也不需要填写真实密钥。

## 安全说明

- 首次启动若无 `ADMIN_PASSWORD`，会生成随机密码并打印到控制台，请登录后立即修改。
- 密码使用 Werkzeug PBKDF2 哈希存储；登出或改密会吊销旧会话。
- 登录接口限制同一 IP 5 分钟内最多 5 次失败。
- 上传文件需要登录访问，且限制扩展名；`uploads/` 目录禁止目录穿越。
- 测绘模块会访问目标站点与第三方公开接口，请确保目标已授权；默认阻止云元数据与链路本地地址（SSRF 防护）。
- 所有 `POST/PUT/DELETE/PATCH /api/*` 需要携带 `X-CSRF-Token`（页面脚本自动携带）；自动化脚本联调可临时设置 `CSRF_DISABLED=1`。
- 已启用基础 CSP 安全响应头；HTTPS 部署并设置 `COOKIE_SECURE=1` 时自动启用 HSTS。
- 「数据维护」可选开启备份加密（AES-GCM），密钥自动生成在 `.env.local` 的 `BACKUP_KEY`；还原命令：`python server/backup_crypto.py decrypt <备份文件>.enc <输出.db>`。
- CyberStrike 设置可开启“扫描结束后删除会话”，只清理对话记录，漏洞结果仍保留。

## 作者

ffy223（https://github.com/ffy223）

## 免责声明

本项目为个人学习与授权安全测试用途，不提供任何形式的担保。使用者需自行确保测试行为合法合规，因使用不当造成的后果由使用者自行承担。
