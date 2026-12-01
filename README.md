# AI 安全检测平台（个人版）

> 作者：**ffy223**　|　AI 资产测绘 + 大模型安全检测 + CyberStrikeAI 接入

一个本地化的大模型 / AI 应用资产测绘与安全检测工具，个人自用版本。覆盖资产台账、批量测绘、漏洞检测、报告输出，并可选接入 CyberStrikeAI 做 AI Agent 深度扫描。

> ⚠️ 仅用于你本人拥有或已获得明确书面授权的系统。禁止用于未授权扫描、攻击或数据获取。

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
├── .env.example
└── requirements.txt
```

## 安全说明

- 首次启动若无 `ADMIN_PASSWORD`，会生成随机密码并打印到控制台，请登录后立即修改。
- 密码使用 Werkzeug PBKDF2 哈希存储；登出或改密会吊销旧会话。
- 登录接口限制同一 IP 5 分钟内最多 5 次失败。
- 上传文件需要登录访问，且限制扩展名；`uploads/` 目录禁止目录穿越。
- 测绘模块会访问目标站点与第三方公开接口，请确保目标已授权；默认阻止云元数据与链路本地地址（SSRF 防护）。

## 作者

ffy223（https://github.com/ffy223）

## 免责声明

本项目为个人学习与授权安全测试用途，不提供任何形式的担保。使用者需自行确保测试行为合法合规，因使用不当造成的后果由使用者自行承担。
