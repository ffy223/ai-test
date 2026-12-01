#!/bin/bash
# ============================================================
# 云端一键部署脚本（在 Ubuntu 22.04/24.04 服务器上以 root 运行）
# 用法:
#   1. 把整个项目上传到 /opt/ai-test-personal
#   2. cd /opt/ai-test-personal && bash deploy/deploy.sh
# ============================================================

set -e

APP_DIR="/opt/ai-test-personal"
PYTHON="python3"

echo "===== 1. 安装系统依赖 ====="
apt update
apt install -y python3 python3-pip python3-venv nginx

echo "===== 2. 创建虚拟环境 ====="
cd $APP_DIR
$PYTHON -m venv venv
source venv/bin/activate

echo "===== 3. 安装 Python 依赖 ====="
pip install --upgrade pip
pip install -r requirements.txt gunicorn

echo "===== 4. 创建上传目录 ====="
mkdir -p uploads
chown -R www-data:www-data $APP_DIR
chmod -R 755 $APP_DIR

echo "===== 4.5 配置敏感凭据 .env.local ====="
ENV_FILE="$APP_DIR/.env.local"
if [ ! -f "$ENV_FILE" ]; then
  if [ -f .env.example ]; then
    cp .env.example "$ENV_FILE"
  else
    cat > "$ENV_FILE" <<'EOF'
# 敏感凭据（不要提交到 git / 不要随部署包外发）
SECRET_KEY=
ADMIN_PASSWORD=
LLM_API_KEY=
CS_PASSWORD=
EOF
  fi
  echo "已创建模板 $ENV_FILE，请填写 SECRET_KEY / ADMIN_PASSWORD / LLM_API_KEY / CS_PASSWORD 后重启服务"
else
  echo "已存在 $ENV_FILE，保留原有内容"
fi
chown www-data:www-data "$ENV_FILE"
chmod 600 "$ENV_FILE"

echo "===== 5. 配置 systemd 服务 ====="
cp deploy/ai-test-personal.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable ai-test-personal
systemctl restart ai-test-personal

echo "===== 6. 配置 Nginx ====="
cp deploy/nginx.conf /etc/nginx/sites-available/ai-test-personal
ln -sf /etc/nginx/sites-available/ai-test-personal /etc/nginx/sites-enabled/
rm -f /etc/nginx/sites-enabled/default
nginx -t
systemctl restart nginx

echo "===== 7. 检查状态 ====="
sleep 2
systemctl status ai-test-personal --no-pager || true
echo ""
echo "===== 部署完成！====="
echo "现在可以通过 http://服务器公网IP 访问"
echo "配置域名后，记得编辑 /etc/nginx/sites-available/ai-test-personal 里的 server_name"
echo "然后运行: nginx -t && systemctl restart nginx"
