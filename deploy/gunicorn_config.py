# Gunicorn 配置文件
# 用法: gunicorn -c deploy/gunicorn_config.py server.app:app

import multiprocessing
import os

# 绑定地址（Nginx 反向代理到这里）
bind = "127.0.0.1:8000"

# 工作进程数（建议 = CPU核数 * 2 + 1）
workers = multiprocessing.cpu_count() * 2 + 1

# 工作模式
worker_class = "sync"

# 每个进程最大请求数（防内存泄漏）
max_requests = 1000
max_requests_jitter = 100

# 超时（检测可能耗时60秒，设120秒）
timeout = 120
graceful_timeout = 30

# 日志
accesslog = "-"
errorlog = "-"
loglevel = "info"

# 进程名
proc_name = "ai-test-personal"

# 项目根目录
chdir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
