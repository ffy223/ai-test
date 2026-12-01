# Gunicorn 配置文件
# 用法: gunicorn -c deploy/gunicorn_config.py server.app:app
#
# 重要：检测任务（detect_jobs）依赖进程内的活动任务表、停止标记和实时日志，
# 使用多 worker 时轮询/停止请求落到其他 worker 会把运行中的任务误判为“已中断”。
# 因此这里固定单 worker + 多线程；长时间扫描已经改为后台线程，不再占用请求线程。

import os

# 绑定地址（Nginx 反向代理到这里）
bind = "127.0.0.1:8000"

# 单 worker（保证任务状态/日志在同一个进程内）
workers = 1

# 工作模式：多线程处理请求，扫描在后台线程执行
worker_class = "gthread"
threads = 8

# 不在运行中回收 worker，避免后台检测/同步线程被中断
max_requests = 0

# 超时（普通请求 300 秒；长扫描已异步化）
timeout = 300
graceful_timeout = 30

# 日志
accesslog = "-"
errorlog = "-"
loglevel = "info"

# 进程名
proc_name = "ai-test-personal"

# 项目根目录
chdir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
