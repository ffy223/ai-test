# -*- coding: utf-8 -*-
"""URL 安全校验：阻止访问云元数据/链路本地/组播地址，降低 SSRF 风险。

注意：本平台本身用于扫描内网/本机资产，因此这里**不**拦截普通内网地址，
只拦截云元数据、链路本地、组播和未指定地址。
"""
import ipaddress
import socket
import urllib.parse

_BLOCKED_HOSTS = {
    "metadata",
    "metadata.google.internal",
    "metadata.azure.internal",
    "metadata.tencentyun.com",
    "instance-data",
}
_BLOCKED_IPS = {
    "169.254.169.254",     # AWS/GCP/Azure/阿里云等常见元数据地址
    "fd00:ec2::254",
    "100.100.100.200",     # 阿里云元数据
}


def _resolve_ips(host, port):
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    ips = []
    for info in infos:
        try:
            ips.append(ipaddress.ip_address(info[4][0]))
        except Exception:
            pass
    return ips


def blocked_url(url):
    """返回 True 表示该 URL 不应被服务端访问。"""
    try:
        raw = str(url or "").strip()
        if not raw:
            return True
        if "://" not in raw:
            raw = "http://" + raw
        p = urllib.parse.urlparse(raw)
        host = (p.hostname or "").strip().lower()
        if not host:
            return True
        if host in _BLOCKED_HOSTS:
            return True
        port = p.port or (443 if p.scheme == "https" else 80)
        try:
            ips = _resolve_ips(host, port)
        except Exception:
            return False   # 解析失败交由上层按普通网络错误处理
        for ip in ips:
            if str(ip) in _BLOCKED_IPS:
                return True
            if ip.is_link_local or ip.is_multicast or ip.is_unspecified:
                return True
        return False
    except Exception:
        return False


def assert_safe_url(url):
    if blocked_url(url):
        raise RuntimeError("禁止访问该地址（云元数据/链路本地/组播地址）")
    return url
