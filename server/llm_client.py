# -*- coding: utf-8 -*-
"""
大模型统一调用客户端：基于 OpenAI 兼容协议
支持 DeepSeek / 豆包(火山方舟) / 通义千问(阿里百炼) / 腾讯元宝
"""
import warnings
from models import get_setting

try:
    from openai import OpenAI
except Exception:  # pragma: no cover
    OpenAI = None  # type: ignore


class LLMClient:
    def __init__(self):
        # 先用默认值，等数据库就绪后再 reload
        self.provider = "deepseek"
        self.base_url = "https://api.deepseek.com/v1"
        self.api_key = ""
        self.model = "deepseek-chat"
        self._loaded = False

    def _reload(self):
        try:
            import os
            self.provider = get_setting("llm_provider", self.provider)
            self.base_url = get_setting("llm_base_url", self.base_url)
            # 敏感 Key 优先取环境变量（由 .env.local 注入），数据库只留占位值
            self.api_key = os.environ.get("LLM_API_KEY", "") or get_setting("llm_api_key", "") or ""
            self.model = get_setting("llm_model", self.model)
            self._loaded = True
        except Exception as e:
            warnings.warn(f"[LLM] reload settings failed: {e}")

    def available(self):
        self._reload()
        return bool(self.api_key) and OpenAI is not None

    def chat(self, messages, temperature=0.2, timeout=30):
        """调用大模型，失败时返回空字符串，不抛异常"""
        self._reload()
        if not self.api_key:
            warnings.warn("[LLM] 未配置 api_key，跳过调用")
            return ""
        if OpenAI is None:
            warnings.warn("[LLM] openai SDK 未安装")
            return ""
        try:
            client = OpenAI(base_url=self.base_url, api_key=self.api_key, timeout=timeout)
            resp = client.chat.completions.create(
                model=self.model,
                messages=messages,
                temperature=temperature,
            )
            return (resp.choices[0].message.content or "").strip()
        except Exception as e:
            warnings.warn(f"[LLM] 调用失败: {e}")
            return ""


# 单例
llm = LLMClient()
