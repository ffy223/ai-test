# -*- coding: utf-8 -*-
"""漏洞 AI 辅助：批次/单位综述、等级复核与误报判断"""
import json
import re
from collections import Counter

from llm_client import llm


def _short(s, n=200):
    s = re.sub(r"\s+", " ", str(s or "")).strip()
    return s[:n]


def build_stats(rows):
    total = len(rows)
    sev = Counter(r.get("severity") or "未定级" for r in rows)
    src = Counter(r.get("source_type") or "unknown" for r in rows)
    org = Counter((r.get("app_org") or "未归属") for r in rows)
    state = Counter(("已修复" if (r.get("state") or "open") == "fixed" else "未修复") for r in rows)
    status = Counter(r.get("confirm_status") or "pending" for r in rows)
    return {
        "total": total,
        "severity": dict(sev),
        "source": dict(src),
        "state": dict(state),
        "confirm_status": dict(status),
        "top_orgs": org.most_common(8),
        "org_count": len([o for o in org if o != "未归属"]),
    }


def summarize(rows, scope_label=""):
    """生成批次/单位漏洞综述。返回 (summary, stats, error)"""
    if not rows:
        return "", build_stats(rows), "没有符合条件的漏洞"
    stats = build_stats(rows)
    samples = []
    for r in rows[:60]:
        samples.append({
            "level": r.get("severity"),
            "org": r.get("app_org") or "",
            "app": r.get("app_name") or "",
            "title": _short(r.get("title"), 120),
            "status": r.get("confirm_status") or "",
        })
    prompt = (
        "你是网络安全测评报告的撰写助手。下面是%s的漏洞统计和样本清单。\n"
        "请输出一段中文综述（600-900字，纯文本，不要 Markdown 标题符号），包含：\n"
        "1. 总体情况：漏洞总数、等级分布、涉及的批次/单位/应用数量；\n"
        "2. 主要风险与典型问题：按漏洞类型归纳，引用具体标题举例（不要罗列全部）；\n"
        "3. 重点单位或应用：漏洞集中的对象及原因分析；\n"
        "4. 整改优先级建议：先做什么、后做什么；\n"
        "5. 结论。\n"
        "只能使用给定数据，不要编造数字或事实。\n\n"
        "统计：%s\n样本：%s"
    ) % (scope_label or "所选范围", json.dumps(stats, ensure_ascii=False),
         json.dumps(samples, ensure_ascii=False))
    text = llm.chat([
        {"role": "system", "content": "你是严谨的网络安全报告撰写专家，只依据给定数据写作。"},
        {"role": "user", "content": prompt},
    ], temperature=0.3, timeout=120)
    if not text:
        return "", stats, "大模型未返回内容，请检查系统设置中的 API Key"
    return text.strip(), stats, ""


_REV_RE = re.compile(r"\[.*\]", re.S)


def review(rows):
    """AI 复核等级与误报。返回 (items, error)"""
    rows = rows[:15]
    if not rows:
        return [], "没有要复核的漏洞"
    data = []
    for r in rows:
        data.append({
            "id": r.get("id"),
            "title": _short(r.get("title"), 160),
            "description": _short(r.get("description"), 400),
            "detail": _short(r.get("detail"), 400),
            "target": _short(r.get("target"), 200),
            "severity": r.get("severity"),
            "advice": _short(r.get("advice"), 200),
        })
    prompt = (
        "下面是一批漏洞记录。请逐条判断：\n"
        "1) 现有等级（高/中/低）是否合理，给出你认为的等级；\n"
        "2) 是否可能是误报：是 / 疑似 / 否；\n"
        "3) 建议处置状态：negated（误报）/ pending（待人工确认）/ confirmed（确认存在）；\n"
        "4) 一句话理由。\n"
        "严格输出 JSON 数组，元素格式："
        '{"id":123,"severity":"高","false_positive":"否","status":"confirmed","reason":"..."}\n'
        "没有把握时倾向 pending，不要臆造。只输出 JSON。\n\n"
        "记录：%s" % json.dumps(data, ensure_ascii=False)
    )
    content = llm.chat([
        {"role": "system", "content": "你只输出合法 JSON，不做解释。"},
        {"role": "user", "content": prompt},
    ], temperature=0.1, timeout=120)
    if not content:
        return [], "大模型未返回内容，请检查系统设置中的 API Key"
    m = _REV_RE.search(content)
    if not m:
        return [], "大模型返回格式无法解析"
    try:
        arr = json.loads(m.group(0))
    except Exception:
        return [], "大模型返回 JSON 解析失败"
    valid = {"高", "中", "低"}
    items = []
    for it in arr if isinstance(arr, list) else []:
        if not isinstance(it, dict):
            continue
        vid = it.get("id")
        sev = str(it.get("severity") or "").strip()
        fp = str(it.get("false_positive") or "").strip()
        status = str(it.get("status") or "").strip()
        if status not in ("negated", "pending", "confirmed"):
            status = "negated" if fp == "是" else "pending"
        items.append({
            "id": vid,
            "severity": sev if sev in valid else "",
            "false_positive": fp if fp in ("是", "疑似", "否") else "疑似",
            "status": status,
            "reason": _short(it.get("reason"), 300),
        })
    return items, ""
