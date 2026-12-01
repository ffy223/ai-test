# -*- coding: utf-8 -*-
"""
漏洞报告导出：Excel (openpyxl) / Word (python-docx)
"""
import io
from datetime import datetime
from collections import Counter

from database import get_conn

from openpyxl import Workbook
from openpyxl.styles import Font, Alignment, PatternFill

from docx import Document
from docx.shared import Pt, Cm
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml.ns import qn


SOURCE_LABEL = {"network": "网络漏洞", "api": "API安全漏洞", "content": "内容安全漏洞",
                "cyberstrike": "CyberStrike深度扫描漏洞"}
SEVERITY_LABEL = {"高": "高危", "中": "中危", "低": "低危",
                  "high": "高危", "medium": "中危", "low": "低危"}




def _type_filed_text(apps):
    """生成“应用类型分布 + 备案情况”的描述文本"""
    types = Counter((a.get("app_type") or "未标注") for a in apps)
    filed = sum(1 for a in apps if a.get("filed"))
    total = len(apps)
    type_txt = "、".join("%s %d" % (k, v) for k, v in types.most_common()) or "无"
    return ("应用类型分布：%s；备案情况：已备案 %d、未备案 %d（共 %d 个应用）。"
            % (type_txt, filed, total - filed, total))

def _norm_severity(s):
    if not s:
        return "低危"
    s = str(s).lower()
    if s in ("高", "high"):
        return "高危"
    if s in ("中", "medium"):
        return "中危"
    return "低危"


def query_vulns(type_=None, unit=None, region=None):
    """根据筛选条件查询漏洞列表（JOIN apps）"""
    sql = """
        SELECT v.id, v.source_type, v.severity, v.title, v.description,
               v.target, v.detail, v.detected_at, v.screenshot_path,
               a.name AS app_name, a.org AS app_org,
               a.province, a.city, a.district
        FROM vulnerabilities v
        LEFT JOIN apps a ON v.app_id = a.id
        WHERE 1=1
    """
    args = []
    if type_ and type_ != "all":
        sql += " AND v.source_type = ?"
        args.append(type_)
    if unit:
        sql += " AND a.org = ?"
        args.append(unit)
    if region:
        sql += " AND a.province = ?"
        args.append(region)
    sql += " ORDER BY v.id DESC"
    conn = get_conn()
    rows = conn.execute(sql, args).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def _region_str(r):
    parts = [r.get("province") or "", r.get("city") or "", r.get("district") or ""]
    return "/".join([p for p in parts if p])


def _ts():
    return datetime.now().strftime("%Y%m%d_%H%M%S")


def _filter_desc(type_, unit, region):
    t = "全部类型" if not type_ or type_ == "all" else SOURCE_LABEL.get(type_, type_)
    u = unit or "全部单位"
    rg = region or "全部区域"
    return f"{t} / {u} / {rg}"


# ---------------- Excel ----------------
def export_excel(type_=None, unit=None, region=None):
    rows = query_vulns(type_, unit, region)
    wb = Workbook()
    ws = wb.active
    ws.title = "漏洞明细"

    headers = ["漏洞编号", "漏洞类型", "风险等级", "所属应用", "责任单位",
               "所在地区", "漏洞描述", "发现时间", "状态"]
    ws.append(headers)
    head_font = Font(bold=True, color="FFFFFF")
    head_fill = PatternFill("solid", fgColor="305496")
    for c in ws[1]:
        c.font = head_font
        c.fill = head_fill
        c.alignment = Alignment(horizontal="center", vertical="center")

    for r in rows:
        ws.append([
            r.get("id"),
            SOURCE_LABEL.get(r.get("source_type"), r.get("source_type")),
            _norm_severity(r.get("severity")),
            r.get("app_name") or "-",
            r.get("app_org") or "-",
            _region_str(r) or "-",
            (r.get("title") or "") + ("\n" + (r.get("detail") or "") if r.get("detail") else ""),
            r.get("detected_at") or "",
            {"confirmed": "已确认", "negated": "误报", "fixing": "整改中",
             "retested": "已复测", "closed": "已关闭", "risk_accepted": "接受风险"}.get(
                r.get("confirm_status"), "待确认"),
        ])

    widths = [8, 14, 10, 20, 20, 24, 50, 20, 10]
    for i, w in enumerate(widths, 1):
        ws.column_dimensions[chr(64 + i)].width = w

    buf = io.BytesIO()
    wb.save(buf)
    buf.seek(0)
    fname = f"AI安全漏洞报告_{_ts()}.xlsx"
    return buf, fname


# ---------------- Word ----------------
def _set_cn_font(run, name="宋体", size=10.5, bold=False):
    run.font.name = name
    run.font.size = Pt(size)
    run.font.bold = bold
    run._element.rPr.rFonts.set(qn("w:eastAsia"), name)


def export_word(type_=None, unit=None, region=None):
    rows = query_vulns(type_, unit, region)
    doc = Document()

    # 默认正文字体
    style = doc.styles["Normal"]
    style.font.name = "宋体"
    style.font.size = Pt(10.5)
    style.element.rPr.rFonts.set(qn("w:eastAsia"), "宋体")

    # 封面标题
    title = doc.add_paragraph()
    title.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = title.add_run("AI大模型应用安全检测报告")
    _set_cn_font(run, name="黑体", size=22, bold=True)

    # 副标题
    sub = doc.add_paragraph()
    sub.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r1 = sub.add_run(f"报告生成时间：{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
    _set_cn_font(r1, name="宋体", size=11)
    r2 = sub.add_run(f"检测范围：{_filter_desc(type_, unit, region)}")
    _set_cn_font(r2, name="宋体", size=11)

    doc.add_paragraph()

    # 第二章 统计概览
    h2 = doc.add_paragraph()
    hr = h2.add_run("一、漏洞统计概览")
    _set_cn_font(hr, name="黑体", size=14, bold=True)

    total = len(rows)
    sev_cnt = Counter(_norm_severity(r.get("severity")) for r in rows)
    src_cnt = Counter(SOURCE_LABEL.get(r.get("source_type"), r.get("source_type")) for r in rows)
    org_cnt = Counter(r.get("app_org") or "未归属" for r in rows)
    prov_cnt = Counter(r.get("province") or "未知" for r in rows)

    p = doc.add_paragraph()
    _set_cn_font(p.add_run(
        f"本次共发现漏洞 {total} 个；"
        f"其中高危 {sev_cnt.get('高危',0)} 个、中危 {sev_cnt.get('中危',0)} 个、低危 {sev_cnt.get('低危',0)} 个。"
        f"分类统计：网络漏洞 {src_cnt.get('网络漏洞',0)} 个，"
        f"API安全漏洞 {src_cnt.get('API安全漏洞',0)} 个，"
        f"内容安全漏洞 {src_cnt.get('内容安全漏洞',0)} 个，"
        f"CyberStrike深度扫描 {src_cnt.get('CyberStrike深度扫描漏洞',0)} 个。"
    ), size=10.5)

    # 按单位分布表
    if org_cnt:
        hp = doc.add_paragraph()
        _set_cn_font(hp.add_run("按责任单位分布："), name="黑体", size=11, bold=True)
        t1 = doc.add_table(rows=1, cols=2)
        t1.style = "Light Grid Accent 1"
        t1.rows[0].cells[0].text = "责任单位"
        t1.rows[0].cells[1].text = "漏洞数"
        for org, cnt in org_cnt.most_common():
            cells = t1.add_row().cells
            cells[0].text = str(org)
            cells[1].text = str(cnt)

    # 按省份分布表
    if prov_cnt:
        hp = doc.add_paragraph()
        _set_cn_font(hp.add_run("按省份分布："), name="黑体", size=11, bold=True)
        t2 = doc.add_table(rows=1, cols=2)
        t2.style = "Light Grid Accent 1"
        t2.rows[0].cells[0].text = "省份"
        t2.rows[0].cells[1].text = "漏洞数"
        for prov, cnt in prov_cnt.most_common():
            cells = t2.add_row().cells
            cells[0].text = str(prov)
            cells[1].text = str(cnt)

    doc.add_paragraph()

    # 第三章 漏洞明细
    h3 = doc.add_paragraph()
    _set_cn_font(h3.add_run("二、漏洞明细"), name="黑体", size=14, bold=True)

    cols = ["编号", "类型", "等级", "所属应用", "责任单位", "所在地区", "漏洞描述", "发现时间"]
    table = doc.add_table(rows=1, cols=len(cols))
    table.style = "Light Grid Accent 1"
    for i, c in enumerate(cols):
        cell = table.rows[0].cells[i]
        cell.text = ""
        run = cell.paragraphs[0].add_run(c)
        _set_cn_font(run, name="黑体", size=10, bold=True)

    for r in rows:
        cells = table.add_row().cells
        vals = [
            str(r.get("id") or ""),
            SOURCE_LABEL.get(r.get("source_type"), r.get("source_type") or ""),
            _norm_severity(r.get("severity")),
            r.get("app_name") or "-",
            r.get("app_org") or "-",
            _region_str(r) or "-",
            r.get("title") or "",
            r.get("detected_at") or "",
        ]
        for i, v in enumerate(vals):
            cells[i].text = ""
            run = cells[i].paragraphs[0].add_run(str(v))
            _set_cn_font(run, name="宋体", size=9)

    # 页脚
    section = doc.sections[0]
    footer = section.footer
    fp = footer.paragraphs[0]
    fp.alignment = WD_ALIGN_PARAGRAPH.CENTER
    fr = fp.add_run("作者：ffy223")
    _set_cn_font(fr, name="宋体", size=9)

    buf = io.BytesIO()
    doc.save(buf)
    buf.seek(0)
    fname = f"AI安全漏洞报告_{_ts()}.docx"
    return buf, fname


# ---------------- 批次报告（测绘批次 + 资产 + 漏洞 + 图表） ----------------
def _chart_png(pie_items, bar_items):
    """用 matplotlib 生成两张图（饼图 + 条形图），返回 (pie_bytes, bar_bytes)。
    无图形后端 + 中文字体，失败时返回 (None, None) 不影响报告主体。"""
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
        plt.rcParams["font.sans-serif"] = ["Microsoft YaHei", "SimHei", "DejaVu Sans"]
        plt.rcParams["axes.unicode_minus"] = False
    except Exception:
        return None, None
    pie_b = bar_b = None
    try:
        labels = [x[0] for x in pie_items if x[1] > 0]
        vals = [x[1] for x in pie_items if x[1] > 0]
        if vals:
            fig, ax = plt.subplots(figsize=(4.2, 3.2), dpi=110)
            ax.pie(vals, labels=labels, autopct="%1.1f%%", startangle=90,
                   colors=["#dc3545", "#fd7e14", "#ffc107", "#0d6efd", "#198754"][:len(vals)])
            ax.set_title("漏洞等级分布")
            bio = io.BytesIO(); fig.savefig(bio, format="png", bbox_inches="tight"); plt.close(fig)
            pie_b = bio.getvalue()
    except Exception:
        pie_b = None
    try:
        labels = [x[0] for x in bar_items if x[1] > 0]
        vals = [x[1] for x in bar_items if x[1] > 0]
        if vals:
            fig, ax = plt.subplots(figsize=(4.6, 3.0), dpi=110)
            ax.bar(labels, vals, color="#0d6efd")
            ax.set_title("漏洞来源分布")
            ax.set_ylabel("数量")
            for i, v in enumerate(vals):
                ax.text(i, v, str(v), ha="center", va="bottom", fontsize=9)
            bio = io.BytesIO(); fig.savefig(bio, format="png", bbox_inches="tight"); plt.close(fig)
            bar_b = bio.getvalue()
    except Exception:
        bar_b = None
    return pie_b, bar_b


def build_batch_report(job_id):
    """生成某个测绘批次的 Word 报告：批次信息 + 统计 + 图表 + 资产清单 + 漏洞明细"""
    conn = get_conn()
    job = conn.execute("SELECT * FROM scan_jobs WHERE id=?", (job_id,)).fetchone()
    if not job:
        conn.close()
        return None
    assets = [dict(r) for r in conn.execute(
        "SELECT * FROM ai_assets WHERE job_id=? ORDER BY score DESC, id DESC", (job_id,)).fetchall()]
    vulns = [dict(r) for r in conn.execute(
        "SELECT v.*, a.name AS app_name FROM vulnerabilities v LEFT JOIN apps a ON v.app_id=a.id "
        "WHERE v.job_id=? ORDER BY v.id DESC", (job_id,)).fetchall()]
    conn.close()

    sev_cnt = Counter(_norm_severity(v.get("severity")) for v in vulns)
    src_cnt = Counter(SOURCE_LABEL.get(v.get("source_type"), v.get("source_type")) for v in vulns)
    pie_items = [("高危", sev_cnt.get("高危", 0)), ("中危", sev_cnt.get("中危", 0)), ("低危", sev_cnt.get("低危", 0))]
    bar_items = [(k, c) for k, c in src_cnt.most_common()]

    doc = Document()
    sec = doc.sections[0]
    sec.left_margin = sec.right_margin = Cm(2.2)

    title = doc.add_paragraph()
    title.alignment = WD_ALIGN_PARAGRAPH.CENTER
    _set_cn_font(title.add_run("AI 资产测绘与漏洞扫描批次报告"), name="黑体", size=22, bold=True)
    sub = doc.add_paragraph(); sub.alignment = WD_ALIGN_PARAGRAPH.CENTER
    _set_cn_font(sub.add_run("批次：#%d  %s" % (job["id"], job["name"] or "批量测绘")), name="宋体", size=11)
    sub2 = doc.add_paragraph(); sub2.alignment = WD_ALIGN_PARAGRAPH.CENTER
    _set_cn_font(sub2.add_run("生成时间：%s    任务状态：%s" % (datetime.now().strftime("%Y-%m-%d %H:%M"),
                                                       job["status"])), name="宋体", size=10.5)

    doc.add_paragraph()
    h1 = doc.add_paragraph()
    _set_cn_font(h1.add_run("一、批次概况"), name="黑体", size=14, bold=True)
    p = doc.add_paragraph()
    _set_cn_font(p.add_run(
        "本批次共发现 AI 资产 %d 个，收纳应用 %d 个，执行漏洞扫描 %d 个应用；"
        "共发现漏洞 %d 个（高危 %d、中危 %d、低危 %d）。" % (
            len(assets), job["app_count"] or 0, job["scanned_count"] or 0,
            len(vulns), sev_cnt.get("高危", 0), sev_cnt.get("中危", 0), sev_cnt.get("低危", 0))),
        size=10.5)

    # 应用类型与备案分布
    conn = get_conn()
    job_apps = [dict(r) for r in conn.execute(
        "SELECT app_type, filed FROM apps WHERE job_id=?", (job_id,)).fetchall()]
    conn.close()
    if job_apps:
        _set_cn_font(doc.add_paragraph().add_run(_type_filed_text(job_apps)), size=10.5)

    pie_b, bar_b = _chart_png(pie_items, bar_items)
    if pie_b or bar_b:
        doc.add_paragraph()
        hc = doc.add_paragraph()
        _set_cn_font(hc.add_run("二、统计图表"), name="黑体", size=14, bold=True)
        tbl = doc.add_table(rows=1, cols=2)
        cell0, cell1 = tbl.rows[0].cells
        if pie_b:
            cell0.paragraphs[0].add_run().add_picture(io.BytesIO(pie_b), width=Cm(7))
        if bar_b:
            cell1.paragraphs[0].add_run().add_picture(io.BytesIO(bar_b), width=Cm(7.4))

    doc.add_paragraph()
    h2 = doc.add_paragraph()
    _set_cn_font(h2.add_run("三、AI 资产清单（%d）" % len(assets)), name="黑体", size=14, bold=True)
    if assets:
        t = doc.add_table(rows=1, cols=6); t.style = "Light Grid Accent 1"
        for i, h in enumerate(["应用名称", "URL", "识别产品", "置信度", "责任单位", "首次发现"]):
            _set_cn_font(t.rows[0].cells[i].paragraphs[0].add_run(h), name="黑体", size=10, bold=True)
        for a in assets:
            cells = t.add_row().cells
            vals = [a.get("name") or "-", a.get("url") or "-", a.get("ai_name") or "-",
                    str(a.get("score") or 0), a.get("org") or "-", (a.get("first_seen") or "-")[:19]]
            for i, v in enumerate(vals):
                _set_cn_font(cells[i].paragraphs[0].add_run(str(v)), name="宋体", size=9)
    else:
        _set_cn_font(doc.add_paragraph().add_run("本批次未发现资产。"), size=10.5)

    doc.add_paragraph()
    h3 = doc.add_paragraph()
    _set_cn_font(h3.add_run("四、漏洞明细（%d）" % len(vulns)), name="黑体", size=14, bold=True)
    if vulns:
        t2 = doc.add_table(rows=1, cols=5); t2.style = "Light Grid Accent 1"
        for i, h in enumerate(["等级", "漏洞标题", "所属应用", "来源", "发现时间"]):
            _set_cn_font(t2.rows[0].cells[i].paragraphs[0].add_run(h), name="黑体", size=10, bold=True)
        for v in vulns:
            cells = t2.add_row().cells
            vals = [_norm_severity(v.get("severity")), v.get("title") or "-",
                    v.get("app_name") or "-",
                    SOURCE_LABEL.get(v.get("source_type"), v.get("source_type") or "-"),
                    (v.get("detected_at") or "-")[:19]]
            for i, val in enumerate(vals):
                _set_cn_font(cells[i].paragraphs[0].add_run(str(val)), name="宋体", size=9)
    else:
        _set_cn_font(doc.add_paragraph().add_run("本批次暂无漏洞记录（可能未开启自动扫描）。"), size=10.5)

    bio = io.BytesIO()
    doc.save(bio)
    bio.seek(0)
    return bio


def build_all_batches_report():
    """全批次汇总报告：总体统计 + 图表 + 批次汇总表 + 漏洞基线 + 漏洞明细"""
    conn = get_conn()
    jobs = [dict(r) for r in conn.execute(
        "SELECT * FROM scan_jobs WHERE COALESCE(archived,0)=0 ORDER BY id DESC").fetchall()]
    vulns = [dict(r) for r in conn.execute(
        "SELECT v.*, a.name AS app_name FROM vulnerabilities v LEFT JOIN apps a ON v.app_id=a.id "
        "WHERE v.job_id>0 ORDER BY v.id DESC LIMIT 500").fetchall()]
    conn.close()

    sev_cnt = Counter(_norm_severity(v.get("severity")) for v in vulns)
    src_cnt = Counter(SOURCE_LABEL.get(v.get("source_type"), v.get("source_type")) for v in vulns)
    state_cnt = Counter(v.get("state") or "open" for v in vulns)
    pie_items = [("高危", sev_cnt.get("高危", 0)), ("中危", sev_cnt.get("中危", 0)), ("低危", sev_cnt.get("低危", 0))]
    bar_items = [(k, c) for k, c in src_cnt.most_common()]

    doc = Document()
    sec = doc.sections[0]
    sec.left_margin = sec.right_margin = Cm(2.0)

    title = doc.add_paragraph(); title.alignment = WD_ALIGN_PARAGRAPH.CENTER
    _set_cn_font(title.add_run("AI 资产测绘与漏洞扫描汇总报告"), name="黑体", size=22, bold=True)
    sub = doc.add_paragraph(); sub.alignment = WD_ALIGN_PARAGRAPH.CENTER
    _set_cn_font(sub.add_run("生成时间：%s    批次数量：%d" % (datetime.now().strftime("%Y-%m-%d %H:%M"), len(jobs))),
                 name="宋体", size=10.5)

    doc.add_paragraph()
    h1 = doc.add_paragraph(); _set_cn_font(h1.add_run("一、总体概况"), name="黑体", size=14, bold=True)
    total_assets = sum((j.get("asset_count") or 0) for j in jobs)
    total_apps = sum((j.get("app_count") or 0) for j in jobs)
    total_scanned = sum((j.get("scanned_count") or 0) for j in jobs)
    open_n = state_cnt.get("open", 0)
    _set_cn_font(doc.add_paragraph().add_run(
        "本报告汇总 %d 个测绘批次：共发现资产 %d 个、入库应用 %d 个、扫描 %d 个应用；"
        "共发现漏洞 %d 个（高危 %d、中危 %d、低危 %d）。"
        "漏洞基线：未修复 %d、已修复 %d、重新出现 %d。" % (
            len(jobs), total_assets, total_apps, total_scanned, len(vulns),
            sev_cnt.get("高危", 0), sev_cnt.get("中危", 0), sev_cnt.get("低危", 0),
            open_n, state_cnt.get("fixed", 0), state_cnt.get("reopened", 0))), size=10.5)

    # 平台应用类型与备案分布
    conn = get_conn()
    all_apps = [dict(r) for r in conn.execute("SELECT app_type, filed FROM apps").fetchall()]
    conn.close()
    if all_apps:
        _set_cn_font(doc.add_paragraph().add_run(_type_filed_text(all_apps)), size=10.5)

    pie_b, bar_b = _chart_png(pie_items, bar_items)
    if pie_b or bar_b:
        doc.add_paragraph()
        hc = doc.add_paragraph(); _set_cn_font(hc.add_run("二、统计图表"), name="黑体", size=14, bold=True)
        tbl = doc.add_table(rows=1, cols=2)
        c0, c1 = tbl.rows[0].cells
        if pie_b:
            c0.paragraphs[0].add_run().add_picture(io.BytesIO(pie_b), width=Cm(7))
        if bar_b:
            c1.paragraphs[0].add_run().add_picture(io.BytesIO(bar_b), width=Cm(7.4))

    doc.add_paragraph()
    h2 = doc.add_paragraph(); _set_cn_font(h2.add_run("三、批次汇总"), name="黑体", size=14, bold=True)
    if jobs:
        t = doc.add_table(rows=1, cols=7); t.style = "Light Grid Accent 1"
        for i, h in enumerate(["批次", "名称", "状态", "资产", "入库", "扫描", "漏洞"]):
            _set_cn_font(t.rows[0].cells[i].paragraphs[0].add_run(h), name="黑体", size=10, bold=True)
        for j in jobs:
            cells = t.add_row().cells
            for i, val in enumerate(["#" + str(j["id"]), j.get("name") or "-", j.get("status") or "-",
                                     str(j.get("asset_count") or 0), str(j.get("app_count") or 0),
                                     str(j.get("scanned_count") or 0), str(j.get("vuln_count") or 0)]):
                _set_cn_font(cells[i].paragraphs[0].add_run(val), name="宋体", size=9)
    else:
        _set_cn_font(doc.add_paragraph().add_run("暂无测绘批次。"), size=10.5)

    doc.add_paragraph()
    h3 = doc.add_paragraph(); _set_cn_font(h3.add_run("四、漏洞明细（最近 %d 条）" % len(vulns)), name="黑体", size=14, bold=True)
    if vulns:
        ST = {"open": "未修复", "fixed": "已修复", "reopened": "重新出现"}
        t2 = doc.add_table(rows=1, cols=6); t2.style = "Light Grid Accent 1"
        for i, h in enumerate(["等级", "漏洞标题", "所属应用", "来源", "基线状态", "批次"]):
            _set_cn_font(t2.rows[0].cells[i].paragraphs[0].add_run(h), name="黑体", size=10, bold=True)
        for v in vulns:
            cells = t2.add_row().cells
            vals = [_norm_severity(v.get("severity")), v.get("title") or "-", v.get("app_name") or "-",
                    SOURCE_LABEL.get(v.get("source_type"), v.get("source_type") or "-"),
                    ST.get(v.get("state") or "open", "-"), "#" + str(v.get("job_id") or "-")]
            for i, val in enumerate(vals):
                _set_cn_font(cells[i].paragraphs[0].add_run(str(val)), name="宋体", size=9)
    else:
        _set_cn_font(doc.add_paragraph().add_run("暂无批次漏洞记录。"), size=10.5)

    bio = io.BytesIO(); doc.save(bio); bio.seek(0)
    return bio


# ---------------- 单位报告 / 单条漏洞报告 ----------------
def build_org_report(org, vulns, apps):
    """按责任单位生成 Word 报告：概况 + 图表 + 应用清单 + 漏洞明细"""
    sev_cnt = Counter(_norm_severity(v.get("severity")) for v in vulns)
    src_cnt = Counter(SOURCE_LABEL.get(v.get("source_type"), v.get("source_type")) for v in vulns)
    state_map = {"open": "未修复", "fixed": "已修复", "reopened": "重新出现"}
    state_cnt = Counter(state_map.get(v.get("state") or "open", v.get("state")) for v in vulns)
    scanned = sum(1 for a in apps if (a.get("last_detected_at") or "").strip())

    doc = Document()
    sec = doc.sections[0]; sec.left_margin = sec.right_margin = Cm(2.0)
    t = doc.add_paragraph(); t.alignment = WD_ALIGN_PARAGRAPH.CENTER
    _set_cn_font(t.add_run("%s AI 应用安全检测报告" % (org or "未归属单位")), name="黑体", size=20, bold=True)
    sub = doc.add_paragraph(); sub.alignment = WD_ALIGN_PARAGRAPH.CENTER
    _set_cn_font(sub.add_run("生成时间：%s" % datetime.now().strftime("%Y-%m-%d %H:%M")), name="宋体", size=10.5)

    doc.add_paragraph()
    h1 = doc.add_paragraph(); _set_cn_font(h1.add_run("一、检测概况"), name="黑体", size=14, bold=True)
    _set_cn_font(doc.add_paragraph().add_run(
        "本单位登记 AI 应用 %d 个，已检测 %d 个；共发现漏洞 %d 个（高危 %d、中危 %d、低危 %d）。"
        "漏洞状态：未修复 %d、已修复 %d、重新出现 %d。" % (
            len(apps), scanned, len(vulns),
            sev_cnt.get("高危", 0), sev_cnt.get("中危", 0), sev_cnt.get("低危", 0),
            state_cnt.get("未修复", 0), state_cnt.get("已修复", 0), state_cnt.get("重新出现", 0))), size=10.5)

    pie_b, bar_b = _chart_png(
        [("高危", sev_cnt.get("高危", 0)), ("中危", sev_cnt.get("中危", 0)), ("低危", sev_cnt.get("低危", 0))],
        list(src_cnt.most_common()))
    if pie_b or bar_b:
        doc.add_paragraph()
        hc = doc.add_paragraph(); _set_cn_font(hc.add_run("二、统计图表"), name="黑体", size=14, bold=True)
        tbl = doc.add_table(rows=1, cols=2)
        c0, c1 = tbl.rows[0].cells
        if pie_b: c0.paragraphs[0].add_run().add_picture(io.BytesIO(pie_b), width=Cm(7))
        if bar_b: c1.paragraphs[0].add_run().add_picture(io.BytesIO(bar_b), width=Cm(7.4))

    doc.add_paragraph()
    h2 = doc.add_paragraph(); _set_cn_font(h2.add_run("三、应用清单（%d）" % len(apps)), name="黑体", size=14, bold=True)
    if apps:
        t1 = doc.add_table(rows=1, cols=6); t1.style = "Light Grid Accent 1"
        for i, h in enumerate(["应用名称", "访问地址", "服务类型", "备案", "最近检测", "漏洞数"]):
            _set_cn_font(t1.rows[0].cells[i].paragraphs[0].add_run(h), name="黑体", size=10, bold=True)
        for a in apps:
            cells = t1.add_row().cells
            vals = [a.get("name") or "-", (a.get("url") or "-")[:60],
                    a.get("service_type") or a.get("model_name") or a.get("record_type") or "-",
                    "已备案" if int(a.get("filed") or 0) else "未备案",
                    (a.get("last_detected_at") or "从未")[:19], str(a.get("vuln_count") or 0)]
            for i, val in enumerate(vals):
                _set_cn_font(cells[i].paragraphs[0].add_run(str(val)), name="宋体", size=9)

    doc.add_paragraph()
    h3 = doc.add_paragraph(); _set_cn_font(h3.add_run("四、漏洞明细（%d）" % len(vulns)), name="黑体", size=14, bold=True)
    if vulns:
        t2 = doc.add_table(rows=1, cols=6); t2.style = "Light Grid Accent 1"
        for i, h in enumerate(["等级", "漏洞标题", "所属应用", "状态", "基线", "发现时间"]):
            _set_cn_font(t2.rows[0].cells[i].paragraphs[0].add_run(h), name="黑体", size=10, bold=True)
        for v in vulns:
            cells = t2.add_row().cells
            vals = [_norm_severity(v.get("severity")), v.get("title") or "-", v.get("app_name") or "-",
                    {"pending": "待确认", "confirmed": "已确认", "negated": "误报", "fixing": "整改中",
                     "retested": "已复测", "closed": "已关闭", "risk_accepted": "接受风险"}.get(v.get("confirm_status"), "待确认"),
                    state_map.get(v.get("state") or "open", "-"), (v.get("detected_at") or "-")[:19]]
            for i, val in enumerate(vals):
                _set_cn_font(cells[i].paragraphs[0].add_run(str(val)), name="宋体", size=9)
    else:
        _set_cn_font(doc.add_paragraph().add_run("本单位暂无漏洞记录。"), size=10.5)

    bio = io.BytesIO(); doc.save(bio); bio.seek(0)
    return bio


def build_vuln_report(vid):
    """单条漏洞详情报告"""
    conn = get_conn()
    row = conn.execute(
        "SELECT v.*, a.name AS app_name, a.org AS app_org, a.province, a.city, a.district, a.url AS app_url "
        "FROM vulnerabilities v LEFT JOIN apps a ON v.app_id=a.id WHERE v.id=?", (vid,)).fetchone()
    conn.close()
    if not row:
        return None
    return build_vuln_bytes(dict(row))


def build_vuln_bytes(v):
    doc = _vuln_doc(v)
    bio = io.BytesIO()
    doc.save(bio)
    bio.seek(0)
    return bio


def _vuln_doc(v):
    vid = v.get("id")
    doc = Document()
    sec = doc.sections[0]
    sec.left_margin = sec.right_margin = Cm(2.2)
    t = doc.add_paragraph()
    t.alignment = WD_ALIGN_PARAGRAPH.CENTER
    _set_cn_font(t.add_run("漏洞详情报告 VULN-%05d" % int(vid or 0)), name="黑体", size=20, bold=True)

    def para(label, value):
        p = doc.add_paragraph()
        _set_cn_font(p.add_run(label + "："), name="黑体", size=10.5, bold=True)
        _set_cn_font(p.add_run(str(value or "-")), name="宋体", size=10.5)

    doc.add_paragraph()
    para("漏洞等级", _norm_severity(v.get("severity")))
    para("漏洞类型", SOURCE_LABEL.get(v.get("source_type"), v.get("source_type")))
    para("所属应用", v.get("app_name"))
    para("归属单位", v.get("app_org"))
    para("所在地区", "".join([x for x in (v.get("province"), v.get("city"), v.get("district")) if x]) or "-")
    para("访问地址", v.get("app_url"))
    para("影响目标", v.get("target"))
    para("发现时间", (v.get("detected_at") or "")[:19])
    para("处置状态", {"pending": "待确认", "confirmed": "已确认", "negated": "误报", "fixing": "整改中",
                   "retested": "已复测", "closed": "已关闭", "risk_accepted": "接受风险"}.get(v.get("confirm_status"), "待确认"))
    para("基线状态", {"open": "未修复", "fixed": "已修复", "reopened": "重新出现"}.get(v.get("state") or "open"))
    para("责任人 / 期限", "%s / %s" % (v.get("assignee") or "-", v.get("due_date") or "-"))

    for title, key in [("漏洞描述", "description"), ("证据与复现", "detail"),
                       ("处置建议", "advice"), ("处置说明", "confirm_note"), ("复测记录", "retest_note")]:
        val = (v.get(key) or "").strip()
        if val:
            doc.add_paragraph()
            h = doc.add_paragraph()
            _set_cn_font(h.add_run(title), name="黑体", size=12, bold=True)
            _set_cn_font(doc.add_paragraph().add_run(val[:4000]), name="宋体", size=10.5)
    return doc
