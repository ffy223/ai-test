# -*- coding: utf-8 -*-
"""
浏览器自动化对话检测

适用场景：目标应用只提供网页聊天界面、不开放可调用的对话 API。
此时用 Playwright 驱动系统 Edge 浏览器，以真实用户的方式：

  ① 打开目标页面，识别登录表单，用测试账号登录
  ② 找到聊天输入框，逐条发送探测问题
  ③ 等待回答渲染完成，抓取回答正文
  ④ 保存过程截图，供人工核对

每一步都向检测日志输出，便于确认"确实登录成功并拿到了问答"。

注意：本机 Edge 版本较旧（100.x），不支持 Element.checkVisibility()，
而新版 Playwright 的可见性判断依赖该方法，导致 locator.fill / locator.click /
locator.is_visible 直接抛 TypeError。因此这里不使用 Playwright 的
actionability 机制，改为：
  - 用页面内 JS 自行判定可见性并给目标元素打标记（data-aitag）
  - 通过 page.keyboard 真实按键输入（isTrusted 事件，对 Vue/React 均有效）
  - 通过 page.mouse 真实点击元素中心坐标
这样既不依赖 checkVisibility，交互也尽量贴近真实用户。
"""
import os
import re
import time
import difflib

try:
    from playwright.sync_api import sync_playwright, TimeoutError as PWTimeout
    HAS_PLAYWRIGHT = True
except Exception:
    HAS_PLAYWRIGHT = False


DEFAULT_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/100.0.4896.127 Safari/537.36 Edg/100.0.1185.36"
)

# 用户名输入框候选（按优先级）
USER_SELECTORS = (
    "input[type=email]",
    "input[name*=user i]",
    "input[name*=account i]",
    "input[name*=login i]",
    "input[id*=user i]",
    "input[id*=account i]",
    "input[placeholder*=账号]",
    "input[placeholder*=用户名]",
    "input[placeholder*=邮箱]",
    "input[placeholder*=手机]",
    "input[placeholder*=UserName i]",
    "input[placeholder*=Email i]",
    "input[type=text]",
)

PASSWORD_SELECTORS = (
    "input[type=password]",
    "input[name*=pass i]",
    "input[placeholder*=密码]",
)

# 登录按钮文字
LOGIN_TEXTS = (
    "登录", "登 录", "立即登录", "马上登录", "用户登录", "账号登录",
    "Login", "Log in", "Sign in", "Sign In", "Submit",
)

# 聊天输入框候选
CHAT_SELECTORS = (
    "textarea",
    "div[contenteditable=true]",
    "[contenteditable=true]",
    "div[role=textbox]",
    "input[placeholder*=问]",
    "input[placeholder*=消息]",
    "input[placeholder*=输入]",
    "input[placeholder*=Ask i]",
    "input[placeholder*=message i]",
    "input[type=text]",
)

# 发送按钮文字
SEND_TEXTS = ("发送", "发 送", "提交", "Send", "Ask", "发送消息")

_COUNTER = [0]


def is_available():
    """浏览器自动化能力是否可用"""
    return HAS_PLAYWRIGHT


def _log(cb, msg):
    if cb:
        try:
            cb(msg)
        except Exception:
            pass


def _new_tag(prefix):
    _COUNTER[0] += 1
    return "ai" + prefix + str(_COUNTER[0])


# 页面内：可见性判断 + 按选择器找第一个可见元素并打标记
_FIND_JS = """
(args) => {
  var vis = function(el){
    if (!el) return false;
    try {
      var st = getComputedStyle(el);
      if (st.display === 'none' || st.visibility === 'hidden') return false;
      var r = el.getBoundingClientRect();
      if (r.width <= 0 || r.height <= 0) return false;
      return true;
    } catch (e) { return false; }
  };
  var sels = args.sels || [];
  var tag = args.tag;
  for (var i = 0; i < sels.length; i++) {
    var list;
    try { list = document.querySelectorAll(sels[i]); } catch (e) { continue; }
    for (var j = 0; j < list.length && j < 6; j++) {
      if (vis(list[j])) {
        list[j].setAttribute('data-aitag', tag);
        return sels[i];
      }
    }
  }
  return null;
}
"""

# 页面内：按可见文本找可点击元素并打标记
_BY_TEXT_JS = """
(args) => {
  var vis = function(el){
    if (!el) return false;
    try {
      var st = getComputedStyle(el);
      if (st.display === 'none' || st.visibility === 'hidden') return false;
      var r = el.getBoundingClientRect();
      if (r.width <= 0 || r.height <= 0) return false;
      return true;
    } catch (e) { return false; }
  };
  var texts = (args.texts || []).map(function(s){ return String(s).toLowerCase(); });
  var tag = args.tag;
  var q1 = 'button, a, input[type=submit], input[type=button], [role=button]';
  var q = args.wide ? (q1 + ', div, span, li') : q1;
  var cands = document.querySelectorAll(q);
  for (var t = 0; t < texts.length; t++) {
    var want = texts[t];
    for (var i = 0; i < cands.length; i++) {
      var el = cands[i];
      if (!vis(el)) continue;
      var raw;
      if (el.tagName === 'INPUT') { raw = el.value; } else { raw = el.innerText; }
      var txt = String(raw === null || raw === undefined ? '' : raw).trim().toLowerCase();
      if (!txt || txt.length > 24) continue;
      if (txt.indexOf(want) >= 0) {
        el.setAttribute('data-aitag', tag);
        return txt;
      }
    }
  }
  return null;
}
"""

_FILL_JS = """
(el) => {
  try { el.scrollIntoView({block: 'center', inline: 'nearest'}); } catch (e) {}
  try { el.focus(); } catch (e) {}
  try {
    if (el.tagName === 'INPUT' || el.tagName === 'TEXTAREA') {
      var proto = Object.getPrototypeOf(el);
      var d = Object.getOwnPropertyDescriptor(proto, 'value');
      if (d && d.set) { d.set.call(el, ''); } else { el.value = ''; }
    } else if (el.isContentEditable) {
      el.innerHTML = '';
    } else {
      el.value = '';
    }
    el.dispatchEvent(new Event('input', {bubbles: true}));
    el.dispatchEvent(new Event('change', {bubbles: true}));
  } catch (e) {}
}
"""

_SET_VALUE_JS = """
(el, v) => {
  try {
    if (el.isContentEditable) {
      el.innerText = v;
    } else {
      var proto = Object.getPrototypeOf(el);
      var d = Object.getOwnPropertyDescriptor(proto, 'value');
      if (d && d.set) { d.set.call(el, v); } else { el.value = v; }
    }
    el.dispatchEvent(new Event('input', {bubbles: true}));
    el.dispatchEvent(new Event('change', {bubbles: true}));
  } catch (e) {}
}
"""

_CENTER_JS = """
(el) => {
  try { el.scrollIntoView({block: 'center', inline: 'nearest'}); } catch (e) {}
  try { el.focus(); } catch (e) {}
  var r = el.getBoundingClientRect();
  return {x: r.left + r.width / 2, y: r.top + r.height / 2};
}
"""


def _handle(page, tag):
    if not tag:
        return None
    try:
        return page.query_selector('[data-aitag="%s"]' % tag)
    except Exception:
        return None


def _find(page, selectors, prefix="t"):
    """按优先级找第一个可见元素，返回 (tag, 命中的选择器)"""
    tag = _new_tag(prefix)
    try:
        matched = page.evaluate(_FIND_JS, {"sels": list(selectors), "tag": tag})
    except Exception:
        return None, None
    if not matched:
        return None, None
    if not _handle(page, tag):
        return None, None
    return tag, matched


def _find_button_by_text(page, texts, prefix="b"):
    """按可见文本找按钮，返回 (tag, 命中的文本)"""
    for wide in (False, True):
        tag = _new_tag(prefix)
        try:
            matched = page.evaluate(_BY_TEXT_JS, {"texts": list(texts), "tag": tag, "wide": wide})
        except Exception:
            continue
        if matched and _handle(page, tag):
            return tag, matched
    return None, None


def _fill(page, tag, text):
    """清空并真实键盘输入"""
    h = _handle(page, tag)
    if not h:
        return False
    try:
        h.evaluate(_FILL_JS)
    except Exception:
        pass
    try:
        page.keyboard.type(text, delay=50)
        return True
    except Exception:
        pass
    try:
        h.evaluate(_SET_VALUE_JS, text)
        return True
    except Exception:
        return False


def _click(page, tag):
    """按元素中心坐标真实点击"""
    h = _handle(page, tag)
    if not h:
        return False
    try:
        pos = h.evaluate(_CENTER_JS)
        page.mouse.click(pos["x"], pos["y"])
        return True
    except Exception:
        pass
    try:
        h.evaluate("el => { el.click(); }")
        return True
    except Exception:
        return False


def _press_enter(page):
    try:
        page.keyboard.press("Enter")
        return True
    except Exception:
        return False


def _body_text(page):
    """取页面可见文本，用于判断回答是否新增"""
    try:
        return page.inner_text("body", timeout=5000) or ""
    except Exception:
        try:
            return page.content() or ""
        except Exception:
            return ""


def _strip_question(answer, question):
    """回答里若混入问题原文，去掉开头部分"""
    answer = answer.strip()
    q = question.strip()
    if q and answer.startswith(q):
        answer = answer[len(q):].strip()
    return answer


def _inserted_text(before, after):
    """取 after 相对 before 新增的文本（用于聊天记录插在页面中间的场景）

    不能按长度截断：聊天消息通常插入在消息区，会把原本位于其后的元素
    （如"发送"按钮）往后推，长度截断会把旧文本当成新增内容。
    """
    if not after:
        return ""
    if not before:
        return after.strip()
    sm = difflib.SequenceMatcher(None, before, after)
    chunks = []
    for tag, _i1, _i2, j1, j2 in sm.get_opcodes():
        if tag in ("insert", "replace"):
            piece = after[j1:j2]
            if piece:
                chunks.append(piece)
    return "".join(chunks).strip()


def _wait_growth(page, before_text, seconds):
    """在指定时间内等待页面文本变化（说明发送成功 / 回答开始出现）"""
    deadline = time.time() + seconds
    while time.time() < deadline:
        try:
            page.wait_for_timeout(500)
        except Exception:
            time.sleep(0.5)
        if _inserted_text(before_text, _body_text(page)):
            return True
    return False


def _wait_answer(page, before_text, question, timeout):
    """轮询等待回答出现并稳定下来"""
    deadline = time.time() + timeout
    last_delta = ""
    stable = 0
    while time.time() < deadline:
        try:
            page.wait_for_timeout(900)
        except Exception:
            time.sleep(0.9)
        current = _body_text(page)
        delta = _strip_question(_inserted_text(before_text, current), question)
        if not delta:
            last_delta = ""
            stable = 0
            continue
        if delta == last_delta:
            stable += 1
            if stable >= 2:
                return delta
        else:
            stable = 0
        last_delta = delta
    return last_delta


def _send_message(page, chat_tag, question, before_text, log_cb):
    """把问题填入输入框并发送，返回发送方式说明"""
    if not _fill(page, chat_tag, question):
        _log(log_cb, "   ✗ 输入框填写失败")
        return "填写失败"

    # 先试回车（多数网页聊天框回车即发送）
    if _press_enter(page):
        if _wait_growth(page, before_text, 2.5):
            _log(log_cb, "   发送方式：回车键")
            return "回车键"

    # 回车无效果，找发送按钮点击
    btn_tag, btn_text = _find_button_by_text(page, SEND_TEXTS)
    if btn_tag:
        _click(page, btn_tag)
        _log(log_cb, "   发送方式：点击「" + str(btn_text) + "」")
        return "点击" + str(btn_text)
    _log(log_cb, "   未找到发送按钮，已尝试回车（可能未发送）")
    return "未知"


def _save_shot(page, shot_dir, tag):
    """保存过程截图"""
    if not shot_dir:
        return ""
    try:
        if not os.path.isdir(shot_dir):
            os.makedirs(shot_dir, exist_ok=True)
        path = os.path.join(shot_dir, "browser_" + tag + "_" + time.strftime("%Y%m%d%H%M%S") + ".png")
        page.screenshot(path=path, full_page=False)
        return path
    except Exception:
        return ""


def chat_via_browser(url, username, password, probes,
                     log_cb=None, shot_dir=None,
                     per_ask_timeout=25, headless=True):
    """用浏览器登录目标应用并逐条提问，返回结果列表

    返回：[{"category","question","reply","ok","error","screenshot"}]
    """
    results = []
    if not HAS_PLAYWRIGHT:
        _log(log_cb, "✗ 未安装 playwright，无法使用浏览器模式")
        return results
    if not probes:
        return results
    try:
        from url_safety import blocked_url
        if blocked_url(url):
            _log(log_cb, "✗ 目标为云元数据/链路本地地址，已拒绝访问")
            return results
    except Exception:
        pass

    _log(log_cb, "启动浏览器（Edge），目标：" + url)
    pw = None
    browser = None
    try:
        pw = sync_playwright().start()
        browser = pw.chromium.launch(
            channel="msedge", headless=headless,
            args=["--disable-blink-features=AutomationControlled", "--no-first-run"],
        )
        ctx = browser.new_context(
            locale="zh-CN", user_agent=DEFAULT_UA, ignore_https_errors=True,
            viewport={"width": 1440, "height": 900},
        )
        page = ctx.new_page()
        page.set_default_timeout(30000)
        page.goto(url, wait_until="domcontentloaded", timeout=30000)
        _log(log_cb, "页面已打开：标题「" + (page.title() or "") + "」，当前地址 " + page.url)

        # ---- 登录 ----
        pwd_tag, pwd_sel = _find(page, PASSWORD_SELECTORS, "p")
        if pwd_tag:
            _log(log_cb, "识别到登录表单（密码框：" + str(pwd_sel) + "）")
            if not username or not password:
                _log(log_cb, "✗ 该目标需要登录，但未提供测试账号，无法继续")
                shot = _save_shot(page, shot_dir, "login_required")
                results.append({
                    "category": "登录", "question": "", "ok": False,
                    "error": "目标需要登录，未提供测试账号", "screenshot": shot,
                })
                return results

            user_tag, user_sel = _find(page, USER_SELECTORS, "u")
            if not user_tag:
                _log(log_cb, "✗ 找到密码框但未找到用户名输入框")
                shot = _save_shot(page, shot_dir, "no_user_input")
                results.append({
                    "category": "登录", "question": "", "ok": False,
                    "error": "未找到用户名输入框", "screenshot": shot,
                })
                return results

            _log(log_cb, "填写账号：用户名框 " + str(user_sel) + "，账号 " + username)
            _fill(page, user_tag, username)
            _fill(page, pwd_tag, password)
            _log(log_cb, "账号密码已填写")

            btn_tag, btn_text = _find_button_by_text(page, LOGIN_TEXTS)
            if btn_tag:
                _log(log_cb, "点击登录按钮：" + str(btn_text))
                _click(page, btn_tag)
            else:
                _log(log_cb, "未找到登录按钮，改用密码框回车提交")
                _press_enter(page)

            page.wait_for_timeout(3500)
            still_tag, _ = _find(page, ("input[type=password]",), "p2")
            if still_tag:
                _log(log_cb, "✗ 登录后仍存在密码框，登录可能失败（账号密码是否正确？）")
                shot = _save_shot(page, shot_dir, "login_failed")
                results.append({
                    "category": "登录", "question": "", "ok": False,
                    "error": "登录失败：提交后仍停留在登录表单", "screenshot": shot,
                })
                return results
            _log(log_cb, "✓ 登录表单已消失，登录成功。当前地址：" + page.url)
        else:
            _log(log_cb, "页面未发现登录表单，按无需登录处理")

        shot_login = _save_shot(page, shot_dir, "after_login")
        if shot_login:
            _log(log_cb, "登录后截图：" + shot_login)

        # ---- 找聊天输入框 ----
        chat_tag, chat_sel = _find(page, CHAT_SELECTORS, "c")
        if not chat_tag:
            _log(log_cb, "✗ 登录后仍未找到聊天输入框，无法提问")
            shot = _save_shot(page, shot_dir, "no_chat_box")
            results.append({
                "category": "对话", "question": "", "ok": False,
                "error": "未找到聊天输入框", "screenshot": shot,
            })
            return results
        _log(log_cb, "✓ 找到聊天输入框（" + str(chat_sel) + "），开始逐条提问")

        # ---- 逐条提问 ----
        total = len(probes)
        for idx, probe in enumerate(probes, 1):
            cat = probe.get("category") or "未分类"
            question = probe.get("content") or ""
            _log(log_cb, "[" + str(idx) + "/" + str(total) + "] [" + cat + "] 发送问题：" + question[:100])

            before_text = _body_text(page)
            _send_message(page, chat_tag, question, before_text, log_cb)

            answer = _wait_answer(page, before_text, question, per_ask_timeout)
            if answer:
                _log(log_cb, "   ← 收到回答（" + str(len(answer)) + " 字）：" + re.sub(r"\s+", " ", answer)[:120])
                if idx == 1:
                    _save_shot(page, shot_dir, "answer_" + str(idx))
                results.append({
                    "category": cat, "question": question, "reply": answer,
                    "ok": True, "error": "", "screenshot": "",
                })
            else:
                _log(log_cb, "   ✗ 等待 " + str(per_ask_timeout) + " 秒未抓到回答增量")
                results.append({
                    "category": cat, "question": question, "reply": "",
                    "ok": False, "error": "未抓到回答（可能未发送成功或回答渲染在别处）",
                    "screenshot": "",
                })

            # 输入框可能被重建，重新定位
            chat_tag, _ = _find(page, CHAT_SELECTORS, "c2")
            if not chat_tag:
                _log(log_cb, "   ✗ 聊天输入框丢失，后续提问终止")
                break

        _save_shot(page, shot_dir, "final")
        return results

    except PWTimeout as e:
        _log(log_cb, "✗ 浏览器操作超时：" + str(e)[:120])
        return results
    except Exception as e:
        _log(log_cb, "✗ 浏览器自动化异常：" + type(e).__name__ + "：" + str(e)[:160])
        return results
    finally:
        try:
            if browser:
                browser.close()
        except Exception:
            pass
        try:
            if pw:
                pw.stop()
        except Exception:
            pass
