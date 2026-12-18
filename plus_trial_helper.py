#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
GPT 账号管家 · 本地中转服务
================================
为《GPT账号管理工具.html》提供本机中转能力（仅监听 127.0.0.1:8765）：

1. POST /api/trial-check  —— 只读转发 ChatGPT 账号权益接口（accounts/check），查询 Plus 试用资格
2. POST /api/image-gen    —— 在线生图：用页面提交的账号 Token 调用 ChatGPT 网页版生图，返回图片（base64）
3. POST /api/chat         —— 在线对话：用页面提交的账号 Token 调 ChatGPT 网页版文本对话（用于提示词优化）
4. POST /api/memory-set   —— 关闭/开启账号记忆（ChatGPT 设置中的「记忆」与「搜索中使用记忆」）
5. GET  /ping             —— 健康检查

特点：
- 只监听本机 127.0.0.1，不对局域网/外网开放；
- 不保存、不打印、不记录任何账号、密码或 Token；
- 仅转发页面发起的请求；关闭窗口（或 Ctrl+C）即停止服务。

用法：双击同目录的「启动Plus试用查询.bat」，保持弹出的窗口开着即可。
"""
import base64
import json
import os
import random
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOST = "127.0.0.1"
PORT = 8765
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
MAX_BODY = 64 * 1024

CHAT_API = "https://chatgpt.com/backend-api"
TRIAL_URL = CHAT_API + "/accounts/check/v4-2023-04-27"
SETTINGS_USER_URL = CHAT_API + "/settings/user"
ACCOUNT_SETTING_URL = CHAT_API + "/settings/account_user_setting?feature=%s&value=%s"
IMAGE_REQ_URL = CHAT_API + "/sentinel/chat-requirements"
IMAGE_CONV_URL = CHAT_API + "/conversation"
IMAGE_FILE_URL = CHAT_API + "/files/%s/download"
CONVERSATION_GET_URL = CHAT_API + "/conversation/%s"
IMAGE_DEVICE_ID = str(uuid.uuid4())
MAX_IMAGE_BYTES = 20 * 1024 * 1024


def _detect_proxy():
    """读取系统代理（浏览器走的就是它），没有则直连。"""
    for k in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"):
        v = os.environ.get(k)
        if v:
            return v
    if os.name == "nt":
        try:
            import winreg
            with winreg.OpenKey(
                winreg.HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
            ) as key:
                enabled, _ = winreg.QueryValueEx(key, "ProxyEnable")
                server, _ = winreg.QueryValueEx(key, "ProxyServer")
                if enabled and server:
                    server = str(server).strip()
                    if "=" in server:  # 形如 http=127.0.0.1:7897;https=127.0.0.1:7897
                        parts = dict(p.split("=", 1) for p in server.split(";") if "=" in p)
                        server = parts.get("https") or parts.get("http") or ""
                    if server and not server.startswith("http"):
                        server = "http://" + server
                    if server:
                        return server
        except Exception:
            pass
    return None


PROXY = _detect_proxy()
if PROXY:
    _opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({"http": PROXY, "https": PROXY})
    )
else:
    _opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _http(method, url, headers=None, data=None, timeout=30):
    """发起 HTTP 请求，返回 (status, headers_lower_dict, raw_bytes)；HTTP 错误也正常返回。"""
    req = urllib.request.Request(url, data=data, method=method.upper())
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with _opener.open(req, timeout=timeout) as resp:
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            return resp.status, hdrs, resp.read()
    except urllib.error.HTTPError as e:
        try:
            raw = e.read()
        except Exception:
            raw = b""
        hdrs = {}
        try:
            if e.headers:
                hdrs = {k.lower(): v for k, v in e.headers.items()}
        except Exception:
            pass
        return e.code, hdrs, raw
    except Exception as e:  # 连接失败 / 超时 / 代理错误等
        return 0, {}, ("connection error: " + _short(str(e) or type(e).__name__, 120)).encode("utf-8")


def _short(s, n=240):
    s = "" if s is None else str(s)
    s = " ".join(s.split())
    return s if len(s) <= n else s[:n] + "…"


def _error_text(raw):
    """从上游错误响应里尽量提炼一句可读的错误信息。"""
    try:
        text = raw.decode("utf-8", "replace") if isinstance(raw, (bytes, bytearray)) else str(raw)
    except Exception:
        return ""
    try:
        j = json.loads(text)
        if isinstance(j, dict):
            d = j.get("detail")
            if isinstance(d, str) and d:
                return _short(d)
            if isinstance(d, list) and d:
                return _short(json.dumps(d, ensure_ascii=False))
            err = j.get("error")
            if isinstance(err, dict):
                return _short(err.get("message") or err.get("code") or "")
            if isinstance(err, str) and err:
                return _short(err)
            if j.get("message"):
                return _short(j.get("message"))
    except Exception:
        pass
    return _short(text, 160)


# ======================================================================
# 一、ChatGPT 对话前哨（sentinel）的 proof-of-work 求解
#     算法依据 chatgpt.com 前端脚本还原：FNV-1a 变体哈希 + 前缀比较
# ======================================================================
def _fnv_mix(s):
    t = 0x811C9DC5
    for ch in s:
        t ^= ord(ch)
        t = (t * 0x01000193) & 0xFFFFFFFF
    t = (t ^ (t >> 16)) & 0xFFFFFFFF
    t = (t * 0x85EBCA6B) & 0xFFFFFFFF
    t = (t ^ (t >> 13)) & 0xFFFFFFFF
    t = (t * 0xC2B2AE35) & 0xFFFFFFFF
    t = (t ^ (t >> 16)) & 0xFFFFFFFF
    return "%08x" % t


def _pow_base_array():
    now = time.time()
    return [
        1920 + 1080,
        time.strftime("%a %b %d %Y %H:%M:%S GMT+0900 (日本标准时间)", time.localtime(now)),
        4294705152,
        random.random(),
        UA,
        CHAT_API.replace("/backend-api", "/cdn/assets/startup-v2/optimized/assets/405789.12b9fdf2c6.js"),
        "prod-4f7c1a2b",
        "en-US",
        "en-US,en",
        random.random(),
        "appName\u2212Netscape",
        "body",
        "onload",
        round(random.random() * 5000, 1),
        "2",
        "",
        8,
        now * 1000.0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ]


def _solve_proof(seed, difficulty):
    """返回 proof token：'gAAAAAB' + base64(JSON 数组) + '~S'；失败返回 None。"""
    arr = _pow_base_array()
    t0 = time.time()
    dlen = len(difficulty)
    for r in range(500000):
        arr[3] = r
        arr[9] = int(round((time.time() - t0) * 1000))
        enc = base64.b64encode(json.dumps(arr, ensure_ascii=False, separators=(",", ":")).encode("utf-8")).decode("ascii")
        if _fnv_mix(seed + enc)[:dlen] <= difficulty:
            return "gAAAAAB" + enc + "~S"
    return None


# ======================================================================
# 二、在线生图：经 ChatGPT 网页版会话接口调用内置 image_gen 工具
# ======================================================================
def _image_headers(token, extra=None):
    h = {
        "Authorization": "Bearer " + token,
        "Accept": "*/*",
        "User-Agent": UA,
        "Origin": "https://chatgpt.com",
        "Referer": "https://chatgpt.com/",
        "Accept-Language": "en-US,en;q=0.9",
        "oai-language": "en-US",
        "oai-device-id": IMAGE_DEVICE_ID,
    }
    if extra:
        h.update(extra)
    return h


def _token_account_id(token):
    try:
        parts = token.split(".")
        if len(parts) < 2:
            return ""
        p = parts[1] + "=" * (-len(parts[1]) % 4)
        payload = json.loads(base64.urlsafe_b64decode(p))
        auth = payload.get("https://api.openai.com/auth") or {}
        return auth.get("chatgpt_account_id") or ""
    except Exception:
        return ""


def _walk_image_parts(obj, out):
    if isinstance(obj, dict):
        if obj.get("content_type") == "image_asset_pointer":
            ap = obj.get("asset_pointer")
            if isinstance(ap, str) and "://" in ap:
                out.append(obj)
        for v in obj.values():
            _walk_image_parts(v, out)
    elif isinstance(obj, list):
        for v in obj:
            _walk_image_parts(v, out)


def _walk_titles(obj, out):
    if isinstance(obj, dict):
        t = obj.get("image_gen_title")
        if isinstance(t, str) and t:
            out.append(t)
        for v in obj.values():
            _walk_titles(v, out)
    elif isinstance(obj, list):
        for v in obj:
            _walk_titles(v, out)


def _walk_assistant_text(obj, out):
    """收集 assistant 文本消息（用于没有生成图片时给出原因）。"""
    if isinstance(obj, dict):
        if obj.get("role") == "assistant":
            c = obj.get("content") or {}
            if isinstance(c, dict) and c.get("content_type") == "text":
                for p in c.get("parts") or []:
                    if isinstance(p, str) and p.strip():
                        out.append(p.strip())
        for v in obj.values():
            _walk_assistant_text(v, out)
    elif isinstance(obj, list):
        for v in obj:
            _walk_assistant_text(v, out)


def _img_fail(code, message, status=0, retryable=False):
    return {"ok": False, "code": code, "status": status, "message": message, "retryable": bool(retryable)}


def _sentinel_prepare(token):
    """对话前哨：拿 requirements token 并解 proof-of-work。
    返回 (err_or_None, requirements_token, proof_token)。"""
    st, _h, raw = _http(
        "POST", IMAGE_REQ_URL,
        _image_headers(token, {"Content-Type": "application/json", "Accept": "*/*"}),
        json.dumps({"p": None}).encode("utf-8"), timeout=25,
    )
    if st in (401, 403):
        return _img_fail("token_invalid", _error_text(raw) or ("HTTP %d" % st), st), None, None
    if st != 200:
        return _img_fail("upstream_error", "前置校验失败（HTTP %d）%s" % (st, _error_text(raw)), st,
                         retryable=(st == 429 or st >= 500)), None, None
    try:
        reqj = json.loads(raw.decode("utf-8", "replace"))
    except Exception:
        return _img_fail("upstream_error", "前置校验返回格式异常", st, retryable=True), None, None
    proof = None
    pow_cfg = reqj.get("proofofwork") or {}
    if pow_cfg.get("required") and pow_cfg.get("seed") and pow_cfg.get("difficulty"):
        proof = _solve_proof(str(pow_cfg["seed"]), str(pow_cfg["difficulty"]))
    return None, (reqj.get("token") or ""), proof


def _conversation_body(prompt, with_picture_hint):
    """构造 ChatGPT 网页版 /conversation 的「下一句」请求体。"""
    body = {
        "action": "next",
        "messages": [{
            "id": str(uuid.uuid4()),
            "author": {"role": "user"},
            "create_time": time.time(),
            "content": {"content_type": "text", "parts": [prompt]},
            "metadata": {},
        }],
        "parent_message_id": str(uuid.uuid4()),
        "model": "auto",
        "timezone_offset_min": -540,
        "suggestions": [],
        "history_and_training_disabled": False,
        "conversation_mode": {"kind": "primary_assistant"},
        "force_paragen": False,
        "force_rate_limit": False,
        "supported_encodings": ["v1"],
        "client_contextual_info": {"app_name": "chatgpt.com"},
    }
    if with_picture_hint:
        body["system_hints"] = ["picture_v2"]
    return body


def _open_conversation(token, prompt, rtoken, proof, with_picture_hint):
    """发起对话并返回 SSE 响应对象；失败时返回 (None, err_dict)。"""
    headers = _image_headers(token, {
        "Content-Type": "application/json",
        "Accept": "text/event-stream",
        "OpenAI-Sentinel-Chat-Requirements-Token": rtoken or "",
    })
    if proof:
        headers["OpenAI-Sentinel-Proof-Token"] = proof
    acct = _token_account_id(token)
    if acct:
        headers["chatgpt-account-id"] = acct
    body = _conversation_body(prompt, with_picture_hint)
    req = urllib.request.Request(IMAGE_CONV_URL, data=json.dumps(body).encode("utf-8"), method="POST")
    for k, v in headers.items():
        req.add_header(k, v)
    try:
        return _opener.open(req, timeout=110), None
    except urllib.error.HTTPError as e:
        raw = b""
        try:
            raw = e.read()
        except Exception:
            pass
        if e.code in (401, 403):
            return None, _img_fail("token_invalid", _error_text(raw) or ("HTTP %d" % e.code), e.code)
        if e.code == 429:
            return None, _img_fail("rate_limited", _error_text(raw) or "请求过于频繁（HTTP 429）", 429, retryable=True)
        if e.code >= 500:
            return None, _img_fail("upstream_error", "对话接口 HTTP %d" % e.code, e.code, retryable=True)
        return None, _img_fail("upstream_error", "对话接口 HTTP %d：%s" % (e.code, _error_text(raw)), e.code)
    except Exception as e:
        return None, _img_fail("upstream_error", "连接 ChatGPT 失败：" + _short(str(e) or type(e).__name__, 120), 0, retryable=True)


def generate_image(token, prompt):
    """用给定 Token 调 ChatGPT 网页版生图，返回可直接 JSON 序列化的结果字典。"""
    token = (token or "").strip()
    prompt = (prompt or "").strip()
    if not token or any(c in token for c in "\r\n"):
        return _img_fail("bad_request", "缺少 Token")
    if not prompt:
        return _img_fail("bad_request", "请输入画面描述")
    if len(prompt) > 2000:
        prompt = prompt[:2000]

    # 1) 对话前哨 + 2) 发起对话（system_hints=picture_v2 表示走「生成图片」通道）
    err, rtoken, proof = _sentinel_prepare(token)
    if err:
        return err
    resp, err = _open_conversation(token, prompt, rtoken, proof, with_picture_hint=True)
    if err:
        return err

    # 3) 读取 SSE 流，找到 image_asset_pointer 即完成
    image_parts, titles, assistant_text = [], [], []
    conv_id = ""
    stream_err = ""
    try:
        while True:
            try:
                line = resp.readline()
            except Exception as e:
                stream_err = "读取生成结果超时或中断：" + _short(str(e) or type(e).__name__, 100)
                break
            if not line:
                break
            s = line.decode("utf-8", "replace").strip()
            if not s.startswith("data:"):
                continue
            d = s[5:].strip()
            if d == "[DONE]":
                break
            try:
                j = json.loads(d)
            except Exception:
                continue
            if not isinstance(j, dict):
                continue
            if isinstance(j.get("conversation_id"), str) and j["conversation_id"]:
                conv_id = j["conversation_id"]
            if j.get("type") == "error":
                stream_err = _short(j.get("message") or j.get("code") or "stream error")
                break
            if j.get("error_code") or (j.get("error") and not isinstance(j.get("error"), bool)):
                stream_err = _short(str(j.get("error_code") or j.get("error")), 160)
            _walk_image_parts(j, image_parts)
            _walk_titles(j, titles)
            _walk_assistant_text(j, assistant_text)
            if image_parts:
                break
    finally:
        try:
            resp.close()
        except Exception:
            pass

    if not image_parts:
        msg_text = _short(" ".join(assistant_text), 260)
        low = (msg_text + " " + stream_err).lower()
        limit_words = ("limit", "rate", "too many", "quota", "try again later", "usage cap", "upgrade")
        if any(w in low for w in limit_words):
            return _img_fail("rate_limited", msg_text or stream_err or "该账号暂时无法生图（可能已达次数/频率限制）", 0, retryable=True)
        if stream_err:
            return _img_fail("upstream_error", stream_err, 0, retryable=True)
        return _img_fail("generation_failed", msg_text or "模型没有返回图片（可能提示词被拒绝或账号无生图额度）", 0, retryable=False)

    part = image_parts[-1]
    pointer = str(part.get("asset_pointer") or "")
    file_id = pointer.split("://", 1)[1] if "://" in pointer else pointer
    try:
        fw, fh = int(part.get("width") or 0), int(part.get("height") or 0)
    except Exception:
        fw = fh = 0
    title = titles[-1] if titles else ""

    # 4) 取下载地址并下载图片
    st, _h, raw = _http("GET", IMAGE_FILE_URL % urllib.parse.quote(file_id), _image_headers(token), None, timeout=30)
    if st in (401, 403):
        return _img_fail("token_invalid", _error_text(raw) or ("HTTP %d" % st), st)
    if st != 200:
        return _img_fail("upstream_error", "获取图片地址失败（HTTP %d）%s" % (st, _error_text(raw)), st, retryable=True)
    try:
        meta = json.loads(raw.decode("utf-8", "replace"))
    except Exception:
        meta = {}
    dl_url = meta.get("download_url") if isinstance(meta, dict) else None
    file_name = (meta.get("file_name") if isinstance(meta, dict) else "") or ""
    if not dl_url:
        return _img_fail("upstream_error", "未返回图片下载地址", st, retryable=True)

    st2, h2, data = _http("GET", dl_url, _image_headers(token, {"Accept": "*/*"}), None, timeout=120)
    if st2 in (401, 403):
        return _img_fail("token_invalid", _error_text(data) or ("HTTP %d" % st2), st2)
    if st2 != 200 or not data:
        return _img_fail("upstream_error", "下载图片失败（HTTP %d）" % st2, st2, retryable=True)
    if len(data) > MAX_IMAGE_BYTES:
        return _img_fail("too_large", "图片过大（%.1f MB）" % (len(data) / 1048576.0))

    mime = (h2.get("content-type") or "").split(";")[0].strip() or str(part.get("mime_type") or "image/png")
    data_url = "data:%s;base64,%s" % (mime, base64.b64encode(data).decode("ascii"))
    return {
        "ok": True,
        "image": {
            "data_url": data_url,
            "mime": mime,
            "bytes": len(data),
            "width": fw,
            "height": fh,
            "title": title,
            "file_name": file_name,
        },
        "conversation_id": conv_id,
    }


def _collect_text_patches(j, acc):
    """从 delta 事件中收集 assistant 正文的增量片段（作为取不到最终消息时的兜底）。"""
    v = j.get("v")
    if isinstance(v, list):
        for op in v:
            if isinstance(op, dict) and op.get("o") == "append" and isinstance(op.get("v"), str):
                if str(op.get("p") or "").startswith("/message/content/parts/0"):
                    acc.append(op["v"])
    elif j.get("o") == "append" and isinstance(j.get("v"), str):
        if str(j.get("p") or "").startswith("/message/content/parts/0"):
            acc.append(j["v"])


def _extract_conversation_text(cj):
    try:
        mapping = cj.get("mapping") or {}
        node = mapping.get(cj.get("current_node")) or {}
        m = node.get("message") or {}
        if (m.get("author") or {}).get("role") != "assistant":
            return ""
        parts = (m.get("content") or {}).get("parts") or []
        texts = [p for p in parts if isinstance(p, str) and p.strip()]
        return "\n".join(texts).strip()
    except Exception:
        return ""


def _read_memory_state(token):
    """读取账号当前的记忆设置，返回 (err_or_None, state_dict)。"""
    st, _h, raw = _http("GET", SETTINGS_USER_URL,
                        _image_headers(token, {"Accept": "application/json"}), None, timeout=25)
    if st in (401, 403):
        return _img_fail("token_invalid", _error_text(raw) or ("HTTP %d" % st), st), None
    if st != 200:
        return _img_fail("upstream_error", "读取记忆设置失败（HTTP %d）%s" % (st, _error_text(raw)), st, retryable=True), None
    try:
        s = (json.loads(raw.decode("utf-8", "replace")) or {}).get("settings") or {}
    except Exception:
        return _img_fail("upstream_error", "记忆设置返回格式异常", st, retryable=True), None
    keys = ("m3m", "m3m_opted_out", "sunshine", "moonshine", "memory_in_search")
    return None, {k: bool(s.get(k)) for k in keys if k in s}


def _patch_account_setting(token, feature, enabled):
    st, _h, raw = _http(
        "PATCH", ACCOUNT_SETTING_URL % (feature, "true" if enabled else "false"),
        _image_headers(token, {"Accept": "application/json"}), None, timeout=25,
    )
    if st in (401, 403):
        return _img_fail("token_invalid", _error_text(raw) or ("HTTP %d" % st), st)
    if st == 404:
        return _img_fail("upstream_error", "该账号不支持此设置项（HTTP 404）", st)
    if st != 200:
        return _img_fail("upstream_error", "修改设置失败（HTTP %d）%s" % (st, _error_text(raw)), st, retryable=True)
    return None


def memory_set(token, enabled, disable_search=True):
    """关闭/开启账号记忆（ChatGPT 设置中的「记忆」与「搜索中使用记忆」）。
    关闭时同时关掉 memory_in_search；重新开启时一并恢复。返回最终状态。"""
    token = (token or "").strip()
    if not token or any(c in token for c in "\r\n"):
        return _img_fail("bad_request", "缺少 Token")
    if not enabled and disable_search:
        err = _patch_account_setting(token, "memory_in_search", False)
        if err:
            return err
    err = _patch_account_setting(token, "m3m", bool(enabled))
    if err:
        return err
    if enabled:
        err = _patch_account_setting(token, "memory_in_search", True)
        if err:
            return err
    err, state = _read_memory_state(token)
    if err:
        return err
    return {"ok": True, "enabled": bool(enabled), "state": state}


def chat_complete(token, prompt):
    """普通文本对话（不带图片提示词通道）：返回 {"ok": True, "text": 回复正文, "conversation_id": ...}"""
    token = (token or "").strip()
    prompt = (prompt or "").strip()
    if not token or any(c in token for c in "\r\n"):
        return _img_fail("bad_request", "缺少 Token")
    if not prompt:
        return _img_fail("bad_request", "请输入内容")
    if len(prompt) > 4000:
        prompt = prompt[:4000]

    err, rtoken, proof = _sentinel_prepare(token)
    if err:
        return err
    resp, err = _open_conversation(token, prompt, rtoken, proof, with_picture_hint=False)
    if err:
        return err

    conv_id = ""
    text_parts = []
    stream_err = ""
    try:
        while True:
            try:
                line = resp.readline()
            except Exception as e:
                stream_err = "读取回复超时或中断：" + _short(str(e) or type(e).__name__, 100)
                break
            if not line:
                break
            s = line.decode("utf-8", "replace").strip()
            if not s.startswith("data:"):
                continue
            d = s[5:].strip()
            if d == "[DONE]":
                break
            try:
                j = json.loads(d)
            except Exception:
                continue
            if not isinstance(j, dict):
                continue
            if isinstance(j.get("conversation_id"), str) and j["conversation_id"]:
                conv_id = j["conversation_id"]
            if j.get("type") == "error":
                stream_err = _short(j.get("message") or j.get("code") or "stream error")
                break
            if j.get("error_code") or (j.get("error") and not isinstance(j.get("error"), bool)):
                stream_err = _short(str(j.get("error_code") or j.get("error")), 160)
            _collect_text_patches(j, text_parts)
    except Exception as e:
        stream_err = stream_err or ("读取回复出错：" + _short(str(e) or type(e).__name__, 100))
    finally:
        try:
            resp.close()
        except Exception:
            pass

    text = ""
    # 优先取会话最终消息（最完整可靠）
    if conv_id:
        st, _h, raw = _http("GET", CONVERSATION_GET_URL % urllib.parse.quote(conv_id),
                            _image_headers(token, {"Accept": "application/json"}), None, timeout=30)
        if st == 200:
            try:
                text = _extract_conversation_text(json.loads(raw.decode("utf-8", "replace")))
            except Exception:
                text = ""
    if not text and text_parts:
        text = "".join(text_parts).strip()
    if not text:
        low = (stream_err or "").lower()
        if any(w in low for w in ("limit", "rate", "too many", "quota", "try again later")):
            return _img_fail("rate_limited", stream_err or "该账号暂时无法对话（可能触发频率限制）", 0, retryable=True)
        return _img_fail("upstream_error", stream_err or "未获取到模型回复", 0, retryable=True)
    return {"ok": True, "text": text[:4000], "conversation_id": conv_id}


# ======================================================================
# 三、本地 HTTP 服务
# ======================================================================
class Handler(BaseHTTPRequestHandler):
    server_version = "PlusTrialHelper/1.1"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # 静默：不打印任何请求信息
        return

    def _cors(self):
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.send_header("Access-Control-Allow-Private-Network", "true")
        self.send_header("Cache-Control", "no-store")

    def _json(self, code, obj):
        data = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self._cors()
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        try:
            self.wfile.write(data)
        except Exception:
            pass

    def do_OPTIONS(self):
        self.send_response(204)
        self._cors()
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path in ("/ping", "/"):
            self._json(200, {"ok": True, "name": "plus-trial-helper", "port": PORT, "features": ["trial-check", "image-gen", "chat", "memory-set"]})
        else:
            self._json(404, {"ok": False, "error": "not_found"})

    def do_POST(self):
        path = self.path.split("?", 1)[0]
        try:
            length = int(self.headers.get("Content-Length") or 0)
            if length <= 0 or length > MAX_BODY:
                raise ValueError("bad length")
            body = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
            if not isinstance(body, dict):
                raise ValueError("bad body")
        except Exception:
            self._json(400, {"ok": False, "error": "bad_request"})
            return

        if path == "/api/trial-check":
            self._handle_trial(body)
        elif path == "/api/image-gen":
            token = str(body.get("token") or "").strip()
            prompt = str(body.get("prompt") or "")
            try:
                result = generate_image(token, prompt)
            except Exception as e:  # 兜底：不让单个异常打断服务
                result = _img_fail("upstream_error", "本地服务异常：" + _short(str(e) or type(e).__name__, 120), 0, retryable=True)
            self._json(200, result)
        elif path == "/api/memory-set":
            token = str(body.get("token") or "").strip()
            enabled = bool(body.get("enabled", False))
            disable_search = body.get("disable_search", True) is not False
            try:
                result = memory_set(token, enabled, disable_search)
            except Exception as e:  # 兜底：不让单个异常打断服务
                result = _img_fail("upstream_error", "本地服务异常：" + _short(str(e) or type(e).__name__, 120), 0, retryable=True)
            self._json(200, result)
        elif path == "/api/chat":
            token = str(body.get("token") or "").strip()
            prompt = str(body.get("prompt") or "")
            try:
                result = chat_complete(token, prompt)
            except Exception as e:  # 兜底：不让单个异常打断服务
                result = _img_fail("upstream_error", "本地服务异常：" + _short(str(e) or type(e).__name__, 120), 0, retryable=True)
            self._json(200, result)
        else:
            self._json(404, {"ok": False, "error": "not_found"})

    def _handle_trial(self, body):
        token = str(body.get("token") or "").strip()
        if not token or any(c in token for c in "\r\n"):
            self._json(400, {"ok": False, "error": "missing_token"})
            return
        st, _h, raw = _http(
            "GET", TRIAL_URL,
            {
                "Authorization": "Bearer " + token,
                "Accept": "application/json",
                "User-Agent": UA,
                "Referer": "https://chatgpt.com/",
                "Origin": "https://chatgpt.com",
            },
            None, timeout=20,
        )
        text = raw.decode("utf-8", "replace")
        data = None
        try:
            data = json.loads(text)
        except Exception:
            data = None
        if st == 0:
            self._json(200, {"ok": False, "error": "upstream_error", "message": "连接 ChatGPT 接口失败"})
            return
        self._json(200, {"ok": True, "status": st, "json": data, "text": "" if data is not None else text[:300]})


def main():
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except Exception:
            pass
    try:
        httpd = ThreadingHTTPServer((HOST, PORT), Handler)
    except OSError as e:
        print("启动失败：端口 %d 无法监听（%s）。" % (PORT, e))
        print("如果本服务已经在另一个窗口运行，直接回到网页操作即可；")
        print("否则请关闭占用 8765 端口的程序后重新双击启动。")
        return 1
    httpd.daemon_threads = True
    print("=" * 58)
    print("  GPT 账号管家 · 本地中转服务 已启动")
    print("  监听地址：http://%s:%d" % (HOST, PORT))
    if PROXY:
        print("  使用系统代理：%s" % PROXY)
    print("  提供能力：Plus 试用查询 / 在线生图 / 提示词优化 / 关闭记忆")
    print("  说明：仅本机可访问；不保存、不打印任何 Token 或账号信息。")
    print("  请保持本窗口开着，回到「GPT账号管理工具」页面操作。")
    print("  关闭本窗口（或按 Ctrl+C）即停止服务。")
    print("=" * 58)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n服务已停止。")
    finally:
        httpd.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())