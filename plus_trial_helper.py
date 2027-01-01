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
5. POST /api/token-refresh —— 用账号密码 + 2FA 自动登录 OpenAI，换新 accessToken（需要可选依赖 curl_cffi）
6. POST /api/install-dep  —— 自动安装可选依赖 curl_cffi
7. GET  /ping             —— 健康检查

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
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlencode, urlparse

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
# 三、账号密码 + 2FA 协议登录，自动换新 Token（需要可选依赖 curl_cffi）
# ======================================================================
try:
    from curl_cffi import requests as _cffi_requests  # noqa
    CURL_CFFI_OK = True
except Exception:
    _cffi_requests = None
    CURL_CFFI_OK = False

AUTH_ORIGIN = "https://auth.openai.com"
SENTINEL_ORIGIN = "https://sentinel.openai.com"
SENTINEL_REQ_URL = SENTINEL_ORIGIN + "/backend-api/sentinel/req"
DEFAULT_SENTINEL_SV = "20260219f9f6"
SESSION_COOKIE_NAME = "__Secure-next-auth.session-token"
AUTH_SESSION_COOKIE_NAME = "oai-client-auth-session"
CALLBACK_PATH = "/api/auth/callback/openai"
FLOW_AUTHORIZE_CONTINUE = "authorize_continue"
FLOW_PASSWORD_VERIFY = "password_verify"
FLOW_MFA_VERIFY = "mfa_verify"
LOGIN_IMPERSONATE = "chrome151_macos"
LOGIN_UA = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/151.0.0.0 Safari/537.36")
LOGIN_SEC_CH_UA = '"Google Chrome";v="151", "Chromium";v="151", "Not_A Brand";v="24"'
_LOGIN_RETRYABLE_STATUS = {403, 408, 425, 429, 500, 502, 503, 504}
_CF_MARKERS = ("just a moment", "cf-chl", "verify you are human", "attention required")


class _RenewError(Exception):
    def __init__(self, code, message, retryable=False):
        super().__init__(message)
        self.code = code
        self.message = message
        self.retryable = bool(retryable)


def _totp_now(secret):
    """Base32 TOTP，30 秒步长，6 位数字。"""
    import base64 as _b64
    import hashlib as _hash
    import hmac as _hmac
    import struct as _struct
    s = "".join(str(secret or "").split()).upper().replace("-", "")
    if not s:
        raise _RenewError("totp_missing", "未配置 2FA 密钥，无法生成验证码")
    try:
        key = _b64.b32decode(s + "=" * (-len(s) % 8), casefold=True)
    except Exception:
        raise _RenewError("totp_invalid", "2FA 密钥格式无效，无法生成验证码")
    counter = int(time.time() // 30)
    msg = _struct.pack(">Q", counter)
    digest = _hmac.new(key, msg, _hash.sha1).digest()
    o = digest[19] & 0x0F
    code = (int.from_bytes(digest[o:o + 4], "big") & 0x7FFFFFFF) % 1000000
    return "%06d" % code


def _imul(a, b):
    return (int(a) * int(b)) & 0xFFFFFFFF


def _fnv1a(text):
    h = 2166136261
    for ch in text:
        h ^= ord(ch)
        h = _imul(h, 16777619)
    h ^= h >> 16
    h = _imul(h, 2246822507)
    h ^= h >> 13
    h = _imul(h, 3266489909)
    h ^= h >> 16
    return format(h & 0xFFFFFFFF, "08x")


def _js_date_string():
    """模拟日区浏览器 new Date().toString() 的输出。"""
    tz = timezone(timedelta(minutes=540))
    now = datetime.now(tz)
    return now.strftime("%a %b %d %Y %H:%M:%S GMT+0900 (Japan Standard Time)")


_SCRIPT_SAMPLES = [
    "https://sentinel.openai.com/sentinel/" + DEFAULT_SENTINEL_SV + "/sdk.js",
    "https://chatgpt.com/cdn-cgi/challenge-platform/scripts/jsd/api.js?onload=jsdOnload",
    "https://accounts.google.com/gsi/client",
]
_DOC_KEYS = ["currentScript", "scripts", "cookie", "URL", "documentURI", "referrer", "title",
             "characterSet", "charset", "compatMode", "contentType", "readyState", "visibilityState",
             "hidden", "hasFocus", "documentElement", "body", "addEventListener", "removeEventListener",
             "querySelector", "querySelectorAll", "getElementById", "getElementsByTagName", "createElement"]
_WIN_KEYS = ["window", "self", "top", "parent", "frames", "navigator", "screen", "location",
             "localStorage", "sessionStorage", "history", "innerWidth", "innerHeight", "outerWidth",
             "outerHeight", "devicePixelRatio", "chrome", "performance", "crypto", "TextEncoder",
             "URL", "URLSearchParams", "AbortController", "locationbar", "scrollX", "scrollY",
             "ondevicemotion", "requestAnimationFrame", "queueMicrotask", "onfocus", "onblur", "onpageshow"]
_NAV_SAMPLES = ["getBattery-function getBattery() { [native code] }",
                "javaEnabled-function javaEnabled() { [native code] }",
                "sendBeacon-function sendBeacon() { [native code] }",
                "gpu-[object GPU]"]
_SCREENS = [(1680, 1050, 6), (1440, 900, 8), (1512, 982, 8), (1920, 1080, 8), (2056, 1329, 12)]


def _build_config(attempt, elapsed_ms, sentinel_sid, device_id):
    sw, sh, cores = random.choice(_SCREENS)
    perf_now = random.uniform(1000, 8000)
    time_origin = time.time() * 1000 - perf_now
    react_key = "cookie"
    return [
        sw + sh,
        _js_date_string(),
        4294967296,
        attempt,
        UA,
        random.choice(_SCRIPT_SAMPLES),
        "",
        "en-US",
        "en-US,en",
        round(elapsed_ms) if elapsed_ms else random.randint(1, 100),
        random.choice(_NAV_SAMPLES),
        react_key,
        random.choice(_WIN_KEYS),
        round(perf_now, 10),
        str(sentinel_sid or device_id),
        "",
        cores,
        round(time_origin, 1),
        0, 0, 0, 0, 0, 0, 1,
    ]


def _encode_config(config):
    return base64.b64encode(json.dumps(config, ensure_ascii=False, separators=(",", ":")).encode("utf-8")).decode("ascii")


def _requirements_token(device_id, sentinel_sid=""):
    return "gAAAAAC" + _encode_config(_build_config(1, 0, sentinel_sid, device_id)) + "~S"


def _solve_pow(seed, difficulty, device_id, sentinel_sid="", max_attempts=500000):
    if not seed or not difficulty:
        raise _RenewError("pow_missing", "sentinel 挑战缺少 seed/difficulty", retryable=True)
    diff_len = len(str(difficulty))
    config = _build_config(0, 0, sentinel_sid, device_id)
    started = time.time() * 1000
    for i in range(max_attempts):
        config[3] = i
        config[9] = round(time.time() * 1000 - started)
        encoded = _encode_config(config)
        if _fnv1a(seed + encoded)[:diff_len] <= str(difficulty):
            return encoded + "~S"
    raise _RenewError("pow_failed", "PoW 在 %d 次尝试内未求解" % max_attempts, retryable=True)


def _sentinel_headers_result(challenge, flow, device_id, sentinel_sid=""):
    challenge = challenge or {}
    token = str(challenge.get("token") or "")
    pow_data = challenge.get("proofofwork") if isinstance(challenge.get("proofofwork"), dict) else {}
    if pow_data.get("required"):
        answer = _solve_pow(str(pow_data.get("seed") or ""), str(pow_data.get("difficulty") or ""), device_id, sentinel_sid)
        proof = "gAAAAAB" + answer
    else:
        proof = _requirements_token(device_id, sentinel_sid)
    payload = {"p": proof, "t": "", "c": token, "id": device_id, "flow": flow}
    so = challenge.get("so") if isinstance(challenge.get("so"), dict) else None
    if so:
        payload["so"] = str(so.get("dx") or so.get("token") or "")
    header = json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
    so_header = ""
    if payload.get("so"):
        so_header = json.dumps({"so": payload["so"], "c": token, "id": device_id, "flow": flow}, separators=(",", ":"))
    return header, so_header


def _cf_page(text):
    low = str(text or "")[:4000].lower()
    return any(m in low for m in _CF_MARKERS)


def _err_code_of(body):
    try:
        j = json.loads(body or "")
    except Exception:
        return ""
    if not isinstance(j, dict):
        return ""
    err = j.get("error")
    if isinstance(err, dict):
        return str(err.get("code") or "")
    return str(j.get("code") or j.get("error_code") or "")


def _json_of(resp):
    try:
        data = resp.json()
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _page_type(payload):
    """从 authorize/continue 类响应中提取下一步页面类型。"""
    if not isinstance(payload, dict):
        return ""
    containers = [payload]
    if isinstance(payload.get("data"), dict):
        containers.append(payload["data"])
    urls = []
    for c in containers:
        page = c.get("page")
        if isinstance(page, dict):
            t = str(page.get("type") or "").strip().lower()
            if t:
                return t.replace("-", "_").replace("/", "_")
            pp = page.get("payload")
            if isinstance(pp, dict) and isinstance(pp.get("url"), str):
                urls.append(pp["url"])
        pt = str(c.get("page_type") or "")
        if pt:
            return pt.replace("-", "_").replace("/", "_")
        for k in ("continue_url", "redirect_url", "url", "next", "location"):
            if isinstance(c.get(k), str):
                urls.append(c[k])
    target = " ".join(u.lower() for u in urls if u)
    if "log-in/password" in target or "login/password" in target:
        return "login_password"
    if "email-verification" in target or "email-otp" in target:
        return "email_otp_verification"
    if "mfa" in target or "2fa" in target:
        return "mfa_challenge"
    if "workspace" in target:
        return "workspace_select"
    if CALLBACK_PATH in target:
        return "callback"
    return ""


def _next_hop(*payloads):
    for payload in payloads:
        if not isinstance(payload, dict):
            continue
        for container in (payload, payload.get("data") if isinstance(payload.get("data"), dict) else None):
            if not isinstance(container, dict):
                continue
            for key in ("continue_url", "redirect_url", "url", "next", "location"):
                v = container.get(key)
                if isinstance(v, str) and v.startswith(("http://", "https://", "/")):
                    return v
            page = container.get("page")
            if isinstance(page, dict) and isinstance(page.get("payload"), dict):
                u = page["payload"].get("url")
                if isinstance(u, str) and u.startswith(("http://", "https://", "/")):
                    return u
    return ""


def _totp_factor_id(*payloads):
    for payload in payloads:
        if not isinstance(payload, dict):
            continue
        page = payload.get("page")
        if not isinstance(page, dict) or not isinstance(page.get("payload"), dict):
            continue
        pp = page["payload"]
        fid = str(pp.get("factor_id") or "").strip()
        if fid:
            return fid
        for item in pp.get("factors") or []:
            if isinstance(item, dict) and str(item.get("factor_type") or item.get("type") or "").lower() == "totp":
                fid = str(item.get("id") or item.get("factor_id") or "").strip()
                if fid:
                    return fid
    for payload in payloads:
        if not isinstance(payload, (dict, list)):
            continue
        stack = [payload]
        while stack:
            v = stack.pop(0)
            if isinstance(v, dict):
                if str(v.get("factor_type") or v.get("type") or "").lower() == "totp":
                    fid = str(v.get("factor_id") or v.get("id") or "").strip()
                    if fid:
                        return fid
                stack.extend(x for x in v.values() if isinstance(x, (dict, list)))
            elif isinstance(v, list):
                stack.extend(x for x in v if isinstance(x, (dict, list)))
    return ""


def _collect_session_token(jar):
    direct = ""
    chunks = {}
    try:
        cookies = list(jar)
    except Exception:
        cookies = []
    for cookie in cookies:
        name = str(getattr(cookie, "name", "") or "")
        value = str(getattr(cookie, "value") or "")
        if not name or not value:
            continue
        if name == SESSION_COOKIE_NAME:
            direct = value
        elif name.startswith(SESSION_COOKIE_NAME + "."):
            suffix = name[len(SESSION_COOKIE_NAME) + 1:]
            if suffix.isdigit():
                chunks[int(suffix)] = value
    if chunks:
        return "".join(chunks[i] for i in sorted(chunks))
    return direct


def _login_session(proxy, timeout=30):
    """一个 curl_cffi 会话（Chrome TLS 指纹），并设置 oai-did Cookie。"""
    sess = _cffi_requests.Session(impersonate=LOGIN_IMPERSONATE)
    sess.timeout = timeout
    if proxy:
        sess.proxies = {"http": proxy, "https": proxy}
    device_id = str(uuid.uuid4())
    sentinel_sid = str(uuid.uuid4())
    auth_logging_id = str(uuid.uuid4())
    for domain in ("chatgpt.com", "auth.openai.com", "sentinel.openai.com"):
        try:
            sess.cookies.set("oai-did", device_id, domain=domain, path="/")
        except Exception:
            pass
    return sess, device_id, sentinel_sid, auth_logging_id


class _LoginCtx(object):
    """登录流程的请求封装：统一 UA / referer / sentinel / 错误分类。"""

    def __init__(self, sess, device_id, sentinel_sid, proxy, timeout=30):
        self.s = sess
        self.device_id = device_id
        self.sentinel_sid = sentinel_sid
        self.proxy = proxy
        self.timeout = timeout

    def _base_headers(self):
        return {
            "user-agent": LOGIN_UA,
            "accept-language": "en-US,en;q=0.9",
            "sec-ch-ua": LOGIN_SEC_CH_UA,
            "sec-ch-ua-mobile": "?0",
            "sec-ch-ua-platform": '"macOS"',
        }

    def _nextauth_headers(self, referer="https://chatgpt.com/", form=False):
        h = self._base_headers()
        h.update({
            "accept": "*/*",
            "content-type": "application/x-www-form-urlencoded" if form else "application/json",
            "sec-fetch-site": "same-origin",
            "sec-fetch-mode": "cors",
            "sec-fetch-dest": "empty",
            "referer": referer,
            "priority": "u=1, i",
        })
        return h

    def _auth_headers(self, referer):
        h = self._base_headers()
        h.update({
            "accept": "application/json",
            "content-type": "application/json",
            "sec-fetch-site": "same-origin",
            "sec-fetch-mode": "cors",
            "sec-fetch-dest": "empty",
            "referer": referer,
            "origin": AUTH_ORIGIN,
            "priority": "u=1, i",
        })
        return h

    def _nav_headers(self, referer, same_origin):
        h = self._base_headers()
        h.update({
            "accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
            "sec-fetch-site": "same-origin" if same_origin else "cross-site",
            "sec-fetch-mode": "navigate",
            "sec-fetch-dest": "document",
            "sec-fetch-user": "?1",
            "referer": referer,
            "priority": "u=0, i",
            "upgrade-insecure-requests": "1",
        })
        return h

    def _sentinel_headers(self):
        return {
            "user-agent": UA,
            "accept": "*/*",
            "content-type": "text/plain;charset=UTF-8",
            "origin": SENTINEL_ORIGIN,
            "referer": SENTINEL_ORIGIN + "/backend-api/sentinel/frame.html?sv=" + DEFAULT_SENTINEL_SV,
            "sec-fetch-site": "same-origin",
            "sec-fetch-mode": "cors",
            "sec-fetch-dest": "empty",
            "priority": "u=1, i",
        }

    def req(self, method, url, headers=None, data=None, allow_redirects=True):
        try:
            return self.s.request(method.upper(), url, headers=headers, data=data,
                                  timeout=self.timeout, allow_redirects=allow_redirects)
        except Exception as e:
            text = "%s: %s" % (type(e).__name__, e)
            low = text.lower()
            retryable = any(k in low for k in ("timeout", "timed out", "proxy", "connection", "ssl", "tls", "reset", "refused", "curl: ("))
            raise _RenewError("proxy_error", "网络/代理请求失败: " + text, retryable=retryable)

    def _raise(self, resp, step, extra_retry=False):
        status = int(getattr(resp, "status_code", 0) or 0)
        if status in (200, 201, 204):
            return
        body = str(getattr(resp, "text", "") or "")
        if _cf_page(body):
            raise _RenewError("challenge_blocked", "%s 被 Cloudflare 安全校验拦截 (HTTP %d)" % (step, status), retryable=True)
        code = _err_code_of(body)
        retryable = status in _LOGIN_RETRYABLE_STATUS or extra_retry
        detail = "%s 失败 HTTP %d" % (step, status)
        if code:
            detail += " error=" + code
        snippet = " ".join(body.split())[:200]
        if snippet:
            detail += ": " + snippet
        if code in ("invalid_credentials", "wrong_password", "incorrect_password", "invalid_password"):
            raise _RenewError("password_incorrect", "账号或密码不正确（" + step + "）", retryable=False)
        if code in ("rate_limit_exceeded", "too_many_requests"):
            raise _RenewError("rate_limited", detail, retryable=True)
        if code == "invalid_state":
            raise _RenewError("invalid_state", detail, retryable=True)
        raise _RenewError("http_%d" % status, detail, retryable=retryable)

    def sentinel_token(self, flow):
        p = _requirements_token(self.device_id, self.sentinel_sid)
        body = json.dumps({"p": p, "id": self.device_id, "flow": flow}, separators=(",", ":"))
        resp = self.req("POST", SENTINEL_REQ_URL, self._sentinel_headers(), data=body, allow_redirects=True)
        self._raise(resp, "sentinel/" + flow, extra_retry=True)
        challenge = _json_of(resp)
        if not isinstance(challenge, dict):
            raise _RenewError("invalid_json", "sentinel 响应不是 JSON", retryable=True)
        ts = challenge.get("turnstile") if isinstance(challenge.get("turnstile"), dict) else {}
        if ts.get("required") and not (ts.get("dx") or ts.get("token")):
            raise _RenewError("turnstile_required", "sentinel 要求交互式人机校验，协议通道无法完成", retryable=False)
        header, so_header = _sentinel_headers_result(challenge, flow, self.device_id, self.sentinel_sid)
        return header, so_header

    def post_auth_json(self, url, payload, referer, flow=None, step=""):
        headers = self._auth_headers(referer)
        if flow:
            header, so_header = self.sentinel_token(flow)
            headers["openai-sentinel-token"] = header
            if so_header:
                headers["openai-sentinel-so-token"] = so_header
        resp = self.req("POST", url, headers, json.dumps(payload, separators=(",", ":")), allow_redirects=False)
        self._raise(resp, step or url)
        return resp


def _resolve_url(url, base=AUTH_ORIGIN):
    text = str(url or "").strip()
    if not text:
        return ""
    if text.startswith("/"):
        return base + text
    return text


# ---------- 收件链接：读取 OpenAI 邮箱验证码 ----------
_OTP_JUNK = {"000000", "111111", "123456", "654321", "999999", "202123", "353740", "101010", "010101"}
_OTP_KEYWORDS = ("openai", "chatgpt", "verification code", "login code", "one-time", "one time",
                 "temporary", "verification", "验证码", "認証コード", "確認コード", "ログインコード")


def _otp_noise_codes(email):
    bad = set(_OTP_JUNK)
    em = str(email or "").lower()
    if "@" in em:
        for part in re.findall(r"\d+", em):
            if len(part) == 6:
                bad.add(part)
            elif len(part) > 6:
                for i in range(len(part) - 5):
                    bad.add(part[i:i + 6])
    return bad


def _decode_html_text(raw):
    import html as _html
    t = re.sub(r"(?is)<(script|style)[^>]*>.*?</\1>", " ", str(raw or ""))
    t = re.sub(r"(?is)<[^>]+>", " ", t)
    try:
        t = _html.unescape(t)
    except Exception:
        pass
    return re.sub(r"\s+", " ", t).strip()


def _extract_otp_codes(raw_text, email=""):
    """从文本/HTML/JSON 里提取候选 6 位邮箱验证码（优先语义匹配），去重返回。"""
    raw = str(raw_text or "")
    if not raw:
        return []
    low = raw.lower()
    if not any(k in low for k in _OTP_KEYWORDS):
        return []
    plain = _decode_html_text(raw)
    bad = _otp_noise_codes(email)
    codes = []

    def add(c):
        if c and len(c) == 6 and c.isdigit() and c not in bad and c not in codes:
            codes.append(c)

    # JSON 字段：{"code": "123456"} / "otp" / "verification_code"
    for m in re.finditer(r'"(?:code|otp|verification_code|email_code)"\s*:\s*"?(\d{6})"?', raw, re.I):
        add(m.group(1))
    # 语义上下文：verification code ... 123456
    for m in re.finditer(r"(?i)(?:verification code|login code|one[-\s]?time code|temporary code|code is|code:|验证码|認証コード|確認コード|ログインコード)[^0-9]{0,60}(\d{6})(?!\d)", plain):
        add(m.group(1))
    for m in re.finditer(r"(?i)(?<!\d)(\d{6})(?!\d)[^0-9]{0,40}(?:is your|verification|验证码|認証コード)", plain):
        add(m.group(1))
    # HTML 模板里大字/Lucida 区块里的 6 位
    for m in re.finditer(r"(?is)(?:Lucida Console|letter-spacing|font-size:\s*(?:2[4-9]|[3-9]\d)px|endif\s*\]\s*-->)[^0-9]{0,120}?(\d{6})(?!\d)", raw):
        add(m.group(1))
    if not codes:
        m = re.search(r"(?i)(?:chatgpt|openai|verification|temporary)[^0-9]{0,200}?(?<!\d)(\d{6})(?!\d)", plain)
        if m:
            add(m.group(1))
    if not codes:
        # 兜底：独立的 6 位（前提：文本命中验证邮件关键词）
        for m in re.finditer(r"(?<!\d)(\d{6})(?!\d)", plain):
            c = m.group(1)
            if c in bad or c.startswith("000") or c.endswith("0000"):
                continue
            add(c)
            if len(codes) >= 6:
                break
    return codes


def _inbox_codes_from_html_cards(html, email, not_before=0):
    """解析 icloud-api.top 这类「卡片式」收件页：.card > .su(主题) .dt(时间) .bd(正文)。"""
    from email.utils import parsedate_to_datetime
    import html as _html
    cards = re.split(r'(?i)<div class="card"', html)[1:]
    ranked = []
    fallback = []
    for card in cards:
        su = re.search(r'(?is)class="su"[^>]*>([^<]+)', card)
        dt = re.search(r'(?is)class="dt"[^>]*>([^<]+)', card)
        subject = _html.unescape(su.group(1)).strip() if su else ""
        ts = 0.0
        if dt:
            rawt = re.sub(r"\s*\([^)]*\)\s*$", "", _html.unescape(dt.group(1)).strip())
            try:
                ts = parsedate_to_datetime(rawt).timestamp()
            except Exception:
                ts = 0.0
        low = subject.lower()
        if any(k in low for k in ("new plan", "subscription", "receipt", "invoice", "payment",
                                  "new sign-in", "new login", "security alert", "signed in", "プラン", "領収", "お支払い")) \
                and "code" not in low and "コード" not in low:
            continue
        cs = _extract_otp_codes(card, email)
        if cs:
            fallback.append((ts, cs))
            if not (not_before and ts and ts < not_before - 90):
                ranked.append((ts, cs))
    # 时间过滤后若一条都不剩，回退用全部（避免邮件服务器时区/时钟偏差导致全被过滤）；
    # 旧验证码由调用方的 baseline 去重拦截
    if not ranked:
        ranked = fallback
    ranked.sort(key=lambda x: x[0], reverse=True)
    out = []
    for _ts, cs in ranked:
        for c in cs:
            if c not in out:
                out.append(c)
    return out


def _parse_iso_ts(s):
    raw = str(s or "").strip()
    if not raw:
        return 0.0
    try:
        return datetime.fromisoformat(raw.replace("Z", "+00:00")).timestamp()
    except Exception:
        return 0.0


def _json_otp_list(data, email, not_before=0):
    """解析 [{time:..., otp:...}] / {"messages":[...]} 等结构化 JSON 列表，按时间从新到旧返回码。"""
    items = []
    if isinstance(data, list):
        items = data
    elif isinstance(data, dict):
        for k in ("data", "items", "messages", "results", "list", "codes", "otps"):
            if isinstance(data.get(k), list):
                items = data[k]
                break
        else:
            items = [data]
    ranked = []
    bad = _otp_noise_codes(email)
    for it in items:
        if not isinstance(it, dict):
            continue
        code = str(it.get("otp") or it.get("code") or it.get("verification_code") or "").strip()
        if not re.fullmatch(r"\d{6}", code or "") or code in bad:
            continue
        ts = _parse_iso_ts(it.get("time") or it.get("received_at") or it.get("receivedAt") or it.get("created_at") or it.get("createdAt"))
        ranked.append((ts, code))
    ranked.sort(key=lambda x: x[0], reverse=True)
    out = []
    for ts, c in ranked:
        if not_before and ts and ts < not_before - 90:
            continue
        if c not in out:
            out.append(c)
    return out


def _inbox_otp_candidates(text, email="", not_before=0):
    raw = str(text or "")
    if not raw.strip():
        return []
    t = raw.lstrip()
    if t[:1] in "{[":
        try:
            return _json_otp_list(json.loads(t), email, not_before)
        except Exception:
            pass
    if 'class="card"' in raw:
        return _inbox_codes_from_html_cards(raw, email, not_before)
    t = raw.lstrip()
    if t[:1] in "{[":
        try:
            blob = json.dumps(json.loads(t), ensure_ascii=False)
            return _extract_otp_codes(blob, email)
        except Exception:
            pass
    return _extract_otp_codes(raw, email)


def _fetch_inbox_text(url, timeout=20):
    """读取收件链接内容（先走系统代理，失败再直连）。"""
    headers = {"User-Agent": UA, "Accept": "text/html,application/json,text/plain,*/*",
               "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8"}
    try:
        st, _h, raw = _http("GET", url, headers, None, timeout=timeout)
        if st != 0 and raw:
            return raw.decode("utf-8", "replace")
    except Exception:
        pass
    try:
        op = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        rq = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "*/*"})
        with op.open(rq, timeout=timeout) as r:
            return r.read().decode("utf-8", "replace")
    except Exception:
        return ""


def fetch_inbox_codes(inbox, email="", max_items=15):
    """在线查询某个收件链接的邮箱验证码列表：返回最近多条 [{code, ts, time, subject}]（按时间从新到旧）。"""
    inbox = str(inbox or "").strip()
    email = str(email or "").strip()
    if not inbox or not re.match(r"^https?://", inbox, re.I):
        return {"ok": False, "code": "bad_inbox", "message": "收件链接无效或为空"}
    headers = {"User-Agent": UA, "Accept": "text/html,application/json,text/plain,*/*",
               "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8"}
    text = None
    status = 0
    # 先试系统代理，不通再直连
    for opener_kind in ("sys", "direct"):
        try:
            if opener_kind == "sys":
                st, _h, raw = _http("GET", inbox, headers, None, timeout=25)
                status, text = st, (raw.decode("utf-8", "replace") if raw else "")
            else:
                op = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                rq = urllib.request.Request(inbox, headers={"User-Agent": UA, "Accept": "*/*"})
                with op.open(rq, timeout=25) as r:
                    status, text = r.status, r.read().decode("utf-8", "replace")
            if status == 200 or text:
                break
        except Exception as e:
            text = None
            status = 0
            last_exc = str(e) or type(e).__name__
    if not text and not status:
        return {"ok": False, "code": "unreachable", "message": "收件链接连接失败（可能需走代理或链接已失效）", "retryable": True}
    if status and status >= 400:
        snippet = _short(text or "", 100)
        return {"ok": False, "code": "http_%d" % status, "message": "收件链接返回 HTTP %d%s" % (status, ("：" + snippet) if snippet else ""), "retryable": True}
    raw = text or ""
    items = []
    t = raw.lstrip()
    if t[:1] in "{[":
        try:
            data = json.loads(t)
            arr = data if isinstance(data, list) else None
            if arr is None and isinstance(data, dict):
                for k in ("data", "items", "messages", "results", "list", "codes", "otps"):
                    if isinstance(data.get(k), list):
                        arr = data[k]
                        break
            if arr is not None:
                bad = _otp_noise_codes(email)
                for it in arr:
                    if not isinstance(it, dict):
                        continue
                    code = str(it.get("otp") or it.get("code") or it.get("verification_code") or it.get("email_code") or "").strip()
                    if not re.fullmatch(r"\d{6}", code) or code in bad:
                        continue
                    raw_time = it.get("time") or it.get("received_at") or it.get("receivedAt") or it.get("created_at") or it.get("createdAt") or ""
                    ts = _parse_iso_ts(raw_time)
                    subj = str(it.get("subject") or it.get("su") or "").strip()
                    items.append({"code": code, "ts": ts, "time": str(raw_time or ""), "subject": subj})
            elif isinstance(data, dict) and (data.get("code") or data.get("otp") or data.get("verification_code")):
                code = str(data.get("code") or data.get("otp") or data.get("verification_code") or "").strip()
                if re.fullmatch(r"\d{6}", code):
                    items.append({"code": code, "ts": 0, "time": "", "subject": ""})
        except Exception:
            pass
    if not items and 'class="card"' in raw:
        from email.utils import parsedate_to_datetime
        import html as _html
        cards = re.split(r'(?i)<div class="card"', raw)[1:]
        for card in cards:
            su = re.search(r'(?is)class="su"[^>]*>([^<]+)', card)
            dt = re.search(r'(?is)class="dt"[^>]*>([^<]+)', card)
            subject = _html.unescape(su.group(1)).strip() if su else ""
            time_str = _html.unescape(dt.group(1)).strip() if dt else ""
            ts = 0.0
            if time_str:
                try:
                    ts = parsedate_to_datetime(re.sub(r"\s*\([^)]*\)\s*$", "", time_str)).timestamp()
                except Exception:
                    ts = 0.0
            low = subject.lower()
            if any(k in low for k in ("new plan", "subscription", "receipt", "invoice", "payment", "プラン", "領収")) and "code" not in low:
                continue
            cs = _extract_otp_codes(card, email)
            if cs:
                items.append({"code": cs[0], "ts": ts, "time": time_str, "subject": subject})
    if not items:
        cs = _inbox_otp_candidates(raw, email, 0)
        for c in cs:
            items.append({"code": c, "ts": 0, "time": "", "subject": ""})

    items.sort(key=lambda x: x.get("ts") or 0, reverse=True)
    seen = set()
    uniq = []
    for it in items:
        key = (it["code"], round(it.get("ts") or 0))
        if key in seen:
            continue
        seen.add(key)
        uniq.append(it)
        if len(uniq) >= max_items:
            break
    return {
        "ok": True,
        "latest": uniq[0]["code"] if uniq else "",
        "count": len(uniq),
        "codes": uniq,
    }


def _poll_inbox_otp(inbox, email="", not_before=0, baseline=None, timeout=95):
    """轮询收件链接直到拿到新验证码。返回 (code, err)。"""
    inbox = str(inbox or "").strip()
    if not inbox:
        return "", "no_inbox"
    if not re.match(r"^https?://", inbox, re.I):
        return "", "bad_inbox"
    baseline = set(baseline or ())
    deadline = time.time() + max(10, int(timeout))
    last = []
    while time.time() < deadline:
        text = _fetch_inbox_text(inbox)
        cands = _inbox_otp_candidates(text, email, not_before)
        if cands:
            last = cands
            for c in cands:
                if c not in baseline:
                    return c, ""
        time.sleep(2.0)
    # 超时：若收件箱里只有「基线里）的码，不强行使用；给出明确错误
    if last:
        return "", "no_new_code"
    return "", "otp_timeout"


def _send_email_otp_once(ctx, verified, device_id, email):
    """触发一次邮箱验证码发送；兼容不同接口版本（不发送会被拒绝的 device_id）。"""
    send_url = AUTH_ORIGIN + "/api/accounts/email-otp/send"
    hop = _next_hop(verified)
    if hop and "email-otp/send" in hop:
        r = ctx.req("GET", _resolve_url(hop), ctx._nav_headers(AUTH_ORIGIN + "/email-verification", True), allow_redirects=False)
        st = int(getattr(r, "status_code", 0) or 0)
        if st in (301, 302, 303, 307, 308):
            loc = str(r.headers.get("location") or "")
            if loc:
                r = ctx.req("GET", _resolve_url(loc), ctx._nav_headers(AUTH_ORIGIN + "/email-verification", True), allow_redirects=False)
        if int(getattr(r, "status_code", 0) or 0) < 400:
            return
    # OpenAI 当前接口不接受 device_id（会报 unknown_parameter），优先空 JSON
    last_err = None
    for payload, flow in (({}, "email_otp_send"), ({}, None), ({"email": email}, None)):
        try:
            ctx.post_auth_json(send_url, payload, referer=AUTH_ORIGIN + "/email-verification", flow=flow, step="email-otp/send")
            return
        except _RenewError as e:
            last_err = e
            if e.code not in ("http_400", "http_404"):
                raise
    if last_err is not None:
        raise last_err


def _validate_email_otp(ctx, code):
    resp = ctx.post_auth_json(AUTH_ORIGIN + "/api/accounts/email-otp/validate", {"code": code},
                              referer=AUTH_ORIGIN + "/email-verification",
                              flow="email_otp_validate", step="email-otp/validate")
    return _json_of(resp)


def _complete_email_otp(ctx, verified, email, device_id, inbox, baseline=None, not_before=0):
    """邮箱验证码取码并提交：优先吃 OpenAI 已自动发出的码，没收到再主动重发；验证码错误自动换新码重试。"""
    if not inbox:
        raise _RenewError("email_otp_required",
                          "该账号此次登录需要「邮箱验证码」，但未配置收件链接（发货格式第 4 列），无法自动取码；请用新格式重新导入该账号", retryable=True)
    if baseline is None:
        base_text = _fetch_inbox_text(inbox)
        baseline = set(_inbox_otp_candidates(base_text, email, 0)) if base_text else set()
    baseline = set(baseline)
    tried = set()
    not_before = float(not_before or time.time())
    last_err = ""

    # 先等 OpenAI 提交邮箱后自动发出的验证码（实测约 10~15 秒送达）
    code, ierr = _poll_inbox_otp(inbox, email, not_before, baseline, timeout=35)
    if code:
        baseline.add(code)
        tried.add(code)
        try:
            return _validate_email_otp(ctx, code)
        except _RenewError as e_val:
            last_err = e_val.message
            if e_val.code not in ("http_400", "http_401", "http_422"):
                raise

    # 没收到自动码或旧码被拒：主动请求重发，最多两轮
    for attempt in range(2):
        try:
            _send_email_otp_once(ctx, verified, device_id, email)
        except _RenewError as e_send:
            last_err = e_send.message
        sent_at = time.time()
        deadline = time.time() + 95
        got = False
        while time.time() < deadline and not got:
            text = _fetch_inbox_text(inbox)
            cands = _inbox_otp_candidates(text, email, sent_at)
            for c in cands:
                if c in baseline or c in tried:
                    continue
                baseline.add(c)
                tried.add(c)
                got = True
                try:
                    return _validate_email_otp(ctx, c)
                except _RenewError as e_val:
                    last_err = e_val.message
                    if e_val.code not in ("http_400", "http_401", "http_422"):
                        raise
                    break
            if not got:
                time.sleep(2.5)
        if not got and not last_err:
            last_err = "收件链接里没读到新的验证码"
    raise _RenewError("email_otp_failed", "邮箱验证码登录未完成：" + (last_err or "收件超时未收到新验证码"), retryable=True)


def _mfa_verify_if_needed(ctx, payload, secret, force=False):
    """若当前处于 TOTP 2FA 挑战页，用 2FA 密钥生成动态码完成校验。"""
    page = _page_type(payload)
    factor_id = _totp_factor_id(payload)
    is_mfa = page in ("mfa_challenge", "mfa_verify", "2fa") or (force and bool(factor_id))
    if not is_mfa:
        return payload, False
    if not secret:
        raise _RenewError("totp_factor_missing", "该账号开启了二次验证（2FA），但未保存 2FA 密钥，无法生成动态验证码", retryable=False)
    for attempt in range(2):
        if not factor_id:
            break
        try:
            ctx.post_auth_json(AUTH_ORIGIN + "/api/accounts/mfa/issue_challenge",
                               {"id": factor_id, "type": "totp", "force_fresh_challenge": False},
                               referer=AUTH_ORIGIN + "/", step="mfa/issue_challenge")
        except _RenewError:
            pass
        code = _totp_now(secret)
        try:
            resp = ctx.post_auth_json(AUTH_ORIGIN + "/api/accounts/mfa/verify",
                                      {"id": factor_id, "type": "totp", "code": code},
                                      referer=AUTH_ORIGIN + "/mfa", flow=FLOW_MFA_VERIFY, step="mfa/verify")
            return _json_of(resp), True
        except _RenewError as e:
            # 偶发卡在 30 秒窗口边界：等到下一个周期再试一次
            if e.code in ("http_400", "http_401", "http_422") and attempt == 0:
                time.sleep(30 - (time.time() % 30) + 1.0)
                factor_id = _totp_factor_id(payload) or factor_id
                continue
            raise
    raise _RenewError("totp_factor_missing", "该账号开启了二次验证（2FA），但未能获取 TOTP 验证因子", retryable=False)


def token_renew(email, password, secret, proxy=None, inbox="", mode="password"):
    """协议登录换新 Token：mode=password 走邮箱+密码+2FA；mode=email_otp 走纯邮箱验证码（收件链接自动取码，有 2FA 自动过 TOTP）。"""
    if not CURL_CFFI_OK:
        return {"ok": False, "code": "need_install",
                "message": "缺少可选依赖 curl_cffi，请先安装（用于模拟浏览器 TLS 指纹）"}
    email = str(email or "").strip()
    password = str(password or "")
    secret = str(secret or "").strip()
    inbox = str(inbox or "").strip()
    mode = (str(mode or "password").strip().lower())
    if mode not in ("password", "email_otp"):
        mode = "password"
    if not email or "@" not in email or any(c in email for c in "\r\n"):
        return {"ok": False, "code": "bad_email", "message": "账号邮箱缺失或格式不正确"}
    if mode == "password" and not password:
        return {"ok": False, "code": "password_missing", "message": "该账号没有保存密码，无法使用账号密码换新（可改用「纯验证码换新」）"}
    if mode == "email_otp" and (not inbox or not re.match(r"^https?://", inbox, re.I)):
        return {"ok": False, "code": "inbox_missing", "message": "纯验证码换新需要账号配置「收件链接」（发货格式第 4 列）用于自动读取邮箱验证码，请重新导入补全收件链接"}
    if proxy is None:
        proxy = PROXY or ""

    sess, device_id, sentinel_sid, auth_logging_id = _login_session(proxy)
    ctx = _LoginCtx(sess, device_id, sentinel_sid, proxy)
    try:
        # 1. NextAuth 预热 + CSRF
        resp = ctx.req("GET", "https://chatgpt.com/api/auth/providers", ctx._nextauth_headers())
        ctx._raise(resp, "获取 providers", extra_retry=True)
        resp = ctx.req("GET", "https://chatgpt.com/api/auth/csrf", ctx._nextauth_headers())
        ctx._raise(resp, "获取 CSRF", extra_retry=True)
        csrf = str(_json_of(resp).get("csrfToken") or "")
        if not csrf:
            raise _RenewError("csrf_missing", "CSRF 响应缺少 csrfToken", retryable=True)

        # 2. signin/openai → authorize URL（先预热 chatgpt.com 登录页拿 Cloudflare Cookie）
        try:
            ctx.req("GET", "https://chatgpt.com/auth/login",
                    ctx._nav_headers("https://chatgpt.com/", True), allow_redirects=True)
        except _RenewError:
            pass
        query = urllib.parse.urlencode({
            "prompt": "login",
            "ext-oai-did": device_id,
            "auth_session_logging_id": auth_logging_id,
            "ext-passkey-client-capabilities": "11111",
            "screen_hint": "login_or_signup",
            "login_hint": email,
        })
        headers = ctx._nextauth_headers(form=True)
        headers["origin"] = "https://chatgpt.com"
        resp = ctx.req("POST", "https://chatgpt.com/api/auth/signin/openai?" + query, headers,
                       urllib.parse.urlencode({"callbackUrl": "https://chatgpt.com/", "csrfToken": csrf, "json": "true"}),
                       allow_redirects=False)
        ctx._raise(resp, "发起 signin/openai", extra_retry=True)
        authorize_url = str(_json_of(resp).get("url") or "")
        if not authorize_url:
            raise _RenewError("authorize_missing", "signin/openai 未返回 authorize URL", retryable=True)

        # 3. 跟随 authorize 重定向建立 auth 会话 Cookie（不抓取 HTML 页面）
        landing = ""
        for attempt in range(4):
            resp = ctx.req("GET", authorize_url, ctx._nav_headers("https://chatgpt.com/", False), allow_redirects=False)
            status = int(getattr(resp, "status_code", 0) or 0)
            location = str(getattr(resp, "headers", {}).get("location") or getattr(resp, "headers", {}).get("Location") or "")
            if status in (301, 302, 303, 307, 308) and location:
                landing = _resolve_url(location)
                break
            if status in (200, 201, 204):
                landing = str(getattr(resp, "url", "") or authorize_url)
                break
            if attempt < 3 and status in _LOGIN_RETRYABLE_STATUS:
                time.sleep(1.0 * (attempt + 1))
                continue
            ctx._raise(resp, "跟随 authorize", extra_retry=True)

        # 4. 提交邮箱（提交前先抓一次收件箱基线，防止 OpenAI 自动发的新码在返回前到箱而被误判为旧码）
        inbox_baseline = None
        if inbox and re.match(r"^https?://", inbox, re.I):
            try:
                bt = _fetch_inbox_text(inbox)
                inbox_baseline = set(_inbox_otp_candidates(bt, email, 0)) if bt else set()
            except Exception:
                inbox_baseline = None
        resp = ctx.post_auth_json(AUTH_ORIGIN + "/api/accounts/authorize/continue",
                                  {"username": {"kind": "email", "value": email}},
                                  referer=AUTH_ORIGIN + "/log-in", flow=FLOW_AUTHORIZE_CONTINUE,
                                  step="authorize/continue")
        email_submitted_at = time.time()
        email_payload = _json_of(resp)
        page = _page_type(email_payload) or _page_type({"url": landing})
        if page in ("add_phone", "add_phone_required"):
            raise _RenewError("phone_required", "该账号要求手机号验证，无法自动完成", retryable=False)

        pwd_payload = {}
        otp_done = False
        if mode == "email_otp":
            # 纯验证码换新：不使用密码；OpenAI 提交邮箱后一般自动发码进入 email_otp_verification
            verified = _complete_email_otp(ctx, email_payload, email, device_id, inbox,
                                           baseline=inbox_baseline, not_before=email_submitted_at)
            otp_done = True
            verified, _mfa2 = _mfa_verify_if_needed(ctx, verified, secret, force=True)
            if _page_type(verified) in ("email_otp_verification", "email_verification"):
                raise _RenewError("email_otp_state_stuck", "邮箱验证码提交后流程仍停留在邮箱验证页，请稍后重试", retryable=True)
        else:
            if page == "email_otp_verification":
                methods = []
                try:
                    methods = (email_payload.get("page") or {}).get("payload", {}).get("login_methods") or []
                except Exception:
                    methods = []
                has_password = any(isinstance(m, dict) and str(m.get("type") or "").lower() == "password" for m in methods)
                if not has_password:
                    if inbox:
                        # 该账号只开放邮箱验证码登录且有收件链接：自动降级为纯验证码流程
                        verified = _complete_email_otp(ctx, email_payload, email, device_id, inbox,
                                                       baseline=inbox_baseline, not_before=email_submitted_at)
                        otp_done = True
                        verified, _ = _mfa_verify_if_needed(ctx, verified, secret, force=True)
                    else:
                        raise _RenewError("password_flow_unavailable", "该账号只开放邮箱验证码登录（无密码通道），请改用「纯验证码换新」模式", retryable=False)
                else:
                    verified = None
            else:
                verified = None

            if verified is None:
                # 5. 提交密码
                resp = ctx.post_auth_json(AUTH_ORIGIN + "/api/accounts/password/verify", {"password": password},
                                          referer=AUTH_ORIGIN + "/log-in/password", flow=FLOW_PASSWORD_VERIFY,
                                          step="password/verify")
                pwd_payload = _json_of(resp)
                pwd_page = _page_type(pwd_payload)
                if pwd_page in ("add_phone", "add_phone_required"):
                    raise _RenewError("phone_required", "该账号要求手机号验证，无法自动完成", retryable=False)
                # 6. TOTP 2FA
                verified, _mfa1 = _mfa_verify_if_needed(ctx, pwd_payload, secret, force=True)
                # 6.5 邮箱验证码：若 OpenAI 要求输入邮箱验证码，用「收件链接」自动读取并提交
                if _page_type(verified) in ("email_otp_verification", "email_verification"):
                    verified = _complete_email_otp(ctx, verified, email, device_id, inbox,
                                                   baseline=inbox_baseline, not_before=email_submitted_at)
                    otp_done = True
                    verified, _ = _mfa_verify_if_needed(ctx, verified, secret, force=True)

        # 7. workspace 选择（团队号）
        if _page_type(verified) == "workspace_select" or "workspace/select" in (_next_hop(verified) or ""):
            ws_id = ""
            try:
                raw = ""
                for cookie in sess.cookies.jar:
                    if str(getattr(cookie, "name", "") or "") == AUTH_SESSION_COOKIE_NAME:
                        raw = str(getattr(cookie, "value") or "")
                        break
                if raw:
                    seg = raw.split(".")[0] + "=" * (-len(raw.split(".")[0]) % 4)
                    payload = json.loads(base64.urlsafe_b64decode(seg))
                    wl = payload.get("workspaces") or []
                    if isinstance(wl, list) and wl and isinstance(wl[0], dict):
                        ws_id = str(wl[0].get("id") or "")
            except Exception:
                ws_id = ""
            if not ws_id:
                raise _RenewError("workspace_missing", "需要选择 workspace，但无法从 Cookie 中解析", retryable=False)
            resp = ctx.post_auth_json(AUTH_ORIGIN + "/api/accounts/workspace/select", {"workspace_id": ws_id},
                                      referer=AUTH_ORIGIN + "/sign-in-with-chatgpt/consent", step="workspace/select")
            merged = dict(verified)
            merged.update(_json_of(resp) or {})
            loc = ""
            try:
                loc = str(getattr(resp, "headers", {}).get("location") or "")
            except Exception:
                pass
            if loc:
                merged["continue_url"] = _resolve_url(loc)
            verified = merged

        # 8. 逐跳跟随到 NextAuth 回调
        hop = _next_hop(verified, pwd_payload)
        if not hop:
            raise _RenewError("next_hop_missing", "登录流程未返回下一步地址", retryable=False)
        current = _resolve_url(hop)
        callback_url = ""
        for _hop in range(12):
            if CALLBACK_PATH in current and current.startswith("https://chatgpt.com"):
                callback_url = current
                break
            host = urllib.parse.urlparse(current).netloc.lower()
            if "email-verification" in current:
                if not otp_done:
                    verified = _complete_email_otp(ctx, verified, email, device_id, inbox)
                    otp_done = True
                    hop2 = _next_hop(verified)
                    if hop2:
                        current = _resolve_url(hop2)
                        continue
                raise _RenewError("email_otp_required", "该账号此次登录被 OpenAI 要求输入「邮箱验证码」，自动取码未完成，请稍后再试", retryable=True)
            resp = ctx.req("GET", current, ctx._nav_headers("https://chatgpt.com/", host.endswith("auth.openai.com")),
                           allow_redirects=False)
            status = int(getattr(resp, "status_code", 0) or 0)
            location = str(getattr(resp, "headers", {}).get("location") or getattr(resp, "headers", {}).get("Location") or "")
            if location:
                nxt = _resolve_url(location)
                if CALLBACK_PATH in nxt:
                    callback_url = nxt
                    break
                current = nxt
                continue
            if status in (200, 201, 204):
                raise _RenewError("callback_interrupted", "回调跟随中断（停在 " + (urllib.parse.urlparse(current).path or "/") + "）", retryable=False)
            ctx._raise(resp, "回调跟随", extra_retry=True)
            raise _RenewError("callback_interrupted", "回调跟随中断 HTTP %d" % status, retryable=False)
        if not callback_url:
            raise _RenewError("callback_interrupted", "回调跟随超过 12 跳", retryable=False)

        # 9. 消费回调，NextAuth 下发会话 Cookie
        resp = ctx.req("GET", callback_url, ctx._nav_headers(AUTH_ORIGIN + "/", False), allow_redirects=True)
        ctx._raise(resp, "消费回调", extra_retry=True)

        # 10. 读取 session，拿 accessToken
        session_token = _collect_session_token(sess.cookies.jar)
        if not session_token:
            raise _RenewError("cookie_missing", "登录完成后未拿到 session Cookie", retryable=False)
        resp = ctx.req("GET", "https://chatgpt.com/api/auth/session", ctx._nextauth_headers(), allow_redirects=True)
        ctx._raise(resp, "读取 session", extra_retry=True)
        data = _json_of(resp)
        new_token = str(data.get("accessToken") or "")
        if not new_token:
            raise _RenewError("session_missing", "session 接口未返回 accessToken", retryable=False)
        expires = data.get("expires")
        return {
            "ok": True,
            "token": new_token,
            "session_token": session_token,
            "expires": expires if isinstance(expires, str) else "",
            "user": data.get("user") if isinstance(data.get("user"), dict) else {},
        }
    except _RenewError as e:
        return {"ok": False, "code": e.code, "message": e.message, "retryable": bool(e.retryable)}


def install_curl_cffi():
    """自动安装可选依赖 curl_cffi（pip）。"""
    import subprocess
    try:
        proc = subprocess.run([sys.executable, "-m", "pip", "install", "curl_cffi"],
                              capture_output=True, text=True, timeout=420)
    except Exception as e:
        return False, "安装命令执行失败: %s" % e
    global CURL_CFFI_OK, _cffi_requests
    try:
        from curl_cffi import requests as _cffi_requests  # noqa
        CURL_CFFI_OK = True
    except Exception:
        CURL_CFFI_OK = False
    return CURL_CFFI_OK, ("pip exit=%d\n" % proc.returncode) + ((proc.stdout or "") + (proc.stderr or ""))[-800:]


# ======================================================================
# 四、本地 HTTP 服务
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
            self._json(200, {"ok": True, "name": "plus-trial-helper", "port": PORT, "features": ["trial-check", "image-gen", "chat", "memory-set", "token-refresh", "inbox-otp", "email-otp-renew"]})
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
        elif path == "/api/inbox-otp":
            inbox = str(body.get("inbox") or "").strip()
            email = str(body.get("email") or "").strip()
            try:
                result = fetch_inbox_codes(inbox, email)
            except Exception as e:
                result = {"ok": False, "code": "upstream_error", "message": "查询异常：" + _short(str(e) or type(e).__name__, 120), "retryable": True}
            self._json(200, result)
        elif path == "/api/token-refresh":
            email = str(body.get("email") or "").strip()
            password = str(body.get("password") or "")
            secret = str(body.get("secret") or "").strip()
            inbox = str(body.get("inbox") or "").strip()
            mode = str(body.get("mode") or "password").strip().lower()
            proxy = body.get("proxy")
            proxy = "" if proxy is False else (str(proxy) if isinstance(proxy, str) and proxy.strip() else None)
            try:
                result = token_renew(email, password, secret, proxy, inbox, mode=mode)
            except Exception as e:  # 兜底：不让单个异常打断服务
                result = {"ok": False, "code": "upstream_error", "retryable": True,
                          "message": "本地服务异常：" + _short(str(e) or type(e).__name__, 120)}
            self._json(200, result)
        elif path == "/api/install-dep":
            ok, output = install_curl_cffi()
            self._json(200, {"ok": bool(ok), "available": CURL_CFFI_OK, "output": _short(output, 600)})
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
    print("  提供能力：Plus 试用查询 / 在线生图 / 提示词优化 / 关闭记忆 / 换新 Token")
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