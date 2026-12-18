#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Plus 试用查询 · 本地中转服务
================================
为《GPT账号管理工具.html》提供 ChatGPT 账号权益接口（accounts/check）的只读查询转发。

特点：
- 只监听本机 127.0.0.1:8765，不对局域网/外网开放；
- 不保存、不打印、不记录任何账号、密码或 Token；
- 只做一件事：把页面提交的 Token 作为 Bearer 头转发给 chatgpt.com 的权益查询接口，把结果原样返回给页面。

用法：双击同目录的「启动Plus试用查询.bat」，保持弹出的窗口开着即可；关闭窗口（或 Ctrl+C）即停止服务。
"""
import json
import os
import sys
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOST = "127.0.0.1"
PORT = 8765
UPSTREAM = "https://chatgpt.com/backend-api/accounts/check/v4-2023-04-27"
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
MAX_BODY = 64 * 1024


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


class Handler(BaseHTTPRequestHandler):
    server_version = "PlusTrialHelper/1.0"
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
        self.wfile.write(data)

    def do_OPTIONS(self):
        self.send_response(204)
        self._cors()
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path in ("/ping", "/"):
            self._json(200, {"ok": True, "name": "plus-trial-helper", "port": PORT})
        else:
            self._json(404, {"ok": False, "error": "not_found"})

    def do_POST(self):
        path = self.path.split("?", 1)[0]
        if path != "/api/trial-check":
            self._json(404, {"ok": False, "error": "not_found"})
            return
        try:
            length = int(self.headers.get("Content-Length") or 0)
            if length <= 0 or length > MAX_BODY:
                raise ValueError("bad length")
            body = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
        except Exception:
            self._json(400, {"ok": False, "error": "bad_request"})
            return
        token = str(body.get("token") or "").strip()
        if not token or any(c in token for c in "\r\n"):
            self._json(400, {"ok": False, "error": "missing_token"})
            return

        req = urllib.request.Request(
            UPSTREAM,
            headers={
                "Authorization": "Bearer " + token,
                "Accept": "application/json",
                "User-Agent": UA,
                "Referer": "https://chatgpt.com/",
                "Origin": "https://chatgpt.com",
            },
        )
        try:
            with _opener.open(req, timeout=20) as resp:
                raw = resp.read().decode("utf-8", "replace")
                try:
                    data = json.loads(raw)
                except Exception:
                    data = None
                self._json(
                    200,
                    {
                        "ok": True,
                        "status": resp.status,
                        "json": data,
                        "text": "" if data is not None else raw[:300],
                    },
                )
        except urllib.error.HTTPError as e:
            raw = ""
            try:
                raw = e.read().decode("utf-8", "replace")
            except Exception:
                pass
            data = None
            try:
                data = json.loads(raw)
            except Exception:
                pass
            self._json(
                200,
                {
                    "ok": True,
                    "status": e.code,
                    "json": data,
                    "text": "" if data is not None else raw[:300],
                },
            )
        except Exception as e:
            self._json(
                200,
                {
                    "ok": False,
                    "error": "upstream_error",
                    "message": "连接 ChatGPT 接口失败：" + (str(e)[:120] or type(e).__name__),
                },
            )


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
    print("  Plus 试用查询 · 本地中转服务 已启动")
    print("  监听地址：http://%s:%d" % (HOST, PORT))
    if PROXY:
        print("  使用系统代理：%s" % PROXY)
    print("  说明：仅本机可访问；不保存、不打印任何 Token 或账号信息。")
    print("  请保持本窗口开着，回到「GPT账号管理工具」页面点击查询。")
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