#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ikuuu_cookie_check.py — 只用你的 IKUUU_COOKIE 做一次「只读」健康检查，不做签到、不打点。

用法:
    python ikuuu_cookie_check.py                 # 从环境变量 IKUUU_COOKIE 读取
    python ikuuu_cookie_check.py "PHPSESSID=..; .."   # 直接传 cookie
    python ikuuu_cookie_check.py -f cookie.txt   # 从文件读第一行

输出每行 = 一个账号的健康结论，绝不打印完整 cookie。
"""
import os
import re
import sys
import ssl
import time
import socket
import requests

DEFAULT_BASE = "https://ikuuu.org"
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36")

BROWSER_HEADERS = {
    "user-agent": UA,
    "accept": "application/json, text/plain, */*",
    "accept-language": "zh-CN,zh;q=0.9,en;q=0.8",
    "x-requested-with": "XMLHttpRequest",
    "sec-fetch-mode": "cors",
    "sec-fetch-site": "same-origin",
    "sec-fetch-dest": "empty",
    "referer": f"{DEFAULT_BASE}/user",
    "origin": DEFAULT_BASE,
}

# ikuuu 是 PHP/ThinkPHP 系：PHPSESSID 只是会话 ID，登录态真正存在 session 类 cookie 里。
# 坑：document.cookie 读不到 HttpOnly 的 cookie，只填 PHPSESSID 往往登不上。
SESSION_COOKIE_NAMES = ("laravel_session", "session", "think_", "remember_", "_session", "s=")

# 这些是需要登录才能拿到的只读接口，用来判断 cookie 是否有效
PROBE_PATHS = [
    "/user/checkin",   # 登录状态可读；未登录会被 302 到 /auth/login
    "/user/info",
    "/user/status",
]


def _plain_cookie_value(cookie_header, key):
    """从 `k1=v1; k2=v2` 里取出 key 的原始值（不带 Host/Path）。"""
    for part in cookie_header.split(";"):
        part = part.strip()
        if part.startswith(key + "="):
            return part[len(key) + 1:]
    return None


def _session_jar(cookie_header):
    """把 cookie 头塞进 requests jar（带正确 domain/Path），等价于浏览器的 cookie。"""
    jar = requests.cookies.RequestsCookieJar()
    for part in cookie_header.split(";"):
        part = part.strip()
        if not part or "=" not in part:
            continue
        name, val = part.split("=", 1)
        name, val = name.strip(), val.strip()
        if not name:
            continue
        # 浏览器复制过来的 session 值常是 URL 编码的(%2F%3D...), 请求时必须还原,
        # 否则服务端把它当成另一个全新 session -> 看起来永远没登录。
        val = requests.utils.unquote(val)
        try:
            # http.cookiejar.CookieJar.set(key, value, **attrs)
            jar.set(name, val, domain="ikuuu.org", path="/", secure=False)
        except Exception:
            continue
    return jar


def parse_cookie_string(raw):
    """把 IKUUU_COOKIE 原始串拆成多条账号 cookie。

    两种输入都能吃:
      1. 旧格式：多条 cookie 用 `||` 分隔。
      2. 浏览器整段复制：一段是 `Cookie: PHPSESSID=..; session=..`（可重复多段）。
         分段依据是「又出现 Cookie: 开头」，所以 session 值里夹带的 || 不会被误拆。
    """
    pseudo = re.compile(
        r"^(cookie|set-cookie|host|referer|origin|user-agent|connection|cache-control)\s*:",
        re.I)
    norm = raw.replace("\r", "\n")
    # 判断是哪种输入：出现「Cookie:」就当浏览器整段复制，否则退回 || 分隔
    if re.search(r"(?m)^\s*Cookie\s*:", norm, re.I):
        chunks = [c.strip() for c in
                  re.split(r"(?m)(?=\s*Cookie\s*:)", norm) if c.strip()]
    else:
        chunks = [c.strip() for c in norm.split("||") if c.strip()]

    out = []
    for chunk in chunks:
        # 去掉浏览器复制时夹带的伪头 (Cookie: / Host: / Referer: ...)
        chunk = re.sub(r"(?i)\b(cookie|set-cookie|host|referer|origin|user-agent|"
                       r"connection|cache-control)\s*:", " ; ", chunk)
        keep = []
        for seg in chunk.replace("\n", ";").split(";"):
            seg = seg.strip()
            if not seg or "=" not in seg:
                continue
            name = seg.split("=", 1)[0].strip()
            if not name or pseudo.match(seg):
                continue
            keep.append(seg)
        if keep:
            out.append("; ".join(keep))
    return out


def diagnose(base, cookie_header, label, timeout=15):
    """返回 (verdict, detail_lines)。verdict ∈ {EXPIRED, NOT_LOGIN, OK, NETWORK, UNKNOWN}"""
    details = []
    base = base.rstrip("/")
    host = base.split("//")[-1].split("/")[0]
    B = dict(BROWSER_HEADERS)
    B["referer"] = f"{base}/user"
    B["origin"] = base

    # 1) 域名 / TLS 是否活着
    try:
        ip = socket.gethostbyname(host)
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        s = ctx.wrap_socket(socket.socket(), server_hostname=host)
        s.settimeout(6)
        s.connect((host, 443))
        s.close()
        details.append(f"域名 {host} -> {ip}，TLS 正常")
    except Exception as exc:
        return "NETWORK", details + [f"域名 {host} 连不上: {type(exc).__name__}: {exc}"]

    sess = requests.Session()
    sess.trust_env = False
    sess.headers.update({k: v for k, v in B.items() if k != "referer"})
    sess.cookies = _session_jar(cookie_header)

    final_urls, redirect_to_login, got_json = [], False, None

    for path in PROBE_PATHS:
        try:
            r = sess.post(f"{base}{path}", timeout=timeout,
                          headers={"referer": f"{base}/user", "origin": base})
        except Exception as exc:
            details.append(f"POST {path} 请求异常: {type(exc).__name__}: {exc}")
            continue

        final_urls.append(r.url)
        # 不要只信 response.history（requests 对同域跳转会把它丢掉），直接看最终落地 URL
        for u in [h.url for h in r.history] + [r.url]:
            if "/login" in u or "/auth/" in u:
                redirect_to_login = True
        if "/login" in r.url:
            landing_login = r.url
        ctype = (r.headers.get("content-type") or "").lower()
        body = r.text or ""
        details.append(f"POST {path} -> {r.status_code} ctype={ctype or '∅'} "
                       f"len={len(body)} final={r.url}")

        if r.status_code in (401, 403):
            return "NOT_LOGIN", details + ["接口拒绝访问(401/403)"]

        if "json" in ctype:
            got_json = (path, r.status_code, body[:120].replace("\n", " "))
            break

        if ctype in ("text/html", "application/xhtml+xml") and len(body) > 3000:
            if redirect_to_login:
                return "EXPIRED", details + [
                    f"被重定向到 {r.url}，说明登录态已失效（cookie 过期 / 被换站 / 复制时漏了 HttpOnly 项）",
                    "修复: 浏览器重新登录 -> DevTools > Network > 点开 /user 请求 -> "
                    "Request Headers 里复制 Cookie: 后面整行 -> 覆盖 GitHub 的 IKUUU_COOKIE secret",
                    "注意: 必须带 HttpOnly 的 session 项，只填 PHPSESSID 通常无效",
                ]
            return "NOT_LOGIN", details + [
                f"{path} 直接返回了登录页 HTML，cookie 没带登录态"
            ]

    if got_json:
        path, code, head = got_json
        low = (got_json[2]).lower()
        if any(k in low for k in ("未登录", "登录", "login", "token", "unauthori", "expire")):
            return "NOT_LOGIN", details + [f"{path} 返回 JSON 但内容要求登录: {head}"]
        return "OK", details + [f"{path} 返回 JSON: {head}"]

    if redirect_to_login:
        return "EXPIRED", details + ["所有探测接口都被重定向到登录页"]
    return "UNKNOWN", details + ["没有拿到 JSON，也没被重定向，可能是接口路径已变更"]


VERDICT_ICON = {
    "OK": "✅ 有效",
    "EXPIRED": "❌ cookie 已失效(登录态过期)",
    "NOT_LOGIN": "❌ cookie 不携带登录态",
    "NETWORK": "🌐 域名/网络不通",
    "UNKNOWN": "⚠️ 状态不明",
}


def main():
    raw = ""
    if len(sys.argv) > 1:
        arg = sys.argv[1]
        if arg.startswith("-f") and len(sys.argv) > 2:
            with open(sys.argv[2], "r", encoding="utf-8") as f:
                raw = f.read()
        elif os.path.isfile(arg):
            with open(arg, "r", encoding="utf-8") as f:
                raw = f.read()
        else:
            raw = arg
    if not raw:
        raw = os.environ.get("IKUUU_COOKIE", "")
    if not raw.strip():
        print("没有提供 cookie。用法: IKUUU_COOKIE=... python ikuuu_cookie_check.py")
        return 2

    base = os.environ.get("IKUUU_BASE_URL", DEFAULT_BASE)
    cookies = parse_cookie_string(raw)
    print(f"共 {len(cookies)} 个账号，目标域名 {base}\n")

    rc = 0
    for i, ck in enumerate(cookies, 1):
        label = ck[:16] + "..."
        pss = _plain_cookie_value(ck, "PHPSESSID")
        print(f"账号#{i} ({label}) PHPSESSID={'有' if pss else '无'}")
        if not pss:
            print("  ⚠️ 这条 cookie 里没有 PHPSESSID，基本等于没带登录态")
            rc = 1
            continue
        names = [x.split("=", 1)[0].strip().lower() for x in ck.split(";") if "=" in x]
        if not any(any(k in n for k in SESSION_COOKIE_NAMES) for n in names):
            print("  ⚠️ 没看到 session 类 cookie —— 多半是用 document.cookie 复制的，"
                  "HttpOnly 的登录态被漏掉了。")
            print("     正确取法: DevTools > Network > 点开 /user 请求 > "
                  "Request Headers > 复制 Cookie: 后面整行（含 HttpOnly 项）")
        print()
        try:
            verdict, details = diagnose(base, ck, label)
        except Exception as exc:
            verdict, details = "UNKNOWN", [f"检查过程异常: {exc}"]
        print(f"  => {VERDICT_ICON.get(verdict, verdict)}")
        for d in details:
            print(f"     - {d}")
        if verdict != "OK":
            rc = 1
        print()
        time.sleep(1)
    return rc


if __name__ == "__main__":
    sys.exit(main())
