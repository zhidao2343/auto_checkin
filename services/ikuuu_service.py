# services/ikuuu_service.py
import json
import os
import re
from typing import Any, Dict, List

from .base_service import CheckinService


NEW_ACCOUNT_RE = re.compile(r"^\s*(?:(?:set-)?cookie\s*:|[A-Za-z0-9_.\-]+\s*=)", re.I)
PSEUDO_HEADER_RE = re.compile(
    r"(?i)\b(?:set-cookie|cookie|host|referer|origin|user-agent|connection|cache-control)\s*:")


class IkuuuService(CheckinService):
    """iKuuu 签到服务（基于 Cookie 认证）。"""

    _retry_config = {
        "enabled": True,
        "max_retries": 2,
        "delay": 5,
    }

    def __init__(self):
        super().__init__()
        self.base_url = os.environ.get("IKUUU_BASE_URL", "https://ikuuu.org").rstrip("/")
        print(f"ikuuu baseurl = {self.base_url}")

    # ikuuu 是 PHP/ThinkPHP 系：只发个裸 POST 不带浏览器头，一律被当成游客 -> 重定向到登录页。
    @staticmethod
    def _build_headers(base_url, cookie):
        headers = {
            "accept": "application/json, text/plain, */*",
            "accept-language": "zh-CN,zh;q=0.9,en;q=0.8",
            "x-requested-with": "XMLHttpRequest",
            "sec-fetch-mode": "cors",
            "sec-fetch-site": "same-origin",
            "sec-fetch-dest": "empty",
            "cookie": cookie,
            "referer": f"{base_url}/user",
            "origin": base_url,
        }
        return headers

    @property
    def service_name(self) -> str:
        return "iKuuu"

    def get_account_configs(self) -> List[Dict[str, Any]]:
        """从环境变量解析 iKuuu 账号配置（Cookie 方式）。"""
        # 两个 secret 各自解析后合并：不要用 "||" 拼成一串再解析，
        # parse_cookies 里的 NEW_ACCOUNT_RE 会把 "name=" 开头的串也当成
        # "Cookie:" 前缀格式，导致 "||" 分隔失效、两个账号被揉成一条。
        cookies: List[str] = []
        for _env in ("IKUUU_COOKIE", "IKUUU_COOKIE_2"):
            _raw = os.environ.get(_env, "")
            if _raw:
                cookies.extend(IkuuuService.parse_cookies(_raw))
        if not cookies:
            raise ValueError("iKuuu cookie (IKUUU_COOKIE) 未配置！")
        if not cookies:
            raise ValueError("iKuuu cookie 解析失败，请检查 IKUUU_COOKIE 格式！")

        configs: List[Dict[str, Any]] = []
        for cookie in cookies:
            account_id = self._account_label(cookie)
            configs.append(
                {
                    "cookie": cookie,
                    "account_id": account_id,
                    "base_url": self.base_url,
                }
            )
        return configs

    @staticmethod
    def parse_cookies(raw: str) -> List[str]:
        """把 IKUUU_COOKIE 原文拆成多条「账号 cookie」。

        两种输入都能吃:
          1. 旧格式：多条 cookie 用 `||` 分隔。
          2. 浏览器整段复制：一段是 `Cookie: PHPSESSID=..; session=..`，可重复多段。

        关键修复：旧实现无条件按 `||` 切分，而浏览器从 DevTools 复制出来的
        session 值本身就是 base64/URL 编码串，里面天然带 `||`，于是本来一个
        账号会被切成 6 段残缺 cookie（这正是"所有账号都显示 PHPSESSID=.."的
        根因）。现在只有在整串里出现 `Cookie:`/`Set-Cookie:` 前缀时才按它分段，
        否则才退回 `||` 分隔。
        """
        norm = raw.replace("\r", "\n")
        if NEW_ACCOUNT_RE.search(norm):
            chunks = [c.strip() for c in
                      re.split(r"(?m)(?=\s*(?:set-)?cookie\s*:)", norm, flags=re.I)
                      if c.strip()]
        else:
            chunks = [c.strip() for c in norm.split("||") if c.strip()]

        out = []
        for chunk in chunks:
            chunk = PSEUDO_HEADER_RE.sub(" ; ", chunk)
            parts = []
            for seg in chunk.replace("\n", ";").split(";"):
                seg = seg.strip()
                if not seg or "=" not in seg:
                    continue
                name = seg.split("=", 1)[0].strip()
                if not name:
                    continue
                parts.append(seg)
            if parts:
                out.append("; ".join(parts))
        return out

    @staticmethod
    def _account_label(cookie: str) -> str:
        """生成稳定、可读、又不泄露登录态的账号标识。

        旧实现直接取 cookie 前 10 个字符，iKuuu 的 cookie 开头通常是
        `PHPSESSID=xxxxxxxxxx`，结果所有账号都显示成同一个 "PHPSESSID=.."，
        而且这个标识本身不含登录态，换 cookie 也看不出区别。
        现在对每个 cookie 值取 sha1 短哈希再按名字排序拼接，
        既不会显示登录态，不同账号也必然不同。
        """
        import hashlib

        items = []
        for seg in cookie.split(";"):
            seg = seg.strip()
            if not seg or "=" not in seg:
                continue
            name, val = seg.split("=", 1)
            name = name.strip()
            # 过滤掉浏览器复制时夹带的伪头 (Cookie: / Host: / ...)
            if name.lower() in ("cookie", "host", "referer", "origin",
                                "user-agent", "connection"):
                continue
            h = hashlib.sha1(val.encode("utf-8")).hexdigest()[:5]
            items.append((name.lower(), h))

        items.sort()
        if items:
            return "ck:" + "".join(h for _, h in items)[:10] + ".."
        return "ck:unknown.."

    def _is_already_checked_in(self, result: Dict[str, Any]) -> bool:
        """判断是否已经签到过。"""
        if not isinstance(result, dict):
            return False

        message = str(result.get("message", ""))
        if "\u5df2\u7ecf\u7b7e\u5230" in message or "\u5df2\u7b7e\u5230\u8fc7" in message:
            return True

        checkin_response = result.get("checkin_response")
        if isinstance(checkin_response, dict):
            response_msg = str(
                checkin_response.get("msg") or checkin_response.get("message") or ""
            )
            return "\u5df2\u7ecf\u7b7e\u5230" in response_msg or "\u5df2\u7b7e\u5230\u8fc7" in response_msg

        return False

    def login(self, account_config: Dict[str, Any]) -> bool:
        """iKuuu 基于 cookie，无需登录步骤。"""
        return True

    def _parse_checkin_json(self, response: Any, content_type: str) -> Dict[str, Any]:
        """容错解析签到响应：优先按 JSON 解析正文，不只依赖 Content-Type。"""
        try:
            checkin_data = response.json()
        except ValueError:
            try:
                checkin_data = json.loads(response.text)
            except ValueError as exc:
                if response.status_code == 200 and "<html" in response.text.lower():
                    raise ValueError(
                        "服务端返回HTML页面而非JSON，cookie可能已过期，请更新 IKUUU_COOKIE"
                    ) from exc
                raise ValueError(
                    f"服务端返回无法解析的响应(status={response.status_code}, type={content_type})，"
                    "请检查 IKUUU_BASE_URL 和 IKUUU_COOKIE 配置"
                ) from exc

        if not isinstance(checkin_data, dict):
            raise ValueError("签到响应格式异常，预期为 JSON 对象")

        return checkin_data

    def do_checkin(self, account_config: Dict[str, Any]) -> Dict[str, Any]:
        """执行 iKuuu 签到，通过 POST 请求并附带 Cookie。"""
        checkin_url = f"{account_config['base_url']}/user/checkin"
        print(f"      checkin_url = {checkin_url}")

        headers = self._build_headers(account_config["base_url"], account_config["cookie"])

        # 关键: 不要让 requests 自动跟随 302。未登录时 /user/checkin 会 302 到
        # /auth/login，跟随之后拿到的是 200 的登录页 HTML，反而看不出真正的失败原因。
        response = self.make_request("POST", checkin_url, headers=headers,
                                     allow_redirects=False)

        if response.status_code in (301, 302, 303, 307, 308):
            location = response.headers.get("Location", "")
            print(f"      [诊断] {response.status_code} 重定向 -> {location}")
            print("      [诊断] 这是未登录/登录态失效的信号（cookie 过期，或复制时漏了 session 项）")
            raise ValueError(
                f"iKuuu 签到被重定向到 {location or '登录页'}，cookie 无效或已过期，"
                "请更新 IKUUU_COOKIE"
            )

        content_type = response.headers.get("Content-Type", "")
        if "application/json" not in content_type:
            body_preview = response.text[:300].replace("\n", " ").strip()
            print(f"      [诊断] 响应状态码: {response.status_code}")
            print(f"      [诊断] Content-Type: {content_type}")
            print(f"      [诊断] 响应内容前300字符: {body_preview}")

        checkin_data = self._parse_checkin_json(response, content_type)

        raw_ret = checkin_data.get("ret", -1)
        try:
            ret = int(raw_ret)
        except (TypeError, ValueError):
            ret = -1

        message = str(checkin_data.get("msg") or checkin_data.get("message") or "签到失败")
        already_checked = "\u5df2\u7ecf\u7b7e\u5230" in message or "\u5df2\u7b7e\u5230\u8fc7" in message
        success = (ret == 1) or already_checked

        print(f"      ret = {ret}{'-成功' if success else '-失败'}")
        print(f"      msg = {message}")

        if already_checked and ret != 1:
            print("      [处理] 检测到已签到，按成功处理并停止重试")

        return {
            "success": success,
            "message": message,
            "checkin_response": checkin_data,
            "already_checked_in": already_checked,
            "ret": ret,
        }

    def get_usage_info(self, account_config: Dict[str, Any]) -> Dict[str, Any]:
        """iKuuu 用量信息暂无公开 API，返回 None。"""
        return None
