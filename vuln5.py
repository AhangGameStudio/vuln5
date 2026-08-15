#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
vuln5 — 专项漏洞 PoC 扫描工具(基于 poc.md 三段式构造原理)
================================================================
设计要点:
  1. 三段式 POC 构造(取自 poc.md): method → 变量化 path → 特征匹配(regex/word)
  2. 默认 2 秒 1 个 POC 全局限速(并发 Worker Pool, 可 --delay 调整)
  3. 请求准确不作假:
     - GBK/GB2312/GB18030/CP936 → UTF-8 自动转码
     - YAML 数字 header 强制转字符串; raw 相对路径拼接目标主机
     - http://{{BaseURL}} 双 scheme 修正; 模板请求超时封顶 6s
     - 范围守卫: 只允许请求目标主机, 拒绝越权第三方
  4. 零误报铁律(复用 vuln4 沉淀 + v5.1 加固):
     ① OAST(interactsh_*) 匹配器未接 OAST 一律不命中
     ② 通用错误页内容不作证据(纯 status 匹配器例外)
     ③ URL 编码反射剔除: 特征仅出现在编码回显(如 ASP.NET
        <form action="?id=%3becho+marker">) → 参数反射非执行 → 误报
     ④ 命中二次确认: 整链重发一致 + 剔除攻击特征的无害基线不命中
     ⑤ 探测基线也命中 → 页面固有内容 → 误报剔除
  5. 命中输出: 红色标注漏洞名称 + 附上返回数据(body 预览) + 危害数据
  6. 扫描完成后: 终端输出复现指引, 并生成
     E:/AI-Tools/vuln5/out/专项指引报告.txt

用法:
  python vuln5.py                          # 交互: 请输入目标URL
  python vuln5.py <URL>                    # 直接指定目标
  python vuln5.py <URL> --delay 2 -c 3     # 限速间隔(秒)/并发数
  python vuln5.py <URL> --pocs-dir 目录 [--max-pocs N] [--severity crit,high]
  python vuln5.py <URL> -v                 # 详细过程
依赖: Python3 + requests + pyyaml
"""
import argparse
import json
import os
import random
import re
import string
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urlparse, urlencode, parse_qsl, urlunparse

try:
    import requests
    import urllib3
except ImportError:
    print("[检测异常中断] 缺少依赖: requests (请执行 pip install requests)")
    sys.exit(3)
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

try:
    import yaml as _yaml
    HAS_YAML = True
except ImportError:
    _yaml = None
    HAS_YAML = False

for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

VERSION = "v5.1-url-echo-fix-20260815"
TIMEOUT = 10
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/124.0 Safari/537.36")
NO_CACHE = {"Cache-Control": "no-cache", "Pragma": "no-cache"}

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_POC_DIR = os.path.join(BASE_DIR, "pocs")
OUT_DIR = os.path.join(BASE_DIR, "out")
REPORT_FILE = os.path.join(OUT_DIR, "专项指引报告.txt")
DEFAULT_INTERVAL = 2.0          # 默认 2 秒 1 个 POC
DEFAULT_WORKERS = 3
MAX_STEPS_PER_REQUEST = 60      # 单个模板请求展开 path 列表的安全上限(防恶意膨胀)

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
_SEV_ZH = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危", "info": "信息"}

POC_PARAM = "id"
POC_TARGET_HOST = ""            # 范围守卫: 模板请求只允许访问该主机

# 攻击特征 token(用于无害基线归因差分)
_ATTACK_TOKENS = ("|wget", "|curl", "|nc ", "|id", "|whoami", ";id", ";whoami",
                  ";echo", "|echo", ";cat", "|cat", ";ls", "|ls", ";dir", "|dir",
                  ";ping", "|ping", ";sleep", ";print", ";printf", ";python", ";perl",
                  ";php", ";bash", "|bash", "/bin/sh", "/bin/bash", "cmd.exe", "powershell",
                  "`id`", "$(id)", "${jndi", "<script", "<svg", "<img", "onerror",
                  "alert(", "../../", "..%2f", "{{", "' or ", '" or ', "1=1",
                  "sleep(", "benchmark(", "union select", "select ",
                  # v5.1 加固: 命令注入分隔符变体(&&/||/&/编码)与常见命令
                  "&&echo", "||echo", "&echo", "&&id", "||id", "&id",
                  ";wget", ";curl", ";type", "|type", ";more", "|more", ";hostname",
                  "|hostname", ";env", "|env", ";uname", "|uname", ";pwd", "|pwd",
                  ";ver", ";findstr", ";nslookup", "|nslookup", ";dig", "|dig",
                  ";ps", "|ps", "certutil", "sh -c", "cmd /c", "${IFS}",
                  "%3becho", "%7cecho", "%26echo", "%3bid", "%7cid", "%0a", "%0d%0a")

# ─── 终端颜色(命中用红色标注) ────────────────────────────────
if os.name == "nt":
    os.system("")               # 启用 Windows 10+ ANSI 支持
_USE_COLOR = sys.stdout.isatty()


def _c(code, s):
    return f"\033[{code}m{s}\033[0m" if _USE_COLOR else s


def RED(s):
    return _c("91", s)


def BOLD_RED(s):
    return _c("1;91", s)


def YELLOW(s):
    return _c("93", s)


def GREEN(s):
    return _c("92", s)


def CYAN(s):
    return _c("96", s)


# ─── 通用错误页特征(内容不能作为漏洞证据) ────────────────────
_GENERIC_ERROR_RE = [
    r"<title>\s*(404|403|500|502|503)\s+(not found|forbidden|internal server error|bad gateway)</title>",
    r"404\s*-\s*(page|file|not found)",
    r"the requested (url|resource) was not found",
    r"nginx[^<]{0,40}404",
    r"iis\s*7\.?\d?\s*detailed error",
    r"apache[^<]{0,40}404",
    r'"timestamp"\s*:\s*"[^"]+"\s*,\s*"status"\s*:\s*[45]\d{2}',
    r'\{\s*"status"\s*:\s*[45]\d{2}\s*,\s*"error"',
    r"\{\s*\"code\"\s*:\s*[45]\d{2}",
]

# ─── HTTP 核心(超时/重试/转码/防缓存) ────────────────────────
def decode_body(b, content_type):
    cs = ""
    m = re.search(r'charset\s*=\s*["\']?([a-zA-Z0-9_-]+)', content_type or "", re.I)
    if m:
        cs = m.group(1).lower()
    if not cs and b:
        m2 = re.search(rb'<meta[^>]+charset\s*=\s*["\']?([a-zA-Z0-9_-]+)', b[:2048], re.I)
        if m2:
            cs = m2.group(1).decode(errors="replace").lower()
    if cs in ("gbk", "gb2312", "gb18030", "cp936"):
        try:
            return b.decode("gbk", errors="replace")
        except Exception:
            pass
    return b.decode("utf-8", errors="replace")


def http_request(method, url, headers=None, data=None, timeout=TIMEOUT, retries=1):
    """发送请求, 返回 dict; status_code==0 表示网络失败"""
    hdrs = {"User-Agent": UA, "Accept": "*/*", "Connection": "close"}
    hdrs.update(NO_CACHE)
    for k, v in (headers or {}).items():
        hdrs[k] = str(v)        # YAML 数字 header 强制转字符串, 防止 requests 抛异常
    last_err = ""
    for i in range(retries + 1):
        try:
            resp = requests.request(method, url, headers=hdrs, data=data,
                                    timeout=(3.05, timeout), allow_redirects=True, verify=False)
            return {"status_code": resp.status_code,
                    "headers": dict(resp.headers),
                    "body": decode_body(resp.content, resp.headers.get("Content-Type", "")),
                    "body_bytes": resp.content,
                    "url": resp.url,
                    "elapsed": resp.elapsed.total_seconds()}
        except requests.exceptions.Timeout:
            last_err = "timeout"
            if i >= retries:
                break
        except requests.exceptions.SSLError:
            last_err = "ssl"
            if i >= retries:
                break
        except Exception as e:
            last_err = str(e)[:80]
            if i >= retries:
                break
        time.sleep(0.3)
    return {"status_code": 0, "headers": {}, "body": "", "body_bytes": b"",
            "url": url, "elapsed": 0.0, "error": last_err}


def clean_text(html):
    s = re.sub(r"(?is)<(script|style)[^>]*>.*?</\1>", " ", html or "")
    s = re.sub(r"(?s)<[^>]+>", " ", s)
    s = re.sub(r"\s+", " ", s)
    return s.strip().lower()


def is_generic_error(status_code, body):
    if status_code < 400:
        return False
    low = (body or "")[:4000].lower()
    return any(re.search(p, low) for p in _GENERIC_ERROR_RE)


def root_of(url):
    p = urlparse(url)
    return f"{p.scheme}://{p.netloc}"


# ════════════════════════════════════════════════════════════
# POC 模板引擎(Nuclei YAML 兼容, 三段式构造)
# ════════════════════════════════════════════════════════════
class POCMatcher:
    """匹配器 — word/regex/status/size/binary/dsl"""
    def __init__(self, raw: dict):
        self.type = raw.get("type", "word")
        self.status = raw.get("status", [])
        self.words = raw.get("words", [])
        self.regex = raw.get("regex", [])
        self.size = raw.get("size", [])
        self.binary = raw.get("binary", [])
        self.part = raw.get("part", "body")
        self.condition = raw.get("condition", "and")
        self.negate = raw.get("negate", raw.get("negative", False))

    def match(self, status_code, body, body_bytes, headers) -> bool:
        result = False
        if self.type == "status":
            result = status_code in self.status
        elif self.type == "size":
            result = len(body_bytes) in self.size if all(isinstance(x, int) for x in self.size) else False
        elif self.type == "word":
            text = self._text(body, headers)
            result = self._any_all([w.lower() in text.lower() for w in self.words])
        elif self.type == "regex":
            text = self._text(body, headers)
            result = self._any_all([bool(re.search(p, text, re.IGNORECASE)) for p in self.regex])
        elif self.type == "binary":
            for b in self.binary:
                try:
                    if bytes.fromhex(b) in body_bytes:
                        result = True
                        break
                except ValueError:
                    continue
        elif self.type == "dsl":
            result = self._eval_dsl(status_code, body, headers)
        if self.negate:
            result = not result
        return result

    def _text(self, body, headers):
        if self.part == "header":
            return " ".join(f"{k}: {v}" for k, vs in headers.items() for v in (vs if isinstance(vs, list) else [vs]))
        return body

    def _any_all(self, results):
        if not results:
            return False
        return any(results) if self.condition == "or" else all(results)

    def _eval_dsl(self, status_code, body, headers) -> bool:
        results = []
        for expr in self.regex:
            expr = expr.strip()
            m = re.match(r'contains\((\w+),\s*"([^"]+)"\)', expr, re.IGNORECASE)
            if m:
                part, kw = m.group(1), m.group(2)
                text = body if part in ("body", "response") else str(headers)
                results.append(kw.lower() in text.lower())
                continue
            m = re.match(r'len\((\w+)\)\s*(>=|<=|==)\s*(\d+)', expr, re.IGNORECASE)
            if m:
                part, op, n = m.group(1), m.group(2), int(m.group(3))
                val = len(body) if part in ("body", "response") else len(str(headers))
                results.append({"==": val == n, ">=": val >= n, "<=": val <= n}[op])
                continue
            m = re.match(r'status_code\s*(==|!=|>=|>|<|<=)\s*(\d+)', expr, re.IGNORECASE)
            if m:
                op, n = m.group(1), int(m.group(2))
                results.append({"==": status_code == n, "!=": status_code != n,
                                ">=": status_code >= n, ">": status_code > n,
                                "<=": status_code <= n, "<": status_code < n}[op])
                continue
        return self._any_all(results)


class POCExtractor:
    """提取器 — regex/header/json, 提取值动态回传后续请求"""
    def __init__(self, raw: dict):
        self.type = raw.get("type", "regex")
        self.name = raw.get("name", "")
        self.regex = raw.get("regex", [])
        self.group = raw.get("group", 1)
        self.json_paths = raw.get("json", [])
        self.internal = raw.get("internal", False)

    def extract(self, body, headers) -> list:
        vals = []
        if self.type == "regex":
            for pattern in self.regex:
                for m in re.finditer(pattern, body):
                    try:
                        v = m.group(self.group) if self.group else m.group(0)
                    except IndexError:
                        v = m.group(0)
                    if v:
                        vals.append(v)
        elif self.type == "header":
            for k, vs in headers.items():
                if k.lower() == self.name.lower():
                    vals.append(vs[0] if isinstance(vs, list) else str(vs))
        elif self.type == "json":
            try:
                data = json.loads(body)
            except Exception:
                data = None
            if data is not None:
                for jp in self.json_paths:
                    vals.extend(_poc_json_get(data, jp))
        return vals


def _poc_json_get(data, path: str) -> list:
    out = []
    def walk(node, keys):
        if not keys:
            if isinstance(node, (str, int, float, bool)):
                out.append(str(node))
            return
        k = keys[0]
        m = re.match(r'^(\w+)\[(\d+)\]$', k)
        if m:
            kk, idx = m.group(1), int(m.group(2))
            if isinstance(node, dict) and kk in node and isinstance(node[kk], list) and idx < len(node[kk]):
                walk(node[kk][idx], keys[1:])
        elif isinstance(node, dict) and k in node:
            walk(node[k], keys[1:])
        elif isinstance(node, list):
            for item in node:
                if isinstance(item, dict) and k in item:
                    walk(item[k], keys[1:])
    walk(data, path.split("."))
    return out


class POCRequest:
    """单个 POC 请求(对应 poc.md 的 method + path 段)"""
    def __init__(self, raw: dict):
        self.method = str(raw.get("method", "GET")).upper()
        self.path = raw.get("path", "/")
        self.headers = {str(k): str(v) for k, v in raw.get("headers", {}).items()}
        self.body = raw.get("body", "")
        self.raw = raw.get("raw", [])
        self.max_redirects = raw.get("max-redirects", 3)
        self.timeout = raw.get("timeout", 10)
        # Nuclei 新旧写法兼容
        self.matchers_condition = raw.get("matchers-condition", raw.get("matcher-condition", "and"))
        self.matchers = [POCMatcher(m) for m in raw.get("matchers", [])]
        self.extractors = [POCExtractor(e) for e in raw.get("extractors", [])]
        self.payloads = raw.get("payloads", {}) or {}
        self.stop_at_first_match = bool(raw.get("stop-at-first-match", False))


class POC:
    """POC 定义"""
    def __init__(self, raw: dict):
        self.id = str(raw.get("id", "unknown"))
        info = raw.get("info", {}) or {}
        self.name = info.get("name", self.id)
        self.severity = str(info.get("severity", "info")).lower()
        self.tags = info.get("tags", [])
        http_list = raw.get("http", raw.get("requests", []))
        if isinstance(http_list, dict):
            http_list = [http_list]
        self.requests = [POCRequest(r) for r in http_list]


# ─── vulpoc 自研紧凑格式(5 要素一等字段) ──────────────────────
# request(目标/方法/头/体) + payload(独立载荷) + detect(状态码/返回信息/负匹配)
# + fingerprint(引擎指纹) + verify(二次确认配置)。与 Nuclei 格式并存。
def parse_vulpoc(raw: dict) -> POC:
    """把 vulpoc 紧凑格式转换为引擎 POC 对象(复用 Nuclei 解析与执行链路)"""
    req = raw.get("request", {}) or {}
    det = raw.get("detect", {}) or {}
    vfy = raw.get("verify", {}) or {}
    payload = str(req.get("payload", "") or "")

    # path 应用 payload: {{payload}} 占位替换, 否则追加到 path 末尾
    paths = _as_path_list(req.get("path", "/")) or ["/"]
    if payload:
        def _apply(p):
            return p.replace("{{payload}}", payload) if "{{payload}}" in p else p + payload
        paths = [_apply(p) for p in paths]
    body = str(req.get("body", "") or "")
    if payload and "{{payload}}" in body:
        body = body.replace("{{payload}}", payload)

    # detect → matchers
    matchers, mode = [], str(det.get("mode", "all")).lower()
    status = det.get("status")
    if status:
        matchers.append({"type": "status",
                         "status": status if isinstance(status, list) else [status]})
    for key, mtype, part in (("body_contains", "word", "body"),
                             ("body_regex", "regex", "body"),
                             ("header_regex", "regex", "header"),
                             ("body_not", "word", "body")):
        vals = det.get(key)
        if not vals:
            continue
        vals = vals if isinstance(vals, list) else [vals]
        m = {"type": mtype, "part": part,
             "words": vals if mtype == "word" else None,
             "regex": vals if mtype == "regex" else None,
             "condition": "or"}
        if key == "body_not":
            m["negative"] = True
        matchers.append(m)
    bbin = det.get("body_binary")
    if bbin:
        matchers.append({"type": "binary",
                         "binary": bbin if isinstance(bbin, list) else [bbin]})
    size = det.get("size")
    if size:
        matchers.append({"type": "size",
                         "size": size if isinstance(size, list) else [size]})

    # fingerprint → 命名提取器(识别数据库/引擎)
    extractors = []
    fp = det.get("fingerprint")
    if fp:
        for fname, fregs in fp.items():
            extractors.append({"type": "regex", "name": str(fname),
                               "regex": fregs if isinstance(fregs, list) else [fregs]})

    info = raw.get("info", {}) or {}
    info.setdefault("name", raw.get("name", raw.get("id", "unknown")))
    info.setdefault("severity", raw.get("severity", "info"))
    http = [{
        "method": str(req.get("method", "GET")).upper(),
        "path": paths,
        "headers": {str(k): str(v) for k, v in (req.get("headers") or {}).items()},
        "body": body,
        "timeout": int(req.get("timeout", 10)),
        "matchers-condition": "and" if mode != "any" else "or",
        "matchers": matchers,
        "extractors": extractors,
    }]
    raw2 = dict(raw)
    raw2["info"] = info
    raw2["http"] = http
    poc = POC(raw2)
    poc.vp_payload = payload
    poc.vp_baseline = str(vfy.get("baseline", "safe_value"))
    return poc


def parse_raw_request(raw: str):
    """解析 Nuclei 原始 HTTP 报文"""
    lines = raw.split("\n")
    req_lines, timeout = [], 0
    for ln in lines:
        t = ln.strip()
        if t.startswith("@timeout"):
            try:
                timeout = int(t.split(":", 1)[1].strip().rstrip("sS"))
            except (ValueError, IndexError):
                pass
            continue
        req_lines.append(ln)
    if not req_lines:
        return "GET", "/", {}, "", timeout
    parts = req_lines[0].strip().split()
    method = parts[0] if parts else "GET"
    path = parts[1] if len(parts) > 1 else "/"
    headers, body_lines, in_body = {}, [], False
    for ln in req_lines[1:]:
        if not in_body:
            if ln.strip() == "":
                in_body = True
            elif ":" in ln:
                k, v = ln.split(":", 1)
                headers[k.strip()] = v.strip()
        else:
            body_lines.append(ln)
    return method, path, headers, "\n".join(body_lines), timeout


def _poc_rand_string(n=8):
    # 小写字母数字(Nuclei randstr 兼容): 模板匹配器常以 [a-z0-9] 做正则
    return "".join(random.choices(string.ascii_lowercase + string.digits, k=n))


def _fix_repeated_scheme(url: str) -> str:
    """修正 http://{{BaseURL}} 导致的重复 scheme (http://https://host)"""
    m = re.match(r'^https?://https?://(.+)$', url)
    if m:
        return f"{url.split('://')[1].split('://')[0]}://{m.group(1)}"
    return url


def expand_vars(target_url: str, s: str, extra: dict = None) -> str:
    """替换模板变量: {{BaseURL}}/{{TargetURL}}/{{param}}/{{Host}}/{{rand}}/{{randstr}} 等"""
    parsed = urlparse(target_url)
    base_url = f"{parsed.scheme}://{parsed.netloc}"
    tpath = parsed.path.rstrip("/")
    target_url_full = f"{parsed.scheme}://{parsed.netloc}{tpath}"
    replacements = {
        "{{baseURL}}": base_url, "{{BaseURL}}": base_url,
        "{{RootURL}}": base_url, "{{rootURL}}": base_url,
        "{{TargetURL}}": target_url_full, "{{targetURL}}": target_url_full,
        "{{param}}": POC_PARAM, "{{Param}}": POC_PARAM,
        "{{host}}": parsed.netloc, "{{Host}}": parsed.netloc,
        "{{Hostname}}": parsed.netloc, "{{hostname}}": parsed.netloc,
        "{{scheme}}": parsed.scheme,
        "{{rand}}": str(random.randint(0, 99999)),
        "{{randstr}}": _poc_rand_string(8),
        "{{randstr_4}}": _poc_rand_string(4),
        "{{randstr_6}}": _poc_rand_string(6),
        "{{interactsh-url}}": "",     # OAST 未接入置空
    }
    for k, v in replacements.items():
        s = s.replace(k, v)
    if extra:
        for k, v in extra.items():
            s = s.replace("{{" + k + "}}", v)
    # 剩余未识别变量按语义兜底, 保证请求可执行(不带 {{xxx}} 字面量)
    s = re.sub(r"\{\{\s*([\w\-.]+)\s*\}\}", lambda m: _poc_fallback_var(m.group(1), parsed), s)
    return s


def _poc_fallback_var(name: str, parsed) -> str:
    n = name.strip().lower()
    netloc = parsed.netloc
    table = {
        "user": "admin", "username": "admin", "name": "admin",
        "pass": "admin123", "password": "admin123", "pwd": "admin123",
        "id": "1", "uid": "1", "pid": "1", "nid": "1",
        "file": "../../../etc/passwd", "filepath": "../../../etc/passwd",
        "filename": "../../../etc/passwd", "path": "../../../etc/passwd",
        "port": "80", "subdomain": "www", "session": "1", "token": "1",
        "domain": netloc, "host": netloc, "hostname": netloc,
        "url": netloc, "endpoint": netloc, "ip": netloc.split(":")[0],
    }
    return table.get(n, "test")


def _as_path_list(path) -> list:
    """path 可为单个字符串/列表; 兼容 block scalar(|) 内嵌列表写法(如 2.yaml)"""
    if isinstance(path, list):
        return [str(p) for p in path if str(p).strip()]
    p = str(path)
    if "\n" in p:
        lines = []
        for ln in p.splitlines():
            ln = ln.strip()
            if not ln:
                continue
            if ln.startswith("- "):
                ln = ln[2:].strip()
            if len(ln) >= 2 and ln[0] in ("'", '"') and ln[-1] == ln[0]:
                ln = ln[1:-1].strip()
            if ln:
                lines.append(ln)
        return lines
    return [p] if p.strip() else []


def build_poc_steps(target_url: str, req: POCRequest) -> list:
    """把 POC 请求编译为可执行步骤列表(变量已渲染 + payloads 变体展开)"""
    base = []
    if req.raw:
        for raw in req.raw:
            method, path, headers, body, timeout = parse_raw_request(raw)
            raw_path, raw_body = path, body
            path = _fix_repeated_scheme(expand_vars(target_url, path))
            if not path.startswith(("http://", "https://")):
                parsed = urlparse(target_url)
                path = f"{parsed.scheme}://{parsed.netloc}/{path.lstrip('/')}"
            base.append({"method": method, "path": path,
                         "headers": {str(k): str(v) for k, v in headers.items()},
                         "body": expand_vars(target_url, body),
                         "timeout": timeout or req.timeout,
                         "_raw_path": raw_path, "_raw_body": raw_body})
    else:
        paths = _as_path_list(req.path)
        # 安全上限: 防模板 path 列表恶意膨胀(如 2.yaml 内嵌上百条)
        seen, capped = set(), []
        for p in paths:
            if p not in seen:
                seen.add(p)
                capped.append(p)
        if len(capped) > MAX_STEPS_PER_REQUEST:
            print(f"      [模板 {req} 路径过多] 截断至 {MAX_STEPS_PER_REQUEST} 条(共 {len(capped)})", flush=True)
            capped = capped[:MAX_STEPS_PER_REQUEST]
        for p in capped:
            raw_path, raw_body = str(p), req.body
            p = _fix_repeated_scheme(expand_vars(target_url, str(p)))
            if not p.startswith(("http://", "https://")):
                parsed = urlparse(target_url)
                p = f"{parsed.scheme}://{parsed.netloc}/{p.lstrip('/')}"
            base.append({"method": req.method, "path": p, "headers": req.headers,
                         "body": expand_vars(target_url, req.body), "timeout": req.timeout,
                         "_raw_path": raw_path, "_raw_body": raw_body})
    # header 值变量渲染 (Host: {{Hostname}} 等)
    for st in base:
        st["headers"] = {k: expand_vars(target_url, v) for k, v in st["headers"].items()}
    # payloads 变体展开: {{key}} 占位符 × 每组取值做笛卡尔积
    if req.payloads:
        keys = [k for k, v in req.payloads.items() if isinstance(v, list) and v]
        if keys:
            import itertools
            combos = list(itertools.product(*[req.payloads[k] for k in keys]))
            steps = []
            for st in base:
                for combo in combos:
                    ctx = dict(zip(keys, combo))
                    s2 = dict(st)
                    s2["path"] = expand_vars(target_url, st["path"], ctx)
                    s2["body"] = expand_vars(target_url, st.get("body", ""), ctx)
                    s2["headers"] = {k: expand_vars(target_url, v, ctx) for k, v in st["headers"].items()}
                    s2["_variant"] = dict(ctx)
                    steps.append(s2)
            return steps
    return base


def evaluate_matchers(req: POCRequest, resp: dict) -> bool:
    """执行全部匹配器, matchers-condition and/or; 无匹配器=请求成功即命中

    防误报铁律: OAST(interactsh_*) 匹配器依赖外部回连验证, 未接入 OAST 一律不命中。
    """
    if not req.matchers:
        return True
    if any(m.part.startswith("interactsh") for m in req.matchers):
        return False
    results = [m.match(resp["status_code"], resp["body"], resp["body_bytes"], resp["headers"])
               for m in req.matchers]
    return all(results) if req.matchers_condition == "and" else any(results)


def apply_extractors(req: POCRequest, resp: dict, extra_vars: dict):
    for ex in req.extractors:
        vals = ex.extract(resp["body"], resp["headers"])
        if vals and ex.name:
            extra_vars[ex.name] = vals[0]


def _payload_safe(value: str, payload: str, safe: str = "safe_value") -> str:
    """把 vulpoc 独立 payload 从值中替换为无害基线。
    优先精确匹配; 含 {{变量}}(randstr 等) 时用字面前缀+后缀做正则剔除
    (请求运行时变量已渲染, 模板串不再精确出现)。"""
    if not payload:
        return value
    if payload in value:
        return value.replace(payload, safe)
    parts = re.split(r"\{\{[^}]*\}\}", payload, maxsplit=1)
    if len(parts) == 2:
        pre, post = parts
        pat = re.escape(pre) + r"[A-Za-z0-9]{0,16}" + re.escape(post)
        out = re.sub(pat, safe, value)
        if out != value:
            return out
    return value


def _neutralize_step(step: dict, payload: str = None, baseline: str = "safe_value") -> dict:
    """构造无害基线请求: 剔除 body/query 中的攻击特征(优先用 vulpoc 独立 payload),
    其余保持不变"""
    s = dict(step)
    body = s.get("body", "")
    if payload:
        body = _payload_safe(body, payload, baseline)
    for t in _ATTACK_TOKENS:
        body = body.replace(t, "")
    s["body"] = body
    parsed = urlparse(s["path"])
    if parsed.query:
        q, changed = [], False
        for k, v in parse_qsl(parsed.query, keep_blank_values=True):
            nv = _payload_safe(v, payload, baseline) if payload else v
            if any(t.lower() in nv.lower() for t in _ATTACK_TOKENS):
                q.append((k, "test"))
                changed = True
            else:
                q.append((k, nv))
                changed = changed or nv != v
        if changed:
            s["path"] = urlunparse(parsed._replace(query=urlencode(q)))
    return s


class RateLimiter:
    """全局限速器: 保证任意两个 POC 请求开始时间至少间隔 interval 秒"""
    def __init__(self, interval: float):
        self.interval = max(0.0, interval)
        self._lock = threading.Lock()
        self._next = 0.0

    def acquire(self):
        if self.interval <= 0:
            return
        with self._lock:
            now = time.time()
            wait = self._next - now if now < self._next else 0.0
            self._next = max(now, self._next) + self.interval
        if wait > 0:
            time.sleep(wait)


# ─── 实时请求/响应日志 ───────────────────────────────────────
LIVE_BODY_LIMIT = 400   # 实时日志 body 预览长度; 0 = 完整显示(--full-live)

def _print_live(step: dict, resp: dict):
    """每个实际 HTTP 请求实时输出: 方法 URL → 状态码 | body 预览/完整"""
    code = resp.get("status_code", 0)
    if code == 0:
        cs = RED("网络失败")
    elif code == 200:
        cs = GREEN(str(code))
    elif 300 <= code < 400:
        cs = CYAN(str(code))
    else:
        cs = RED(str(code))
    url = step.get("path", "")
    if len(url) > 140:
        url = url[:140] + "..."
    body = resp.get("body", "") or ""
    if not body.strip():
        prev = "(空响应)"
    elif LIVE_BODY_LIMIT and len(body) > LIVE_BODY_LIMIT:
        prev = " ".join(body.split())[:LIVE_BODY_LIMIT] + f" ...[共{len(body)}字符]"
    else:
        prev = " ".join(body.split())
    print(f"  [实时] {step.get('method', 'GET')} {url} → {cs} | {prev}", flush=True)


# 全局限速器(扫描前由 main 设置)
RATE = RateLimiter(DEFAULT_INTERVAL)


def _poc_run_chain(target_url: str, poc: POC, neutralize_step: dict = None,
                   neutralize_payload: str = None, neutralize_baseline: str = "safe_value"):
    """执行整个 POC 请求链(多请求 + 提取器回传 + payloads 变体 + 全局限速).

    neutralize_step 指定攻击匹配步(path/body 相同即命中替换), 用无害基线替换做归因差分.
    neutralize_payload 为 vulpoc 独立 payload, neutralize_baseline 为其无害替换值.
    返回 (matched_req, matched_step, matched_resp, sent_count):
      命中 → (req, step, resp, 实际发出请求数)
      网络断裂 → (None, None, resp(status=0), sent_count)
      正常执行但未命中 → (None, None, None, sent_count)
      全部步骤被范围守卫跳过 → (None, None, None, 0)
    """
    extra = {}
    matched = (None, None, None)
    sent = 0
    for req in poc.requests:
        steps = build_poc_steps(target_url, req)
        for step in steps:
            if POC_TARGET_HOST and urlparse(step["path"]).netloc != POC_TARGET_HOST:
                continue        # 范围守卫: 越权第三方主机
            if neutralize_step is not None and \
                    step.get("_raw_path") == neutralize_step.get("_raw_path") and \
                    step.get("_raw_body", "") == neutralize_step.get("_raw_body", ""):
                step = _neutralize_step(step, neutralize_payload, neutralize_baseline)
            if extra:
                step["path"] = expand_vars(target_url, step["path"], extra)
                step["body"] = expand_vars(target_url, step.get("body", ""), extra)
            RATE.acquire()      # 2 秒 1 个 POC 全局限速
            sent += 1
            resp = http_request(step["method"], step["path"], step["headers"],
                                step.get("body", ""), timeout=min(step.get("timeout", 10), 6))
            _print_live(step, resp)   # 实时请求/响应日志(状态码 + body 预览)
            if resp["status_code"] == 0:
                return (None, None, resp, sent)    # 网络断裂, 整链无法确认
            apply_extractors(req, resp, extra)
            if req.matchers and evaluate_matchers(req, resp):
                matched = (req, step, resp)
                if req.stop_at_first_match:
                    break
        if matched[1] is not None and req.stop_at_first_match:
            break
    return (matched[0], matched[1], matched[2], sent)


# ─── URL 编码反射检测(误报防线⑤) ──────────────────────────
# 场景: ASP.NET/JSP 等站点把请求 query 整体 URL 编码后回显到
# <form action="...?id=%3becho+vuln4markerXXXX"> 或 <a href> 属性中。
# 此时攻击 payload 的"特殊字符"被编码(; → %3b, 空格 → +), 特征词仍以明文出现,
# 若仅凭特征词命中 → 误报(参数反射, 并非命令/表达式被执行)。
_ENC_CTX_BEFORE = re.compile(r"(?:%[0-9a-f]{2}|\+)\s*$", re.I)
_ENC_CTX_AFTER = re.compile(r"^\s*(?:%[0-9a-f]{2}|&(?:amp;)?)", re.I)


def _is_url_encoded_reflection(req, step: dict, resp: dict) -> bool:
    """命中特征若仅出现在 URL 编码回显上下文(如 form action 属性), 判定为参数反射误报。
    判定逻辑: matcher 特征词/正则需在 body 中找到"明文上下文"出现(未紧邻 %XX/+ 编码)，
    若全部出现均被编码包围 → 只可能是服务器回显了请求参数 → 误报。
    返回 True=误报应剔除; False=保留。"""
    body = (resp or {}).get("body", "") or ""
    if not body:
        return False
    # 只处理 word/regex 且作用于 body 的匹配器
    words, regs = [], []
    for m in req.matchers:
        if m.negate or m.part not in ("body", ""):
            continue
        if m.type == "word" and m.words:
            words.extend(w for w in m.words if w)
        elif m.type == "regex" and m.regex:
            regs.extend(r for r in m.regex if r)
    if not words and not regs:
        return False

    def _plain_at(idx: int, ln: int) -> bool:
        """特征在 body[idx:idx+ln] 处是否属于明文上下文(非 URL 编码包围)"""
        before = body[max(0, idx - 12):idx]
        after = body[idx + ln:idx + ln + 12]
        if _ENC_CTX_BEFORE.search(before):
            return False
        if _ENC_CTX_AFTER.match(after):
            return False
        return True

    for w in words:
        wl = w.lower()
        pos = 0
        while True:
            i = body.lower().find(wl, pos)
            if i < 0:
                break
            if _plain_at(i, len(w)):
                return False      # 存在明文上下文命中 → 非纯编码反射
            pos = i + len(w)
    for r in regs:
        try:
            for m in re.finditer(r, body, re.IGNORECASE):
                if _plain_at(m.start(), m.end() - m.start()):
                    return False  # 明文上下文命中 → 保留
        except Exception:
            continue
    # 特征全部只出现在编码包围中 → 参数反射误报
    return True


def _confirm_poc_hit(target_url: str, poc: POC, hit, verbose=False) -> bool:
    """命中二次确认(0误报核心):
    ① 整链重放仍命中 → 排除瞬时抖动
    ② 匹配步剔除攻击特征的无害基线仍命中 → 页面固有内容 → 误报
    vulpoc 格式优先用独立 payload 做基线剔除(payload 感知, 优于启发式 _ATTACK_TOKENS)
    """
    req, step, resp = hit
    r2 = _poc_run_chain(target_url, poc)
    if not r2[0]:
        return False
    payload = getattr(poc, "vp_payload", None)
    baseline = getattr(poc, "vp_baseline", "safe_value")
    neutral = _neutralize_step(step, payload, baseline)
    if neutral["body"] == step.get("body", "") and neutral["path"] == step["path"]:
        return True      # 请求不含可剔除的攻击特征(纯探测/强特征类), 一致性通过即确认
    r3 = _poc_run_chain(target_url, poc, neutralize_step=step,
                        neutralize_payload=payload, neutralize_baseline=baseline)
    if r3[0]:
        return False     # 无害基线也命中 → 页面固有内容 → 误报
    return True


# ─── 危害数据提取(口令/密钥/令牌/账号/联系方式) ──────────────
_SENSITIVE_RE = [
    ("口令", r'(?i)(password|passwd|pwd|db_password|mail_password)\s*[=:：]\s*"?([^\s"\'&<>]+)'),
    ("密钥", r'(?i)(secret|api[_-]?key|app_key|access[_-]?key|private[_-]?key|client[_-]?secret)\s*[=:：]\s*"?([^\s"\'&<>]+)'),
    ("令牌", r'(?i)(token|session|authorization)\s*[=:：]\s*"?([^\s"\'&<>]+)'),
    ("JWT", r'eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+'),
    ("AWS密钥", r'AKIA[0-9A-Z]{16}'),
    ("私钥", r'-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----'),
    ("连接串", r'(?i)(jdbc|mongodb|redis|mysql)://[^\s"\'&<>]+'),
    ("账号", r'(?i)(username|user|account|login|uid|admin)\s*[=:：]\s*"?([^\s"\'&<>]{3,})'),
    ("邮箱", r'[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}'),
    ("手机号", r'(?<!\d)1[3-9]\d{9}(?!\d)'),
    ("IP", r'(?<!\d)(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?!\d)'),
]


def extract_sensitive(body: str) -> list:
    out, seen = [], set()
    for label, pat in _SENSITIVE_RE:
        for m in re.finditer(pat, body or ""):
            v = m.group(2) if m.lastindex == 2 else m.group(0)
            if not v or len(v) > 64:
                continue
            key = f"{label}|{v}"
            if key in seen:
                continue
            seen.add(key)
            out.append(f"{label}: {v}")
            if len(out) >= 6:
                return out
    return out


def run_poc(target_url: str, poc: POC, base_resp: dict = None, verbose=False):
    """对目标执行单个 POC(整链执行 → 四道防线 → 危害数据提取).

    返回 (findings, stat): stat ∈ hit/miss/oast/net_fail/scope/err_page/base_fp/fp
    """
    findings = []
    oast = any(m.part.startswith("interactsh") for r in poc.requests for m in r.matchers)
    req, step, resp, sent = _poc_run_chain(target_url, poc)
    if not req:
        if not sent:
            return findings, "scope"
        if resp is not None and resp.get("status_code") == 0:
            return findings, "net_fail"
        return findings, ("oast" if oast else "miss")
    # 范围守卫: 最终响应跳转到第三方主机 → 非目标漏洞, 剔除
    if POC_TARGET_HOST and urlparse(resp["url"]).netloc != POC_TARGET_HOST:
        return findings, "scope"
    # ① 通用错误页内容不作证据(仅纯 status 匹配器例外)
    if is_generic_error(resp["status_code"], resp["body"]) and \
            not all(m.type == "status" for m in req.matchers):
        return findings, "err_page"
    # ② 页面固有内容: 探测基线(正常响应)也命中匹配器 → 与攻击无关 → 误报
    if base_resp and evaluate_matchers(req, base_resp):
        return findings, "base_fp"
    # ②.5 URL 编码反射: 特征仅出现在 URL 编码回显(如 <form action="?id=%3b...">)
    #      → 参数反射, 并非漏洞执行结果 → 误报
    if _is_url_encoded_reflection(req, step, resp):
        return findings, "url_echo"
    # ③ 命中二次确认: 整链重放一致性 + 无害基线归因
    if not _confirm_poc_hit(target_url, poc, (req, step, resp), verbose):
        return findings, "fp"
    # ④ 危害数据: 从命中响应提取敏感数据
    sensitive = extract_sensitive(resp["body"])
    findings.append({
        "poc_id": poc.id, "name": poc.name, "severity": poc.severity,
        "url": resp["url"], "status_code": resp["status_code"],
        "status_text": (f"{resp['status_code']} OK" if resp["status_code"] == 200
                        else f"HTTP {resp['status_code']}"),
        "body": resp["body"], "body_preview": resp["body"][:1000],
        "headers": resp["headers"], "sensitive": sensitive,
        "step": step,
    })
    return findings, "hit"


# ─── 模板加载(快速索引 + 危害排序 + 过滤) ────────────────────
def _fast_index_py(fp: str):
    """Python 脚本 POC: exec 提取模块级 POC 字典, 返回 (id, name, sev, has_http, self_contained).
    注: 模板被本工具视为可信资源, exec 由用户本地文件触发(挖洞工具自身设计)"""
    try:
        with open(fp, "r", encoding="utf-8", errors="replace") as f:
            code = f.read(262144)
        ns = {}
        exec(compile(code, fp, "exec"), ns)
        raw = ns.get("POC") or {}
    except Exception:
        return "", "", "info", False, False
    if not isinstance(raw, dict):
        return "", "", "info", False, False
    pid = str(raw.get("id", ""))
    info = raw.get("info") or {}
    name = info.get("name") or raw.get("name") or pid
    sev = str(info.get("severity", "info")).lower()
    has_http = bool(raw.get("http") or raw.get("requests"))
    sc = bool(raw.get("self-contained"))
    return pid, name, sev, has_http, sc


def _load_poc_py(fp: str) -> dict:
    """执行 Python 脚本 POC, 返回模块级 POC 字典"""
    with open(fp, "r", encoding="utf-8", errors="replace") as f:
        code = f.read()
    ns = {"__file__": fp}
    exec(compile(code, fp, "exec"), ns)
    raw = ns.get("POC")
    if not isinstance(raw, dict):
        raise ValueError("POC 未定义或非字典")
    return raw


def _fast_index(fp: str):
    """快速读取模板 info 段(id/name/severity)与协议键, 正则免全量解析"""
    sev, pid, name = "info", "", ""
    try:
        with open(fp, "r", encoding="utf-8", errors="replace") as f:
            head = f.read(16384)
    except Exception:
        return pid, name, sev, False, False
    m = re.search(r'(?im)^\s*severity\s*:\s*["\']?(\w+)', head)
    if m:
        sev = m.group(1).lower()
    m = re.search(r'(?im)^\s*id\s*:\s*["\']?([\w\-\.]+)', head)
    if m:
        pid = m.group(1)
    m = re.search(r'(?im)^\s*name\s*:\s*["\']?(.+?)\s*["\']?\s*$', head, re.M)
    if m:
        name = m.group(1).strip()
    # http / requests / request 三种协议键都接受(Nuclei + vulpoc 紧凑格式)
    has_http = bool(re.search(r'(?im)^\s*(http|requests?)\s*:\s*(\[|!?t|$)', head))
    self_contained = bool(re.search(r'(?im)^\s*self-contained\s*:\s*true\b', head))
    return pid, name, sev, has_http, self_contained


def load_pocs(poc_dir: str, max_pocs: int = None, severity_filter: list = None) -> list:
    if not _yaml:
        print(YELLOW("  [POC模板] 缺少 PyYAML 依赖 (pip install pyyaml)"))
        return []
    root = os.path.abspath(poc_dir)
    if not os.path.isdir(root):
        print(YELLOW(f"  [POC模板] 目录不存在: {root}"))
        return []
    files = []
    for dp, dn, fn in os.walk(root):
        dn[:] = [d for d in dn if not d.startswith(".")]
        for name in sorted(fn):
            if name.endswith((".yaml", ".yml", ".py")):
                files.append(os.path.join(dp, name))
    idx, n_sc = [], 0
    for n, fp in enumerate(files, 1):
        if fp.endswith(".py"):
            pid, name, sev, has_http, self_contained = _fast_index_py(fp)
        else:
            pid, name, sev, has_http, self_contained = _fast_index(fp)
        if self_contained:
            n_sc += 1
            continue            # self-contained 硬编码第三方 URL, 越权范围, 剔除
        if not pid or not has_http:
            continue            # 非 Nuclei HTTP 模板(payload/dns/code 等)直接跳过
        if severity_filter and sev not in severity_filter:
            continue
        idx.append({"path": fp, "id": pid, "name": name, "severity": sev})
        if n % 5000 == 0:
            print(f"  [POC模板] 索引扫描中 {n} 个文件", flush=True)
    total = len(idx)
    if n_sc:
        print(f"  [POC模板] 剔除 self-contained(越权访问第三方)模板 {n_sc} 个")
    idx.sort(key=lambda e: SEVERITY_ORDER.get(e["severity"], 4))
    if max_pocs and total > max_pocs:
        idx = idx[:max_pocs]
    print(f"  [POC模板] 目录 {root}")
    print(f"  [POC模板] 索引 {total} 个模板 → 完整解析 {len(idx)} 个")
    pocs, errors = [], 0
    for i, e in enumerate(idx, 1):
        try:
            if e["path"].endswith(".py"):
                raw = _load_poc_py(e["path"])
            else:
                with open(e["path"], "r", encoding="utf-8", errors="replace") as f:
                    raw = _yaml.safe_load(f)
            if not (raw and isinstance(raw, dict)):
                errors += 1
                continue
            if raw.get("http") or raw.get("requests"):
                pocs.append(POC(raw))
            elif raw.get("request") and raw.get("detect"):
                pocs.append(parse_vulpoc(raw))
            else:
                errors += 1
                continue
        except Exception:
            errors += 1
        if len(idx) >= 50 and i % 50 == 0:
            print(f"  [POC模板] 解析中 {i}/{len(idx)}", flush=True)
    if errors:
        print(f"  [POC模板] 解析失败跳过 {errors} 个")
    print(f"  [POC模板] 加载 {len(pocs)} 个模板")
    return pocs


# ─── 扫描 + 红色输出 ─────────────────────────────────────────
def _sev_color(sev_zh, text):
    return {"严重": BOLD_RED, "高危": RED, "中危": YELLOW, "低危": CYAN}.get(sev_zh, YELLOW)(text)


def _print_finding(f: dict):
    sev_zh = _SEV_ZH.get(f["severity"], f["severity"])
    status = f.get("status_text", "")
    banner_color = BOLD_RED if f["severity"] in ("critical", "high") else RED
    line = "=" * 40
    print(f"\n{banner_color(line)}")
    print(f"{banner_color('发现漏洞！！ ' + f['name'] + '  [' + status + ']')}")
    print(f"{banner_color(line)}")
    print(f"\n{_sev_color(sev_zh, '[漏洞命中] ' + f['name'] + f' [' + sev_zh + ']')}")
    print(f"   → {f['url']} ({f['status_text']})")
    print(f"   [返回数据]")
    for ln in f["body_preview"].splitlines()[:8]:
        print(f"     {ln[:160]}")
    if len(f["body"]) > 1000:
        print(f"     ... (响应 {len(f['body'])} 字符, 仅预览前 1000)")
    for s in f.get("sensitive", [])[:6]:
        print(f"   [危害数据] {s[:120]}")
    sys.stdout.flush()


def scan_pocs(target_url: str, pocs: list, workers: int, base_resp: dict = None,
              verbose=False) -> list:
    print(f"  [POC模板] 扫描 {len(pocs)} 个模板  并发 {workers}  间隔 {RATE.interval:.0f}s")
    stats = {"hit": 0, "miss": 0, "oast": 0, "net_fail": 0, "scope": 0,
             "err_page": 0, "base_fp": 0, "url_echo": 0, "fp": 0}
    findings, done, last_beat = [], 0, time.time()
    def work(poc):
        return run_poc(target_url, poc, base_resp, verbose)
    try:
        with ThreadPoolExecutor(max_workers=workers) as ex:
            futs = {ex.submit(work, p): p for p in pocs}
            for fut in as_completed(futs):
                done += 1
                try:
                    res, cat = fut.result()
                except Exception as e:
                    res, cat = [], "miss"
                stats[cat] = stats.get(cat, 0) + 1
                for f in res:
                    findings.append(f)
                    _print_finding(f)
                if done % 5 == 0 or done == len(pocs) or time.time() - last_beat > 4:
                    print(f"  [POC模板] 进度 {done}/{len(pocs)}", flush=True)
                    last_beat = time.time()
    except KeyboardInterrupt:
        print("\n  [POC模板] 用户中断")
    executed = (stats["hit"] + stats["miss"] + stats["oast"] + stats["fp"]
                + stats["base_fp"] + stats["url_echo"])
    print(f"  [POC模板] 扫描完成: 执行 {executed}  命中 {stats['hit']}  未命中 {stats['miss']}"
          f"  OAST跳过 {stats['oast']}", flush=True)
    print(f"  [POC模板] 剔除: 网络失败 {stats['net_fail']}  范围越权 {stats['scope']}"
          f"  错误页 {stats['err_page']}  参数反射 {stats['url_echo']}"
          f"  误报(基线命中{stats['base_fp']}/复现失败{stats['fp']})", flush=True)
    return findings


# ─── 复现指引 + 专项指引报告 ─────────────────────────────────
def _gen_repro(f: dict) -> list:
    steps = []
    url = f["url"]
    status = f["status_text"]
    poc_id = f["poc_id"]
    body = f["body"]
    preview = f["body_preview"]
    # 从模板原文推导触发请求
    step = f.get("step") or {}
    raw_path = step.get("_raw_path") or url
    method = (step.get("method") or "GET").upper()
    steps.append(f"1) 使用 curl 或浏览器发起请求(方法 {method}):")
    steps.append(f"   curl -k -i '{url}'")
    steps.append(f"   或浏览器直接访问: {url}")
    if raw_path and "{{" in raw_path:
        steps.append(f"2) 模板触发路径(变量已渲染): {raw_path}")
    steps.append(f"3) 预期响应: HTTP {status}, 响应体中包含漏洞特征文本(见下方返回数据)")
    if body and preview:
        steps.append(f"4) 返回数据关键片段:")
        for ln in preview.splitlines()[:6]:
            steps.append(f"   {ln[:150]}")
    for s in f.get("sensitive", [])[:6]:
        steps.append(f"5) 响应中泄露的危害数据: {s[:120]}")
    steps.append(f"6) 复现建议: 对模板 {poc_id} 命中目标, 可结合上述请求手工验证; 涉及注入类漏洞时, "
                 f"使用 sqlmap/同类工具定向深入利用, 注意操作授权范围。")
    return steps


def write_report(url: str, findings: list, scan_info: dict):
    try:
        os.makedirs(OUT_DIR, exist_ok=True)
    except Exception:
        pass
    lines = []
    lines.append("=" * 60)
    lines.append(" vuln5 漏洞扫描专项指引报告")
    lines.append("=" * 60)
    lines.append(f" 目标: {url}")
    lines.append(f" 扫描时间: {time.strftime('%Y-%m-%d %H:%M:%S')}")
    lines.append(f" 工具版本: {VERSION}")
    lines.append(f" POC目录: {scan_info.get('poc_dir', DEFAULT_POC_DIR)}")
    lines.append(f" 加载模板: {scan_info.get('total_pocs', 0)} 个")
    lines.append(f" 扫描间隔: {scan_info.get('interval', DEFAULT_INTERVAL)} 秒/POC")
    lines.append(f" 并发数: {scan_info.get('workers', DEFAULT_WORKERS)}")
    lines.append(f" 发现漏洞: {len(findings)} 个")
    lines.append("=" * 60)
    lines.append("")
    if not findings:
        lines.append("未发现可确认的漏洞。")
        lines.append("(命中已通过二次确认与基线归因差分过滤, 无造假报告)")
    else:
        for i, f in enumerate(findings, 1):
            sev_zh = _SEV_ZH.get(f["severity"], f["severity"])
            lines.append(f"{'─' * 50}")
            lines.append(f"漏洞 {i}: {f['name']} [{sev_zh}]")
            lines.append(f"  命中模板ID: {f['poc_id']}")
            lines.append(f"  发现位置: {f['url']}")
            lines.append(f"  响应状态: {f['status_text']}")
            lines.append(f"  返回数据(前 1000 字符):")
            for ln in f["body_preview"].splitlines()[:20]:
                lines.append(f"    {ln[:180]}")
            if f.get("sensitive"):
                lines.append(f"  危害数据:")
                for s in f["sensitive"][:6]:
                    lines.append(f"    {s[:150]}")
            lines.append(f"  复现指引:")
            for st in _gen_repro(f):
                lines.append(f"    {st}")
            lines.append("")
    lines.append("=" * 60)
    lines.append(" 说明: 本报告仅用于已获授权的安全测试。未授权操作属违法行为。")
    lines.append("=" * 60)
    try:
        with open(REPORT_FILE, "w", encoding="utf-8", errors="replace") as fh:
            fh.write("\n".join(lines) + "\n")
        print(GREEN(f"\n  [报告] 专项指引报告已生成: {REPORT_FILE}"))
    except Exception as e:
        print(YELLOW(f"  [报告] 写入失败: {e}"))
    return "\n".join(lines)


# ─── 主流程 ──────────────────────────────────────────────────
def banner():
    print("=" * 60)
    print(f"  vuln5 {VERSION} — 专项漏洞PoC扫描(三段式POC构造 / 2秒1个POC)")
    print("  原理: method → 变量化path → 特征匹配(poc.md)")
    print("  铁律: 命中二次确认 + 基线归因差分, 零误报")
    print("=" * 60)


def main():
    parser = argparse.ArgumentParser(
        prog="vuln5",
        description="vuln5 专项漏洞PoC扫描 (poc.md 三段式构造 / 2秒1个POC / 零误报)",
    )
    parser.add_argument("url", nargs="?", default="", help="目标URL(留空则交互输入)")
    parser.add_argument("--pocs-dir", default=DEFAULT_POC_DIR, help="POC模板目录")
    parser.add_argument("--delay", type=float, default=DEFAULT_INTERVAL, help="每POC间隔秒数(默认2)")
    parser.add_argument("-c", "--workers", type=int, default=DEFAULT_WORKERS, help="并发数")
    parser.add_argument("--max-pocs", type=int, default=0, help="仅加载前N个模板(0=全部)")
    parser.add_argument("--severity", default="", help="按危害过滤: critical,high,medium,low")
    parser.add_argument("-v", "--verbose", action="store_true", help="详细过程输出")
    parser.add_argument("--full-live", action="store_true", help="实时日志完整显示响应body(默认截取400字符)")
    opts = parser.parse_args()
    verbose = opts.verbose
    global LIVE_BODY_LIMIT
    if opts.full_live:
        LIVE_BODY_LIMIT = 0
    interval = opts.delay
    workers = opts.workers if opts.workers > 0 else DEFAULT_WORKERS
    poc_dir = opts.pocs_dir
    poc_max = opts.max_pocs or None
    poc_sev = [s.strip().lower() for s in opts.severity.split(",") if s.strip()] or None

    banner()
    url = opts.url
    if not url:
        try:
            url = input(CYAN("请输入目标URL: ") if _USE_COLOR else "请输入目标URL: ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\n[检测异常中断] 未输入目标URL")
            return 1
    if not url:
        print("[检测异常中断] 未输入目标URL")
        return 1
    if not re.match(r"^https?://", url):
        url = "http://" + url

    global RATE, POC_PARAM, POC_TARGET_HOST
    RATE = RateLimiter(interval)
    POC_TARGET_HOST = urlparse(url).netloc
    params = [k for k, _ in parse_qsl(urlparse(url).query, keep_blank_values=True)]
    POC_PARAM = params[0] if params else "id"

    print(f"  目标: {url}\n")

    # ── 存活/基线探测(零误报参照系) ──
    base = http_request("GET", url)
    if base["status_code"] == 0:
        print("[检测异常中断] 目标不可达(网络超时/连接失败/DNS解析失败)")
        return 3
    print(f"  目标可达 HTTP {base['status_code']}, 建立基线响应用于误报排除")
    if verbose:
        for k in ("Server", "X-Powered-By"):
            if base["headers"].get(k):
                print(f"    指纹 {k}: {base['headers'][k]}")
        m = re.search(r"<title>([^<]{1,60})</title>", base["body"], re.I | re.S)
        if m:
            print(f"    标题: {m.group(1).strip()}")

    # ── 加载 + 扫描 POC 模板 ──
    if not HAS_YAML:
        print("\n  [POC模板] 缺少 PyYAML 依赖, 无法解析 YAML 模板 (pip install pyyaml)")
        return 3
    pocs = load_pocs(poc_dir, max_pocs=poc_max, severity_filter=poc_sev)
    if not pocs:
        print("[检测异常中断] 未加载到任何 POC 模板")
        return 3
    findings = scan_pocs(url, pocs, workers=workers, base_resp=base, verbose=verbose)

    # ── 结果输出 + 复现指引 + 报告 ──
    print("\n" + "=" * 60)
    if findings:
        print(BOLD_RED(f"  [存在可利用漏洞]  共 {len(findings)} 个"))
        print("=" * 60)
        for i, f in enumerate(findings, 1):
            sev_zh = _SEV_ZH.get(f["severity"], f["severity"])
            print(f"\n  [{i}] {f['name']} ({sev_zh})")
            print(f"      发现位置: {f['url']} ({f['status_text']})")
            print(f"      命中模板: {f['poc_id']}")
            print(f"      复现指引:")
            for st in _gen_repro(f):
                print(f"        {st}")
    else:
        print("  [不存在有效漏洞]  全部 POC 经二次确认未命中, 未发现可利用漏洞")

    write_report(url, findings, {
        "poc_dir": os.path.abspath(poc_dir),
        "total_pocs": len(pocs),
        "interval": interval,
        "workers": workers,
    })
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\n[检测异常中断] 用户中断")
        sys.exit(3)
    except Exception as e:
        print(f"\n[检测异常中断] 未预期异常: {type(e).__name__}: {str(e)[:120]}")
        sys.exit(3)
