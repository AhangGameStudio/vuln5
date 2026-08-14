#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
poc2py.py — 把 YAML POC 批量精确转换为 Python 脚本 POC (.py)
================================================================
源目录: E:\\AI-Tools\\vuln5\\pocs2\\*.yaml(默认)
输出目录: E:\\AI-Tools\\vuln5\\pocs\\*.py(默认)

转换规则(精确, 不丢语义):
  1. yaml.safe_load 后, 跳过 self-contained:true(越权第三方 URL)与无 http/requests 协议键
  2. 1:1 镜像整个 YAML 结构为 Python 模块级字典 POC(pprint 序列化, 合法 Python 字面量)
  3. 保留全部字段: info / http[].method|path|headers|body|raw|matchers|extractors|payloads
  4. 输出文件带来源注释, 由 vuln5.py 的 .py 加载器 exec 后提取 POC 字典执行, 语义与 YAML 完全一致

用法:
  python poc2py.py                     # 全量转换
  python poc2py.py --max 50            # 仅前 50 个(调试)
依赖: Python3 + pyyaml
"""
import argparse
import os
import pprint
import sys

try:
    import yaml
except ImportError:
    print("缺少依赖: pyyaml (pip install pyyaml)")
    sys.exit(1)

SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "pocs2")
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "pocs")

_HEADER = (
    "# -*- coding: utf-8 -*-\n"
    "# POC: {name}  [severity: {sev}]\n"
    "# 源文件: {src}  (由 poc2py.py 从 YAML 精确转换, 1:1 镜像)\n"
    "# Python 脚本 POC: vuln5.py 加载器 exec 后提取模块级 POC 字典, 语义与 YAML 完全一致\n"
    "# 5 要素: info(名称/等级) / http[].method|path(目标) / payloads(载荷) /\n"
    "#          http[].matchers(状态码/返回信息) / extractors(指纹提取)\n"
    "POC = {body}\n"
)


def convert_one(fp: str, out_dir: str) -> int:
    """返回 0=成功 1=跳过 2=失败"""
    try:
        with open(fp, "r", encoding="utf-8", errors="replace") as f:
            raw = yaml.safe_load(f)
    except Exception:
        return 2
    if not (raw and isinstance(raw, dict)):
        return 2
    if raw.get("self-contained"):
        return 1
    if not (raw.get("http") or raw.get("requests")):
        return 1
    info = raw.get("info") or {}
    name = info.get("name") or raw.get("id") or os.path.splitext(os.path.basename(fp))[0]
    sev = str(info.get("severity", "info")).lower()
    body = pprint.pformat(raw, width=100, sort_dicts=False)
    text = _HEADER.format(name=name, sev=sev,
                          src=os.path.basename(fp), body=body)
    out_name = os.path.splitext(os.path.basename(fp))[0] + ".py"
    with open(os.path.join(out_dir, out_name), "w", encoding="utf-8") as f:
        f.write(text)
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="YAML POC → Python 脚本 POC 批量转换器")
    ap.add_argument("--src", default=SRC, help="源 YAML 目录(默认 pocs2)")
    ap.add_argument("--out", default=OUT, help="输出目录(默认 pocs)")
    ap.add_argument("--max", type=int, default=0, help="仅转换前 N 个(0=全部)")
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)
    files = []
    for root, _, names in os.walk(args.src):
        for name in sorted(names):
            if name.endswith((".yaml", ".yml")):
                files.append(os.path.join(root, name))
    if args.max:
        files = files[:args.max]
    ok = skip = fail = 0
    for i, fp in enumerate(files, 1):
        rc = convert_one(fp, args.out)
        if rc == 0:
            ok += 1
        elif rc == 1:
            skip += 1
        else:
            fail += 1
        if i % 50 == 0:
            print(f"  [poc2py] 进度 {i}/{len(files)}", flush=True)
    print(f"[poc2py] 完成: 转换 {ok} 个 | 跳过(self-contained/非HTTP) {skip} 个 | 失败 {fail} 个 | 源 {len(files)} 个")
    print(f"[poc2py] 输出: {os.path.abspath(args.out)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
