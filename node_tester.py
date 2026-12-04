#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
node_tester.py —— 通用 IP 节点测速 / 排序工具（仅依赖 Python 标准库，需 Python 3.8+）
General-purpose IP node latency / speed tester and ranker (stdlib only).

功能 Features
  * 任意输入：文件、目录、通配符、标准输入(-)，可同时给多个
  * 兼容多种格式：IP:端口#地区 | IP:端口 | IP 端口 | IP,端口,地区 | [IPv6]:端口#地区 | 域名:端口
  * 地区筛选：-r TW,JP / -r 台湾 / -x US（排除）/ --list-regions（先看有哪些地区）
  * 测试项目：TCP 握手延迟（中位/最小/最大/抖动/丢包）、可选 TLS 握手(--tls)、
              可选下载测速(--speed，实验性)
  * 综合评分 + 评级（A/B/C/D/X），按“从优到劣”排序
  * 人性化输出：控制台表格 + 地区汇总 + 解读说明；并导出
    CSV / JSON / Markdown 报告 / 排好序的节点文件（总表与每个地区各一份）

快速上手 Quick start
  python node_tester.py ALL-2026-12-04.txt --list-regions
  python node_tester.py ALL-2026-12-04.txt -r TW
  python node_tester.py ALL-2026-12-04.txt -r TW,JP,HK --top 20 --tls
  python node_tester.py "data/*.txt" -r 台湾 -n 6 -t 2 -c 300
  python node_tester.py nodes.txt --speed --speed-top 5
  cat nodes.txt | python node_tester.py - -r US --lang en

注意：延迟是“运行本程序的这台机器”到节点的 TCP 握手耗时，换一个网络/机房结果会不同。
"""
from __future__ import annotations

import argparse
import asyncio
import csv
import glob
import ipaddress
import json
import os
import platform
import re
import ssl
import statistics
import sys
import time
import unicodedata
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlsplit

__version__ = "1.0.0"

# --------------------------------------------------------------------------- #
# 地区信息
# --------------------------------------------------------------------------- #
REGIONS: Dict[str, Tuple[str, str]] = {
    "TW": ("台湾", "Taiwan"), "HK": ("香港", "Hong Kong"), "MO": ("澳门", "Macao"),
    "CN": ("中国大陆", "China"), "JP": ("日本", "Japan"), "KR": ("韩国", "South Korea"),
    "SG": ("新加坡", "Singapore"), "US": ("美国", "United States"), "CA": ("加拿大", "Canada"),
    "GB": ("英国", "United Kingdom"), "DE": ("德国", "Germany"), "FR": ("法国", "France"),
    "NL": ("荷兰", "Netherlands"), "FI": ("芬兰", "Finland"), "SE": ("瑞典", "Sweden"),
    "NO": ("挪威", "Norway"), "DK": ("丹麦", "Denmark"), "PL": ("波兰", "Poland"),
    "LV": ("拉脱维亚", "Latvia"), "LT": ("立陶宛", "Lithuania"), "EE": ("爱沙尼亚", "Estonia"),
    "CZ": ("捷克", "Czechia"), "AT": ("奥地利", "Austria"), "CH": ("瑞士", "Switzerland"),
    "IT": ("意大利", "Italy"), "ES": ("西班牙", "Spain"), "PT": ("葡萄牙", "Portugal"),
    "IE": ("爱尔兰", "Ireland"), "BE": ("比利时", "Belgium"), "LU": ("卢森堡", "Luxembourg"),
    "RO": ("罗马尼亚", "Romania"), "BG": ("保加利亚", "Bulgaria"), "HU": ("匈牙利", "Hungary"),
    "UA": ("乌克兰", "Ukraine"), "RU": ("俄罗斯", "Russia"), "KZ": ("哈萨克斯坦", "Kazakhstan"),
    "TR": ("土耳其", "Turkey"), "IL": ("以色列", "Israel"), "AE": ("阿联酋", "UAE"),
    "IN": ("印度", "India"), "TH": ("泰国", "Thailand"), "VN": ("越南", "Vietnam"),
    "MY": ("马来西亚", "Malaysia"), "ID": ("印度尼西亚", "Indonesia"), "PH": ("菲律宾", "Philippines"),
    "AU": ("澳大利亚", "Australia"), "NZ": ("新西兰", "New Zealand"), "BR": ("巴西", "Brazil"),
    "AR": ("阿根廷", "Argentina"), "CL": ("智利", "Chile"), "MX": ("墨西哥", "Mexico"),
    "ZA": ("南非", "South Africa"),
}
UNKNOWN = "Unknown"


def region_name(code: str, lang: str) -> str:
    if code in REGIONS:
        return REGIONS[code][0 if lang == "zh" else 1]
    return "未知" if (code == UNKNOWN and lang == "zh") else code


def _decode_flag(s: str) -> Optional[str]:
    letters = [chr(ord(c) - 0x1F1E6 + 65) for c in s if 0x1F1E6 <= ord(c) <= 0x1F1FF]
    return "".join(letters[:2]) if len(letters) >= 2 else None


def resolve_region(text: Optional[str]) -> Optional[str]:
    """把 'TW' / '台湾' / 'Taiwan' / 🇹🇼 / 'TW-HiNet' 等统一成两位大写代码。"""
    if not text:
        return None
    text = text.strip()
    if not text:
        return None
    flag = _decode_flag(text)
    if flag:
        return flag
    token = re.split(r"[\s,|/_\-]+", text)[0]
    if re.fullmatch(r"[A-Za-z]{2}", token):
        return token.upper()
    low = text.lower()
    for code, (zh, en) in REGIONS.items():
        if zh in text or en.lower() in low:
            return code
    return None


# --------------------------------------------------------------------------- #
# 数据结构
# --------------------------------------------------------------------------- #
@dataclass
class Node:
    host: str
    port: int
    region: str = UNKNOWN
    source: str = ""

    @property
    def key(self) -> Tuple[str, int]:
        return (self.host.lower(), self.port)

    def __str__(self) -> str:
        h = f"[{self.host}]" if ":" in self.host else self.host
        return f"{h}:{self.port}"

    def line(self) -> str:
        return f"{self}#{self.region}"


@dataclass
class Result:
    node: Node
    attempts: int = 0
    rtts: List[float] = field(default_factory=list)
    tls: List[float] = field(default_factory=list)
    error: str = ""
    speed_mbps: Optional[float] = None
    ttfb_ms: Optional[float] = None
    speed_error: str = ""
    # 汇总字段
    ok: int = 0
    success: float = 0.0
    min_ms: Optional[float] = None
    med_ms: Optional[float] = None
    avg_ms: Optional[float] = None
    max_ms: Optional[float] = None
    jitter_ms: Optional[float] = None
    tls_ms: Optional[float] = None
    score: float = 0.0
    grade: str = "X"
    rank_region: int = 0
    rank_all: int = 0

    def finalize(self, lat_ref: float) -> None:
        n = len(self.rtts)
        self.ok = n
        self.success = n / self.attempts if self.attempts else 0.0
        if n:
            self.min_ms = min(self.rtts)
            self.max_ms = max(self.rtts)
            self.med_ms = statistics.median(self.rtts)
            self.avg_ms = statistics.fmean(self.rtts) if hasattr(statistics, "fmean") else sum(self.rtts) / n
            self.jitter_ms = statistics.pstdev(self.rtts) if n > 1 else 0.0
            lat = min(1.0, max(0.0, 1 - self.med_ms / lat_ref))
            stab = min(1.0, max(0.0, 1 - self.jitter_ms / 100.0))
            self.score = round(100 * (0.50 * self.success + 0.35 * lat + 0.15 * stab), 1)
        else:
            self.score = 0.0
        if self.tls:
            self.tls_ms = statistics.median(self.tls)
        if not n:
            self.grade = "X"
        elif self.score >= 85:
            self.grade = "A"
        elif self.score >= 70:
            self.grade = "B"
        elif self.score >= 50:
            self.grade = "C"
        else:
            self.grade = "D"


# --------------------------------------------------------------------------- #
# 输入解析
# --------------------------------------------------------------------------- #
HOST_RE = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,}$")


def _valid_host(h: str) -> bool:
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        return bool(HOST_RE.match(h))


def _split_hostport(tok: str, default_port: int) -> Optional[Tuple[str, int]]:
    tok = tok.strip()
    if tok.startswith("["):
        m = re.match(r"^\[([^\]]+)\](?::(\d+))?$", tok)
        return (m.group(1), int(m.group(2) or default_port)) if m else None
    if tok.count(":") == 1:
        h, p = tok.split(":")
        return (h, int(p)) if p.isdigit() else None
    return tok, default_port  # 域名/IPv4（无端口）或裸 IPv6


def parse_line(line: str, default_port: int, source: str) -> Optional[Node]:
    s = line.strip().lstrip("\ufeff")
    if not s or s[0] in "#;" or s.startswith("//"):
        return None
    main, _, tag = s.partition("#")
    region = resolve_region(tag)
    main = re.sub(r"^[A-Za-z][A-Za-z0-9+.\-]*://", "", main.strip())
    main = main.split("/")[0].strip()
    if not main:
        return None
    hp: Optional[Tuple[str, int]]
    if "," in main:
        parts = [p.strip() for p in main.split(",")]
        hp = _split_hostport(parts[0], default_port)
        if hp and len(parts) > 1 and parts[1].isdigit():
            hp = (hp[0], int(parts[1]))
        if len(parts) > 2 and not region:
            region = resolve_region(parts[2])
    else:
        toks = main.split()
        hp = _split_hostport(toks[0], default_port)
        rest = toks[1:]
        if hp and rest and rest[0].isdigit():
            hp = (hp[0], int(rest[0]))
            rest = rest[1:]
        if hp and rest and not region:
            region = resolve_region(" ".join(rest))
    if not hp:
        return None
    host, port = hp
    if not _valid_host(host) or not 1 <= port <= 65535:
        return None
    return Node(host, port, region or UNKNOWN, source)


def collect_files(inputs: List[str]) -> List[str]:
    files: List[str] = []
    for item in inputs:
        if item == "-":
            files.append("-")
            continue
        p = Path(item)
        if p.is_dir():
            files += sorted(str(x) for x in p.rglob("*")
                            if x.suffix.lower() in {".txt", ".csv", ".lst", ".list"}
                            and "node_test_results" not in x.parts)
        elif any(c in item for c in "*?["):
            files += sorted(f for f in glob.glob(item, recursive=True) if os.path.isfile(f))
        elif p.is_file():
            files.append(str(p))
        else:
            warn(f"找不到输入：{item}")
    seen, out = set(), []
    for f in files:
        if f not in seen:
            seen.add(f)
            out.append(f)
    return out


def load_nodes(files: List[str], default_port: int) -> Tuple[List[Node], Dict[str, int]]:
    nodes: Dict[Tuple[str, int], Node] = {}
    stats = {"lines": 0, "parsed": 0, "invalid": 0, "duplicate": 0}
    for f in files:
        if f == "-":
            lines, src = sys.stdin.read().splitlines(), "stdin"
        else:
            with open(f, encoding="utf-8-sig", errors="replace") as fh:
                lines, src = fh.read().splitlines(), os.path.basename(f)
        for ln in lines:
            s = ln.strip()
            if not s or s[0] in "#;" or s.startswith("//"):
                continue
            stats["lines"] += 1
            node = parse_line(ln, default_port, src)
            if node is None:
                stats["invalid"] += 1
                continue
            stats["parsed"] += 1
            if node.key in nodes:
                stats["duplicate"] += 1
                continue
            nodes[node.key] = node
    return list(nodes.values()), stats


# --------------------------------------------------------------------------- #
# 测试核心
# --------------------------------------------------------------------------- #
def _make_ctx() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _err_name(e: BaseException) -> str:
    if isinstance(e, asyncio.TimeoutError):
        return "timeout"
    if isinstance(e, ConnectionRefusedError):
        return "refused"
    if isinstance(e, ConnectionResetError):
        return "reset"
    if isinstance(e, OSError) and e.errno is not None:
        return f"os{e.errno}"
    return type(e).__name__


async def _close(w: asyncio.StreamWriter) -> None:
    try:
        w.close()
        await asyncio.wait_for(w.wait_closed(), 1)
    except Exception:
        pass


class Tester:
    def __init__(self, args: argparse.Namespace) -> None:
        self.attempts = args.attempts
        self.timeout = args.timeout
        self.concurrency = args.concurrency
        self.lat_ref = args.lat_ref
        self.do_tls = args.tls
        self.sni = args.sni
        self.ctx = _make_ctx()
        self.results: List[Result] = []
        self.ok_count = 0
        self.sem: Optional[asyncio.Semaphore] = None
        self.can_tls = hasattr(asyncio.StreamWriter, "start_tls")

    async def probe(self, node: Node) -> Tuple[Optional[float], Optional[float], str]:
        t0 = time.perf_counter()
        try:
            _, w = await asyncio.wait_for(asyncio.open_connection(node.host, node.port), self.timeout)
        except Exception as e:  # noqa: BLE001
            return None, None, _err_name(e)
        tcp = (time.perf_counter() - t0) * 1000
        tls_ms, err = None, ""
        if self.do_tls and self.can_tls:
            t1 = time.perf_counter()
            try:
                await asyncio.wait_for(w.start_tls(self.ctx, server_hostname=self.sni or None), self.timeout)
                tls_ms = (time.perf_counter() - t1) * 1000
            except Exception as e:  # noqa: BLE001
                err = "tls:" + _err_name(e)
        await _close(w)
        return tcp, tls_ms, err

    async def test_node(self, node: Node) -> None:
        res = Result(node)
        assert self.sem is not None
        async with self.sem:
            for i in range(self.attempts):
                tcp, tls_ms, err = await self.probe(node)
                res.attempts += 1
                if tcp is None:
                    res.error = err
                    if i >= 1 and not res.rtts:  # 前两次都不通 -> 提前判定不通，节省时间
                        break
                else:
                    res.rtts.append(tcp)
                    if tls_ms is not None:
                        res.tls.append(tls_ms)
                    if err:
                        res.error = err
                if i < self.attempts - 1:
                    await asyncio.sleep(0.05)
        res.finalize(self.lat_ref)
        self.results.append(res)
        if res.ok:
            self.ok_count += 1

    async def run(self, nodes: List[Node], show_progress: bool) -> None:
        self.sem = asyncio.Semaphore(self.concurrency)
        t0 = time.time()
        prog = asyncio.create_task(self._progress(len(nodes), t0)) if show_progress else None
        try:
            await asyncio.gather(*(self.test_node(n) for n in nodes))
        finally:
            if prog:
                prog.cancel()
                sys.stderr.write("\r" + " " * 78 + "\r")
                sys.stderr.flush()

    async def _progress(self, total: int, t0: float) -> None:
        try:
            while True:
                done = len(self.results)
                el = time.time() - t0
                eta = (el / done * (total - done)) if done else 0
                sys.stderr.write(
                    f"\r  测试中 {done}/{total} ({done / total * 100:4.1f}%)  可用 {self.ok_count}"
                    f"  已用 {el:4.0f}s  预计剩余 {eta:4.0f}s   "
                )
                sys.stderr.flush()
                await asyncio.sleep(0.3)
        except asyncio.CancelledError:
            pass


async def speed_test(node: Node, url: str, timeout: float, max_bytes: int, duration: float,
                     ctx: ssl.SSLContext) -> Tuple[Optional[float], Optional[float], str]:
    """经由指定 IP:端口 下载 url（SNI/Host 取自 url），返回 (Mbps, 首字节ms, 错误)。"""
    u = urlsplit(url)
    path = (u.path or "/") + (("?" + u.query) if u.query else "")
    w = None
    try:
        r, w = await asyncio.wait_for(asyncio.open_connection(node.host, node.port), timeout)
        if u.scheme == "https":
            await asyncio.wait_for(w.start_tls(ctx, server_hostname=u.hostname), timeout)
        req = (f"GET {path} HTTP/1.1\r\nHost: {u.netloc}\r\nUser-Agent: node-tester/{__version__}\r\n"
               f"Accept: */*\r\nConnection: close\r\n\r\n")
        t_start = time.perf_counter()
        w.write(req.encode())
        await w.drain()
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = await asyncio.wait_for(r.read(65536), timeout)
            if not chunk:
                return None, None, "closed"
            buf += chunk
            if len(buf) > 262144:
                return None, None, "bad-header"
        ttfb = (time.perf_counter() - t_start) * 1000
        head, _, body = buf.partition(b"\r\n\r\n")
        status = int(head.split(b" ", 2)[1])
        if not 200 <= status < 300:
            return None, ttfb, f"HTTP {status}"
        got = len(body)
        deadline = time.perf_counter() + duration
        while got < max_bytes:
            remaining = deadline - time.perf_counter()
            if remaining <= 0:
                break
            try:
                chunk = await asyncio.wait_for(r.read(65536), remaining)
            except asyncio.TimeoutError:
                break
            if not chunk:
                break
            got += len(chunk)
        elapsed = time.perf_counter() - t_start
        if got <= 0 or elapsed <= 0:
            return None, ttfb, "no-data"
        return got * 8 / elapsed / 1e6, ttfb, ""
    except Exception as e:  # noqa: BLE001
        return None, None, _err_name(e)
    finally:
        if w is not None:
            await _close(w)


async def run_speed_stage(results: List[Result], args: argparse.Namespace, ctx: ssl.SSLContext) -> int:
    by_region: Dict[str, List[Result]] = {}
    for r in results:
        if r.ok:
            by_region.setdefault(r.node.region, []).append(r)
    targets: List[Result] = []
    for rs in by_region.values():
        rs.sort(key=lambda x: (-x.score, x.med_ms or 1e9))
        targets += rs[: args.speed_top]
    sem = asyncio.Semaphore(args.speed_concurrency)
    done = 0

    async def one(r: Result) -> None:
        nonlocal done
        async with sem:
            mbps, ttfb, err = await speed_test(r.node, args.speed_url, args.timeout * 2,
                                               args.speed_bytes, args.speed_time, ctx)
            r.speed_mbps, r.ttfb_ms, r.speed_error = mbps, ttfb, err
            done += 1
            if sys.stderr.isatty():
                sys.stderr.write(f"\r  下载测速 {done}/{len(targets)}   ")
                sys.stderr.flush()

    await asyncio.gather(*(one(r) for r in targets))
    if sys.stderr.isatty():
        sys.stderr.write("\r" + " " * 40 + "\r")
    return len(targets)


# --------------------------------------------------------------------------- #
# 排序 / 排名
# --------------------------------------------------------------------------- #
def sort_key(mode: str):
    if mode == "latency":
        return lambda r: (not r.ok, r.med_ms if r.ok else 1e9, -r.success)
    if mode == "speed":
        return lambda r: (r.speed_mbps is None, -(r.speed_mbps or 0.0), -r.score)
    return lambda r: (-r.score, r.med_ms if r.ok else 1e9)


def assign_ranks(results: List[Result], mode: str) -> List[Result]:
    ordered = sorted(results, key=sort_key(mode))
    per_region: Dict[str, int] = {}
    for i, r in enumerate(ordered, 1):
        r.rank_all = i
        per_region[r.node.region] = per_region.get(r.node.region, 0) + 1
        r.rank_region = per_region[r.node.region]
    return ordered


# --------------------------------------------------------------------------- #
# 文本 / Markdown 渲染
# --------------------------------------------------------------------------- #
TXT = {
    "zh": {
        "rank": "排名", "node": "节点", "med": "中位ms", "min": "最小", "max": "最大", "jit": "抖动",
        "succ": "成功", "tls": "TLS ms", "speed": "速度Mbps", "score": "评分", "grade": "评级",
        "region": "地区", "name": "名称", "total": "总数", "usable": "可用", "rate": "可用率",
        "best": "最低ms", "medall": "中位ms", "bestnode": "最优节点",
        "G": {"A": "A 优秀", "B": "B 良好", "C": "C 一般", "D": "D 较差", "X": "X 不通"},
        "legend": ("评分 = 50%成功率 + 35%延迟 + 15%稳定性（满分100）；延迟达到 {lat}ms 记0分，抖动达到 100ms 记0分。\n"
                   "评级：A≥85  B≥70  C≥50  D<50  X=不通。延迟为 TCP 握手耗时（中位数），反映“本机→节点”的网络质量，"
                   "不等于代理的实际带宽。换网络/机房测试，结果会不同。"),
    },
    "en": {
        "rank": "Rank", "node": "Node", "med": "Median ms", "min": "Min", "max": "Max", "jit": "Jitter",
        "succ": "OK", "tls": "TLS ms", "speed": "Mbps", "score": "Score", "grade": "Grade",
        "region": "Region", "name": "Name", "total": "Total", "usable": "Usable", "rate": "Usable%",
        "best": "Best ms", "medall": "Median ms", "bestnode": "Best node",
        "G": {"A": "A Excellent", "B": "B Good", "C": "C Fair", "D": "D Poor", "X": "X Down"},
        "legend": ("Score = 50% success rate + 35% latency + 15% stability (max 100); latency >= {lat} ms and "
                   "jitter >= 100 ms score 0 on their parts.\nGrades: A>=85  B>=70  C>=50  D<50  X=unreachable. "
                   "Latency is the median TCP handshake time from THIS machine to the node; it is not proxy "
                   "throughput and will differ from other networks."),
    },
}


def dw(s: str) -> int:
    return sum(2 if unicodedata.east_asian_width(c) in "WF" else 1 for c in s)


def pad(s: str, w: int, align: str) -> str:
    gap = " " * max(0, w - dw(s))
    return gap + s if align == "r" else s + gap


def text_table(headers: List[str], rows: List[List[str]], aligns: List[str]) -> List[str]:
    widths = [max([dw(h)] + [dw(r[i]) for r in rows]) for i, h in enumerate(headers)]

    def line(cells: List[str]) -> str:
        return "  ".join(pad(c, widths[i], aligns[i]) for i, c in enumerate(cells)).rstrip()

    return [line(headers), "  ".join("-" * w for w in widths)] + [line(r) for r in rows]


def md_table(headers: List[str], rows: List[List[str]], aligns: List[str]) -> List[str]:
    sep = ["---:" if a == "r" else ":---" for a in aligns]
    out = ["| " + " | ".join(headers) + " |", "| " + " | ".join(sep) + " |"]
    out += ["| " + " | ".join(r) + " |" for r in rows]
    return out


def fmt_ms(x: Optional[float]) -> str:
    if x is None:
        return "-"
    return f"{x:.1f}" if x < 10 else f"{x:.0f}"


def node_table(rs: List[Result], args: argparse.Namespace) -> Tuple[List[str], List[List[str]], List[str]]:
    T = TXT[args.lang]
    headers = [T["rank"], T["node"], T["med"], T["min"], T["max"], T["jit"], T["succ"]]
    aligns = ["r", "l", "r", "r", "r", "r", "r"]
    if args.tls:
        headers.append(T["tls"]); aligns.append("r")
    if args.speed:
        headers.append(T["speed"]); aligns.append("r")
    headers += [T["score"], T["grade"]]
    aligns += ["r", "l"]
    rows = []
    for r in rs:
        row = [str(r.rank_region), str(r.node), fmt_ms(r.med_ms), fmt_ms(r.min_ms), fmt_ms(r.max_ms),
               fmt_ms(r.jitter_ms), f"{r.ok}/{r.attempts}"]
        if args.tls:
            row.append(fmt_ms(r.tls_ms))
        if args.speed:
            row.append("-" if r.speed_mbps is None else f"{r.speed_mbps:.1f}")
        row += [f"{r.score:.1f}", T["G"][r.grade]]
        rows.append(row)
    return headers, rows, aligns


def region_order(results: List[Result], requested: Optional[List[str]]) -> List[str]:
    present: Dict[str, int] = {}
    for r in results:
        present[r.node.region] = present.get(r.node.region, 0) + 1
    if requested:
        return [c for c in requested if c in present]
    return sorted(present, key=lambda c: (-present[c], c))


def summary_table(results: List[Result], order: List[str], args: argparse.Namespace):
    T = TXT[args.lang]
    headers = [T["region"], T["name"], T["total"], T["usable"], T["rate"], T["best"], T["medall"], T["bestnode"]]
    aligns = ["l", "l", "r", "r", "r", "r", "r", "l"]
    rows = []
    for code in order:
        rs = [r for r in results if r.node.region == code]
        ok = sorted([r for r in rs if r.ok], key=sort_key(args.sort))
        meds = [r.med_ms for r in ok if r.med_ms is not None]
        rows.append([code, region_name(code, args.lang), str(len(rs)), str(len(ok)),
                     f"{len(ok) / len(rs) * 100:.0f}%" if rs else "-",
                     fmt_ms(min(meds)) if meds else "-", fmt_ms(statistics.median(meds)) if meds else "-",
                     str(ok[0].node) if ok else "-"])
    return headers, rows, aligns


def build_report(results: List[Result], order: List[str], args: argparse.Namespace, meta: dict, fmt: str) -> str:
    T = TXT[args.lang]
    zh = args.lang == "zh"
    tbl = md_table if fmt == "md" else text_table
    H = (lambda s: f"\n## {s}\n") if fmt == "md" else (lambda s: f"\n=== {s} ===")
    out: List[str] = []
    if fmt == "md":
        out.append("# " + ("IP 节点测试报告" if zh else "IP Node Test Report"))
    else:
        out.append("=" * 72)
        out.append(("IP 节点测试报告" if zh else "IP Node Test Report") + f"  (node_tester {__version__})")
        out.append("=" * 72)
    info = [
        (("测试时间" if zh else "Time"), meta["time"]),
        (("测试机器" if zh else "Machine"), meta["machine"]),
        (("输入文件" if zh else "Inputs"), ", ".join(meta["files"]) or "-"),
        (("节点总数/参与测试" if zh else "Nodes total/tested"), f"{meta['total']} / {meta['tested']}"),
        (("测试参数" if zh else "Params"),
         f"attempts={args.attempts}, timeout={args.timeout}s, concurrency={args.concurrency}"
         f"{', TLS' if args.tls else ''}{', speed' if args.speed else ''}, sort={args.sort}"),
    ]
    if meta.get("interrupted"):
        info.append((("状态" if zh else "Status"), "已被中断，结果为部分数据" if zh else "Interrupted: partial results"))
    out.append("")
    for k, v in info:
        out.append(f"- **{k}**：{v}" if fmt == "md" else f"  {k}: {v}")

    out.append(H("地区汇总" if zh else "Region summary"))
    h, rows, al = summary_table(results, order, args)
    out += tbl(h, rows, al)

    for code in order:
        rs = [r for r in results if r.node.region == code]
        usable = [r for r in rs if r.ok]
        shown = rs if args.show_failed else usable
        shown = sorted(shown, key=sort_key(args.sort))
        total_shown = len(shown)
        if args.top > 0:
            shown = shown[: args.top]
        title = (f"{code} {region_name(code, args.lang)} · " +
                 (f"共 {len(rs)} 个，可用 {len(usable)} 个，不通 {len(rs) - len(usable)} 个" if zh else
                  f"{len(rs)} nodes, {len(usable)} usable, {len(rs) - len(usable)} down"))
        out.append(H(title))
        if not shown:
            out.append("（没有可用节点）" if zh else "(no usable nodes)")
            continue
        h, rows, al = node_table(shown, args)
        out += tbl(h, rows, al)
        if total_shown > len(shown):
            out.append(("…… 其余 %d 个见导出文件" % (total_shown - len(shown))) if zh else
                       f"... {total_shown - len(shown)} more in the exported files")
    out.append(H("说明" if zh else "Notes"))
    out.append(T["legend"].format(lat=int(args.lat_ref)))
    return "\n".join(out) + "\n"


# --------------------------------------------------------------------------- #
# 导出
# --------------------------------------------------------------------------- #
def result_dict(r: Result) -> dict:
    rnd = lambda x, n=2: None if x is None else round(x, n)  # noqa: E731
    return {
        "rank_all": r.rank_all, "rank_in_region": r.rank_region, "region": r.node.region,
        "host": r.node.host, "port": r.node.port, "source": r.node.source,
        "attempts": r.attempts, "ok": r.ok, "success_rate": round(r.success, 3),
        "loss_pct": round((1 - r.success) * 100, 1) if r.attempts else None,
        "min_ms": rnd(r.min_ms), "median_ms": rnd(r.med_ms), "avg_ms": rnd(r.avg_ms), "max_ms": rnd(r.max_ms),
        "jitter_ms": rnd(r.jitter_ms), "tls_median_ms": rnd(r.tls_ms),
        "speed_mbps": rnd(r.speed_mbps), "ttfb_ms": rnd(r.ttfb_ms),
        "score": r.score, "grade": r.grade, "error": r.error, "speed_error": r.speed_error,
    }


def write_outputs(ordered: List[Result], order: List[str], args: argparse.Namespace, meta: dict) -> Path:
    out = Path(args.output_dir or Path("node_test_results") / datetime.now().strftime("%Y%m%d-%H%M%S"))
    (out / "regions").mkdir(parents=True, exist_ok=True)
    rows = [result_dict(r) for r in ordered]
    with open(out / "results.csv", "w", newline="", encoding="utf-8-sig") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()) if rows else ["host"])
        w.writeheader()
        w.writerows(rows)
    with open(out / "results.json", "w", encoding="utf-8") as f:
        json.dump({"meta": meta, "results": rows}, f, ensure_ascii=False, indent=2)
    for fmt, name in (("md", "report.md"), ("text", "report.txt")):
        (out / name).write_text(build_report(ordered, order, args, meta, fmt), encoding="utf-8")
    good = [r for r in ordered if r.ok and r.score >= args.min_score]
    (out / "sorted_all.txt").write_text("".join(r.node.line() + "\n" for r in good), encoding="utf-8")
    for code in order:
        lines = [r.node.line() + "\n" for r in good if r.node.region == code]
        if lines:
            (out / "regions" / f"{code}.txt").write_text("".join(lines), encoding="utf-8")
    return out


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def warn(msg: str) -> None:
    sys.stderr.write(f"[警告] {msg}\n")


def parse_regions(values: Optional[List[str]], parser: argparse.ArgumentParser) -> Optional[List[str]]:
    if not values:
        return None
    codes: List[str] = []
    for v in values:
        for tok in re.split(r"[,\s;，、]+", v):
            if not tok:
                continue
            if tok.upper() == "ALL":
                return None
            code = resolve_region(tok)
            if not code:
                parser.error(f"无法识别地区：{tok}（可用两位代码如 TW，或中文/英文名如 台湾 / Taiwan）")
            if code not in codes:
                codes.append(code)
    return codes or None


def parse_size(s: str) -> int:
    m = re.fullmatch(r"(\d+(?:\.\d+)?)\s*([kKmMgG]?)[bB]?", s.strip())
    if not m:
        raise argparse.ArgumentTypeError(f"无效大小：{s}（例如 5MB、500KB）")
    return int(float(m.group(1)) * {"": 1, "k": 1024, "m": 1024 ** 2, "g": 1024 ** 3}[m.group(2).lower()])


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="node_tester.py",
        description="通用 IP 节点测速/排序工具：支持任意文件、任意地区；输出从优到劣的排名与报告。",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="示例:\n"
               "  python node_tester.py ALL-2026-12-04.txt --list-regions\n"
               "  python node_tester.py ALL-2026-12-04.txt -r TW\n"
               "  python node_tester.py ALL-2026-12-04.txt -r TW,JP,HK --top 20 --tls\n"
               "  python node_tester.py \"data/*.txt\" -r 台湾 -n 6 -t 2 -c 300\n"
               "  python node_tester.py nodes.txt --speed --speed-top 5\n",
    )
    p.add_argument("inputs", nargs="*", help="节点文件 / 目录 / 通配符；用 - 表示从标准输入读取")
    g = p.add_argument_group("筛选")
    g.add_argument("-r", "--region", action="append", help="只测这些地区，如 TW,JP 或 台湾（可重复；ALL=全部）")
    g.add_argument("-x", "--exclude-region", action="append", help="排除这些地区")
    g.add_argument("--list-regions", action="store_true", help="只统计各地区节点数量，不测试")
    g.add_argument("--limit", type=int, default=0, help="每个地区最多测试 N 个节点（0=不限，适合先抽样）")
    g.add_argument("--default-port", type=int, default=443, help="缺省端口（默认 443）")
    g = p.add_argument_group("测试参数")
    g.add_argument("-n", "--attempts", type=int, default=4, help="每个节点测试次数（默认 4）")
    g.add_argument("-t", "--timeout", type=float, default=3.0, help="单次超时秒数（默认 3）")
    g.add_argument("-c", "--concurrency", type=int, default=200, help="并发节点数（默认 200）")
    g.add_argument("--tls", action="store_true", help="额外测试 TLS 握手耗时（需要 Python 3.11+）")
    g.add_argument("--sni", default="", help="TLS 使用的 SNI 域名（默认不带 SNI）")
    g.add_argument("--lat-ref", type=float, default=400.0, help="评分中延迟记 0 分的参考值 ms（默认 400）")
    g = p.add_argument_group("下载测速（实验性）")
    g.add_argument("--speed", action="store_true", help="对每个地区评分最高的若干节点做下载测速")
    g.add_argument("--speed-url", default="https://speed.cloudflare.com/__down?bytes=10000000",
                   help="测速 URL：经由节点 IP 访问该 URL（默认 Cloudflare 测速）")
    g.add_argument("--speed-top", type=int, default=5, help="每个地区测速的节点数（默认 5）")
    g.add_argument("--speed-bytes", type=parse_size, default=parse_size("10MB"), help="单节点最多下载量（默认 10MB）")
    g.add_argument("--speed-time", type=float, default=8.0, help="单节点最长下载秒数（默认 8）")
    g.add_argument("--speed-concurrency", type=int, default=3, help="测速并发数（默认 3，避免互相抢带宽）")
    g = p.add_argument_group("输出")
    g.add_argument("--sort", choices=["score", "latency", "speed"], default="score", help="排序依据（默认 score）")
    g.add_argument("--top", type=int, default=10, help="控制台每个地区显示前 N 名（0=全部，默认 10）")
    g.add_argument("--show-failed", action="store_true", help="表格中也列出不通的节点")
    g.add_argument("--min-score", type=float, default=0.0, help="导出的节点文件只保留评分不低于该值的节点")
    g.add_argument("-o", "--output-dir", help="结果目录（默认 node_test_results/<时间>）")
    g.add_argument("--no-files", action="store_true", help="不写任何文件，只在控制台输出")
    g.add_argument("--lang", choices=["zh", "en"], default="zh", help="输出语言（默认 zh）")
    g.add_argument("--no-progress", action="store_true", help="不显示进度条")
    p.add_argument("--version", action="version", version=f"node_tester {__version__}")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
        except Exception:  # noqa: BLE001
            pass
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.inputs:
        parser.print_help()
        return 2
    if args.attempts < 1 or args.concurrency < 1 or args.timeout <= 0:
        parser.error("--attempts / --concurrency / --timeout 必须为正数")
    include = parse_regions(args.region, parser)
    exclude = parse_regions(args.exclude_region, parser) or []

    files = collect_files(args.inputs)
    if not files:
        print("没有找到可读取的输入文件。", file=sys.stderr)
        return 1
    all_nodes, st = load_nodes(files, args.default_port)
    print(f"读取 {len(files)} 个输入，有效节点 {len(all_nodes)} 个"
          f"（无效行 {st['invalid']}，重复 {st['duplicate']}）", file=sys.stderr)

    if args.list_regions:
        counts: Dict[str, int] = {}
        for n in all_nodes:
            counts[n.region] = counts.get(n.region, 0) + 1
        rows = [[c, region_name(c, args.lang), str(k)] for c, k in sorted(counts.items(), key=lambda x: (-x[1], x[0]))]
        T = TXT[args.lang]
        print("\n".join(text_table([T["region"], T["name"], T["total"]], rows, ["l", "l", "r"])))
        return 0

    nodes = [n for n in all_nodes if (not include or n.region in include) and n.region not in exclude]
    if args.limit > 0:
        seen: Dict[str, int] = {}
        picked = []
        for n in nodes:
            seen[n.region] = seen.get(n.region, 0) + 1
            if seen[n.region] <= args.limit:
                picked.append(n)
        nodes = picked
    if not nodes:
        print("筛选后没有节点可测试。可用 --list-regions 查看有哪些地区。", file=sys.stderr)
        return 1
    if args.tls and not hasattr(asyncio.StreamWriter, "start_tls"):
        warn("当前 Python 版本不支持 TLS 握手测试（需要 3.11+），已忽略 --tls")
        args.tls = False

    tester = Tester(args)
    interrupted = False
    show_prog = (sys.stderr.isatty() or False) and not args.no_progress
    print(f"开始测试 {len(nodes)} 个节点（每个 {args.attempts} 次，并发 {args.concurrency}，超时 {args.timeout}s）…",
          file=sys.stderr)

    async def amain() -> None:
        await tester.run(nodes, show_prog)
        if args.speed and tester.results:
            n = await run_speed_stage(tester.results, args, tester.ctx)
            print(f"已完成 {n} 个节点的下载测速", file=sys.stderr)

    try:
        asyncio.run(amain())
    except KeyboardInterrupt:
        interrupted = True
        print("\n已中断，使用已完成的部分结果生成报告…", file=sys.stderr)

    results = tester.results
    if not results:
        print("没有任何结果。", file=sys.stderr)
        return 1
    ordered = assign_ranks(results, args.sort)
    order = region_order(ordered, include)
    meta = {
        "tool": f"node_tester {__version__}", "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "machine": f"{platform.system()} {platform.release()} / Python {platform.python_version()}",
        "files": [os.path.basename(f) for f in files], "total": len(all_nodes), "tested": len(results),
        "interrupted": interrupted,
        "params": {"attempts": args.attempts, "timeout": args.timeout, "concurrency": args.concurrency,
                   "tls": args.tls, "speed": args.speed, "sort": args.sort, "lat_ref": args.lat_ref},
    }
    print(build_report(ordered, order, args, meta, "text"))
    if not args.no_files:
        out = write_outputs(ordered, order, args, meta)
        print(f"结果已保存到：{out}", file=sys.stderr)
        print("  report.md / report.txt  可阅读的报告", file=sys.stderr)
        print("  results.csv / .json      完整数据（可用 Excel / 脚本继续分析）", file=sys.stderr)
        print("  sorted_all.txt           全部可用节点，从优到劣", file=sys.stderr)
        print("  regions/<CC>.txt         每个地区各一份，从优到劣", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
