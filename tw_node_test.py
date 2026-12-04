#!/usr/bin/env python3
"""TW 节点 TCP 握手测速并排序（从优到劣）。

用法：
    python tw_node_test.py                      # 默认读取同目录下 ALL-2026-12-04.txt，没有则用内置 12 个节点
    python tw_node_test.py 其他文件.txt          # 指定节点文件（每行：IP:端口#国家代码）

排序规则：先按成功率（高 -> 低），再按中位延迟（低 -> 高）。
结果会同时保存到 tw_result.txt（可直接导入客户端的节点格式）。
"""
import os
import socket
import statistics
import sys
import time
from concurrent.futures import ThreadPoolExecutor

DEFAULT_FILE = "ALL-2026-12-04.txt"
REGION = "TW"
ATTEMPTS = 5      # 每个节点测试次数
TIMEOUT = 3       # 单次连接超时（秒）
WORKERS = 12      # 并发数

BUILTIN = [
    "140.115.53.51:443", "140.235.39.162:443", "140.235.39.19:443",
    "141.11.86.150:8443", "141.11.86.163:443", "151.242.188.249:443",
    "188.253.6.249:443", "45.207.158.194:8443", "82.152.91.210:443",
    "83.147.13.193:443", "83.147.14.62:8443", "85.237.207.141:443",
]


def load_nodes(path):
    if not os.path.exists(path):
        print(f"[提示] 未找到 {path}，使用内置 {REGION} 节点列表")
        return BUILTIN
    nodes = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line.endswith("#" + REGION):
                nodes.append(line.split("#")[0])
    return nodes


def test(hp):
    ip, port = hp.rsplit(":", 1)
    rtts = []
    for _ in range(ATTEMPTS):
        t = time.perf_counter()
        try:
            with socket.create_connection((ip, int(port)), timeout=TIMEOUT):
                rtts.append((time.perf_counter() - t) * 1000)
        except Exception:
            pass
        time.sleep(0.1)
    if not rtts:
        return hp, None
    return hp, (statistics.median(rtts), len(rtts) / ATTEMPTS)


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_FILE
    nodes = load_nodes(path)
    print(f"共 {len(nodes)} 个 {REGION} 节点，开始测试...\n")

    with ThreadPoolExecutor(max_workers=WORKERS) as ex:
        results = list(ex.map(test, nodes))

    ok = sorted(
        [(hp, r) for hp, r in results if r],
        key=lambda x: (-x[1][1], x[1][0]),
    )
    bad = [hp for hp, r in results if not r]

    lines = []
    print("=== 从优到劣 ===")
    for i, (hp, (ms, rate)) in enumerate(ok, 1):
        print(f"{i:>2}. {hp}#{REGION}  {ms:6.0f} ms  成功率 {rate:.0%}")
        lines.append(f"{hp}#{REGION}")
    for hp in bad:
        print(f" -  {hp}#{REGION}  不通")

    with open("tw_result.txt", "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    print(f"\n可用 {len(ok)} 个，不通 {len(bad)} 个；已保存到 tw_result.txt")


if __name__ == "__main__":
    main()
