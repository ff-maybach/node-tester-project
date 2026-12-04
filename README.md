# Node Tester

IP 节点测速与排序工具，仅依赖 Python 标准库。

| 文件 | 说明 |
|---|---|
| `node_tester.py` | 通用程序：任意文件、任意地区；延迟/抖动/丢包、可选 TLS 与下载测速；评分排序；导出 CSV/JSON/Markdown |
| `tw_node_test.py` | 轻量脚本：只测 `#TW` 节点，输出排序结果 |
| `.github/workflows/node-test.yml` | GitHub Actions：在云端运行 `node_tester.py` 并保存完整结果 |
| `data/` | 存放节点文件 |

## 本地使用
```bash
python node_tester.py data/ALL-2026-12-04.txt --list-regions
python node_tester.py data/ALL-2026-12-04.txt -r TW
python node_tester.py data/ALL-2026-12-04.txt -r TW,JP,HK --top 20 --tls
python tw_node_test.py data/ALL-2026-12-04.txt
```

## 在 GitHub 上运行
1. 把节点文件放入 `data/` 并推送。
2. 打开 **Actions → Node Test → Run workflow**，选择地区、次数等。
3. 运行页面的 Summary 可直接看报告；**Artifacts** 里可下载完整结果。

> 延迟反映的是“运行程序的机器 → 节点”的网络质量。GitHub Runner 位于海外机房，
> 其结果不能代表国内网络，需要贴近真实体验时请在本地运行。
