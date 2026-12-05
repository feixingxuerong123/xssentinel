# 未结案优化清单（2026-12-04）

> **这是入口，不是历史。** 想知道「现在还有什么没做」读这 70 行就够。
> 完整论证与处置过程在 [OPTIMIZATION.md](OPTIMIZATION.md)（按 § 号查）；
> 更早的处置记录已归档到 `docs/archive/OPTIMIZATION_*.md`。
> 每条都标了「状态 / 证据 / 下一步」；已结案的不列在这里。

## A. 可自行推进（工程侧）

| # | 事项 | 状态 | 证据 / 下一步 |
|---|---|---|---|
| A1 | **async 精度门性能预算把重试时间算进墙钟** | 未修，已两次显形 | §8.42 / AGENTS Phase 421：首跑 513.9s 判 FAILED，逐例耗时和仅 243.9s，差额 = 3×90s 重试；复跑 163.0s。修「预算口径」而不是调高 ceiling。 |
| A2 | **playwright 文件独立串行阶段** | 未实现候选 | AGENTS Phase 420：`--jobs 2` 下批内浏览器超时反复出现；单跑绿。不因一次全绿就删掉这条。 |
| A3 | **全量门跳过原因落盘** | 未做 | 现在只报「skip 19 例 / 10 文件」；`test_sandbox_fidelity` 的 oracle 产物实测存在却仍可能整文件跳过。跑门时把 skip 清单 + 原因一起存。 |
| A4 | **文档瘦身** | 本轮完成 | §8.6–8.16、AGENTS Phase ≤418 已原样归档；本文件 ≤100 行。后续新增 Phase 时不再往 AGENTS「当前状态」无限追加。 |
| A5 | **MCP `agent_run` / `agent_status`** | 未做（单独一轮） | Stage B 循环已有 CLI；接 MCP 会动到工具数量/outputSchema/annotations 守卫，需一轮专门改 `mcp_schemas.py` 与对应测试。 |
| A6 | **智能体行动空间扩展** | 未做 | 当前 `LocalToolRunner` 只有 scan/verify/report；缺 HTTP 原始重放、浏览器动作、外部工具适配器。按 `ToolRunner` 协议加，不要堆进 Executor。 |
| A7 | **XBOW / Cybench 智能体基准** | 未做 | 内部 XSS 矩阵满分不外推到智能体；需要 transcript + 成本/步数口径，见评估文档 §12。 |

## B. 需要外部条件（不是代码问题）

| # | 事项 | 状态 | 卡在哪 |
|---|---|---|---|
| B1 | **与商业工具（Burp Pro / Acunetix）同靶对跑** | 从未发生 | 本机无安装/授权。README 已诚实声明，不暗示优于商业工具。 |
| B2 | **真实授权项目样本（10 份 TP/FP 事实表）** | 缺失 | 当前全部证据来自 XSSMaze / 自编靶 / Juice Shop / DVWA / bWAPP。这是证据链唯一还缺的一环；不需要新功能。 |
| B3 | **PyPI Trusted Publisher 配置** | 归属者侧设置 | 仓库设置项，本机配不了；README 记着 403。 |
| B4 | OWASP ZAP 对跑 | 永久 unavailable | ghcr denied / Docker Hub TLS / GitHub 超时 / PyPI 包仅 74KB 客户端。不再尝试。 |
| B5 | `wsl.exe` / Docker 后端 | 本机安全策略拦截 | 2026-11-08 起；XSSMaze 复测因此不可进行。 |

## C. 明确不做（别重复讨论）

见 [OPTIMIZATION.md §4](OPTIMIZATION.md)。高频三条：

- **换语言重写提速**：Amdahl 上限 1.10×，I/O 主导；dalfox v2（Go）同靶比本项目 Python 慢 3.4×。
- **继续扩自编 194 例基准**：sync 已 F1 1.000，边际信息为零。
- **为提速剪 transform 阶梯**：实测无收益，已回退。

## D. 本轮（2026-12-04）已结案，从旧 backlog 移除

| 旧编号 | 事项 | 处置 |
|---|---|---|
| §8.1 #1 | MCP 授权范围默认策略待拍板 | Phase 383 落地 TOFU + allowlist；**Phase T1 修掉并发 TOCTOU 绕过**（并发两 origin 不再双双放行，真并发守卫 + 变异对照）。 |
| §8.1 #2/#3 | 结构化错误码 / 静默截断 | 已落地 `scope_denied` 等错误码、`total_findings` / `truncated` / `truncation_hint`。 |
| §8.2 #4–#7 | 超时契约 / 注解 / 进度总数 / 重试幂等 | 已落地 9 工具 + 异步扫描对；**Phase T2 修正 scan_status 注解**（`destructive=false/openWorld=false/idempotent=true`，`readOnly` 保持 false 因为支持 cancel）。 |
| §8.3 #8–#11 | run_id / 共享上下文 / instructions / 凭据回显 | §8.16 评估收口。 |
| §8.35 | `trusted_types_no_policy` 判定契约待拍板 | §8.42 定案为独立 hygiene 通道，不再参与 XSS 判词。 |
| 评估 §2.3 | `tests/vuln_server.py` 的 `/dom` 坏用例缺 `decodeURIComponent` | **Phase T3 修复**；headless 实测从 low `dom_sink_reachability` 变为 high `dom_dynamic` / `browser-executed`。 |

---

*维护约定：本文件只放**未结案**项。结案时从表里删掉并在 OPTIMIZATION.md 追一条带日期的处置记录；不要在本文件里积累历史。超过 100 行即视为失守。*
