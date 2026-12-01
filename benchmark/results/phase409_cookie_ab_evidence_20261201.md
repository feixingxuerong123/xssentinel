# Phase 409 证据（`e58740e` → `b03ce6b`，2026-11-26 / 12-01）

事实表。产品改动只有两个文件（`async_scanner.py` 8 行、`async_scanner_verify.py`
24 行）；本文件与守卫/文档回填不改被测产品。**同宿主 A/B 为主证据，跨源与 IP
单列为边界事实，不混算。**

## 同量具同宿主 A/B（localhost，12 臂）

`dev/phase409_cookie_ab.py`：同一 payload（`<img src=x onerror=alert(1)>`）、同一
预算（3 payload / 1 transform / 80 请求）、串行双引擎；靶场在 `/bootstrap` 下发
会话 `sid`，爬取到受保护的反射页。修前树 `e58740e`（10 臂量具），修后树
`b03ce6b`（12 臂：新增 `form_login_auth_only`）。`controls_valid=True`（浏览器
oracle 与双引擎正/负对照全部合格），cookie **值**与完整 header 从不入库。

| 臂 | 修前 `e58740e` | 修后 `b03ce6b` | 请求 前→后 |
|---|---|---|---|
| sync:bootstrap_vulnerable | 检出✓ 执行✓ 反证✗ headless=[sid] | 同左 | 14→14 |
| sync:bootstrap_safe | ✗/✗/✗ headless=[] | 同左 | 22→22 |
| sync:explicit_cookie | ✓/✓/✗ headless=[sid] | 同左 | 11→11 |
| sync:anonymous | ✗/✗/✗ headless=[] | 同左 | 11→11 |
| sync:form_login | ✓/✓/✗ headless=[sid] | 同左 | 11→11 |
| sync:form_login_auth_only | —（量具未含） | ✓/✓/✗ headless=[sid] | —→11 |
| **async:bootstrap_vulnerable** | **检出✓ 执行✗ 反证✓ headless=[]** | **检出✓ 执行✓ 反证✗ headless=[sid]** | **9→9** |
| async:bootstrap_safe | ✗/✗/✗ headless=[] | 同左 | 22→22 |
| async:explicit_cookie | ✓/✓/✗ headless=[sid] | 同左 | 8→8 |
| async:anonymous | ✗/✗/✗ headless=[] | 同左 | 40→40 |
| async:form_login | ✓/✓/✗ headless=[sid] | 同左 | 8→8 |
| async:form_login_auth_only | —（量具未含） | ✓/✓/✗ headless=[sid] | —→38 |

**唯一变化的格是 `async:bootstrap_vulnerable`**：`browser-refuted` → 
`browser-executed`，headless cookie 集 `[]` → `[sid]`，而该臂请求数 **9→9 逐位
不变**（修复只改重放凭据，不增探测）。sync 同臂与全部对照臂逐位不变；新增的
`form_login_auth_only`（真实 CLI 形态：async 只收 auth_cookies）双引擎均执行，
说明修复没有把「显式 cookie 快照」这条旧路径挤掉。

产物：`phase409_cookie_ab_localhost_before_20261125.json`（树 `e58740e`）、
`phase409_cookie_ab_localhost_after_20261201.json`（树 `b03ce6b`）。

## 跨源边界（修后 `b03ce6b`）

| 源 | 产物 | async:bootstrap_vulnerable | 判读 |
|---|---|---|---|
| `localhost` | `..._localhost_after_20261201.json` | 检出✓ 执行✓ req9 | 修复生效（主证据） |
| 机器名 `WIN-6RUFT9COHBK` | `..._hostname_after_20261125.json` | 检出✓ 执行✓ req9 | 非 localhost 特例；12 臂判定与主表一致(请求数 ±2) |
| `169.254.83.107` | `..._ip_after_20261125.json` | **检出✗** req41 | 见下：aiohttp 依赖行为，不是本轮修复的回退 |
| `127.0.0.1`（修前） | `..._ip_20261125.json` | **检出✗** req41 | 同一依赖行为，修前已存在 |

**IP 源单列**：aiohttp 3.14.5 默认 `_unsafe=False`，在解析前拒收 **IP 源**
`Set-Cookie`；同一 cookie 在 hostname 源正常存储。因此 `http://<IP>/` 目标上
async 连 HTTP 层都拿不到会话，headless 自然无从重放；sync（requests）无此限制。
这是**依赖行为事实**，不计入 Phase 409 的修复收益，也解释了为何修后对照用
hostname 源而非 IP 源。是否对扫描器场景放开 `_unsafe` 需独立拍板（见 AGENTS
开放项 ⑥）。

## 守卫与变异

`tests/test_phase409_async_live_cookies.py` **8 例**：

1. live jar 按 finding URL 过滤后合并，live 值覆盖过期 operator 值；
2. jar 抛错时保留 operator + auth_cookies（非致命）；
3. 无 active jar 时维持 Phase 400 旧契约；
4. AST 钉住重放调用传 `url`、`_verify_cookies` 内用 `filter_cookies(url)`；
5. AST 钉住安装点在 `async with session.request` 之前、清点在 `finally` 内；
6. 修前 artifact 钉住真实缺口（async 检出但 headless 空 cookie 集）；
7. IP artifact 钉住 aiohttp 拒收事实（不得被误记成产品修复）；
8. 修后 artifact 钉住同宿主 parity（`after_artifact`，变异脚本按名过滤）。

`dev/phase409_mutations.py` **3/3**：丢 live 合并 / 过滤错 origin / 读前清 jar，
均 baseline 绿 → mutant 红 → 字节 sha256 还原绿。邻接 8 文件 **70 passed /
0 skipped**，ruff 零。

## 量具与环境边界

- 2026-12-01 本机 loopback 仍处劣化期：死端口 `ConnectionRefused` 固定 ~2.04s，
  `localhost` 解析 ~4.05s。localhost after 的 12 臂耗时 **5m06s**，**不作性能
  声明**；该轮只用于判定 parity。
- 修前/修后相隔 5 天，但同宿主、同量具、同预算，且共享臂请求数逐位相同
  （14/22/11/11/11、9/22/8/40/8），据此认为 fixture 可比。
- 量具差异如实记：修前 10 臂，修后 12 臂（新增 `form_login_auth_only` 与
  `--bind`）。新增臂是 after-only 正对照，不参与前后比较。

## Quick 双引擎门（原生 PASSED）

官方 runner，重试关闭（`dev/phase408_gate_no_retry.py`，评分/分母/预算不变）：

| 引擎 | TP/FP/TN/FN | SKIP | 性能 | 报告 |
|---|---:|---:|---|---|
| sync | 36/0/28/0 | 0 | PASSED 141.5s/330s | `phase409_quick_sync_20261201.json` |
| async | 36/0/27/0 | 1 | PASSED 144.8s/350s | `phase409_quick_async_20261201.json` |

均 FP0/FN0/ERROR0。quick 性能门是本轮唯一有效的性能证据（劣化期，墙钟
仅作预算判定，不与历史比速度）。

## 全量 194 双引擎门（原始 FAILED + repro 等效）

官方 runner、并发 4、重试关闭。两轮原始 strict 判词均 **FAILED**，失败项全是
Phase 408 记录过的劣化期超时家族（`pos-blind-01`、`pos-tb-01`）：

| 引擎 | 原始报告 | 原始 TP/FP/TN/FN | ERROR | SKIP | repro | 等效 TP/FP/TN/FN |
|---|---|---:|---:|---:|---|---|
| sync | `phase409_full_sync_20261201.json` | 112/0/81/1 | 0 | 0 | 1/1 clean | 113/0/81/0 |
| async | `phase409_full_async_20261201.json` | 105/0/75/2 | 0 | 12 | 2/2 clean | 107/0/75/0 |

统一 repro：`phase409_gate_repros_20261201.json`，真实 `evaluate_case` 单次
运行、无重试、expected 由 manifest ground_truth 推导，**3/3 clean、
controls_valid=True**（sync `pos-blind-01` TP/21 请求；async `pos-blind-01`
TP/37；async `pos-tb-01` TP/237）。**原始 FAILED 保留，不改写成 PASSED**；
等效矩阵只表示失败行已由真实单 case repro 定性为环境伪影。

墙钟 103.1s / 102.4s，官方标 **UNBUDGETED**（full + 并发 4），不作性能声明。
async 的 12 SKIP 是 manifest 声明 sync-only 的 stored 用例。
