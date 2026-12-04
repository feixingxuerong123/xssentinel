# XSSentinel 全方面评估与优化方案

| | |
|---|---|
| **评估日期** | 2026-12-04 |
| **评估对象** | xssentinel v2.3.0（HEAD `aabe1bb`，Phase 421 后工作树，git status 干净） |
| **评估性质** | 独立评审，**非项目官方文档**；与 `docs/PROJECT_EVALUATION_2026-11-02.md`（v1.3.0）是同系列的前后两版 |
| **评估方法** | **实测为主**：起本地靶场跑真实扫描（sync/async/headless）、发真实 MCP JSON-RPC 帧、清点源码与语料、读取仓库基准产物。**每个数字标注来源与是否本人实测** |
| **口径纪律** | 遵守仓库自身规矩：「我方文档声称」与「评估者当日实测」分开记账；没验证的明确写没验证 |

---

## 0. 执行摘要

**一句话总评：这是一台「判定纪律极强、工程可信度罕见」的 XSS 专项重炮——检测维度与反自欺体系在开源 XSS 工具里仍属第一梯队；但它有一个我今天实测出来的授权边界并发绕过缺陷，且速度、存储型、真实世界样本三块短板与一个月前相比基本没动。**

相对一个月前（v1.3.0 / Phase 348）的**实测变化**：

| 项 | 2026-11-02 | 2026-12-04（本人实测） | 变化 |
|---|---|---|---|
| 检测层 | 52 | **56** | +4（L1_marker_forms / L1_srcdoc_entity / L1_js_callback / L1_param_name） |
| 版本 | 1.3.0 | **2.3.0** | 3 个 minor |
| MCP 工具 | 7 | **9**（现代帧含 2 个异步） | 异步扫描路径已落地 |
| MCP 授权边界 | 「待拍板」 | **TOFU + allowlist 已实现并实测有效** | P0 落地 |
| 源码规模 | 133 文件 / 58,936 行 | **152 文件 / 64,599 行** | +10%（4 周） |
| 测试规模 | 265 文件 / 60,685 行 | **387 文件 / 83,079 行** | +37%（4 周） |

**本轮最重要的两个发现**（都是实测抓到的，不是文档里读来的）：

1. 🔴 **MCP TOFU 授权边界在并发下失效（TOCTOU 竞态）**——`TOOL_WORKERS = 2` 让两条 `tools/call` 并发进入范围检查，此时 pin 集合还是空，**两个不同 origin 都被放行并真实发出请求**。串行时拦截正常。详见 §2.1。
2. 🟡 **`xssentinel_scan_status` 注解语义错误**——纯轮询工具被标 `destructiveHint: true` / `readOnlyHint: false`，会让 MCP 平台对它弹确认框、并阻止缓存与并行。详见 §2.2。

**评分**（主观判断，基于下述证据）：

| 维度 | 评分 | 一句话 |
|---|---|---|
| 检测深度/维度 | 4.5 / 5 | 56 层；DOM 真浏览器确认、盲打收网、CSP 利用链开源少有对手 |
| 低误报可信度 | 5 / 5 | 我实测的每一例判定都正确（含两个"看起来像误报"的案例都查实为靶场真漏洞） |
| 授权/安全设计 | 3 / 5 | 设计意图很好且已落地，但**并发绕过缺陷是实打实的洞** |
| 速度/规模化 | 2.5 / 5 | 与一个月前一样，仍是最大短板；async 首跑 513.9s vs sync 161.2s |
| 存储型 | 3 / 5 | 自动发现官方靶 9/9 已解决，但仍是配对/DSL 依赖 |
| 工程可信度 | 5 / 5 | 反自欺体系（变异对照、skip 数并报、零不是通过）开源几乎无同类 |
| 外部效度 | 3 / 5 | 仍无商业工具对跑、无真实赏金样本；ZAP 永久 unavailable |
| **文档可维护性** | **2.5 / 5** | **本轮新评：README 950 行 + CHANGELOG 3,946 行 + AGENTS 1,340 行 + OPTIMIZATION 3,012 行 = 9,248 行文档，维护负担已超过其边际价值** |

---

## 1. 我实测验证了什么（证据账本）

环境：`D:\qoder\xssentinel`，`.venv/Scripts/python.exe`（Python 3.12.10），`TEMP/TMP` 重定向到 `C:/Users/Administrator/.cache/xssentinel/tmp`，`NO_PROXY=127.0.0.1,localhost`。
靶场：`tests/vuln_server.py`（97 个页面），监听 `127.0.0.1:18971`，测完已清理（`Stop-Process`）。

### 1.1 端到端扫描能力（全部本人实测）

| 用例 | 命令要点 | 结果 | 耗时 |
|---|---|---|---|
| 反射型正例 | `-u /echo?q=test` | **3 findings / 1 high**（`reflected` high + path/error_page 2 medium） | 0.48s 扫描 / 1.94s 墙钟 |
| DOM 型（headless） | `-u /dom --headless` | **5 findings / 2 high**；DOM 页报 `dom_sink_reachability` low（`browser-refuted`） | 4.12s / 5.65s |
| 安全页（`html.escape`） | `-u /safe?q=test` | **0 high**；2 medium 均为靶场 404 反射路径 | 0.46s |
| async 引擎 | `--async` | **3 findings / 1 high**，与 sync 结论一致 | 2.30s |
| ruff | `python -m ruff check .` | **All checks passed!** | — |
| MCP 握手 | legacy `initialize` | `serverInfo: xssentinel 2.3.0` | — |
| MCP 现代帧 | `server/discover` + `tools/list`（`_meta.io.modelcontextprotocol/protocolVersion=2026-07-28`） | **9 工具**，title + annotations 齐全，`outputSchema` 齐全 | — |

### 1.2 判定正确性的两次"深挖"——扫描器都是对的

评估中我两次怀疑扫描器误报/漏报，**两次查实后都是扫描器判定正确**。这本身是最强的可信度证据：

**① 安全页上的 2 条 medium 是不是误报？** 不是。
`curl "http://127.0.0.1:18971/%3Cscript%3E..."` 返回
`<h1>404 Not Found</h1><p>/<script>alert(1)</script></p>` —— 靶场 404 页面**故意**反射路径
（`tests/vuln_server.py:154` 的 `/error-404` + `:1631` 的真 404 反射），专供 error_page XSS 测试。
⇒ 扫描器报的 `path_xss` / `error_page_xss` 是靶场的真漏洞，**零误报**。

**② DOM 页只报 low 是不是漏报？** 不是，是**靶场页面本身是坏用例**。
`tests/vuln_server.py:24` 的 `/dom` 写的是 `location.hash.substring(1)` 直接赋给 `innerHTML`，
**缺 `decodeURIComponent`**。Chromium 会把 fragment 里的 `<`/`>` 百分号编码，所以页面拿到的是
`%3Cimg...%3E` 文本、**确实不执行**。扫描器判 `browser-refuted` 是正确的。
对照基准靶 `benchmark/server.py:169` 的 `m_dom_hash_innerhtml` 有 `decodeURIComponent`，
且 Phase 265 注释明确记了这个坑——基准里 `pos-dom-01/04/06/07` 在
`benchmark_full_{sync,async}_20261104.json` 全是 **TP / `dom_dynamic` high**。
⇒ 引擎能确认 hash 型 DOM XSS；**该修的是 `tests/vuln_server.py` 的 `/dom` 页面**（见 §3.4）。

### 1.3 MCP 授权边界：实现有效，但并发下有洞

**已验证有效**（allowlist 模式）：

```
XSSENTINEL_MCP_ALLOW_HOSTS=127.0.0.1 → tools/call url=http://192.0.2.99/x?q=1
⇒ isError: true
   "target outside authorized scope: ... only the operator can extend the scope"
   structuredContent.error = {code: "scope_denied", field: "url", retryable: false}
```

结构化错误码、`retryable`、零请求发出——§8.1 的 P0-1/P0-2 都真实落地了。

**但并发下失效**——见 §2.1。

### 1.4 基准产物（引用仓库，非本人复跑）

| 产物 | 数字 | 评估者是否复跑 |
|---|---|---|
| `phase421_quick_sync_20261204.json` | 64 例 / TP36 FP0 TN28 FN0 / **F1 1.000** / 161.2s | 否 |
| `phase421_quick_async_20261204.json` | 64 例 / TP36 FP0 TN27 FN0 / **F1 1.000** / **513.94s** | 否 |
| `benchmark_full_sync_20261104.json` | 194 例 / TP113 FP0 FN0 | 否 |
| `benchmark_full_async_20261104.json` | 194 例 / TP107 FP0 FN0 | 否 |
| 全量门（AGENTS.md Phase 421 记载） | 333/333 文件绿、exit 0、2520s、skip 19 个/10 文件（2 个整文件零贡献） | 否 |

**注意 async 的 513.94s**：AGENTS.md 自己记了这是"首跑被性能门判 FAILED，复跑 163.0s 证明非回归"。
我读到的是**首跑**数字。仓库的归因（loopback 劣化 + 3×90s 重试）我**没有独立验证**，按仓库口径转述。

---

## 2. 本轮发现的缺陷（按严重度排序）

### 2.1 🔴 P0 — MCP TOFU 授权边界并发绕过（TOCTOU）

**实测复现**（两条帧同时写入 stdio，不等第一条返回）：

```
id1 (http://127.0.0.1:18971) → isError: None   ← 放行（预期）
id2 (http://192.0.2.99)      → isError: None   ← 放行（应被拒！且 status 502 证明请求真的发出）
=> 并发下两个不同 origin 都被放行
```

**对照实验**（串行，等第一条返回再发第二条）：

```
resp1: None
resp2 isError: True | "target outside authorized scope: ... (authorized: pinned ...)"
=> 串行下拦截正常
```

**根因**（已定位到行）：

- `xssentinel/api/mcp_server.py:2302` `TOOL_WORKERS = 2`
- `:2385` `executor.submit(_run_tool_call, msg)` —— 每条 `tools/call` 提交到线程池，**并发执行**
- `:2116` `_scope_denial(normalized["url"])` —— 范围检查在此
- `:2194` `_pin_scope(...)` —— 钉定在**成功之后**（Phase 383 的 pin-on-success 设计）

两条调用同时进入 `_scope_denial`，此时 `_scope_pins` 为空 ⇒ 双双放行；等第一条成功 pin 时，
第二条的请求**已经在路上**。TOFU 的"首次使用钉定"语义在并发下退化成"什么都没钉"。

**为什么这条重要**：MCP 模式的威胁模型正是"Agent 是会被目标页面 prompt injection 诱导的自主主体"
（`_INSTRUCTIONS` 自己这么写）。一个被诱导的 Agent 最自然的动作就是**并行发多个 tools/call**——
这恰好命中失效窗口。allowlist 模式（operator 显式配置）不受影响，**受影响的只有默认 TOFU 模式**，
而 TOFU 正是"没配置时的默认"。

**建议修法**（按投入排序）：

1. **最小改动**：在 `_scope_denial` / `_pin_scope` 之间加一把范围锁，把"检查+钉定"做成原子。
   代价是首次并发调用会串行化（仅 TOFU 模式的首次，影响可忽略）。
   ⚠️ 注意 pin-on-success 的语义要保留（失败的调用不该烧掉 pin），所以不能简单"检查时就 pin"——
   需要"检查时**预留**（reserve）该 origin，其他调用看到预留即拒绝，成功后转正、失败后释放"。
2. **或**：TOFU 模式下把 `TOOL_WORKERS` 降到 1（牺牲并发换正确性），但这会让 TOFU 模式的
   长扫描阻塞后续调用，与 Phase 376 的异步路径设计冲突——**不推荐**。
3. **守卫**：新增 `tests/test_mcp_scope_concurrency.py`——并发提交两个不同 origin，
   断言恰好一个被拒且被拒的那个**零请求**（用 request tally 证明，不是只看 isError）。
   按仓库自己的规矩，这必须是**真并发**（两个线程/barrier），不能是顺序调用伪装。

### 2.2 🟡 P1 — `xssentinel_scan_status` 注解语义错误

实测现代帧 9 个工具的 annotations **全部**是同一组：
`{readOnlyHint: false, destructiveHint: true, openWorldHint: true, idempotentHint: false}`。

但 `xssentinel_scan_status` 是**纯轮询**：读 job 状态、不发任何流量、不改任何状态。
`xssentinel/api/mcp_schemas.py:766` 的注释写了"One deliberately conservative set for all seven"，
所以这是**有意的统一**，但对 status 工具是错的：

- `destructiveHint: true` ⇒ MCP 平台会弹确认框，用户点确认才能查一次扫描状态；
- `readOnlyHint: false` ⇒ 平台不敢缓存、不敢并行轮询；
- `idempotentHint: false` ⇒ 平台认为重复轮询有副作用（实际没有）。

**建议**：给 `_TOOL_ANNOTATIONS` 做成按工具映射，`xssentinel_scan_status` 用
`{readOnlyHint: true, destructiveHint: false, openWorldHint: false, idempotentHint: true}`。
守卫同步改 catalog parity 断言（现在断言的是"9 个工具注解齐全"，要加"status 的值正确"）。
`xssentinel_discover` / `xssentinel_profile` / `xssentinel_csp_analyze` 也值得逐个复核——
它们是否真的 `destructive`？读一下各自的 runner 确认再定，别一次改九个。

### 2.3 🟡 P1 — `tests/vuln_server.py` 的 `/dom` 是坏用例

§1.2② 已定谳：`/dom` 缺 `decodeURIComponent`，Chromium 下**确实不执行**，所以它不是可用的
DOM XSS 测试页。当前它只会稳定产出一条 low `dom_sink_reachability`（`browser-refuted`），
看起来像"引擎没确认"，实际是页面不执行。

**建议**：要么按 `benchmark/server.py:169` 补 `decodeURIComponent` 改成真漏洞页，
要么明确标注为"DOM sink 可达但不可执行"的**负例**。二选一，别留着当模糊地带——
这正是仓库自己反复强调的"坏用例比没用例更危险"。

### 2.4 🟢 P2 — 整文件跳过的测试里有一个不是环境原因

实测 8 个整文件 `skipif`（`test_auth` / `test_cli_fastchecks` / `test_loopback_gate_placement` /
`test_oracle_default_sent` / `test_passive_proxy` / `test_sandbox_fidelity` / `test_scan_orchestration` /
`test_sqli`）。逐个看了跳过条件：

- 6 个是 `not SOCKETPAIR_OK`（Windows loopback socketpair 被安全软件掐）——**环境原因，合理**；
- `test_sandbox_fidelity` 是 `not os.path.exists(ORACLE)`——但我实测
  `benchmark/results/browser_dom_oracle.json` **存在**（1,235,726 字节，2026-10-17）。
  ⇒ 这次它**不该被跳过**。AGENTS.md 记 Phase 421 "2 个整文件零贡献"是
  `test_oracle_default_sent` / `stored_e2e_acceptance`，没提 `test_sandbox_fidelity`——
  说明它当时跑起来了。**这一条我没有独立复跑该文件确认它现在是否真跳过**，只做了条件核对。

**建议**：跑全量门时把"整文件跳过清单"和"跳过原因"一起落盘（现在只有数量）。
一个"跳过数=19"不足以判断质量——仓库自己写过"绿和跑过是两个词"，同理"跳过 19 个"和
"19 个为什么跳过"也是两个词。

---

## 3. 优化建议（按"值不值得做"排序）

### 3.1 立刻做：修 TOFU 并发竞态（§2.1）

**值不值得**：值得，且优先。它是安全边界，且我已给出可复现路径与根因行号。
**投入**：小（一个预留/转正/释放的状态机 + 一把锁 + 一个真并发守卫）。
**验收**：并发提交两个不同 origin ⇒ 恰好一个 `scope_denied` **且零请求**；串行行为不变；
现有 MCP 测试全绿；变异对照（去掉预留逻辑 → 守卫红）。

### 3.2 值得做：把外部效度的最后一块补上——真实 SRC 样本

**现状**：全部外部数据在 XSSMaze / 自编 194 靶 / Juice Shop / DVWA / bWAPP / NodeGoat 上。
**与商业工具的对跑从未发生**（Burp Pro / Acunetix 本机无授权；ZAP 永久 `unavailable`）。

**为什么值得**：这是证据链上唯一还缺的一环，而且**它不需要新功能**——
只要拿 10 份真实授权测试报告（或自己授权范围内的目标）跑一遍，统计检出/误报。
F1 0.965 是在"别人出的题只到位一半"的靶上得的，不能外推到真实目标。
README 的诚实声明已经自己承认了这一点——**承认了但没做，是当前最大的证据债**。

**投入**：中（主要是拿到授权目标的时间，不是代码）。
**验收**：10 份真实样本的 TP/FP/TN/FN 事实表，标注目标类型与授权方式；不与 194 矩阵并列计分。

### 3.3 值得做：文档瘦身（这是我本轮新提的一项）

**实测体量**：README 950 行 / README.en 27,569 字节 / CHANGELOG **3,946 行** /
AGENTS.md 1,340 行 / `docs/OPTIMIZATION.md` **3,012 行** = 约 9,248 行活文档。

**问题不在行数，在结构**：`OPTIMIZATION.md` 是纯追加的，§8.1–§8.42 每一轮处置记录都留在里面；
AGENTS.md 的「当前状态」段已经长到要靠 `docs/archive/` 分流。**新维护者读不完，老人也不敢删**
（因为里面有带日期的历史记录，而仓库规矩是"历史记录不许改"）。

**建议**（不违反"历史记录不动"的规矩）：

1. `docs/OPTIMIZATION.md` 按年度切分：当前文件只留**未结案项 + 最近 3 轮处置**，
   其余整段**移动**到 `docs/archive/OPTIMIZATION_2026.md`（移动不是删除，历史仍在仓库里）。
2. AGENTS.md 的「当前状态」只保留**最近 3 个 Phase**，更早的移入 `docs/archive/`。
3. 给"未结案 backlog"单独建一个**短**文件（≤100 行），让"现在还有什么没做"能一眼看完。
   现在想知道"还有什么没做"，得读完 3,012 行。

**投入**：小（纯搬运 + 一个"未结案清单"）。
**验收**：`docs/OPTIMIZATION.md` ≤ 600 行；未结案项有独立短清单；
`test_doc_gate_parity.py` 等文档一致性守卫仍绿（历史记录是移动不是改写，不应触发"旧口径回潮"红）。

### 3.4 顺手做：修 `/dom` 坏用例 + status 注解（§2.2 / §2.3）

**投入**：各半小时以内。**验收**：见各自小节。

### 3.5 明确不建议做（避免重复讨论）

- **换语言重写提速**：仓库 2026-11-06 已实测——单次扫描 CPU 固定 ~0.55s，I/O 主导，
  Amdahl 上限仅 **1.10×**，且 CPU 里还有 lxml/bs4 的 C 扩展。旁证：dalfox v2（Go 编译型）
  同靶 1173s 反比本项目 Python 346s 慢 3.4×。**别再重提**。
- **继续扩自编 194 例基准**：sync 已 F1 1.000，边际信息为零。要新信息就去建第三方对照集。
- **为提速做 transform 剪枝**：实测无收益，已回退过一次。

### 3.6 速度：仍是最短板，但"修"的性价比取决于目标形态

实测 sync 0.48s / async 2.30s 扫单参数反射点——**单目标精扫完全可接受**。
瓶颈在批量：194 例全量 sync 约 12 分钟、async 首跑 513.9s（仓库归因为 loopback 劣化，复跑 163.0s）。

**建议**：先定"目标形态"。若就是授权范围内单目标/小批量（README 自己声明的适用边界），
**速度不是问题，别优化**。只有当目标变成"数千 URL 的攻击面测绘"时才值得动——
而那已被 README 列为适用边界之外。**不要为了一个不在适用边界内的场景投入**。

---

## 4. 与同类工具的定位（沿用并更新 11-02 版）

| | XSSentinel | dalfox | nuclei | Burp Pro |
|---|---|---|---|---|
| 定位 | XSS 专项纵深 | XSS 专项 | 泛模板引擎 | 全栈商业平台 |
| 同靶 F1（XSSMaze） | **0.965** | 0.853 | 0.836 | 未对跑 |
| 速度 | 慢一个量级 | 中 | **最快** | — |
| DOM 浏览器确认 | 插桩+溯源 | chromedp 层 | 模板级 | 有 |
| 盲打 OOB 收网 | 有（interactsh/self） | 有限 | 模板级 | 有 |
| 存储型 | 需配对/DSL | 弱 | 弱 | 强 |
| Agent 接入 | **MCP 9 工具 + REST + 异步 job** | CLI/pipe | 模板生态最广 | 成熟 |

**实战结论不变**：XSS 的"专家会诊"，不是"全科筛查"。
合理分工：nuclei/dalfox 广度快筛 → XSSentinel `-c --headless -f sarif` 深度复核 → PoC 直进缺陷单。

**本轮新增的一条**：MCP 面现在足够成熟，可以认真当"Agent 编排的确定性裁决器"用——
但**先修 §2.1**，否则默认 TOFU 模式在并发调用下没有边界。

---

## 5. 附录：证据引用对照表

| 本文数字 | 来源 | 日期 | 本人是否实测 |
|---|---|---|---|
| 56 个检测层 | 解析 `xssentinel/core/coverage.py` 的 `LAYERS` | 2026-12-04 | **是** |
| 源码 152 文件 / 64,599 行 | `os.walk` 遍历 `xssentinel/**/*.py` | 2026-12-04 | **是** |
| 测试 387 文件 / 83,079 行 | 同上（`tests/`） | 2026-12-04 | **是** |
| 反射型 3 findings/1 high、0.48s | 本地靶 `127.0.0.1:18971/echo` | 2026-12-04 | **是** |
| DOM headless 5 findings/2 high、4.12s | 本地靶 `/dom --headless` | 2026-12-04 | **是** |
| 安全页 0 high（2 medium 为靶场真漏洞） | 本地靶 `/safe` + `curl` 验证 404 反射 | 2026-12-04 | **是** |
| async 与 sync 结论一致 | `--async` 同目标 | 2026-12-04 | **是** |
| ruff 全绿 | `.venv` Python 3.12.10 `ruff check .` | 2026-12-04 | **是** |
| MCP 9 工具 + 注解齐全 | 真实 JSON-RPC 帧（现代 `_meta` key） | 2026-12-04 | **是** |
| allowlist 越界被拒 + `scope_denied` | 真实帧 + `XSSENTINEL_MCP_ALLOW_HOSTS` | 2026-12-04 | **是** |
| **TOFU 并发绕过** | 真实帧并发提交 + 串行对照 | 2026-12-04 | **是** |
| 根因 `TOOL_WORKERS=2` / `:2116` / `:2194` | 读源码定位 | 2026-12-04 | **是** |
| `browser_dom_oracle.json` 存在（1,235,726B） | `ls -la` | 2026-12-04 | **是** |
| payloads 1,205 条 + 36 polyglots / fix_advice 132 条 | 清点 `xssentinel/data/*.json` | 2026-12-04 | **是** |
| 文档体量 9,248 行 | `wc -l` 五份文档 | 2026-12-04 | **是** |
| 精度门 sync 36/0/28/0 F1 1.000 / 161.2s | `phase421_quick_sync_20261204.json` | 2026-12-04 | 否（引用） |
| 精度门 async 36/0/27/0 / 513.94s | `phase421_quick_async_20261204.json` | 2026-12-04 | 否（引用） |
| 194 例 sync 113/0/0、async 107/0/0 | `benchmark_full_*_20261104.json` | 2026-11-04 | 否（引用） |
| 全量门 333/333、2520s、skip 19/10 文件 | AGENTS.md Phase 421 记载 | 2026-12-04 | 否（引用） |
| XSSMaze F1 0.965 / dalfox 0.853 / nuclei 0.836 | README（v1.3.0 评估已引用） | 2026-10-30 | 否（引用） |
| 换语言 Amdahl 上限 1.10× | `docs/OPTIMIZATION.md` §4（仓库自测） | 2026-11-06 | 否（引用） |

## 6. 落地进度（2026-12-04 当日实施）

评估不是终点。本节记录同日按 §2/§3 建议实际改了什么、如何验证。

| 项 | 状态 | 改动 | 验证 |
|---|---|---|---|
| §2.1 TOFU 并发绕过 | **已修** | `_scope_decision(reserve=...)` 单一定义；`_scope_reserve` 在锁内原子预留 origin（按 origin 计数，同 origin 仍可并发）；`_scope_release` 覆盖成功/失败/取消/超时/缓存命中全部出口；`_pin_scope` 只在成功转正。拒绝文案在预留窗口内改为"origin claimed by the in-flight call(s)"，不再打印空的 pinned 列表 | 新守卫 7 例（真 Barrier 并发 + 请求计数）；既有 13 例全绿；**变异对照：去掉预留 → 4/7 红，还原 → 7/7 绿**；stdio 原始复现（两帧并发）现在第二个 `scope_denied` 且零请求 |
| §2.2 scan_status 注解 | **已修** | `_TOOL_ANNOTATION_OVERRIDES` 按工具映射。status 改 `destructive=false / openWorld=false / idempotent=true`；`readOnly` **保持 false**——它有 `cancel=true` 会改 job 状态，设 true 是新的谎言 | 真实现代帧 9 工具逐项核对；Phase 374 守卫改为"8 保守 + status 精确"并加源码钉；22 例全绿 |
| §2.3 `/dom` 坏用例 | **已修** | 补 `decodeURIComponent`，与 `benchmark/server.py::m_dom_hash_innerhtml` 对齐 | 新守卫 3 例（含真 Chromium 执行解码 fragment）；headless 真实扫描从 low `dom_sink_reachability` 变 **high `dom_dynamic` / `browser-executed`**；`xssentinel selftest` 全项 PASS |
| §2.4 跳过原因落盘 | **未做** | 转入 `docs/OPTIMIZATION_BACKLOG.md` A3 | — |
| §3.2 真实 SRC 样本 | **未做** | 需外部授权条件，转入 backlog B2 | — |
| §3.3 文档瘦身 | **已做** | `OPTIMIZATION.md` 3,012 → **2,602 行**（§8.6–8.16 原样归档）；`AGENTS.md` 1,340 → **572 行**（Phase ≤418 原样归档）；新增 **48 行** `docs/OPTIMIZATION_BACKLOG.md` 作为未结案入口 | 文档一致性 31 例 + 读 OPTIMIZATION §8.x 的 7 个守卫 47 例，全绿（被钉住的历史段一段未动） |

**回归验证**：ruff 全量零；MCP/范围/注解相关 **329 passed**；quick 精度门 sync **FP0/FN0/ERROR0、64 例、164.0s、0 SKIP**；async **FP0/FN0、63 scored、1 SKIP**（质量绿）。

两点诚实记账：

- 我第一次跑 quick 门用 `C:/Python39/python.exe`，得到 **FN=36 且每例 requests=0**——`benchmark/runner.py:285` 用 `sys.executable` 起子进程，3.9 导入即失败。已把 `dev/gate_run_scratch.py` 与 `dev/fn_net_run.py` 的启动说明改正为 venv，避免下次把这个假红当回归。
- async 性能门 **FAILED 426.6s vs 350s ceiling**，但逐例耗时和只有 246.5s，2 次重试 × 90s = 180.1s 正好是差额。这是 backlog A1 已记的口径缺陷第二次显形，**质量门本身是绿的**，不冒充性能回归。

## 7. 方法论与局限

- **实测部分**（§1、§2）在评估当时（20:20–20:35）真实执行，靶场已清理，临时产物在
  gitignored `.cache/`；**评估时**工作树干净。§6 的落地改动是随后发生的，不与此混淆。
- **未复跑**全量 192/333 门与 XSSMaze 对跑——本次评估目标是"找缺陷 + 排优先级"，
  复跑全量门需要 40+ 分钟且本机 loopback 有已知抖动，收益不抵成本。
  引用门禁数字时按仓库规矩标注为"引用"。
- §2.4 关于 `test_sandbox_fidelity` 是否真被跳过，我只核对了跳过条件与产物存在性，
  **没有独立跑该文件**——如实记为"未验证"。
- 评分为基于上述证据的主观判断，供决策参考，不构成质量认证。
- 与商业工具对跑缺失、真实赏金样本缺失，既是本文局限，也是项目自己承认的局限。

---

*本报告由独立评审生成于 2026-12-04。相对 `PROJECT_EVALUATION_2026-11-02.md` 的主要增量：
实测发现 TOFU 并发授权绕过、status 工具注解语义错误、`/dom` 靶场坏用例，并新增"文档可维护性"评分维度。*
