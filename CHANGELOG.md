# Changelog

本项目遵循 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/) 格式;
版本号遵循语义化版本。详细的迭代决策记录见 [AGENTS.md](AGENTS.md)。

## 版本策略(Phase 343 补记)

规则:**破坏性变更**走 major,新增能力走 minor,只修缺陷走 patch。破坏性变更指
移除 Python 版本支持、抬升依赖下限、改 CLI 契约(参数语义或默认值)、改报告字段
语义。这类条目在 CHANGELOG 里以 `BREAKING:` 开头。

**已知偏差**:[1.2.2] 移除了 Python 3.9 支持(`requires-python` 抬到 `>=3.10`),
按本规则应是 major,实际发成了 patch。历史版本不追溯改号——下游 lockfile 与
制品引用的是 `1.2.2` 这个字符串,改号会让它们对不上——但记录在此,免得下一个人
据"1.x 内不会有破坏性变更"做判断。自 Phase 343 起新条目按上述规则执行。

## [Unreleased]

### Added(2026-12-05,Stage A1–A3):能力单一来源、交战范围与 SSE 事件面

- `/api/v1/capabilities` 与 `/api/v1/info` 的检测层清单改为从 `coverage.LAYERS`
  派生,修掉 REST 硬编码 26 层、控制台显示"26 个检测层"而引擎实际跑 56 层的
  契约漂移;两个端点都带 installation 的 `features`(headless/async/ast/...)。
- `POST / GET / DELETE /api/v1/engagements`:Scope(host/path 白名单、deny 优先)
  与 RoE(动作禁用、时段窗口)在 **Job 创建之前**校验。越界目标返回
  `403 scope_denied` 且不创建 Job、不发任何请求。扫描可带 `engagement_id`,
  `jobs` 表经 `_ADDED_COLUMNS` 幂等加列,老行读回空串。
- `GET /api/v1/scans/{id}/events`:SSE 状态流(created/running/completed/
  failed/cancelled),支持 `Last-Event-ID` 回放,事件带 `engagement_id`。
  桌面控制台选中任务时订阅,终态主动关闭,失败时回退原轮询。
- `GET /api/v1/tools`:从 MCP 工具定义与注解**派生**的 typed 工具目录
  (风险 / 是否需批准 / input+output schema),供智能体发现,不另写一份名单。
- `GET/POST /api/v1/approvals`:审批队列。assistant 交战里的主动扫描在 Job
  创建前需要批准,未批返回 `428 approval_required` 且不创建 Job、不发请求;
  批准用 digest 绑定目标+方法,换目标或换交战不能复用。

新增守卫 `tests/test_stage_a_{capabilities,engagement,sse,tool_registry,approval}.py`
共 62 例;扫描判定语义未改。详见 `docs/PENTEST_AGENT_EVALUATION_2026-12-05.md` §12。

### Added(2026-12-05,Stage B):Planner–Executor 循环骨架

- 新包 `xssentinel.agent`:typed 契约(闭合信号词表)、规则计划器 + 可选 LLM
  提议器(只提议动作,不判定 finding)、Executor(预算/急停/检查点/审批门/反思
  上限)、SQLite + JSONL 记忆、Reflector 失败分类。所有动作都通过
  `ToolRunner` 协议派发,扫描判定仍由现有确定性引擎负责。
- `python -m xssentinel.agent`:默认 assistant 模式(主动动作未批不发请求)、
  `--mode auto`、预算/DB/artifacts/`--resume --approval-id`;本地 handler
  调真实 Scanner。真实靶场实测:19 requests / 3 findings,证据类如实保留。
- 新增守卫 `tests/test_stage_b_agent.py` 16 例;未接 MCP `agent_run`,
  未加 shell/浏览器/外部工具动作,详见评估文档 §12。

### Added(2026-12-05,Phase T5):MCP 暴露有界的 agent 交战

- 新增两个 **modern-only** MCP 工具:`xssentinel_agent_run`(跑一轮有预算的
  Planner–Executor 交战,默认 assistant 在第一个主动动作前暂停并返回
  `approval_id`,0 请求;显式 `mode=auto` 才连跑)与
  `xssentinel_agent_status`(只读本地 checkpoint/findings/审计事件,不发请求)。
  传统帧仍是 7 工具且不能调用它们。
- 交战 scope / RoE 在 runner 构造前校验;`scope_denied` / `roe_denied` 进
  结构化错误。`XSSENTINEL_AGENT_DB` 可让 MCP 与 REST `--db` 共用 sqlite,
  人工经 `POST /api/v1/approvals/{id}/approve` 批准；不设置则状态在进程内,
  如实声明。
- `server/discover` 宣告 `agentTools` / `agentWorkflow`;`GET /api/v1/tools`
  与新工具的定义、注解、schema 全部从 `mcp_schemas.py` 派生,不另写名单。
- 新增守卫 `tests/test_phase_t5_mcp_agent_tools.py` 12 例；邻接 351 passed、
  ruff 零；真实 stdio 子进程 auto 交战 4 步 / 19 requests / 3 findings。
  **未跑全量门**；action space 仍只有 scan/verify/report,详见评估文档 §13。

## [2.3.0] - 2026-12-04

### Added(2026-12-04,Phase 421):REST 的 `hygiene_count`,以及一个判定、七个读取点

Phase 411 立了 hygiene 通道,但只做到「CLI 报告 + MCP」两处;REST 的 job 摘要仍
只有 `finding_count`,客户端看到 "3 findings" 分不出里面有没有 TT 配置提示。补
这条腿时发现同一规则在包里被手写了**七遍**——JSON/HTML 各一个 `_cat`、Markdown
一个 `_fcat`、SARIF/JUnit 各一段内联推导、MCP 一段内联、REST 干脆没有。

- **单一判定**:新增 `findings.finding_category(f)` 与
  `split_finding_counts(findings)`。接受 `Finding`、带 `.data` / `.to_dict()`
  的包装、或裸 dict;缺失 / 空串 / `None` 的 `category` 一律读作 `"xss"`
  (Phase 411 的旧产物兼容约定)。七个读取点全部改为调用它,包内只剩这一处定义。
- **REST**:`Job.hygiene_count` 进 `to_summary()` / `to_detail()` 与 webhook
  payload;`mark_completed` 用统一函数分离;`finding_count` 语义不变(仍是
  全部条目,Phase 377 起的契约)。
- **持久化**:`jobs` 表加 `hygiene_count` 列。此前没有迁移机制,
  `CREATE TABLE IF NOT EXISTS` 对已存在的库是空操作 ⇒ 新增 `_ADDED_COLUMNS` +
  `_ensure_columns()`,用 `PRAGMA table_info` 自省后 `ALTER TABLE ADD COLUMN`,
  幂等;老行读回 0,不炸。
- **顺带修掉一处口径错误**:MCP 的 `hygiene_count` 原本在**截断前**的全量上算,
  而 `finding_count` 是截断后的 ⇒ 超过返回上限时
  `finding_count - hygiene_count` 会变成负数。改为对同一份(截断后)列表取数。
- **MCP 异步 job 视图**补上输出 schema 里自 Phase 411 就声明、实现却一直没给
  的 `hygiene_count`。

守卫 `tests/test_phase421_rest_hygiene_count.py` 16 例:定义的三类输入、旧产物
兼容、REST / webhook、持久化往返、**老库迁移**(手工建 pre-421 表再打开)、
**七个调用点的源码断言**(只测函数本体挡不住「某个表面又抄回去」)、「定义只允许
出现一次」。变异 3/3(恒返回 xss → 3 红;REST 不赋值 → 1 红;持久层不写 →
1 红),字节还原后 16 绿;邻接 190 passed + MCP 65 passed;ruff 零。

**门禁(2.3.0 树,`--jobs 2`)**:全量 **333/333 文件全绿**、exit 0、**2520s**、
**333 文件 in-gate 绿**、**0 个文件需要单跑复验**、**skip 19 个 / 10 文件**
(其中 **2 个整文件零贡献**)。首轮全量门 332/333——`test_phase376_mcp_timeout_contract`
批内 2×540s 超时(日志 20 个点、零失败标记),单跑 4 次 1.8s 全绿、与最慢邻居
并行 3.0s 绿、该文件七轮历史均 2.3–3.2s ⇒ 环境事件,次轮原生绿。精度门 sync
36/0/28/0(**161.2s**/330s)、async 36/0/27/0 1 SKIP(**163.0s**/350s,零重试);
async 首跑 513.9s 被性能门判 FAILED,但逐例耗时之和仅 243.9s、差额是 3×90s
重试 ⇒ §8.42 记的「重试时间不进逐例耗时却进性能预算」第二次显形,复跑
163.0s 证明非回归。

### Changed(2026-12-04,Phase 420):全量门首个原生 PASSED,口径刷新到 332/332

Phase 411–419 九轮重构(三次拆文件、三张预算表、四道同源守卫)之后的首轮全量门,
树 `2b607cf`、`--jobs 2`、日志重定向 + 关闭 pytest tmp 清理:**332/332 文件全绿**、
**332 文件 in-gate 绿**、**0 个文件需要单跑复验**、**skip 22 个 / 11 文件**(其中
**4 个整文件零贡献**)、墙钟 **1878s**、**exit 0**。此前每轮都只能报「等效
331/332,不宣称原生 PASSED」,这是第一次拿到原生判词。

**同一档位的红绿对照**(本次最重要的证据):`2056ae4` 记录过 jobs=2 的 331/332 —
1846s、唯一红 `test_dom_sink_matrix`(批内 2×540s 超时、单跑 176s)。本轮**同配置、
同墙钟(1878s,+1.7%)、零失败**。同一配置下红绿各出现一次,说明批内浏览器红是
环境抖动而不是产品回归 —— 此前这个结论只能靠「失败 case 单跑复验干净」间接推断。

**不宣称门禁已稳定**:一次绿不证明下一次也绿。`2056ae4` 提出的「导入 playwright
的文件走独立串行阶段」仍是未实现的候选方案,本轮没有为它做任何改动,也不因为这次
绿而删掉这条待办。

**口径刷新**:README 中英、AGENTS.md 与 `tests/test_doc_gate_parity.py` 四处的
330/330 全套同步换成 332/332 全套;旧口径(330/330、13 skips / 6 文件、2 个整文件
零贡献)加入 `_STALE_LIVE_CLAIMS`,再以现在时出现即红。本轮不改产品代码。

### Changed(2026-12-04,Phase 419):`mcp_server.py` 3234 → 2477,schema 数据分家

`mcp_server.py` 是最大的一处,但它的构成和 `dom_engine` 不同:**前 1000 行是纯
schema 数据**(7 个工具的输入/输出 JSON Schema、`TOOL_DEFINITIONS`、标题、
annotations),中间是协议与工具实现。测试只对本模块打两个补丁
(`_preflight` / `_make_requester`),而它们被 `run_scan_tool` 调用——所以
**工具实现必须和它们同模块**,能安全搬走的只有 schema。

- `mcp_schemas.py`(809 行):常量 + 全部输入/输出 Schema + `TOOL_DEFINITIONS`
  + `_INSTRUCTIONS` + `_CACHE_EXCLUDED` + **三段导入期装饰循环**(给输出
  schema 补 `output_safety`/`untrusted_fields`/`cache_*`/`run_id`/`elapsed_ms`,
  给每个定义挂 `outputSchema`)。循环跟着数据走:装饰在别的模块里跑,就是两个
  文件对同一份 schema 各执一词。
- `mcp_server.py`(2477 行):34 个搬走的名字全部重新导出,`__all__` 保留,
  `from xssentinel.api.mcp_server import dispatch_message` 不变。

**搬运方式**:按**连续行区间**搬(142–144、297–1054、2166–2173、2686–2710),
不是按名字——区间里有 `for ...: _props[...] = ...` + `del` 这类导入期语句,
按名字搬会把它们留下或丢掉。校验:原始每个顶层块在新文件里都还在(零丢失)、
导入成功、9 个输出 schema 的装饰齐全、7 个定义都挂了 `outputSchema`。

**测试**:MCP 13 个文件 **186 passed / 1 failed**;唯一失败
`test_scan_against_a_blackholed_port_fails_fast` 在 **HEAD 版本上同样失败、
同一 `_ToolTimeout`**——本机 loopback 现在把 `127.0.0.1:1` 黑洞(该用例注释
里写的就是这种主机),与拆分无关。预算:`mcp_server` 3560→**2725**、新增
`mcp_schemas` **890**。

### Fixed(2026-12-04,Phase 418):FP 门自己抄了一份判定,把 hygiene 当误报

Phase 417 后的全量门 **331/332**,唯一红是 `test_benchmark_fp.py`:2/81 负例
(`neg-clobber-01/02`)被判误报。这两条正是 Phase 411 把 safe twin 从
`dl.href` 改回 `dl.innerHTML` 的用例——它们合法地带着一条 TT `no_policy`
(medium, `category=hygiene`),而 runner 的 `_is_detected` 早已把 hygiene 排除
在 XSS 判定之外。

问题是这个测试**自己抄了一份过滤条件**(severity + csp 前缀 + info),没走
Phase 411 为此专门抽出的 `is_scored_xss`——那个函数的注释原话就是「第二份副本
是评分器和它的测试漂移的方式」。两处过滤(单例 + 聚合 FPR)都改用它。

**为什么 Phase 415 的全量门没抓到**:那一轮 `test_benchmark_fp` 因 loopback
健康门整文件跳过 82 例,skip 清单里写着;这轮机器健康、它真的跑了,红才出现。
「绿」和「跑过」是两个词的又一例。

- 变异 **1/1**:去掉 `is_scored_xss` 那一行 → 2 红(clobber 两例),字节还原
  后 94 绿。
- 单文件 **94 passed**(此前 82 passed / 9 skipped / 3 failed——健康门不触发
  时才真正跑到这两条)。

**同轮记录(门禁运行方式,不是代码问题)**:修完再跑全量门,得 **330/332**,
两个红都是浏览器类文件(`test_dom_sink_matrix` 2×540s 超时、
`test_range7_construct_browser` Playwright `Error`),单跑分别 17 passed/176s
与 16 passed/10s(批内 739s / 91s)。连续三次全量门(`--jobs 4`)的失败集合
互不相同,只有 `test_fix_advice_coverage` 那次是真回归。**结论:本机 `--jobs 4`
下浏览器文件会互相抢 CPU 到超时,原生判词不稳定**;已写进 CONTRIBUTING。

**降档也没换来稳定(`--jobs 2` 实测)**:331/332、墙钟 **1846s**(比 jobs=4 慢
约 30%),唯一红仍是 `test_dom_sink_matrix`(2×540s 超时,单跑 176s)。
**瓶颈在浏览器层,不在并发档位**——这条负结果推翻了「用 `--jobs 2` 就能拿原生
PASSED」的假设,已同步改写 CONTRIBUTING。可行方向是把 playwright 文件放进
独立串行阶段,需单独一轮实现与实测,尚未做。**本轮仍不宣称原生 full PASSED。**

### Changed(2026-12-04,Phase 417):`dom_engine.py` 2620 → 1383,JS 层与纯谓词分家

`dom_engine.py` 是最大的一处未拆结构,但**不能拆成包**:测试用
`monkeypatch.setattr(dom_engine, "get_shared_browser", ...)` 与
`dom_engine._recover_nav = ...` 打补丁,而 `DynamicDomAnalyzer` 在本模块里
查这些全局名。改成包后补丁会打在包属性上、类看不到——静默失效且不报错
(Phase 413 的 `from . import` 是同一类坑)。

所以只搬**没有补丁调用点**的两组:

- `dom_assets.py`(941 行):`_init_script`(593 行 JS 构建)、
  `interaction_dispatch_js`、write-face / carrier 的 JS 片段与旋钮常量。
- `dom_probes.py`(400 行):`page_has_client_js` / `page_source_hints` /
  `page_can_run_sink` 等纯谓词,`_with_param_value` / `_hash_*` /
  `_auth_cookie_dicts` 等 URL 与 cookie 助手,`_CARRIER_SHAPES`。
- `dom_engine.py`(1383 行):类 + 浏览器生命周期 + `_recover_nav` 留下,并
  **重新导出全部搬走的名字**——`dom_engine.X` 仍是调用方与测试的公共面。

**搬运事故(已修,记在案)**:第一版脚本漏了两类顶层语句——`AnnAssign`
(`_ALL_BROWSERS: list[tuple] = []` 整条消失)与**装饰器行**
(`@atexit.register` 丢了、函数体还在),两次都是 `ruff` 的 F821/F401 抓出来的。
第二版把「每个顶层语句(含装饰器)恰好出现一次」与「名字集合相等」写成脚本内
校验,并额外断言 `dom_engine` 的属性齐全。

**等价性**:新旧实现对 16 个纯函数逐组输入比对(init script、谓词、URL/cookie
助手、settle、carrier、harvest 归一)**全部相同**,常量相等;`_ALL_BROWSERS`
类型与长度不变。DOM 相关 15 个测试文件 **165 passed / 4 skipped**,含全部
打补丁的用例(`test_nav_recovery` / `test_range5` /
`test_shared_browser_recovery` / `test_async_deep` / `test_crawl_fallback_visibility`)。
预算:`dom_engine` 2880→**1520**、新增 `dom_assets` **1035**。

### Added(2026-12-04,Phase 416):把「没人量的大文件」纳入预算(只加测量,不改代码)

拆 `report.py` 时发现的问题不只是它大,而是**大而无人测量**:`mcp_server.py`
3234 行、`dom_engine.py` 2620、`__main__.py` 2268 都不在任何预算表里,涨多少
都不会有测试响。这正是 `scanner.py` 在 Phase 347 之前的状态。

- 新增 `LARGE_MODULE_BUDGETS`:11 个 >1000 行、此前零测量的模块
  (`api/mcp_server` 3234、`core/dom_engine` 2620、`__main__` 2268、
  `core/verifier` 1784、`api/server` 1619、`cli_runner` 1601、
  `core/sandbox` 1456、`core/report_ai` 1191、`core/sandbox_parser` 1166、
  `core/csp` 1042、`core/passive_proxy` 1031),上限 = 实测 + ~10%。
- **覆盖方向由目录遍历派生**:任何模块越过 1000 行而未登记即红。这是原先完全
  缺失的方向——不在表里的文件等于不存在。
- **三张表不许重叠**:同一文件两条上限,低的会静默生效。`_all_budgets()`
  在构建时直接断言。
- 余量上限 25% 沿用 Mixin 表的规则(上限不能高到永不触发)。
- 变异 **3/3**:删一条登记 → 1 红;上限压到实测以下 → 1 红;同一文件进两张表
  → 3 红;三次均字节还原后 12 绿。
- **本轮不改任何产品代码,也不拆任何文件**:先让长胖可见,再按收益决定拆哪个。

### Fixed(2026-12-04,Phase 415):拆包打断的源码闸——`test_fix_advice_coverage` 硬编码 `report.py`

全量门 **328/332** 里,唯一由本轮引入的红是这个文件:Phase 413 把
`report.py` 拆成包后,它 6 处 `open(.../core/report.py)` 全部
`FileNotFoundError`。这道闸靠 **AST 解析报告源码**找三张按 finding type
索引的表,拆包后表分别在 `sarif.py`(`type_rule`)与 `common.py`
(`_INTEROP_TYPE_NAME`)。

- 新增 `_report_source()`:遍历 `core/report/*.py` 读入,**去掉
  `from __future__ import` 行再拼接**——`ast.parse` 不接受模块中间的 future
  import,而这道闸只走 dict 字面量,拼接树等价于拆前的单文件。目录不存在时
  显式 assert,不返回空串(空集合会让闸「通过」)。
- 变异 **1/1**:跳过 `sarif.py` → 4 红(反空转断言 `len(known) >= 25` 先响),
  字节还原后 12 绿。

**同轮记录(不是本轮引入,逐个定因)**:

| 文件 | 批内判词 | 单跑 | 定因 |
|---|---|---|---|
| `test_p27_api` | 1 failed(127.0.0.1:1 连接超时) | **87 passed** | 批内负载下 loopback 超时 |
| `test_phase209_spa_route_delivery` | 2×540s TIMEOUT | **4 passed / 31s** | 4 个浏览器重文件抢 CPU |
| `test_spa_stored_persistence` | Playwright loop-leak | **同样失败**,且 **pre-412 工作树(`f8ebecf`)同用例同错** | 本机 Playwright sync-API 既有问题 |

**口径**:原始 **328/332**(1411s、110 skip / 14 文件、其中 2 个整文件零贡献);
修掉 1 个本轮回归 + 2 个单跑干净 ⇒ **等效 331/332**,剩 1 个 pre-412 复现的
既有红。**不宣称 full 原生 PASSED**。

**精度门(同轮,`--quick --strict-gate`)**:双引擎 PASSED——sync
**36/0/28/0、0 SKIP、145.7s/330s**;async **36/0/27/0、1 SKIP、302.8s/350s**
(零重试;同树今天早些时候是 211.7s,机器负载不同,**不作性能声明**)。
报告层改动没有改变任何判定。

### Fixed(2026-12-04,Phase 414):DOM finding 让 HTML 报告整份写不出(自 2026-10-17)

`dom_dynamic_finding` 把裸探针标记存进 `proof`(**字符串**),而 HTML 摘要行
按 `(d.get("proof") or {}).get("viewer_url")` 无条件当 dict 读。于是任何产生
DOM finding 的扫描,`-f html` 都在写报告时 `AttributeError`:CLI 记一条
"Report write failed"、**exit 3**、**不落文件**。自 `a57b71f`(2026-10-17)
起七周,没有测试用 `proof` 为字符串的 finding 生成过 HTML——所有报告测试都用
`proof=None` 或 `{"viewer_url": ...}`。

- 修法:`isinstance(_proof, dict)` 判定,与 `burp.py` 既有写法一致;字符串
  形态不渲染 viewer 行(它本来就没有 viewer URL)。
- 守卫:`tests/test_report.py::TestProofIsNotAlwaysADict` 2 例——真实形状能
  渲染,且**7 个导出器逐个**都不假设 dict(缺陷只在一个格式,守卫覆盖一组)。
- 变异 **1/1**:改回无条件 `.get` → 2 红;字节还原后 59 绿。
- 端到端:8 种格式全部 `rc=0` 并落盘(html **56,097 字节**;修前 rc=3、无文件)。

### Changed(2026-12-04,Phase 413):`core/report` 拆成按格式一模块的包

`report.py` 1630 行、8 种输出格式挤在一个文件里:Phase 411 一轮就改了其中
6 个,而它连行数预算都没有——正是「会静默长胖」的形状。本轮按格式拆包,**纯
搬运**:每个顶层块按 AST 行号切片复制,不重写一行;36 个顶层块在新包中各出现
且仅出现一次(逐字节子串校验)。`__init__` 重导出全部公开名与测试引用的私有
名,`from xssentinel.core.report import build_html` 一字不变。

- `common` / `html` / `structured`(json+csv)/ `sarif` / `junit` / `markdown` /
  `burp` / `nuclei` / `poc`,最大模块 394 行(原 1630)。
- 新增 `REPORT_BUDGETS`(10 个模块,实测 + ~10%),双向覆盖 + 25% 余量上限,
  与 Mixin 表同契约。

**拆分照出两处静默失效**(都不是搬运造成的,但只有拆开才看得见):

1. 函数内 `from . import compliance / fix_advice / report_ai` 在旧模块里指
   `core`,在新包里指 `report` 自己;`ImportError` 被外层 `except Exception` +
   debug 日志吞掉,HTML 报告静默少掉 Compliance Mapping 一节(实测少 3.7 KB,
   无异常、无红测)。改 `from ..`;新增守卫禁止包内单点导入。
2. `[tool.setuptools] packages` 是显式列表,新子包不在其中——editable 安装
   照常 import,**wheel 里没有**。补上并加派生守卫(遍历 `__init__.py` 目录
   双向比对)。第一次 `uv build` 还暴露出 `build/lib` 里躺着 11-01 的旧
   `report.py`,与同名包同时进 wheel;清 build 后重建,包内 10 个文件、无
   同名模块(新增守卫钉住「模块不得与包同名」)。

**等价性证据**:旧模块 vs 新包,同一批 7 条 finding(反射/DOM/存储/头/cookie/
盲打/hygiene)逐格式比对,9 个出口(8 个 `build_*` + `scan_status`)输出
**逐字节相同**,HTML 45,651 字节含 compliance / fix_advice / AI 三节。
CLI 端到端 8 种格式 7 个写出文件并 `rc=0`;**html 因一个既有缺陷失败**
(`proof` 为字符串时 `.get` 崩溃,自 `a57b71f` 2026-10-17 起,见下一轮),
本轮不动渲染逻辑,原始红如实记账。

**守卫与变异**:`tests/test_report_package.py` 6 例(单点导入、公开面、私有面、
`__all__` 与模块公开名双向一致、wheel 包声明、模块/包同名)。变异 **4/4**:
单点导入回潮 → 1 红;`__all__` 删名 → 2 红;pyproject 删子包 → 1 红;同名遮蔽
→ 1 红;四次均字节还原后 6 绿。邻接 261 passed、CLI/API/MCP 137 passed(1 例
批次内红、单文件 26 passed 复跑绿,记为环境交互)、ruff 零。

### Fixed(2026-12-04,Phase 412):行数预算的两处文档复述与 `BUDGETS` 脱节

Phase 356 把核心/stored 上限抬到 2650/1200 时,`BUDGETS` 与 AGENTS 的历史
bullet 都改了,但**陈述规则的两处**——AGENTS.md 的规则句与 ARCHITECTURE.md
的组合表——仍写 2400/1100,八周无人报警。原因是现有的
`test_doc_points_at_this_gate` 只断言「`tests/test_architecture_scale.py`」
这个文件名出现过:它测的是「提到了门禁」,不是「数字是门禁里的数字」。

- 两处复述改为 **2650 / 1200**(layers 1050、crawl 550、findings 450 与
  `BUDGETS` 本就一致,未动)。
- 新增 `test_docs_quote_the_budget_table`:期望串**由 `BUDGETS` 拼出**
  (AGENTS 的 sync 5 项 + async 裸数字 5 项;ARCHITECTURE 的 sync 4 项 +
  async 带标签 5 项),抬预算而散文不动时失败信息直接给出要粘贴的短语。
  旧测试保留——「门禁可被发现」与「数字同源」是两件事。
- **变异 2/2**:文档回退到 2400 → 1 红;`scanner.py` 抬到 2700 而文档不动
  → 1 红;两次字节还原后 5 绿。邻接 7 文件 **61 passed**、ruff 零。

### Changed(2026-12-04,Phase 411):hygiene 通道——TT 配置提示不再冒充 XSS finding

§8.35 的待拍板项定案为「独立 hygiene 通道」。`tt_no_policy` /
`tt_policy_unused` 是页面级配置观察:一个只有 `innerHTML='<b>hi</b>'` 字面量
的页面照样报 `no_policy`(实测 medium),真污点流页面也会在同一条 high 旁边
附带同一提示。它们进报告,但不进 XSS 判定。

- `Finding` 增加 `category` 字段,默认 `"xss"`(在唯一构造入口 `__init__`
  设默认,约 40 个构造点不必逐个改,新 finding 不会静默进错通道)。
- `trusted_types_no_policy` / `trusted_types_policy_unused` →
  `category="hygiene"`;`trusted_types_taint_flow` /
  `trusted_types_policy_bypass` 仍是 XSS。
- runner:`_is_detected` 三处过滤 hygiene(safe FP、vulnerable `want_types`、
  最终 relevant)。缺 `category` 的旧产物按 `"xss"` 计,行为与修前逐位一致
  (有测试钉住)。
- 报告:JSON 加 `xss_count` / `hygiene_count`(不用 `finding_count`,避免与
  MCP/REST 的「全部条目」语义撞名),`findings` 保留全部条目;HTML 加
  hygiene 卡片与行内 badge;CSV 在**末尾**追加 `category` 列(前缀不变);
  SARIF / JUnit 不导出 hygiene(前者是告警面板,后者是 CI 判词);
  Markdown 单列 `## Hygiene Notes` 节。
- MCP:`_compact_finding` 保留 `category`,结果加 `hygiene_count`,两个
  outputSchema 同步。REST 的 `hygiene_count` 未加(涉及 SQLite schema
  迁移),但 findings 已带 `category`,客户端可自行区分。

**测量**:端到端起一个只有 `innerHTML='<b>hello</b>'` 的 safe 页面,扫描产出
1 条 `trusted_types_no_policy`(medium, category=hygiene),runner 判
`(False, 0)`。**benchmark 靶场恢复真实形状**:`_CLOBBER_SCRIPT` 从
`dl.href = cfg.textContent` 改回 `dl.innerHTML = cfg.textContent`——它当初
就是为躲开 TT 层才写成 href(§8.35 记的「改被测物让门禁过」)。三条 clobber
case 复测:pos-clobber-01 **TP**、neg-clobber-01 **TN**、neg-clobber-02 **TN**。

**门禁(2026-12-04,venv + playwright,`--quick --strict-gate`)**:sync
**36/0/28/0、0 SKIP、146.1s/330s PASSED**;async **36/0/27/0、1 SKIP
(`neg-stored-02`,sync-only)、211.7s/350s PASSED**,FP0/FN0/ERROR0 双绿。
async 首跑 471.5s 判 FAILED,逐例耗时之和只有 201.4s(低于 sync 口径下的
HEAD),差额 270s 全部落在两次重试上:`pos-attr-04` 2 次、`neg-worker-01`
1 次,各吃满 90s 单例超时后重试成功。同树复跑 211.7s、零重试,HEAD 同机
A/B(`stash` 后跑 8d4e1ae)**211.8s、36/0/27/0**,逐例 `scan_time_s`
之和 211.8s——即 471.5s 是浏览器超时重试的环境抖动,不是本轮的墙钟回归;
重试时间不进逐例耗时、却进性能预算,这个口径差如实记在 §8.42。
**环境纪律**:本轮首次误用 WorkBuddy 自带 Python 3.13(无 playwright)跑出
`pos-dom-01` FN,换项目 venv 后同例 TP——「别在缺依赖的环境里下结论」再次
兑现,该次误跑不作为证据。

**守卫**:`tests/test_phase411_hygiene_channel.py` 12 例(默认通道、TT 映射、
runner 三路过滤、旧产物兼容、JSON/CSV/JUnit/SARIF/Markdown/HTML)。
**变异**:删默认 category → 3 红;删 runner safe 过滤 → 1 红;两次均字节还原
后 12 绿。**待办**:REST 的聚合 `hygiene_count`(findings 以 JSON TEXT 入库,
`category` 已随条目往返,客户端可自行统计;只有服务端聚合列需要迁移)。

### Fixed(2026-12-04,Phase 410):全量门修前 4 红收口——jar 硬访问、UTF-7 过时载体、环境 stderr

把「全量门口径从 2026-11-04 的 274 文件刷新到当前树」先当测量做:修前
`tests/run_all_batched.py --jobs 4` 得 **326/330**,4 个失败文件。逐个定因,
三个形状、两类真问题:

- **Phase 409 引入的回归(8 例)**:`async_scanner.py` 在 `_scan_raw` 入口写
  `self._active_cookie_jar = session.cookie_jar`。真 aiohttp ClientSession
  必有 `cookie_jar`,但测试替身(`_FakeSession` / `_Session`)没有,
  `_CountingSession.__getattr__` 转发后抛 `AttributeError`,scan 在首个请求前
  就死——与 Phase 409 自己写的「jar 缺失/已关闭非致命」矛盾。修:
  `getattr(session, "cookie_jar", None)`。失败:`test_async_budget` 5 例、
  `test_async_hidden_param_mining` 3 例。
- **Phase 408 判定变更后的过时载体(2 例)**:`test_phase362` 的 UTF-7 正例用
  `<div +ADw-marquee onstart=...>` 作载体;Phase 408 已用真 Chromium 把
  `div[onstart]` 定为 inert,该载体再也不可能 confirmed。换 Chromium 真正
  支持的 `onclick`(UTF-7 序列仍在 value 里,gate 判据不变);负例(无 charset
  拒绝)与 meta/header 两个正例行为逐位保持。
- **环境 stderr 污染(2 例,非产品缺陷)**:`test_phase360_cli_compat` 断言
  `--version` 的 stderr 为空,而本次运行环境的 `PYTHONPATH` 注入了一个
  sitecustomize,每次启动都往 stderr 写 PermissionError。清空 `PYTHONPATH`
  后 2 例转绿,产品与测试均不改。

**变异对照**:`getattr(..., None)` → `session.cookie_jar`,mutant 8 红
(`test_async_budget` + `test_async_hidden_param_mining`),字节还原后 23 绿。
**守卫**:Phase 409 的源码文本断言同步到新写法(并保留「赋值在 ClientSession
块内、清理在 finally」的顺序断言)。

**门禁(2026-12-04,本树,`--jobs 4`,清空 PYTHONPATH)**:修前 **326/330,
exit 4**,502s;修后 **330/330 全绿,exit 0**,470s,**skip 13 例 / 6 文件**
(2 个整文件零贡献)、0 个文件需要单跑复验。证据
`benchmark/results/full_gate_20261204.log`(修前)与
`full_gate_20261204_after.log`(修后)。**不宣称「274 口径仍然有效」**:
旧口径是 2026-11-04 的历史,新口径带日期替换。

### Fixed(2026-11-26 / 12-01,Phase 409):async headless 重放继承 URL 作用域 live jar

Phase 403 把 async/sync cookie「不等价」定谳为 **aiohttp/requests 会话生命周期
架构差异**,并写明「要改须先拿认证靶场 sync/async headless A/B 量出真漏报」。
本轮就按这句话做了**同宿主 A/B**,结论是该定谳**过宽**:真实缺陷比架构差异窄,
而且可修。

**测量(同量具同宿主,靶场自签 `sid`)**:`dev/phase409_cookie_ab.py`,同一
payload/预算,`/bootstrap` 下发会话 cookie → 爬取到受保护反射页。修前
(树 `e58740e`,localhost)sync 该臂 HTTP 检出 + 浏览器执行;async 该臂 HTTP
检出但 headless 收到**空 cookie 集**,被判 `browser-refuted`(诚实 high 被降级)。
`explicit_cookie`/`form_login` 正对照双引擎均执行,safe/anonymous 干净,
controls_valid=True。

**根因**:async 每个 scan_target 只开一个 aiohttp `ClientSession` 并在该次爬取
内共享(不是「每请求新建」),但 live jar 从未暴露给外层 headless wrapper;
wrapper 运行时 `_scan_raw` 正 suspend 在 yield 上,session 仍打开。
**修法**:ClientSession 生命周期内挂 `_active_cookie_jar`、`finally` 清除;
`_verify_cookies(url)` 合并 `jar.filter_cookies(url)`,live 目标值覆盖过期
operator 值,operator/auth_cookies 保留为 fallback;URL 过滤保持 origin 作用域,
不改 aiohttp 会话架构;jar 缺失/已关闭非致命。

**修后(树 `b03ce6b`,localhost)**:`async:bootstrap_vulnerable`
`browser-refuted` → **`browser-executed`**,headless `[]` → `[sid]`,该臂请求数
**9→9 逐位不变**;sync 同臂与全部对照臂逐位不变;新增 `form_login_auth_only`
(真实 CLI 形态:async 只收 auth_cookies)双引擎均执行。跨源对照:机器名源 12 臂
与主表一致;IP 源 async 仍 `http=False`,经测量是 **aiohttp 3.14.5
`_unsafe=False` 在解析前拒收 IP 源 Set-Cookie**,修前 `127.0.0.1` 已如此
⇒ 依赖行为事实单列,不计入本轮收益。

**守卫与变异**:`tests/test_phase409_async_live_cookies.py` 8 例(合并 / URL
过滤 / 异常回退 / 无 jar 旧契约 / AST 钉安装点与 finally / 修前 artifact /
修后 artifact / IP 依赖事实),`dev/phase409_mutations.py` 3/3(丢 live 合并 /
过滤错 origin / 读前清 jar),baseline 绿→mutant 红→字节还原绿;邻接 8 文件
70 passed / 0 skipped、ruff 零。

**门禁(2026-12-01,提交树 `b03ce6b`,重试关闭的官方 runner)**:quick 双引擎
原生 **PASSED**——sync 36/0/28/0、0 SKIP、141.5s/330s;async 36/0/27/0、1 SKIP、
144.8s/350s,均 FP0/FN0/ERROR0。full 双引擎原始判词均 **FAILED**(sync
112/0/81/1、0 SKIP;async 105/0/75/2、12 SKIP),3 个失败 case(劣化期
`pos-blind-01`/`pos-tb-01` 家族)真实 `evaluate_case` repro **3/3 clean**
⇒ 等效 sync 113/0/81/0、async 107/0/75/0;**原始 FAILED 保留,不宣称 full
原生 PASSED**。full 并发 4 墙钟 UNBUDGETED(103.1s/102.4s),不作性能声明。

证据 `phase409_cookie_ab_evidence_20261201.md`,§8.41。

### Fixed(2026-11-24,Phase 408):onstart 11 个 verifier-only 过判形状归零

承接 Phase 391 的测量与 Phase 401 的定谳:XSSMaze level5 真页面是纯静态
`<div #{query}>`,Phase 362 的 marquee/onstart finding 是
`browser-unavailable` 未验证反射,不存在“靶场说 live”的反证。Phase 408 在
2.2.1 终树 `cb31b90` 用**同一 15 臂语料**复测(每臂独立 Chromium context):

- 修前:**11 verifier-only / 0 live**,controls_valid=True、oracle page error 0;
- 修后:**verifier-only 0 / live 0**,11 个非控制形状全部 `sandbox=inert` /
  verifier confirmed=False,浏览器事实逐臂不变;onerror 正对照仍 confirmed、
  onclick 激活语义保留。

**修法**:`INERT_HANDLER_PAIRS` 从 Phase 389 的单个
`("marquee","onstart")` 扩为实测 10 个宿主 × onstart 的精确 pair(覆盖 11 个
形状,因为 `<div marquee onstart>` 与手工 dispatch start 的解析宿主都是 div)。
**不做全局 handler 黑名单**:custom-element/video/audio/details 等未测宿主
及其它事件保持原 fallback。`<marquee onstart>` 旧修复与全部 8 个 live
primitive 保留。

**验收(短守卫与反证)**:新守卫 **8 例**;同量具 before/after 事实表
`phase408_onstart_shapes_{before,after}_20261124.json`(after 归属提交树
`b3a7239`);变异 `dev/phase408_mutations.py` **3/3**(删 div pair / 扫入未测
宿主 / 改全局 onstart 黑名单,baseline 绿→mutated 红→字节还原绿)。邻接
13 文件 **145 passed / 0 skipped**,ruff 零基线。Phase 389/391/401 旧守卫
同步改为“历史边界已由 408 修复”,历史 artifact 与裁定原文不改。

**全量门(2026-11-24~25,提交树 `b3a7239`;原始红与 repro 后等效矩阵同时报)**:

- full sync 官方判词两轮均因本机 loopback 劣化 **FAILED**:raw1
  TP110/FP0/TN80/FN3/ERROR1、raw2 TP111/FP0/TN79/FN2/ERROR2。两轮共 8 个
  失败 case 用真实 `evaluate_case` 逐个 repro,**8/8 恢复 manifest 期望**
  (`phase408_gate_repros_20261125.json`,controls_valid=True)⇒ 两轮等效均为
  **TP113/FP0/TN81/FN0、0 SKIP**。**不把原始 FAILED 改写成 PASSED**。
- full async 无重试分批门跑满 194:**TP106/FP0/TN73/FN0、12 SKIP、3 ERROR**
  (90s 超时);3 个 case repro 全干净(TN/TN/TP)⇒ 等效
  **TP107/FP0/TN75/FN0、12 SKIP**,与历史逐位一致。
- quick 双引擎官方判词原生 **PASSED**:sync TP36/0/28/0、0 SKIP,
  136.0s/330s;async TP36/0/27/0、1 SKIP,135.6s/350s;均 FP0/FN0/ERROR0。

**量具与环境边界**:本机 loopback 对死端口的 ConnectionRefused 也固定延迟
~2.04s,官方 runner 的两轮错误重试会放大成多小时 hang;full 门因此使用
`dev/phase408_gate_no_retry.py`(只设 `_ERROR_RETRIES=0`,判词/分母/预算逻辑
不变)或无重试分批门。full sync 并发 4 的墙钟 **UNBUDGETED**,不作性能声明;
full async 劣化期墙钟亦不可比。quick 性能门才是本轮有效性能证据。详见
`benchmark/results/phase408_gate_evidence_20261125.md` 与 OPTIMIZATION §8.40。

## [2.2.1] - 2026-11-23


### Fixed(2026-11-21,Phase 407):async 无反射参数 L1 穷举收敛 + sync parity 保底

承接 Phase 404/405 之后定位到的 async/sync parity 分歧:probe marker 不反射时
sync 在 `scanner.py:778` 直接 `return # not reflected -> skip`(18 请求),async
fall-through 到完整 corpus ladder(245 请求)。全量 194 例里 51 例 ≥200 请求,
但这些 case 的检出 finding 全来自专用 L7 层(xs_leak/cors/redirect/cookie_toss/
error_page),L1 穷举零贡献。

**修法(严格解耦)**:`core/async_scanner.py` ① 补 sync 的
`find_prefix_encoded_marker` 零请求保底(修 XSSMaze encodingedge 潜在 FN);
② 新增独立信号 `marker_absent`。`core/async_scanner_layers.py` 的
`_build_probe_candidates` 据此把无反射时的 `cand_budget` 从 14 收敛到 3。
**关键教训**:第一次尝试把 absence OR 进 `marker_escaped`(async 的多阶段总开关:
sandwich/quote probe/transform cap 12→2/concat-stamp/尾部兜底),导致反射正例
pos-elem-01/neg-filter-01 变 FN(35→28 请求)——单 case repro 2 分钟抓出,已回滚;
重做为"只砍候选预算、绝不碰总开关"后零回归。

**验收**:守卫 `tests/test_phase407_marker_absent.py` **5 passed**(含源码断言
钉住 absence 不进任何 `not marker_escaped` 门控)+ 变异 `dev/_p407_mutations.py`
**3/3**。代表 case repro:反射正例请求不变、无反射 case 245→~96 且检出不变。
分批 async 门(`dev/_p407_batch_gate.py`,逐例落盘、无重试放大)71/194 例,
剔除 1 个环境伪影后 **70 例干净 = 60 TP/8 TN/2 SKIP、零 FP/FN**,≥200 请求
从 51 例降为 0 例。sync 全量 194 门 F1=1.0000(async 专属改动,sync 零影响)。

**诚实边界**:分批 async 门未跑满 194——本机 loopback 严重劣化,原版 runner
重试机制把全量拖到 19 小时被 kill;唯一 FN(pos-dom-02)经单 case repro x3
证明是超时伪影(真实 TP)。性能墙钟数字在劣化 loopback 下不可比,不宣称提速。
详见 benchmark/results/phase407_async_convergence_20261121.md 与 OPTIMIZATION §8.38。

### Fixed(2026-11-20,Phase 405):资源加载失败时 onload 高估定谳并修掉

承接 Phase 404 竞品事实表量出的 2 例 overstated(同源载荷
`<img src=x:confirm`` onload=eval(src)>`):sandbox 依
`(resource_load, onload) -> live` 无条件判"资源加载时触发",而真浏览器
`naturalWidth=0`、只走 onerror、无对话框。**先量再修**:真 Chromium 148
探针(`dev/_p405_src_probe2.py`,9 种 src × onload/onerror)证明 onload **只在
资源真正加载成功时触发**——无效 scheme / 相对 404 / 空 src 全部加载失败,
onload 不触发,onerror 触发。

**修法(最小边界)**:`core/sandbox.py` 新增 `LOADABLE_RESOURCE_SCHEMES` +
`_EXPLICIT_SCHEME_RE`,仅当资源元素 onload 的 src 带**显式不可加载 scheme**
时降级 inert。不动 onerror 分支、不动相对/绝对/data/blob src(成功与否
服务器相关,保守留 live)、不动 iframe 无 src(about:blank 触发)、不动
`<svg onload>`(文档级事件)。

**验收**:守卫 `tests/test_phase405_onload_scheme.py` **15 passed**(含
源码断言 + 竞品事实表修复效果:overstated 2→0、0 条 agree_live 被翻转);
变异 `dev/_p405_mutations.py` **3/3**。**动判定语义按铁律跑全量 194 双引擎**:
sync TP113/FP0/TN81/FN0、0 SKIP、F1=1.0000、性能预算 PASSED(729.7s/795s);
async TP107/FP0/TN75/FN0、12 SKIP(sync-only cases)、F1=1.0000、质量门 PASSED,
但该轮性能预算 FAILED(2191.7s/840s)——**定谳为端口 18973 污染**(103 个
TIME_WAIT、请求数 20566 vs sync 7915),换干净端口 18985 的 quick async
性能预算 PASSED(181.9s/350s)、质量门 FP0/FN0/ERROR0(63 cases / 1 SKIP)。
**干净端口 18990 全量 async 重跑**:质量门仍全绿(TP107/FP0/TN75/FN0、
182 scored/12 SKIP、F1=1.0000、报告 `benchmark_20261120_175703.json`),
性能 860.9s vs 840s ceiling(**略超 2.5%**)。请求数对比证明这是本机 async
吞吐边界而非修复回归——重跑 20564 请求 ≈ 污染轮 20566,而 sync 同树同判定
仅 7915 请求且性能 PASSED(729.7s/795s),即 async 架构请求量本就高 2.6 倍;
修复只是加了个 scheme 判断,不改变请求量。**结论:质量门双引擎全绿是验收
依据;性能预算 async 档在本机超线 2.5%,如实记录,不冒充 PASSED。** 竞品事实表另存
`competitor_payloads_20261120_after405.json`(原带日期证据不覆写)。
详见 docs/OPTIMIZATION.md §8.37。

### Added(2026-11-20,Phase 404):竞品测试文件三类接入——外部题考自己

首次把**竞品自己发布的测试文件**纳入外部效度(此前只有社区通用语料,§8.23)。
6 家竞品源码(dalfox/XSStrike/nuclei-templates/w3af/XSSer/ZAP)经镜像落到
gitignored scratch,按形态分三类:payload 库(提取 1516 条带来源+占位符记录)、
官方靶场用例(XSStrike test.html 的 4 个 DOM sink、w3af 的 moth/WAVSEP case)、
单元测试代码(w3af/dalfox/ZAP 的 test 文件,只做契约对照不转嫁分数)。

**M1 保真度**(Phase 392 真 Chromium oracle + sandbox.judge 装置,157 向量 ×
12 = 1884 页,控制页全绿):`missed=0`,`overstated=2/1674=0.0012`,
`unknown_on_exec=45`,0 oracle/sandbox error。2 例高估同源——XSStrike 的
`<iMg sRc=x:confirm`` oNlOad=eval(src)>`,真浏览器确认无效 scheme 导致
`naturalWidth=0`/onload 不触发;**定谳为判定层高估点,本轮不修**(动判定语义
须连带全量门,按"定谳≠修复"记账为观察项)。

**E2E 注入**(7 正 3 负切片,4 臂唯一差异=`--custom-payloads` 来源):baseline
与 XSStrike 臂 7/7、dalfox/XSSer 臂 6/7(均在需绕过滤的 `neg-filter-01`
漏 1),所有臂 FP0/ERR0——竞品载荷集单独作输入时覆盖不足的真实测量。

**证据/守卫**:两份事实表 `benchmark/results/competitor_{payloads,e2e}_20261120.
{json,md}`(非 F1,不与 194/XSSMaze 并列);守卫
`tests/test_phase404_competitor_corpus.py` **9 passed**;变异
`dev/_p_comp_mutations.py` **3/3**(baseline 绿→mutated 红→字节还原绿)。
判定层/语料/预算/CLI 契约零改动,故只跑守卫与变异,不拿旧全量门顶账。
详见 docs/OPTIMIZATION.md §8.36。

### Fixed(2026-11-19,Phase 403):llm_propose 证据分级改走唯一权威

`core/llm_propose.py::propose_and_verify` 原先手写
`EVIDENCE_MODEL if confirmed else EVIDENCE_NO_BROWSER`,只问「有没有确认」,
于是「真 Chromium 弹窗确认」的 proposal 被标成最弱的 `model-only`,而
「浏览器跑了没弹」与「根本没跑」也混作一个等级。改为统一调用
`findings._grade_evidence(headless, ..., model_judged=...)` 唯一权威:
headless fired→`browser-executed`;语义模型独判→`model-only`(model_judged
=True);浏览器跑了没弹→`browser-refuted`;没跑→`browser-unavailable`。
保留完整 `hv` 供分级,`headless_out` 输出契约不变。

核实子代理所称「HTTP probe 没带认证」不成立:MCP `run_propose_tool` 的
requester 经 `_build_requester` 已把 headers/cookies 种进 session,HTTP
探针本就带身份;`headers=`/`cookies=` 入参只给 headless 重放用,故不动。

**验收**:`tests/test_llm_propose.py::TestEvidenceClassHonesty` 新增 4 例
(headless fired / 语义独判 / 无确认 / headless refuted),全文件 **21 passed**;
变异反证把分级改回旧二元式 → 5 例里 2 failed(fired/refuted 两条)→
字节还原 5 passed,`VERDICT: PASS`。判定层其余零改动。

### Fixed(2026-11-19,Phase 402):三处零行为争议的收口——URL scheme / 截图膨胀 / 会话凭据落盘

承接 Phase 400(headless Cookie 注入)交付后的代码审查,挑出三项「非判定语义、可加反证锁」的缺口并修掉;判定层零改动,故只跑守卫相邻批,不拿旧全量数字顶账。

1. **MCP URL scheme 白名单**:`api/mcp_server.py::_abs_http_url` 原先只查 `scheme and netloc`,`file://` / `gopher://` / `dict://` 全部通过,而四个工具(`run_verify_tool` / `run_param_mine_tool` / `run_csp_analyze_tool` / `run_propose_tool`)共用此入口,其中 verify 会把 URL 交给 `verify_headless` 的 `page.goto`——Playwright 会真的导航 `file://`。改为显式 `scheme.lower() in ("http","https")`;`HTTPS://` 大写形式按 RFC 3986 照常接受。
2. **截图只在确认执行时采集**:`core/verifier.py::verify_headless` 原先对每个重放都 `page.screenshot()` 并把最多 2MB base64 塞进 `headless`;而 `report.py` 只在 `confirmed` 时渲染。非确认路径(= 反证)白吞一张永不展示、且可能含会话数据的页面图。截图块收进 `if confirmed:`。
3. **真实会话 cookie 不再落进仓库**:`benchmark/realworld/dvwa_live_probe.py` 把 `PHPSESSID` 明文写到 `benchmark/results/` 且打印到 stdout,两文件未进 gitignore。现改为写到系统临时目录(`os.chmod 0600`)、不回显值、文件名按当天日期动态生成;`.gitignore` 新增 `benchmark/results/*_cookie*.txt` 兜底。磁盘上既有两份文件**保留不删**(活动会话,删除不可逆),仅由 ignore 挡在版本库外。

**验收**:相邻批 8 文件 **99 passed / 0 failed**(`test_phase400` 11 例、`test_phase365` 24 例等);ruff 改动 5 文件 `All checks passed!`。两条变异反证:① scheme 检查改回 `not p.scheme` → URL 守卫 3 failed(gopher/dict/ftp);② 截图门 `if confirmed`→`if True` → `test_not_fired_replay_has_no_screenshot` 转红;两条均 baseline 绿 / mutated 红 / 字节还原绿(`VERDICT: PASS`)。判定语义零改动。

### Fixed(2026-11-18,Phase 401):Phase 391 `onstart`「证据冲突未定谳」定谳为假冲突

承接 §8.22 挂了 4 个 Phase 的悬案。拿到 XSSMaze 真源码
(`hahwul/xssmaze` @2976f2e,level5 逻辑自 c7a0a83 未变)定谳为**假冲突**:
① level5 真页面是纯静态 `<div #{query}>`,无脚本无派发——Phase 391 以为
「真实页面有脚本、口径不同不能互否」的前提是错的;② Phase 362 那条
`marquee onstart` finding 是 `browser-unavailable / headless=None /
execution unverified`,从不是浏览器确认的 live,没有「靶场说 live」证据
可与 Phase 391 冲突。有效对照的浏览器复测(load+hover,XSSMaze client 口径):
官方答案弹、负对照 inert、三个 onstart 形状全不执行而 verifier 全确认,
`controls_valid=True`——与 Phase 391 裸 HTML 结论一致,无冲突。

**第一版探针被丢弃**:纯 load 态 oracle 连官方答案都不弹 ⇒ 对照不成立,
按 Phase 388 纪律作废、不裁定,未写入定谳。

**定谳 ≠ 修复**:本轮不改判定层,`INERT_HANDLER_PAIRS` 与 Phase 389 边界
不变;扩 pair 覆盖其余 11 形状属判定语义变更,独立成轮 + 全量 192。
带日期的 §8.22 原文保留,以 §8.32 为准。

**验收**:守卫 `tests/test_phase401_onstart_adjudication.py` 5 例 + Phase
389/391 旧守卫 16 passed + 变异 3/3(baseline 绿→红→字节还原绿)+ ruff
零基线。判定层零改动,按纪律不跑全量 192(不拿旧数字顶账)。事实表
`benchmark/results/phase401_*_20261118.*`、OPTIMIZATION §8.32。

### Fixed(2026-11-18,Phase 400-headless):认证重放注入会话 Cookie——登录墙假反证归零

> **编号说明**:本条与下方 2026-11-17 的「Phase 400 GET 缓存写条件」是两条
> 独立工作流,跨会话撞用了同一个 Phase 编号(历史事实,不追溯改名);以标题
> `-headless` 后缀与文件/提交为准。交接文档
> `docs/PHASE400_HANDOFF_20261118.md` 记的是本条。

DVWA high 档反射面:HTTP 探针带会话能确认,`--headless` 重放却
`browser-refuted / no dialog`。根因链:`verify_headless()` 没有 cookies
参数,调用方只传 `headers=dict(session.headers)`,而 requests 的 Cookie 在
`session.cookies` 不在 headers ⇒ 浏览器拿到无会话上下文 → 302 登录墙。
附带两处:`set_extra_http_headers({"Cookie": ...})` 被 Playwright 拒绝且原
`try/except` 吞掉异常,同一字典里的 Authorization 一起丢失;POST 重放
`data=` 被 Playwright 默认发成 JSON,与 HTTP 探针的 form 载体不一致。

**修法**:`verifier.session_cookies()` 唯一收口 jar→dict;
`_browser_cookie_entries()` 合并显式 cookies 与 `Cookie` header(按 `;`
拆分、按 name 去重)装进 `page.context.add_cookies`;Cookie 从 headers
剔除后再 `set_extra_http_headers`(Authorization 存活);POST 改 `form=`。
sync 3 调用点 / async `_verify_cookies()` / MCP verify+propose /
`llm_propose.propose_and_verify(cookies=...)` 全链透传。

**验收(2026-11-18 本轮运行,引用带跳过数)**:守卫
`tests/test_phase400_headless_auth_cookies.py` **9 passed**(修前
7 failed/2 passed);邻接 8 文件 **80 passed**;变异
`dev/phase400_headless_cookie_mutations.py` **4/4 RED → 字节还原绿**
(sha256 逐文件一致);DVWA 真靶复验 `evidence_class=browser-executed`、
弹窗 token 命中(`dvwa_scan_high_reflected_headless_after400_20261118.json`,
修复前 `browser-refuted` 证据保留不覆写)。全量 194 双引擎 strict 门:
sync **113/0/81/0、0 SKIP**(433.4s vs 795s)、async **107/0/75/0、
12 SKIP**(510.9s vs 840s),均 FP0/FN0/ERROR0、性能预算 PASSED。

### Fixed(2026-11-17,Phase 400):GET 缓存写条件漏 `not headers` —— 认证页被 canary 污染的源头

承接 Phase 396 观察项。定谳为具体缺陷: `Requester.get()` 的 GET 缓存**读**条件含
`not headers`(requester.py:609),**写**条件漏了(原 628-629)。带 headers 的
L8_cookie / header canary、error/redirect 探针按契约跳过读缓存,却把响应写进
裸 URL 的 LRU;canary 被应用弹回登录页时,登录页成为该 URL 缓存条目,之后所有
默认 `cache_get=True` 的裸 GET(advanced_layers / crawler / stored 等)静默读到
登录页——即使操作员会话完好(Phase 394 pin 恢复把 jar 维持正确)。Phase 396
只修了一个读者(`scan_stored_auto`),本轮修**源头**,一处保护所有读者。
**同一契约手写两遍**家族:读/写条件各自手写,写漏一半。

**先量后修**:四步事实表 `benchmark/results/phase400_*_20261117.json`——
静态盘点 14 处 GET 调用点;自包含 loopback 量具证脏页只毒裸 GET;忠实 canary
序列探针证污染源存活(会话 good、裸 GET 仍读 LOGIN 且 `from_cache=true`);
变异对照补 `not headers` → 污染消失。**影响面仅 sync**(async 用 aiohttp,无此 LRU)。

**改动**:唯一产品改动 = requester.py 缓存写条件补 `and not headers`,与读条件对称。
不改判定层/语料/契约/pin/canary;Phase 396 读者侧修复保留作纵深防御。

**验收**:守卫 `tests/test_phase400_cache_write_headers.py` 4 例(修前 2 red/
2 green,修后 4 green)+ 变异 baseline 绿→红→字节还原绿 + 邻接组 10 passed
+ ruff 零基线;quick strict 双引擎 sync 64 scored/0 SKIP、async 63 scored/
1 SKIP 均 FP0/FN0/ERROR0(性能预算 PASSED,async 无此缓存仅作回归);
全量 192 sync(`--strict-gate`,20512):**194 scored / 0 SKIP**,FP0/FN0/ERROR0,
性能 416.3s vs ceiling 795s(baseline 397.1s @2026-11-13,margin 2.0x)。
事实表与论证见 `benchmark/results/phase400_cache_write_headers_20261117.md`、
OPTIMIZATION §8.31。

### 验收(交付轮,2026-11-23~24,终树 `2982314` 自跑,引用带跳过数)

**短守卫批**:13 文件 **142 passed / 0 skipped**(16.4s);ruff 全仓
`All checks passed!`;`import xssentinel` OK,`__version__` 2.2.1 与
CHANGELOG 最新章节同源(`test_doc_gate_parity` 绿)。

**四档 strict gate(终树,loopback 健康期)**:

- full 194 sync:**TP113/FP0/TN81/FN0、ERROR0、0 SKIP**,性能 PASSED
  365.6s vs 795s(`delivery_full_sync_20261124.json`)。
- quick 64 sync:**TP36/FP0/TN28/FN0、0 SKIP**,性能 PASSED 267.5s vs 330s
  (`delivery_quick_sync_20261124.json`)。
- quick 64 async:**TP36/FP0/TN27/FN0、1 SKIP**(63 scored),性能 PASSED
  142.7s vs 350s(`delivery_quick_async_20261124.json`)。
- full 194 async(无重试分批门 `dev/_p407_batch_gate.py`):**192 scored
  TP106/FP0/TN74/FN0、12 SKIP**(sync-only),2 个带 error 的 case
  (neg-csp-05 / pos-worker-01)单 case repro 全干净(TN/TP,6.2s)⇒ 环境
  超时伪影非回归,等效 **TP107/FP0/TN75/FN0**,与历史逐位一致
  (`delivery_async_full_20261123.json` + `delivery_async_repro_20261123.json`)。

**async 全量官方性能判词本轮未取得(如实记)**:官方 runner full async 在本机
loopback 波动下重试放大挂起 ~2h(00:56→02:59,无判词无报告),按 Phase 407
方法论终止、不采用;clean 分批复跑至 55 例再劣化(pos-script-04/06 超时伪影)
亦终止。async 性能口径以 quick async PASSED(142.7s/350s)+ Phase 405 full
async 边界(860.9s/840s,超 2.5%,请求量 2.6× 吞吐边界)+ Phase 407 无反射
请求腰斩为准;**不冒充 full async 性能 PASSED**。

**环境事件(不改产品/测试代码)**:① Windows TCP 排除段会话中漂移到
18932–19131,19093 bind 撞 WinError 10013 ⇒ 门禁改用 18931/20504/20506;
② loopback 阵发劣化(连接 000/2s、case 90s 超时),quick sync 首轮性能
FAILED 3803.5s/330s 即此形态,健康期复跑 267.5s PASSED;③ 分批门聚合文件
放系统临时目录避开 safe-delete 50 次/turn 配额,终稿一次性拷入 results/。

详见 `benchmark/results/delivery_gate_evidence_20261124.md` 与
OPTIMIZATION §8.39。

## [2.2.0] - 2026-11-17

### BREAKING——Phase 399: REST `dom_engine` 值域校验(API 接受域收紧)

- **改了什么**:`POST /api/v1/scans` 的 `dom_engine` 字段此前**无任何
  值域校验**,任意字符串(如 `bogus`)都返回 202 并直通 `Scanner`,
  最终静默构造真 `DynamicDomAnalyzer` —— 与 Phase 397 修掉的
  「`off` 被忽略」同一族(公开契约未在边界强制)。本轮起:值域从
  MCP input schema 的 enum 读取(唯一权威源,不在 REST 手抄第五份),
  大小写不敏感归一(与 MCP `_check_type` 逐位一致),**非法值返回
  400 `invalid_request`**,不再到达 Scanner / 不再起浏览器。
- **破坏性影响**:今天依赖「非法值被静默接受」的外部 REST 客户端
  会开始收到 400。代码库内零非法值调用点,实际下游代价为零。
  合法四值 `auto/playwright/static/off` 与缺省 `auto` 语义不变。
- **版本口径**:按 operator 裁决标 `BREAKING:` 并走 minor = 2.2.0。
  **注意与先例的偏差**:历史唯一 BREAKING(Phase 383)落在 2.0.0
  major,与本轮 minor 不同 —— 此处为有意偏离,依据是本轮收紧的
  实际影响面为零;若后续要求严格遵循「破坏性变更走 major」策略,
  应改发 3.0.0。

### Phase 399 验收(本轮自己的运行,引用带跳过数)

- 守卫 `tests/test_phase399_rest_dom_engine_validation.py` **6 passed /
  0 skipped**;变异 `dev/phase399_mutations.py` baseline 绿 → 去掉校验
  **2 条红** → 字节还原绿(hash 一致),判据非空转。
- 同量具 `dev/_p399_rest_dom_engine_probe.py` 12 臂
  (`benchmark/results/phase399_rest_dom_engine_20261117.json`):四值
  202 原样、`AUTO/Playwright/OFF/StAtIc` 归一为小写、`bogus/on/""/123/
  None` 全部 400 且 `reached_scanner=null`/`worker_started=false`、
  缺省 `auto` 不变。修复前基线沿用 Phase 398 带日期快照的 REST 臂
  (`bogus` 202 直通),不伪造本轮基线。
- 邻接 API/MCP 组(`test_p27_api` / `test_phase196_api_gate` /
  `test_api_ai_report` / `test_mcp_server`)**138 passed / 7 skipped**;
  ruff 全仓零基线(`All checks passed!`)。
- **quick 双引擎 strict gate(本树同日重跑)**:`benchmark/results/
  phase399_quick_{sync,async}_20261117.json` —— sync
  **36 TP/0 FP/28 TN/0 FN/0 ERROR**(64 scored / 0 SKIP,159.3s,
  性能预算 330s PASSED)、async **36/0/27/0/0**(63 scored / 1 SKIP,
  164.9s,预算 350s PASSED),两者 F1 1.0、strict 门 PASSED。
- **全量双引擎未单独重跑(如实记)**:本轮只改 REST 边界校验,未触及
  判定层 / 语料 / 预算 / core 扫描路径,Phase 398 full 双引擎
  (sync 113/0/81/0、async 107/0/75/0,FP0/FN0)对本轮产品代码仍成立;
  不拿 398 的数字冒充 399 本轮全量运行。
- **环境事件(不改产品/测试代码)**:首次跑 quick 时 TEMP 指向 system
  temp,扫描子进程报告写入 `Permission denied` 后 runner 反复重试,
  表现为「满 CPU、7 分钟无结果」。将 TEMP/TMP 指到
  `C:/Users/Administrator/.cache/xssentinel/tmp` 后即恢复正常(159s,
  与历史同机 143s 同量级)。根因是本机临时目录权限,非本轮改动;
  同一量具未改,只修环境即拿到上述数字。

### 同版发布的 Phase 390–398 明细(2026-11-23 交付收口自 Unreleased 归档至本节)

### 勘误与处置(2026-11-14,Phase 390)

- **推翻 [2.0.1] / [2.1.0] 记下的「parity 全矩阵 2/194 行为性分歧 /
  sync 侧潜在挖矿 FN」定性**。在 2.1.0 终树(`44403a3`)用
  `dev/phase390_parity_probe.py` 做四臂实测(同 URL、同预算、双引擎同一
  入口,事实表 `benchmark/results/phase390_parity_probe_20261114.json`):
  ① `pos-pmmine-01` **只在 `gate_shape`**(量具给两侧塞合成 `q=probe`)
  分歧;换成 benchmark runner 的真实形状(manifest 无可见参数 ⇒ 不传
  params)或任一文档化 env 逃生舱(`XSS_ADAPTIVE_MINING=0` /
  `XSS_BUDGET_V2=0`),双引擎逐位一致 ⇒ **量具缺陷**:Phase 353 的自适应
  挖矿门把合成参数当成「已有可见输入面」而跳过隐藏参数挖掘,async 无此
  门仍挖矿;不是产品 FN。② `pos-sri-01`(原记 async 多
  `dom_dynamic high`)四臂全部一致,**当前终树不复现**;不因此宣称已修,
  记账为环境/时基相关,保留为观察项。[2.0.1] / [2.1.0] 与
  OPTIMIZATION §8.17 的带日期原文保留不改,以本条勘误为准。
- **量具修正(非产品改动)**:`tests/test_parity_full_matrix.py` 两侧改用
  同一个 `_gate_params(case)`,对 manifest 声明无可见参数的 10 个用例传
  `{}`,其余 184 例保持历史 `{param: "probe"}` 逐字节不变。判定层、层
  注册、CLI / MCP / REST 契约、语料集合零改动。守卫
  `tests/test_phase390_parity_harness_shape.py`(调真实 `_gate_params` +
  AST 对称断言 + 逐臂重读事实表),变异对照 `dev/phase390_mutations.py`。
  全量 `XSSENTINEL_PARITY_FULL=1` 复测与门禁数字见 OPTIMIZATION §8.21。

- **Phase 391 / `<div onstart>` 等未测形状已量(事实表,不改判定层)**:
  `dev/phase391_onstart_shapes.py` 用真 Chromium dialog + 产品 verifier +
  sandbox judge,测 10 个元素 × `onstart`、Phase 362 的
  `<div marquee onstart>`、两个机制臂(主动 `dispatchEvent(new
  Event("start"))` / `marquee.start()`)与正/负对照,共 15 臂
  (`benchmark/results/phase391_onstart_shapes_20261114.json`)。结果:
  正对照 fired、负对照与 `<marquee onstart>` 不 fired,**11 个形状
  (9 个元素 × onstart + Phase 362 属性形状 + 主动派发臂)全部 verifier
  确认、浏览器不执行**;连主动派发 `start` 事件也不
  执行 ⇒ `on*` 属性名不能当执行证据。但 Phase 362 的「live」来自
  XSSMaze eventhandler/level5 的**页面上下文**(尖括号剥离后的裸属性名
  注入),与本轮裸 HTML 条件不同,**证据冲突未定谳**:本轮不动
  `INERT_HANDLER_PAIRS`、不动语料、不动 389 的边界断言,只把事实表与
  「本轮不改判定层」的决定钉进守卫
  `tests/test_phase391_onstart_fact_table.py` 与变异对照
  `dev/phase391_mutations.py`。下一轮需在 XSSMaze level5 真实页面用
  浏览器 oracle 复测,再决定是否扩 pair;详见 OPTIMIZATION §8.22。

### 测量(2026-11-14,Phase 392,外部测试语料轮——产品代码零改动)

- **外部语料端到端**:五个第三方开源语料(PortSwigger 2026 cheat sheet、
  SecLists 六表、PayloadsAllTheThings 四份、OWASP Filter Evasion、
  html5sec/Mario)的 202 个唯一向量 × 12 反射上下文;`judge(page,
  token="", sink="parser")`(引擎 verify gate 同一入口)vs 真 Chromium
  load 态对话框(2635 页 / 1146s):understatement 13.0%(16/123)、
  overstatement 6.5%(134/2067)、activation_inert 234 单列;控制页
  健全性不过即 ABORT。可行动差距:script 体无编译检查判 live(x97)、
  srcdoc 坏引号整文档解析(x19)、audio error/loadstart、声明式
  Shadow DOM slot onslotchange、可选链 `alert?.(1)`——逐行证据在
  `benchmark/results/phase392_external_corpus_20261114.{json,md}`,
  修复独立成轮。
- **上下文孪生页端到端 + 同台**:vuln 孪生 8/8 reflected/high、
  context-correct 安全孪生 4/4 干净(naive 转义 href 被报 high 是引擎
  对——HTML 转义不中和 javascript: URI);nuclei 8/8 检出且安全孪生
  0 误报,dalfox 0 检出(2 例超时);工具行 FACT TABLE ONLY 带 rc。
- **OWASP NodeGoat 接入**(官方 zip+官方种子,无 Docker/WSL/Java11+
  环境下唯一可跑的第三方应用):源码答案键 × Chromium 定谳 7 形状 =
  5 exec / 1 inert(marked sanitize 实测)/ 1 activation;证据
  `benchmark/results/phase392_nodegoat_20261114.{json,md}`。
- **两个 CLI 缺陷候选(只记账,修复独立成轮)**:① `--batch -o FILE`
  rc=0 且无文件无 stdout(静默无输出);② `-b` 会话被扫描期探针收到的
  Set-Cookie 污染(requester jar 出现两条 connect.sid),整场扫的是
  登录页——认证静默丢失家族。
- 守卫 24 例 0 skip + 变异对照 `dev/phase392_mutations.py` 8/8;ruff
  全仓零基线;不与 XSSMaze / 194 矩阵 / bWAPP / Juice Shop 任何数字
  并列,XSSMaze 仍是唯一 F1 来源。

### Fixed(2026-11-14,Phase 393,判定修复轮——sandbox.py 五处)

- **先仲裁再修**:裁决探针(`dev/_p393_adjudicate.py`)证明 392 记录的
  「过判」族在浏览器里确实执行 ⇒ 392 的 r1 oracle 自身有假 inert 偏置
  (169 争议行 14 行 inert→exec)。oracle 升级(每页独立 context +
  context 级对话框捕获 + `about:` 放行)并全量重跑 r2(2433 页 /
  1003s);r1/r2/r3 备份保留,oracle 变量与 sandbox 变量分开归因。
- **sandbox.py 五处(每处带测量出处)**:① token-less script 归属缺口
  → unknown(引擎恒带 token,不受影响);② 空 src 的 onerror → live
  (旧「no load attempted」是推断,实测弹窗;src 缺席保持 inert);
  ③ `<source>` 子元素启动 load → onloadstart live;④
  `<template shadowrootmode=open>` 声明式 shadow root 内容不再按死区;
  ⑤ contenteditable 可聚焦 + 属性名大小写折叠(旧 attrs 字典漏驼峰)。
- **同一量具复测(r3 = `--resandbox`,oracle 不动)**:overstatement
  6.0%→**0.34%**(123→7)、understatement 12.4%→**2.1%**(18→3),其余走
  unknown 诚实延迟(+124)。残余 7 过判(handler 执行但不弹窗)与 3 漏报
  (解析器级 gap)记账,修复列下一 parser 轮。
- 守卫 `tests/test_phase393_sandbox_attribution.py` 7 例 +
  变异 `dev/phase393_mutations.py` 5/5;sandbox 邻接回归组 69 passed /
  3 skipped;range3(range4)行为契约 exit 0;quick strict 双引擎
  sync **64 scored / 0 SKIP**、async **63 scored / 1 SKIP**;
  full 194 双引擎 sync **194 scored / 0 SKIP**(352.9s)、async
  **182 scored / 12 SKIP**(355.9s)——全部 FP0/FN0/ERROR0。
- **环境新事实**:Windows 排除段覆盖 18923–19822 连续区间(Hyper-V),
  传统门禁端口 18931/18932 与多数 18xxx 全 10013;`test_bench_fn_retry.py`
  / `test_redteam_independent.py` 的固定靶端口随之失效,改用段外端口
  (测试侧,注明测量出处);全量分批门重跑 **313/313 文件绿 / 493s /
  失败 0,skip 13 例 / 6 文件(2 个整文件零贡献)**。

### Fixed(2026-11-15,Phase 394,验证驱动综合优化轮——三流)

- **勘误:Phase 392 的 CLI 缺陷候选①撤销**。`--batch -o FILE` 实测为
  Phase 88 设计行为("Report path **or directory** for --batch"):带扩展名
  时每目标报告写入 FILE 的**父目录**(`http_127.0.0.1_PORT_a.json` 等),
  当时只检查了 FILE 本身——后来当"残渣"删掉的
  `http_127.0.0.1_18946_*.json` 就是那些报告。契约由
  `tests/test_phase394_cli_batch_output.py` 钉住,不再当缺陷。
- **Fixed:`-b` 会话被探针 Set-Cookie 静默顶掉**(392 候选②,NodeGoat
  实测:jar 出现两条 connect.sid,匿名值胜出,整场扫的是登录页)。
  `Requester` 构造时快照操作者 cookie,`_send`(两引擎唯一请求收口)每
  响应后回 assert;未 pin 的 jar 照常采纳新 Set-Cookie(回归钉住)。
  刻意重登录走全新 Requester,不与本机制打架。
- **Fixed:sandbox 分词器 invalid-first-character 恢复**(WHATWG
  13.2.5.1):`<<SCRIPT>alert(...)` 旧规则吞成一个文本节点,Chromium 实测
  是文本 `<` + 活 `<SCRIPT>`(392 语料行 oracle 弹窗、sandbox 报 inert);
  `<3<svg onload=...>` 同族。修后 `<` 后非字母非 `?` 时只吐 `<` 文本并
  重新消费;`<?php` 的 bogus comment 语义不变。`<K contentEditable
  autoFocus OnFocus=...>` 的宿主 iframe 加入可聚焦集合(实测弹窗;
  `<frame>` 未测量,故意不加)。
- **同一量具复测(r4 = `--resandbox`,oracle 不动)**:missed 3→**1**
  (understatement 2.1%→**0.69%**),overstatement 保持 **0.34%**(7 行,
  handler 执行但不弹窗 + srcdoc 引号分歧,已知边界);最后一行漏报 =
  polyglot 级联嵌套(`</Style/</Script/…<K/…OnFocus=/*${/*/…`),列下一
  parser 轮唯一残余。
- 守卫 `tests/test_phase394_sandbox_tokenizer.py` 7 + 
  `tests/test_phase394_auth_cookie_stickiness.py` 2 +
  `tests/test_phase394_cli_batch_output.py` 1;变异
  `dev/phase394_mutations.py` **3/3**;sandbox 套件 34 passed;
  requester 邻接回归 29 passed。**终树电池(2026-11-15 自跑)**:range3
  **TP17/FP0/TN7/FN0/SKIP2/ERR0 exit 0**、range4 **TP2/FP0/TN2/FN0/ERR0
  exit 0**;quick strict sync **64 scored / 0 SKIP**(167.0s)、async
  **63 scored / 1 SKIP**(176.8s);full 194 sync **194 scored / 0 SKIP**
  (404.0s)、async **182 scored / 12 SKIP**(395.6s)——全部 FP0/FN0/
  ERROR0、性能预算全 PASSED;全量分批门 **files 316 / failures 0 / 490s**
  (2 个整文件零贡献警告在案);ruff 全仓零基线。

### Fixed(2026-11-15,Phase 395,parser 收口轮——最后一行漏报归零)

- **Fixed:sandbox 分词器空注释立即闭合**(WHATWG 13.2.5.6
  abrupt-closing-of-empty-comment):`<!-->` / `<!--->` 是**立即闭合**的
  空注释,旧规则只认 `-->`/`--!>` 结尾,把 392 语料最后一行漏报
  (polyglot `/*<!--></Style/…<K/contentEditable/autoFocus/OnFocus=…>`,
  oracle 弹窗而 sandbox 报 inert)的全部余量当未终结注释吞掉——活元素
  在解析树里根本不存在。修后 `<!--x` 未终结语义不变(带 note → judge
  走 unknown 诚实延迟)。
- **同一量具复测(r5 = `--resandbox`,oracle 不动)**:missed 1→**0**
  (understatement 2.1%→**0.0%**)、overstatement 保持 **0.34%**(7 行
  handler-执行-但-无-对话框,口径边界非缺陷)、unknown 190 诚实延迟、
  双 error 0——**分类器在 202 向量 × 12 上下文上与 Chromium 对话框
  oracle 完全对齐**。守卫 `tests/test_phase395_empty_comment.py` 4 例 +
  变异 `dev/phase395_mutations.py` **1/1**。
- **NodeGoat 存储流调查(记账,不修——独立一轮)**:394 cookie 粘性修复
  后端到端会话存活已验证(jar 单值 pin、主扫描认证成功),但存储检测仍未
  触发——trace 定位三个独立机制:预算耗尽跳过 auto pass(间歇)、
  L8_cookie canary 合法弹回一次(设计行为)、auto fetch 零请求静默退出
  (待查)。stored-auto × 预算 × 认证交互网,修复需要自己的门禁轮。
  **§8 项 8–11 复核**:已在 Phase 383–385 全部收口,无新工作。
- **终树电池(2026-11-15 自跑)**:range3 **TP17/FP0/TN7/FN0/SKIP2/ERR0
  exit 0**、range4 **exit 0**;quick strict sync **64 scored / 0 SKIP**
  (153.2s)、async **63 scored / 1 SKIP**(154.2s);full 194 sync
  **194 scored / 0 SKIP**(352.1s)、async **182 scored / 12 SKIP**
  (366.1s)——全部 FP0/FN0/ERROR0、性能预算全 PASSED;全量分批门
  **files 317 / failures 0 / 513s**;ruff 全仓零基线。

### Fixed(2026-11-15,Phase 396,NodeGoat 存储流——零请求静默退出归零)

- **勘误:推翻 Phase 395 记账 (c) 的推测**。395 记「auto fetch 零请求
  静默退出(`_send` 未抛、seq 不增),怀疑 `_send` 内部在响应后到返回
  之间的某处失败,待查」。真实 CLI 入口打点(`dev/_p396_stored_trace.py`,
  与 392 runner 同一组参数)证明 **`_send` 根本没被调用**:stored pass 确实
  被调用(`pages_enter=1 / auto_enter=1`),页面抓取那次 `from_cache=true`、
  `hit_delta=1`,`tally.attempted` 不增。带日期的 395 原文保留不改,
  以本条与 `benchmark/results/phase396_stored_flow_20261115.md` 为准。
- **根因链**:L8_cookie canary 用 `Cookie:` 头覆盖会话是一次合法弹回
  (395 记账 (b) 的设计行为,不改),其 **7208 字节登录页 200 响应**被
  `Requester.get()` 以「URL 唯一 key」写进 LRU ⇒ `scan_stored_auto()` 的
  页面抓取用默认 `cache_get=True` 命中脏缓存 ⇒ `discover_write_faces` 只
  看到登录表单(`_AUTO_SKIP_FORM`)⇒ `faces=0 / ran=0`,整段静默退出。
  同场 `scan_stored` 的 view GET 都显式 `cache_get=False`,拿到的是 8598
  字节正确认证页 —— **会话没死,是缓存给了错页面**。`Requester.get()`
  的 docstring 与 Phase 176c 早已警告缓存看不到 jar 状态,stored 路径
  唯独这一处漏了(「同一契约手写两遍」家族)。
- **Fixed(唯一产品改动)**:`scanner_stored_auto.py` 页面 GET 改为
  `self.req.get(page_url, cache_get=False)`,与 `scanner_stored.py` 所有
  view GET 一致。不改判定层 / 语料 / CLI / MCP / REST / canary / 预算;
  代价是每个 auto 页面多发 1 个 GET(`max_pages` 上限 3)。async 侧经
  `_AsyncScannerShim` 复用同一 Mixin,其 `_get_sync_requester()` 返回的
  是真实 `Requester`,kwarg 有效。
- **同一量具四臂复测(真实 NodeGoat 20506)**:baseline 7208 登录页 /
  faces 0 / `scan_stored` 0 / **3 findings**;探针 `fix` 臂(只模拟
  `cache_get=False`)8598 认证页 / faces 1 / **4 findings**;**真实产品
  改动后 `after` 臂 8630 认证页 / faces 1 / `scan_stored` 1 /
  4 findings,层集合多出 `stored`** —— 认证页存储型 XSS 端到端打通,
  不是探针副本造出来的效果。事实表是 FACT TABLE ONLY,不与 XSSMaze /
  194 矩阵任何数字并列。
- **395 记账 (a) 在 CLI 入口未复现**:`--max-requests 12` 臂里
  `pages_enter=1 / auto_enter=1 / scan_stored_calls=2`,stored pass 没有
  被跳过;47 次 `BudgetExhausted` 都被各层内部消化,异常未冒泡到
  `scan_target` 置 `stopped=True`。附带观察(记账不修):`Budget.spend`
  先 `total += 1` 再抛,`total` 涨到 59 而 `max_total=12`。**本轮不改
  预算语义、不动 `not stopped`;MCP/API 层 wall-clock cancel 那条路径
  没有复现,保持观察项,不宣称已修。**
- **未做 / 边界**:缓存污染本身没修(canary 登录页仍会进 LRU),只修
  stored 路径的读取契约;其它 bare-URL 读取者理论上仍可能拿到陈旧
  页面,194 矩阵与全量分批门全绿但无针对这一面的独立测量,列观察项。
  本轮多次覆写 NodeGoat `profile` 并触发 stored 写入,状态已披露。
- 守卫 `tests/test_phase396_stored_auto_fresh_fetch.py` **4 例**(脏缓存
  下仍发现真实 write face,含「同一 Requester 在认证态下默认 GET 仍返
  回登录页」的不空转对照;干净缓存路径;显式 `page_text` 不发请求;
  调用点源码契约):真实 `Requester` + 真实 loopback server + 真实
  `CoverageTracker`,只 stub `scan_stored`(否则会打完整载荷阶梯)。
  变异 `dev/phase396_mutations.py` **1/1**(baseline 绿 / mutated 红 /
  restored 绿,字节级还原)。邻接回归 stored + requester + cookie canary
  **59 passed / 3 skipped**。
- **终树电池(2026-11-15 自跑)**:quick strict sync **64 scored / 0 SKIP**
  (161.6s)、async **63 scored / 1 SKIP**(166.4s);full 194 sync
  **194 scored / 0 SKIP**(374.6s)、async **182 scored / 12 SKIP**
  (370.2s)——全部 **FP0/FN0/ERROR0**、性能预算全 PASSED;range3
  **TP17/FP0/TN7/FN0/SKIP2/ERR0 exit 0**、range4
  **TP2/FP0/TN2/FN0/ERR0 exit 0**;ruff 全仓零基线。
- **全量分批门(如实记口径)**:首轮 `files 318 / failures 30`,30 个红日志
  的 pytest stdout 全为 `[100%]` 通过、stderr 仅
  `SAFE_DELETE_BULK_CONFIRM_REQUIRED`(同一个 turn 连跑 5 个门耗尽
  safe-delete 每 turn 50 次配额,叠加 `--jobs 4` 共享 tmp root 的
  garbage-dir 删除)⇒ 环境守卫假红,非产品回归。按 `run_all_batched.py`
  的 resume 契约(归档 tmp root + `--jobs 1`)单独顺序重跑这 31 个文件:
  **RC=0 / 0 failures / 1 skipped(test_passive_mitm.py)/ 258s**;
  其余 287 文件首轮已绿 ⇒ **318/318 覆盖、0 真失败**。不是一次跑绿,
  口径写在这里,不合并成「files 318 / failures 0」。
- **parity 全矩阵门(`XSSENTINEL_PARITY_FULL=1`):红,不掩饰**。
  `1 failed / 3 passed / 1 rerun`(358s),唯一分歧 `pos-sri-01`:
  sync `[sri_missing_script medium]` / async `[dom_dynamic high,
  sri_missing_script medium]` —— 即 Phase 390 勘误里明确记账为
  「环境/时基相关、2.1.0 终树四臂不复现」的观察项,现复现。单 case
  两臂对照(`dev/_p396_sri_probe.py`:`shipped_fix` vs 模拟旧缓存读取
  `old_fetch`,证据 `phase396_sri_control_20261115.json`):两臂分歧
  **逐位一致** ⇒ **不是 Phase 396 引入**,是 390–395 期间某轮使其复现;
  **列独立一轮(Phase 397)**,本轮不修、不宣称已修。

### Fixed(2026-11-15,Phase 397,`dom_engine="off"` 契约修复——parity 红门归零)

- **勘误:推翻 Phase 396 对 `pos-sri-01` 分歧的定性**。396 把 parity
  全矩阵门的红记成「不是 396 引入,是 390 已记账的环境/时基观察项在
  390–395 之后复现」。8 臂同量具对照
  (`benchmark/results/phase397_bisect_20261115.json`)推翻这句:
  `current`、把 2.1.0 以来改过的 **4 个产品文件全部还原**的
  `all_210`、以及 4 个文件各自单独还原的 5 臂 —— 共 **7 臂分歧逐位
  一致**,只有第 8 臂 `off_fixed`(不改版本,只给两侧补 `off` 分支)
  收敛 ⇒ 与版本无关,与 `dom_engine="off"` 的语义有关。每臂在工作区
  外的影子包里替换指定文件并用**新子进程**跑同一个 `pos-sri-01`,
  避免进程内 import 缓存说谎;`benchmark/server.py`、`manifest.json`、
  `adapters.py`、`tests/conftest.py` 从 2.1.0 (`44403a3`) 到 HEAD
  逐字节未变。**带日期的 396 / OPTIMIZATION §8.27 / 390 原文保留
  不改**,以本条与事实表
  `benchmark/results/phase397_dom_engine_off_20261115.md` 为准。
- **根因:公开契约从未实现**。`api/mcp_server.py` 的 input schema 把
  `off` 列进 `dom_engine` enum 并写明「'off' disables the DOM layer」,
  `AsyncScanner` 默认值本身就是 `off`;而 sync / async 两份手写的
  `_resolve_dom_engine()` 只处理 `static` 与 `auto`,`off` 直接落到
  `DynamicDomAnalyzer(...)` 构造 ⇒ operator 明确要求不要浏览器,只要
  Playwright 可导入就启动真 Chromium。sync 侧被 Phase 353 的
  `_browser_pointless` 门(外部脚本页且无静态 hint 时跳过浏览器)
  挡住,async 侧按 390 已记账的设计没有这个门 ⇒ 同一个错误一侧被
  性能门掩盖、另一侧暴露。**390 测到「不复现」的原因**:那次
  `DynamicDomAnalyzer` 构造失败被 `except Exception: return None`
  吞掉,`available()` 只查 `find_spec("playwright")`,「可导入」与
  「这次能启动」是两件事 —— 时基成分在这里,但**触发开关是可修
  契约,不是不可控噪声**。
- **Fixed(唯一产品改动,共 18 行)**:`scanner.py` 与
  `async_scanner_layers.py` 的 `_resolve_dom_engine()` 各补
  `if de == "off": return None`;shim 的 stored 往返委托同一个 async
  解析器,一处定义覆盖两条路径。**不改** `AsyncScanner` 默认值、
  CLI/MCP 默认值(都显式传 `auto`)、Phase 353 门、判定层 / 语料 /
  预算 / CLI 契约。**行为面勘误(全量门实测)**:变化覆盖**所有**
  `off` 路径,包含 `AsyncScanner` 默认 `off` 的隐式路径,不是初稿
  写的「只发生在显式要求 `off` 时」—— 详见验收节。产品 CLI 两处
  构造显式 `dom_engine=...(auto)`、MCP/REST 显式 `auto`、
  `benchmark/evidence_shape_sweep.py` 显式 `static`,均不受影响;
  full 194 双引擎门禁验证 `auto` 路径不变。
- **同一量具复测**:修复前的 8 臂对照只有 `off_fixed` 收敛;补丁落盘
  后,**真产品代码**单 case 复测(`dev/_p397_sri_one.py`,`package`
  指向工作区真包)`divergent=false`,sync / async 逐位一致
  `[sri_missing_script, medium, high]`;不拿影子包探针臂冒充产品
  改动。
- **396 的两个红门**:① 全量分批门的 safe-delete 假红已在 396 按
  resume 契约顺序重跑覆盖(318/318 覆盖、0 真失败,口径不合并成
  「一次跑绿」);② **parity 全矩阵门本轮转绿** ——
  `XSSENTINEL_PARITY_FULL=1` **4 passed / 0 skipped / 71.49s /
  RC 0**,对比 396 的 `1 failed / 3 passed / 1 rerun`(358s)。
  opt-in 确实打开:未打开时该用例会 skip 成 `3 passed / 1 skipped`,
  日志形状可证伪。修复后不再启动 Chromium,同一门墙钟
  358s → 71.49s 是根因的独立佐证。
- **未做 / 边界**:CLI `--dom-engine` 的 choices 是
  `auto/playwright/static`,**没有 `off`**,而 MCP input schema 有 ——
  同一契约两处声明的既有漂移,本轮不扩 CLI 面,列观察项。
  缓存污染(396 边界)、预算语义、`Budget.spend` 计数与 MCP 层
  wall-clock cancel 路径均不在本轮范围,保持既有记账。
- **验收(本轮自己的运行,引用带跳过数)**:守卫
  `tests/test_phase397_dom_engine_off.py` **6 passed / 0 skipped**
  (0.72s,哨兵 analyzer 把「是否构造浏览器引擎」与本机 Chromium
  可用性解耦;第 6 例源码级钉住三个 DOM 交付守卫的 async 构造点
  必须显式 `dom_engine="auto"`,防本轮真回归回潮);变异
  `dev/phase397_mutations.py` **2/2**(分别删
  sync / async 的 `off` 分支,baseline 绿 → mutated 红 → restored
  全守卫绿,字节级还原);邻接 12 文件(11 个显式 `off` +
  `test_async_dom_live.py` 显式 `auto`)**65 passed / 0 skipped /
  44.01s**;range3 **TP17/FP0/TN7/FN0/SKIP2/ERR0 exit 0**、
  range4 双引擎 **TP2/FP0/TN2/FN0/ERR0 exit 0**
  (`XS_RANGE4_PORT=20504`);四档 strict gate(本树同日产物,
  `dev/_p397_gate_all.txt` RC 均 0):quick sync **64 scored /
  0 SKIP**(156.7s)、quick async **63 scored / 1 SKIP**(156.8s)、
  full sync **194 scored / 0 SKIP**(357.0s)、full async
  **182 scored / 12 SKIP**(360.8s)—— 全部 FP0/FN0/ERROR0、
  性能预算全 PASSED;ruff 全仓零基线;文档刻度与架构守卫
  **28 passed**。
- **全量分批门(如实记口径,不把总数当判据)**:首轮
  `dev/batched_gate_scratch.py --jobs 4 --quiet`、日志重定向到工作区外,
  **315/319 文件绿 / 489s / RC=4**,skip **13 例 / 6 文件(2 个整文件
  零贡献)**。4 个红逐个查日志:3 个真回归 + 1 个环境形态。
  - **真回归**:`test_phase215_crawl_mined_layers.py`(2 例)/
    `test_phase209_spa_route_delivery.py`(1 例)/
    `test_phase214_crawl_page_layers.py`(1 例),async 臂
    `dom_dynamic=[]` —— 三者直接构造 `AsyncScanner` **不传**
    `dom_engine`,用默认 `off`,却断言浏览器执行结果,此前一直靠
    「off 被忽略」通过。A/B 三臂(`dev/_p397_ab_dom.py`)baseline
    `4 failed / 10 passed`(54.8s)→ 删两侧 `off` 分支(修复前)
    `14 passed`(105.7s)→ restored `4 failed / 10 passed`(54.4s),
    字节级还原 ⇒ **FIX-CAUSED**,按真回归处置。修法只改测试口径:
    三个构造点补 `dom_engine="auto"`,与 sync 臂的
    `use_headless=True` 对齐,不改判定层 / 产品代码 / 断言强度;
    复跑 **14 passed / 0 skipped / 105.56s**,ruff 三文件零基线。
  - **环境形态**:`test_phase360_cli_compat.py` 的 `--version`/`-V`
    断言 `stderr == b""`,被 `PYTHONPATH` 里 WorkBuddy shim 的
    `sitecustomize.py` 权限错误(`PermissionError [Errno 13]`)污染;
    清空 `PYTHONPATH` 单文件复跑 **34 passed / 0 skipped / 39.57s**,
    且清空后依赖靶场 server 的 `test_async_polyglot_classification.py`
    **3 passed** ⇒ 不是靠关掉依赖换来的绿。
  - **修后重跑(终树)**:`dev/_p397_batched_gate_r2.txt`,清空
    `PYTHONPATH` 消除 shim 噪音后 **319/319 文件绿 / 470s /
    failures 0 / RC 0**,skip **13 例 / 6 文件(2 个整文件零贡献)**。
    首轮 315/319 与重跑 319/319 **两个口径一起报**,不合并成
    「一次跑绿」;引用绿必须同时带 skip 数。重跑启动后只追加了
    第 6 例源码守卫与文档编辑,产品代码与三个回归守卫在启动前
    已定稿;最终树上该守卫单独复跑 **6 passed / 0 skipped**、
    文档守卫 **19 passed**、变异 **2/2**、ruff 全仓零基线。
- **环境事件(本轮,如实记账)**:`benchmark/server.py`(tracked,
  2704 行)在 pytest 收集期被外部进程删除,报
  `OSError [Errno 9] Bad file descriptor` —— 与 AGENTS.md 已记录
  三次的同形事件一致,来源仍未确认。按既定办法 `git checkout --`
  恢复,恢复后仍在读取瞬间被删,加只读属性(`attrib +R`)后导入与
  全部门禁稳定通过。这是**本机环境处置**,不改产品/测试代码、
  不进门禁判据。`dev/_p397_gate_all.txt` 当时停在
  `=== 7 range4 ===` 无结果,后续门禁由本轮补齐。
- **刻度自纠正两处**:事实表初版引用不存在的
  `phase397_sri_control_20261115.json` ⇒ 改注为 **396 带日期**的
  `phase396_sri_control_20261115.json`(`shipped_fix` / `old_fetch`
  两臂),不冒充本轮产物;守卫 docstring 的「7 arms」⇒ 7/8 臂
  (第 8 臂 `off_fixed` 收敛)。事实表另补「归属说明」,明确 8 臂
  对照是修复落盘**之前**构造、`current` 臂是未修代码。

### Added(2026-11-15,Phase 398,CLI `--dom-engine off` 契约对齐——N 处声明收口)

- **起点**:Phase 397 把 `off` 修成真正的「关闭 DOM 层」,但明确留下
  「CLI `--dom-engine` choices 无 `off` 而 MCP input schema 有」的观察项
  (OPTIMIZATION §8.28,本轮不扩 CLI 面)。本轮独立收口。
- **测量轮(产品零改动)**:`dev/_p398_contract_probe.py` 用**真实入口**
  量 5 个值 × 5 个面 —— CLI `build_parser("scan")` 的真实 action、
  MCP 的真实 `_TOOL_SCAN_SCHEMA`、REST 的真实 `_handle_create_scan`
  (替身 ctx 只回答 handler 会发出的 `create`/`start`,`start` 不跑
  worker、无网络)、两侧真实 `_resolve_dom_engine()`(哨兵 analyzer),
  以及中英 README。事实表
  `benchmark/results/phase398_dom_engine_contract_20261115.md` 与
  `phase398_contract_probe_20261115.json`。结论:`off` 被 CLI 以
  `invalid choice` 拒绝(rc=2)、MCP 接受、两侧解析器返回 `None`;
  中文 README 只列 `{auto,playwright,static}`。
- **量出的记账外问题(本轮不修)**:REST `api/server.py` 对
  `dom_engine` **没有任何值域校验**,`bogus` 也返回 202 并直通
  `Scanner`,最终落到 `DynamicDomAnalyzer` 构造 ⇒ **静默启动真
  Chromium**,与 Phase 397 修掉的「`off` 被忽略」同形。收紧它会拒绝
  今天被接受的请求(改 API 接受域),需要自己的兼容性与门禁轮,
  **列独立一轮**,不与 CLI 面混做。
- **Added(唯一产品改动)**:`xssentinel/__main__.py` 的
  `--dom-engine` choices 补 `off`,help 文案与 MCP schema 的描述对齐;
  `README.md` 的花括号值列表补 `off` 并加示例,`README.en.md` 的
  Quick start 加 `--dom-engine off` 用法。**不改**默认值(仍
  `auto`)、不改判定层 / 语料 / 预算 / REST 契约 / 其它 CLI 参数。
  只增加一个合法值、不动现有参数语义 ⇒ 按「版本策略」属新增能力,
  不是 `BREAKING:`。
- **同一量具复测**(`P398_OUT=...after...`,量具未改、另存不覆写
  修复前证据):CLI choices 由三个值变四个值,`off` 从
  `SystemExit(2)` → `accepted=true`,`bogus` 仍拒绝,`default` 仍
  `auto`;MCP enum、REST 五个 202 臂、core 十个解析结果**逐位不变**
  (本轮没碰这些面)。真实 CLI 子进程:
  `--dom-engine off --version` rc=0、`--dom-engine bogus` rc=2、
  `--help` 显示 `{auto,playwright,static,off}`。
- **守卫 / 变异**:`tests/test_phase398_dom_engine_contract.py`
  **6 例** —— 从真实 parser / MCP schema / README 花括号列表读值域并
  断言三处集合相等且都含 `off`(集合增删即红)、默认值都是 `auto`、
  真实 `parse_args` 接受每个声明值且拒绝 `bogus`、两侧解析器对
  **每个**声明值行为逐位一致(哨兵解耦本机 Chromium)、两处用户可见
  描述都解释 `off`、英文 README 同步。按「两边都认」判据,不引入
  豁免名单。`dev/phase398_mutations.py` **4/4**:分别从 CLI choices /
  MCP enum / 中文 README / 英文 README 删掉 `off`,各自 baseline 绿
  → mutated 红 → restored 全守卫绿,字节级还原。
- **验收(本轮自己的运行,引用带跳过数)**:四档 strict gate(本树
  同日产物 `benchmark/results/phase398_{quick,full}_{sync,async}_
  20261115.json`):quick sync **36 TP/0 FP/28 TN/0 FN**、
  quick async **36/0/27/0**(SKIP 1)、full sync
  **113/0/81/0**、full async **107/0/75/0**(SKIP 12)——
  四档全部 FP0/FN0/ERROR0、F1 1.0。range4 双引擎(本树同日
  `range4/results.json` generated 22:16:07)sync/async 各
  **TP2/FP0/TN2/FN0/ERROR0**。ruff 全仓零基线(`All checks
  passed!`)。守卫 6 passed / 0 skipped、变异 4/4、同量具复测
  见上。**本轮未跑**(不虚报也不找现成证据顶上):range3、
  邻接组、pytest 全量分批门 —— 本轮只改 CLI `choices` 与两份
  README,不碰判定层 / 语料 / 预算 / REST,397 全量分批门
  319/319 绿对当前产品代码仍成立;如后续改到检测语义须重跑。
- **未做 / 边界**:REST 值域校验见上;`README.en.md` **故意不列全量
  值域**,避免制造第五处声明,守卫只钉「`off` 用法已同步」。
  Phase 396 的缓存污染 / 预算语义、397 的 `_browser_pointless`
  sync-only 设计均不在本轮范围。

## [2.1.0] - 2026-11-13

> 承接 Phase 387–389。按「新增能力走 minor」定级:strict gate 新增墙钟预算
> 维度(性能门)是新增能力,即使同一版另含一处判定层修复(389)与一处文档
> 勘误(388);无破坏性变更,单靶工作流、CLI、MCP/REST 契约不变。验收数字
> 见本节末「验收(交付轮)」。

### Fixed
- **勘误(2026-11-13,Phase 388):推翻 [2.0.1] 的「fn_net 2 个真 FP /
  L7 转义画像降档」结论**。用 finding **自己的载荷**在**同一
  (ctx, esc, sink) 渲染**下回渲 + 真 Chromium dialog 复判定,并枚举产品
  `_EXEC_PRIMITIVES` 的 9 个形状做确定性矩阵
  (`benchmark/results/phase388_primitive_matrix_20261113.json`、
  `dev/phase388_primitive_matrix.py`):`script_dq + encode_quotes` 下
  **8/9 形状 verifier 与浏览器一致确认(真阳性)**,只有
  `<marquee onstart=...>` 是 verifier 确认而浏览器不执行(真 FP,
  语料时基陈旧 / 验证器事件表过宽)。`raw` 正对照 fired、`html` 与
  `encode_angles` 负对照全部不 fired ⇒ oracle 不空转。⇒ **按画像给 L7
  降档会压掉 8 个真阳性、制造 FN,该修复方向作废**;[2.0.1] 与
  OPTIMIZATION §8.17 的带日期原文保留不改,以本条勘误为准。真实缺陷
  收窄为 `marquee onstart` 单条形状,判定层修复需独立成轮 + 对照矩阵 +
  全量 194,**本轮不改判定层**。裁定流程固化为
  `dev/fn_net_adjudicate.py`(finding 自己的载荷 + 同源渲染 + 浏览器 +
  对照臂,候选 ≠ 判定),守卫 `tests/test_phase388_primitive_matrix.py`。
- **Phase 389 / `<marquee onstart>` 不再被确认(判定层修复)**:
  Phase 388 的确定性矩阵量出 9 个 polyglot 执行原语里 8 个是真阳性、仅
  `<marquee onstart=...>` 是「验证器确认、Chromium 148 不执行」的
  verifier-only 假阳。`sandbox.py` 新增 `INERT_HANDLER_PAIRS`
  (**元素 × 属性**,不是 handler 名黑名单 —— Phase 362 在 XSSMaze
  eventhandler/level5 量过 `onstart` 作为宿主元素属性是活的),
  `_handler_state` 对该组合返回 `inert`,由 Phase 169 的 veto 收回
  `event_handler` 确认。`polyglot.py` 的「legacy but still fires」注释按
  浏览器事实改正,**语料集合不变**(不删形状,不动覆盖 / stride)。
  同一量具重测 `phase389_primitive_matrix_20261113.json`:
  `verifier_only` **1 → 0**、`true_detection` 8 不变、
  `controls_valid=True`;沙箱保真度 20 例绿。守卫
  `tests/test_phase389_marquee_inert.py`、变异 `dev/phase389_mutations.py`。
  判定语义变更 ⇒ 全量 194 两档 + quick 两档 + 对照矩阵,数字统一记
  OPTIMIZATION §8.20。

### Added
- **Phase 387 / strict gate 新增墙钟预算维度(性能漂移门禁)**:
  `benchmark/perf_budget.py` 为四档固定 slice 组合保存**实测**基线与推导上限
  (`ceiling = round_up_to_5(baseline × MARGIN)`,MARGIN=2 只抓数量级漂移);
  `benchmark/runner.py` 的 `--strict-gate` 在质量判级之外单独打印性能判级,
  超预算返回非零,两个门各自出结论。**未测量的组合**(rotated quick slice、
  CI 周轮切片、未测 case 数、非默认并发度)**一律明说 UNBUDGETED,不冒充
  性能通过**;占位条目(未填 baseline)不会被当成 ceiling 0 去误判。基线
  来自本机四档真实 strict-gate 运行,artifacts 逐份入库,数字与归属记
  OPTIMIZATION §8.18;守卫逐份重读 artifact、复算 ceiling,并用源码断言
  钉住 runner 的调用点与失败返回。测量可复现:
  `C:/Python39/python.exe dev/phase387_measure.py --force --date <YYYYMMDD>`
  (串行、可续跑、红产物不得晋级基线,TEMP 重定向到工作区外)。
  **边界**:预算锚定本机、不套 CI;skip 数仍只由质量门报,性能门只判墙钟;
  判定层、CLI 契约、MCP/REST 契约零改动。守卫
  `tests/test_phase387_perf_budget.py`(11 例)、变异对照
  `dev/phase387_mutations.py`。

### 验收(交付轮,2026-11-13,终树自跑)

> 树:交付终树(本轮改动全部落地后);与本发布提交的唯一差异是本节数字文本。
> 口径:重活串行、`env -u PYTHONPATH` 干净环境、`TEMP`/`TMP` 指向工作区外
> scratch、全量分批门加 `PYTEST_ADDOPTS` 关 pytest tmp 清理。绿一律连 skip
> 数一起报;零永远不是通过。

| 门禁 | 结果 | skip |
|---|---|---|
| ruff 全仓 E/F/W | `All checks passed` | — |
| 文档 / 切片 / 版本守卫 | **19 passed / 0 failed** | **0** |
| 新守卫 387/388/389 | **24 passed / 0 failed** | **0** |
| 沙箱保真度 + gate | **20 passed / 0 failed** | **0** |
| 邻接组(18 文件) | **265 passed / 0 failed**,40.85s | **0** |
| 全量分批门 `--jobs 4` | **308/308 文件绿**,1666s,failures none | **66 例 / 13 文件**(2 整文件零贡献) |
| quick 64 `--strict-gate` sync(18971) | **175.9s vs ceiling 330s → PASSED**;FP0 FN0 ERROR0,64 scored | **0** |
| quick 64 `--strict-gate` async(18972) | **180.8s vs ceiling 350s → PASSED**;63 scored | **1** |
| full 194 `--strict-gate` sync(18973) | **405.5s vs ceiling 795s → PASSED**;194 scored | **0** |
| full 194 `--strict-gate` async(18974,首跑) | 574.7s;质量门 **FN=1: pos-dom-03**(环境,见下) | 12 |
| full 194 `--strict-gate` async(18975,重跑) | **616.8s vs ceiling 840s → PASSED**;FP0 FN0 ERROR0,182 scored | **12** |
| 打包冒烟 | wheel `2.1.0`(1,054,158 B);`data/` 仅 8 个语料文件;解压 wheel 后 import / `-V` = `xssentinel 2.1.0` | — |

**红项归因(A/B,如实记账)**:full/async 首跑的 `pos-dom-03` 是**环境噪声,
非本版回归**。证据:① 同树单点复测 5/5 TP(3.86–4.33s,requests=28,
finding=1);② 首跑该用例 25.5s 无 finding、日志 2 次
`WinError 10054`、同轮全量分批门 1666s(历史 501s)⇒ loopback 劣化;
③ 判定面源码自 389 提交 `943c674` 起逐字节未变(`git diff` 只有
`__init__.py` 的版本字符串);④ 同树重跑 FP0/FN0/ERROR0。首跑不当绿记,
数字与重跑一并保留。

## [2.0.1] - 2026-11-13

> 承接 Phase 386(验证器分类缺口修复)。按「只修缺陷/补齐既有能力走 patch」定级;无破坏性变更。验收数字见本节末「验收(交付轮)」。

### Fixed
- **Phase 386 / SVG anchor 的 `xlink:href` 并入 URL 上下文(验证器分类缺口)**:
  重跑 Phase 334 窗口审计时量出——`<svg><a xlink:href=javascript:...>` 被
  上下文分类器误判为 `html_attribute_dq`("escaped / non-executable"),而
  sandbox 层自 SVG 命名空间探针起就按**已测量的激活门 sink** 建模
  (`JS_URI_ACTIVATION` 含 `("a", "xlink:href")`:载入不执行、真实点击执行、
  与 `xmlns:xlink` 声明无关),Chromium oracle 2026-11-13 复测一致(真实
  点击弹窗)。同一 sink 两处认知不一致 ⇒ 分类器现在把 `xlink:href` 与
  `href` 同类处理(执行语义仍由验证器的元素+属性表裁决,非 anchor 的
  `xlink:href` 形状全部保持不确认——假阳防护钉在守卫里)。svg_context 的
  该槽从引擎不可确认的死槽转为激活类活槽。守卫
  `tests/test_phase386_svg_link_context.py`(5 例,含 HTML/SVG twin 逐字
  一致断言与 img/src 基线不变断言),变异对照 `dev/phase386_mutations.py`
  1/1。**同一测量轮的其余结论**(全部有 oracle/探针实证,记 OPTIMIZATION
  §8.17):① Phase 334 死槽处置项关闭——引擎忠实口径(传响应头)重测 +
  浏览器 oracle 定谳,可达窗口内不存在「可换成活向量」的死槽,html_comment
  的 `--!>` 候选确认为审计工具不传头的伪影(引擎路径活);② Phase 251 的
  UTF-7 href 遗留分歧实测关闭(FN 网 fn_candidates=0);③ §1.1 的
  benchmark/dev/range lint 缺口实测过期(四目录全绿);④ fn_net 新测出
  2 个 FP 候选(script_dq+encode_quotes 页的 `polyglot_reflection`,浏览器
  证伪为真 FP)——L7 polyglot 层转义画像降档列为下轮候选,本轮不与
  386 混做。

### 验收(交付轮,2026-11-13,终树自跑)

> 树:交付终树(本轮改动全部落地后);与本发布提交的唯一差异是本节数字文本。
> 口径照 1.5.0 交付轮:重活串行、`env -u PYTHONPATH` 干净环境、`TEMP`/`TMP`
> 指向工作区外 scratch、批量门加 `PYTEST_ADDOPTS` 关 pytest tmp 清理
> (`dev/gate_run_scratch.py` / `dev/batched_gate_scratch.py`)。
> 绿一律连 skip 数一起报;零永远不是通过。

| 门禁 | 结果 | skip |
|---|---|---|
| ruff 全仓 E/F/W | `All checks passed` | — |
| 新守卫 383/384/385/386 | 13 + 4 + 5 + 5 passed / 0 failed | **0** |
| 邻接组(context/verifier/sandbox/dom,6 文件) | **54 passed / 0 failed** | 0 |
| quick 64 `--strict-gate` sync(18931) | **64 scored**,FP0 FN0 ERROR0,exit 0 | **0 SKIP** |
| quick 64 `--strict-gate` async(18932) | **63 scored**,FP0 FN0 ERROR0,exit 0 | **1 SKIP** |
| full 194 `--strict-gate` sync(18941) | **194 scored**,FP0 FN0 ERROR0,exit 0 | **0 SKIP** |
| full 194 `--strict-gate` async(18942) | **182 scored**,FP0 FN0 ERROR0,exit 0 | **12 SKIP**(manifest 声明 sync-only) |
| 全量分批门禁 `--jobs 4` | **305/305 文件绿,501s,failures 0**,exit 0 | **13 例 / 6 文件**(2 个整文件零贡献) |
| 打包冒烟(`uv build --wheel`) | wheel `2.0.1`;`data/` 仅 8 个语料文件;解压 import / `-V` = `xssentinel 2.0.1` | — |

**如实记账(更高标准门的存量分歧,非本轮回归)**:parity 全矩阵门
(`XSSENTINEL_PARITY_FULL=1`,自 Phase 222 后未再跑过的 opt-in 门)实测
194 例中 2 例双引擎分歧——`pos-sri-01`(async 多 `dom_dynamic` high)、
`pos-pmmine-01`(async 有 `reflected high` 而 sync 挖矿为空)。**A/B 定谳非
Phase 386 引入**(stash 修复后两棵树分歧逐位相同);官方 strict 口径四档
全绿不受影响。归因与修复列为下轮候选(sync 挖矿 FN 需对照矩阵级工程)。

## [2.0.0] - 2026-11-13

> 承接 Phase 383–385:唯一遗留 P0(MCP 授权边界,§8.1-1)清零、凭据回显
> 审计与 `xssentinel_discover` 诚实性修复、结果元数据与 instructions 补强。
> **破坏性变更**:Phase 383 的默认首用钉定(TOFU)改变 MCP 多 origin 会话
> 语义(单靶工作流不变、CLI 与 REST 契约不变、检测判定层零改动),按版本
> 策略走 major。门禁实测数字见本节末尾「验收(交付轮)」。

### Added
- **Phase 385 / 结果元数据 + instructions 补强(OPTIMIZATION §8.3 #8/#10)**:
  每个工具的成功结果现在带 `run_id`(`run_` + 16 hex,双通道 text 与
  `structuredContent` 同值)与 `elapsed_ms`(实测 runner 墙钟),全部 9 个工具的
  `outputSchema` 同源声明;缓存重放携带**产生该结果的原始 run** 的 id(与
  `cache_hit=true` 并列,重放不冒充新扫描)。**评估后不加**:`budget_used`
  (`requests_made` + `effective_max_seconds` 已覆盖,不造冗余字段)、
  `next_actions`(写给模型的建议是注入放大面,错误路径的 `hint` 已覆盖恢复
  建议);#9(opaque target handle / 跨调用共享上下文)评估为**不做**
  (2026 规范趋向无状态,会引入会话状态与生命周期,结论记 OPTIMIZATION §8.16)。
  `_INSTRUCTIONS` 由两句扩为四句,补成本现实与「先便宜后扫描」工作流;授权
  范围仍由 Phase 383 的 `scope` 对象承担。守卫
  `tests/test_phase385_mcp_run_meta.py`(5 例),变异对照
  `dev/phase385_mutations.py` 3/3(去掉 stamp / 双通道不一致 / 删成本句各自红)。
- **Phase 384 / 凭据回显审计(OPTIMIZATION §8.3 #11)**:金丝雀凭据(自定义
  cookie + header)经真实 MCP 帧发往真实 loopback 靶场,全响应字节(文本 +
  `structuredContent` + `waf` + `boundary_stops`)逐一检索,并附**服务端到达性
  证明**(靶场记录到金丝雀凭据真实抵达,clean 结论不空转)。实测结论
  **NO ECHO**:静态靶成功扫描、失败/不可达错误句(6 个带 url 工具)、abrupt
  close、以及靶场自己回显凭据进页面的 reflecting 靶——凭据一律不回现在
  target-derived finding 字段之外的任何通道;`scan failed:`/`target
  unreachable:` 的异常串实测只含 host/port/path,URL userinfo 被剥离。
  守卫 `tests/test_phase384_credential_echo.py`(4 例),变异对照
  `dev/phase384_mutations.py` 2/2(错误句 / `waf` 元数据被注入凭据时守卫变红);
  审计产物 `dev/_credential_echo_audit.json`(gitignore)。

### Fixed
- **Phase 384 / `xssentinel_discover` 对不可达目标谎报成功**:浏览器层吞掉导航
  失败,关闭端口上的目标曾返回 isError 缺席 + 三个空字段——正是 Phase 327
  在 scan 上杀掉的「没测到 = 干净」形状(scan 有 `_preflight`,discover 没有)。
  现 discover 在启动浏览器前走同一条 bounded 连接预检,不可达 → 明确
  `target unreachable` 错误。由本轮审计的 unreachable 臂量出并修复,
  守卫 `test_unreachable_error_sentences_echo_no_credentials` 钉住。

### Added
- **Phase 383 / MCP 授权边界(OPTIMIZATION §8.1-1,P0 清零)**:授权范围由
  operator 在服务启动时钉定,不接受 `tools/call` 覆盖——`--allow-host`
  (host 模式,语法与 CLI 导入靶门同源)或 `XSSENTINEL_MCP_ALLOW_HOSTS`
  环境变量;默认为**首用钉定(TOFU)**:第一个成功的带 url 调用钉定其 origin,
  之后跨 origin 调用返回结构化错误 `scope_denied` 且**零请求外发**(预检探针
  不发、失败的调用不烧 pin、拒绝不进结果缓存);`--allow-any-host` 显式回到
  无边界。`server/discover` 以 `scope` 对象与 instructions 同时声明当前范围;
  配置了范围时 sync 引擎重定向边界随之开启,被拒的跨源跳转记入扫描结果新增的
  `boundary_stops` 字段(async status 同步透传),落点服务器不会被访问。
  守卫 `tests/test_phase383_mcp_scope.py`(13 例,真实 dispatch + 真实 stdio
  子进程,以 loopback 服务器的请求计数证明「零外发」),变异对照
  `dev/phase383_mutations.py` 6/6;SKILL.md 与中英 README 同步(文档守卫
  随能力扩展、强度不降)。

### Changed
- **BREAKING: Phase 383 / MCP 多 origin 会话需显式配置**:默认 TOFU 下,
  同一 MCP 服务进程内第二次扫不同 origin 会按上述契约被拒——多靶工作流须在
  启动时用 `--allow-host` 钉定范围(或 `--allow-any-host` 显式放弃边界)。
  legacy 帧同样被拒(错误保持 legacy 文本形状,既有 legacy 响应字节不受影响);
  单靶工作流(README/SKILL.md 主路径)行为不变。CLI 与 REST `/api/v1/scans`
  的 operator 直驱模型不变。

### 验收(交付轮,2026-11-13,终树自跑)

> 树:交付终树(本轮改动全部落地后);与本发布提交的唯一差异是本节数字文本。
> 口径照 1.5.0 交付轮:重活串行、`env -u PYTHONPATH` 干净环境、`TEMP`/`TMP`
> 指向工作区外 scratch、批量门加 `PYTEST_ADDOPTS` 关 pytest tmp 清理
> (`dev/gate_run_scratch.py` / `dev/batched_gate_scratch.py`)。
> 绿一律连 skip 数一起报;零永远不是通过。

| 门禁 | 结果 | skip |
|---|---|---|
| ruff 全仓 E/F/W | `All checks passed` | — |
| 新守卫 383/384/385 | 13 + 4 + 5 passed / 0 failed | **0** |
| MCP 回归组(13 文件) | **177 passed / 0 failed** | 0 |
| quick 64 `--strict-gate` sync(18931) | **64 scored**,FP0 FN0 ERROR0,exit 0 | **0 SKIP** |
| quick 64 `--strict-gate` async(18932) | **63 scored**,FP0 FN0 ERROR0,exit 0 | **1 SKIP** |
| full 194 `--strict-gate` sync(18941) | **194 scored**,FP0 FN0 ERROR0,exit 0 | **0 SKIP** |
| full 194 `--strict-gate` async(18942) | **182 scored**,FP0 FN0 ERROR0,exit 0 | **12 SKIP**(manifest 声明 sync-only) |
| 全量分批门禁 `--jobs 4` | **304/304 文件绿,502s,failures 0**,exit 0 | **13 例 / 6 文件**(2 个整文件零贡献) |
| 打包冒烟(`uv build --wheel`) | wheel `2.0.0`;`data/` 仅 8 个语料文件(无 `llm_state.json`/`llm_providers.json`);解压 import / `-V` = `xssentinel 2.0.0` | — |

**首轮分批门的 2 红已归因并修复(非环境形态)**:
`test_term_safe`(钉子找 `return _mcp_serve()`,Phase 383 改为带参调用)
与 `test_phase323`(别名等价断言未剥离 per-run 的 `run_id`/`elapsed_ms`)——
均为守卫需随能力更新,语义断言强度不降;修复后同口径复跑 304/304 定谳。

**整文件零贡献**:`test_oracle_default_sent.py`(3)与
`test_stored_e2e_acceptance.py`(3),与 1.5.0 交付轮同一形状;runner 自己
打了 `! 2 file(s) contributed nothing`。「304/304 绿」与「skip 13 例 / 6 文件」
必须一起引用。

## [1.5.0] - 2026-11-12

> 承接 Phase 372–381 的 MCP 接入面增量与 Phase 382 的独立浏览器事实表。
> Phase 376 新增客户端超时协商、Phase 377 新增 2 个仅现代帧的异步扫描工具,
> 按版本策略「新增能力走 minor」定为 1.5.0;**无破坏性变更**:legacy MCP 帧
> 逐字节不变、CLI 参数契约不变、检测判定层零改动。
> 交付轮(2026-11-12)的门禁实测数字见本节末尾「验收(交付轮)」。

### Added
- **Phase 372 / MCP 结构化错误**:声明了现代协议版本的 `tools/call` 错误结果
  追加 `structuredContent.error`(`code` / `message` / `field` /
  `accepted_keys` / `hint` / `retryable`);`content` 文本与 legacy 帧字节不变,
  未知工具 / 未知键 / 缺必填 / 非法 URL / 参数类型 / 超时 / 执行失败各有稳定码。
- **Phase 374 / 工具注解**:现代 `tools/list` 为 7 个工具补 `title` 与
  `annotations`(`readOnlyHint=false` / `destructiveHint=true` /
  `openWorldHint=true` / `idempotentHint=false`);legacy 目录逐字节不变。
- **Phase 375 / 进度通知带 total**:`notifications/progress` 增 `total`
  (按 `max_payloads × params` 估算,复用 `split_target_url`;真实请求超出估算
  时自动抬高,保证 `progress <= total`)与单位说明 `message`;`progress`
  仍是「已发请求数」、起始信标仍是 0,无 `progressToken` 时零通知。
  runner / `_RequestGuard` / transport 均未改。
- **Phase 376 / §8.2 #4 ①② 客户端超时协商 + HTTP 断连中止**:`server/discover`
  现在声明 `recommendedTimeoutMs`(120000) / `defaultMaxSeconds`(300) /
  `clientBudgetMetaKey` / `budgetPolicy`;现代帧可用
  `params._meta['io.xssentinel/clientTimeoutMs']` 声明自己的单次调用超时,
  服务端按 `min(client, max_seconds)` 折进**既有**预算(只能缩短、不能抬高),
  成功结果回显 `effective_max_seconds`,预算耗尽时错误明确点名客户端旋钮而
  不再误导 Agent 去调 `max_seconds`。默认 300s 收敛为一个常量(schema /
  runner / discover 同源)。legacy 帧行为不变;非法或过小的声明显式结构化报错
  且**不启动扫描**。HTTP transport 增加 opt-in 断连观察:仅在 `tools/call`
  且存在真实 socket 时用 `MSG_PEEK` 窥探 EOF(有 pipelined 数据不算断连),
  命中后复用 stdio 既有的 `cancel_event`,在下一个请求边界停止外发攻击载荷;
  Flask 适配器与单测上下文无 socket ⇒ 完全不武装。
- **Phase 377 / §8.2 #4 ③ 异步扫描路径**:新增 2 个**仅现代帧**工具
  `xssentinel_scan_async`(提交即返回 `scan_id`、**零目标请求**)与
  `xssentinel_scan_status`(轮询 / `cancel=true` / `include_findings=false`)。
  **复用既有 REST `JobManager` 状态机**(模块级 lazy 单例,stdio 与 HTTP /mcp
  共用),worker 直接调 `run_scan_tool` ⇒ 轮询拿到的就是同步扫描**同一份**
  compact findings,`truncated` / `total_findings` / `effective_max_seconds`
  一并透传;`Job` 增加可选 `result_meta` 承载非 finding 元数据,REST 响应与
  SQLite 行不变。legacy `tools/list` 仍逐字节是 7 个工具、legacy 帧调新工具
  仍是 unknown tool;modern `tools/list` 为 9 个,每工具 title / annotations /
  双 schema 齐全。取消或断连的 job 一律 `failed` + 明确原因,**绝不记成零
  findings 的「干净扫描」**。`server/discover` 增 `asyncTools` /
  `asyncWorkflow`;中英 README 与 `skills/xssentinel-mcp/SKILL.md` 同步补齐。
- **Phase 378 / §8.2 #7 重试幂等**:现代帧的相同 `tools/call` 在 TTL 内复用
  最近一次**成功**结果,不再重复外发攻击载荷。键为 `tool + 归一化参数`
  (schema 默认值先填满、别名已折叠、含 `headers` / `cookies`),或由客户端
  `params._meta.requestKey` 显式指定;`cacheScope='none'` 关闭、
  `cacheTtlMs` 调整(上限 300000ms),默认 60000ms、LRU 上限 128 条、线程安全。
  成功结果的 text 与 `structuredContent` 同步带 `cache_hit` / `cache_scope` /
  `cache_ttl_ms`,所有可缓存工具的 `outputSchema` 同源声明这三字段;
  `server/discover` 增 `resultReuse` 声明策略。**失败 / 超时 / 取消一律不缓存**
  (必须真实重试),`xssentinel_scan_status` 轮询永不复用,legacy 帧逐字节不变。
  不提供 `public` 作用域:结果含目标派生文本且缓存是进程内,`cacheScope`
  取其他值显式报错。缓存是模块级状态,`tests/conftest.py` 加 autouse
  fixture 在测试边界清理(不动产品路径)。
- **Phase 380 / 真实外部应用跨工具事实表**:`benchmark/run_juice_cross_tool.py`
  在同一个官方 Juice Shop v20.2.0 目标上,给 XSSentinel / dalfox v2.13.0 /
  nuclei v3.9.0 喂**逐字相同**的 5 个 URL,逐例记录 detected / error /
  墙钟 / fragment 可达性与原始输出头,产物
  `benchmark/results/juice_cross_tool_20261110.{json,md}`。**只发布事实表,
  不计算 TP/FP/TN/FN、精确率 / 召回率 / F1**:3 个正例的注入点在 URL
  fragment(HTTP 请求根本不携带),2 个服务端可达面都是真阴性 ⇒ 没有
  server-deliverable positive,任何率都无合法分母;工具配置亦不同
  (nuclei DAST 含浏览器模板、本仓适配器无 `--headless`)。5 面里 2 个来自
  官方 `challenges.yml`、2 个是独立测得的控制面、1 个 `pos-derived`
  补充观察**不进分母**。`scoring_policy` 与 `## Why no score` 写明限定;
  守卫 `tests/test_phase380_juice_cross_tool.py` 钉住口径全文、URL 派生的
  可达性、官方答案键、分母边界与 MD/JSON 逐字节同源。
- **Phase 381 / 官方 XSS 挑战逐例投递事实表**:`benchmark/run_juice_challenges.py`
  从目标自带 `challenges.yml` 读取 9 个 `category: XSS` 挑战(含 bonus
  payload),对 2026-11-09 未覆盖的 7 个逐例测量「能否投递 + 服务端回读成什么」,
  产物 `benchmark/results/juice_challenges_20261110.{json,md}`。**只发布
  事实,不计算任何率**:7 个不是 7 个可比用例(认证写入 / hash fragment /
  6 星前置阻塞混合),且「字段里存了 payload」不等于「SPA 渲染执行」。
  实测 delivered 2 / accepted_not_reflected 3 / blocked 1 / fragment_only 1;
  `blocked` 行零请求、写明原因、不进分母。判据只认**本轮请求自己的
  解码后响应字段**,避免早前运行留下的持久化状态冒充回读证据;
  `tree` 拿不到归属即 ABORT,不写 `unknown`。守卫
  `tests/test_phase381_juice_challenges.py`(9 例)钉住官方 key 集合、
  投递形状、verdict 证据来源、解码比较(AST)与 MD/JSON 逐字节同源。
- **Phase 382 / 已投递行的独立浏览器执行证据**:`benchmark/run_juice_render.py`
  用**产品判定之外**的 Playwright Chromium,给 Phase 381 的两条 `delivered`
  行各配一组 payload / clean control 臂,以真实 `dialog` 事件为执行证据
  (不是 DOM 里的 iframe,也不是产品自己的 finding);control 臂出现 dialog
  只记 `control_contaminated`,绝不算命中。产物
  `benchmark/results/juice_render_20261110.{json,md}` 是 4 行事实表:
  `browser_executed` 2 / `not_executed` 2。**仍不出 TP/FP/TN/FN、precision、
  recall 或 F1** —— 两条投递形状不同,没有合法分母。测量当时的树是
  `edfe91d`,**不是 1.5.0 终树**;本条是外部效度补充,不冒充终树跑分。
  守卫 `tests/test_phase382_juice_render.py` 钉住无分数字段、matched arms、
  dialog 判据、tree 归属与 MD/JSON 同源。

### Changed
- **Phase 373 / 截断显式化**:`scan` 与 `param_mine` 结果补 `total_findings` /
  `total_discovered` / `truncated` / `truncation_hint`,两个 `outputSchema`
  同步扩字段。`discovered_count` 由「总数」改为**实际返回条数**——此前返回
  前 200 行却报告总数,Agent 会把截断读成完整。**这是本段唯一行为变化。**
- **跑分口径决定**:POST-aware 仍为 opt-in 诊断口径,GET-only 保持唯一官方口径,
  历史跑分数字一律不改;中英 README 的「引用限定」已写明。
- **打包制品不再夹带运行期状态(交付轮发现并修复)**:`pyproject.toml` 的
  `package-data` 通配 `data/*.json`,会把 gitignore 掉的
  `xssentinel/data/llm_state.json`(运行期失败计数)以及可能存在的
  `llm_providers.json`(API 密钥)一并打进 wheel —— `.gitignore` 对构建没有
  约束力。新增 `[tool.setuptools.exclude-package-data]` 显式排除两者;
  守卫 `tests/test_package_data_hygiene.py` 把 `.gitignore` 与排除清单逐项
  钉在一起(单向漂移、集合增删、名单被掏空都会红),本轮变异对照
  baseline 绿 → 改掉一个排除项红 → 字节还原绿。

### 验收
- 新守卫 **29 passed / 0 skip**;变异对照 `dev/phase372_374_mutations.py`
  **3/3 通过**(baseline 绿 → 删结构化字段 / 置 `truncated=False` / 关掉
  modern 分支各自红 → restored 绿,源码字节已还原);既有 MCP 契约 86 例全绿;
  ruff 全仓零基线。
- Phase 375 追加:`test_phase375_mcp_progress_total.py` **4 passed / 0 skip**
  (真实 stdio 会话),`dev/phase375_mutation.py` **1/1**(删掉 `total` → 红 →
  还原绿);19 文件回归 **182 passed / 1 failed / 1 rerun**,102.3s。唯一的红
  仍是 `test_phase327` 的 loopback 环境形态(该用例直接调 `run_scan_tool`,
  不经过 `_tool_call` 的 emit 包装;上一轮 A/B 已在改动前源码上复现);
  ruff 全仓零基线。全量分批门禁与四档 strict gate 仍未跑。
- 17 文件回归 **167 passed / 1 failed / 1 rerun**:唯一的红是
  `test_phase327_mcp_scan_budget.py::test_scan_against_a_blackholed_port_fails_fast`
  (30s deadline 到期的 `_ToolTimeout`,单跑 68.8s)。A/B 把源码换回改动前
  `HEAD` 跑同一用例,同样 FAILED ⇒ 本机 loopback 劣化期环境形态,不是本轮回归,
  按「未验证」记账。**未跑全量分批门禁与四档 strict gate**:本轮是 MCP 接口层
  纯增量、判定面零改动,但不拿旧 run 数字顶上,下轮环境干净时补跑。
- Phase 376 追加:`test_phase376_mcp_timeout_contract.py` **29 passed / 0 skip**
  (真实 `dispatch_message` / `_tool_call` / `_RequestGuard` 链 + 真实
  `socketpair` EOF + 「已取消零外发 / 未取消跑满 5 次」对照),变异对照
  `dev/phase376_mutations.py` **4/4 通过**(`min`→`max` / `modern`→`False` /
  删 discover 声明 / 断开 `cancel_event` 接线,各自 baseline 绿 → mutated 红
  → restored 绿,源码字节已还原)。广回归 18 文件 **296 passed / 0 failed**,
  102.4s;ruff 全仓 `All checks passed`。**本轮仍未跑全量分批门禁与四档
  strict gate**:改动只在 MCP 传输层、判定面零改动;但基线组里昨晚 A/B
  定性的 `test_phase327` 环境形态红已随 loopback 恢复转绿,按「绿和跑过是
  两个词」不拿 11-08 的四档数字顶账。**补跑(2026-11-09,本轮自己跑)**:
  quick 64 strict gate 双引擎各 exit 0 —— sync **64 scored / 0 SKIP**、
  async **63 scored / 1 SKIP**,均 FP0 / FN0 / ERROR0(端口 18931 / 18932,
  报告落 `dev/gate_run_scratch.py` 指定的工作区外 scratch 目录)。
  **full 194 两档与全量分批门禁仍未跑**:判定面零改动;昨晚 A/B 定性的
  `test_phase327` 环境形态红已随 loopback 恢复转绿,补跑 full 的条件具备。
- Phase 377 追加:`test_phase377_mcp_async_tools.py` **17 passed / 0 skip**
  (真实 JobManager + reaper + worker + `run_scan_tool`,仅替换 socket 层;
  核心断言 submit → poll 的 findings 与同步扫描逐位相同、250 条截断真相
  透传、取消不是干净扫描、legacy 目录逐字节不变),变异对照
  `dev/phase377_mutations.py` **6/6**(关掉 modern 目录附加 / 放开 legacy
  dispatch / 关掉 pending 取消检查 / 不 settle 被中止的 worker / 不透传
  `async_args` / 删 `total_findings`,各自 baseline 绿 → mutated 红 →
  restored 绿,源码字节已还原)。四个既有守卫随能力更新且**强度不降**
  (7→9 的并集断言、每工具 title/hints/双 schema、trust 契约覆盖 9 个工具)。
  21 文件广回归 **336 passed / 0 failed**,115.0s;ruff 全仓 `All checks passed`。
  **full 194 两档与全量分批门禁仍未跑**:本轮只动 MCP 接入面与 Job 元数据,
  判定面零改动。
- Phase 378 追加:`test_phase378_mcp_idempotency.py` **22 passed / 0 skip**
  (真实 dispatch;核心反证:第二次同参调用 `cache_hit=true` 且 runner 零重跑、
  text / structuredContent 一致、命中不发 progress beacon;不同参数 / 不同
  cookies / 别名与默认值归一化 / requestKey / TTL 过期 / LRU 淘汰 /
  失败与超时与取消不缓存 / status 不复用 / legacy 零变化),变异对照
  `dev/phase378_mutations.py` **7/7**(关掉 modern 门 / 不查缓存 / 缓存错误
  结果 / 不排除轮询 / 不填默认值 / 命中不标记 / 两通道不一致,各自
  baseline 绿 → mutated 红 → restored 绿,源码字节已还原)。22 文件广回归
  **358 passed / 0 failed**,116.3s;ruff 全仓 `All checks passed`。
  **full 194 两档与全量分批门禁仍未跑**:判定面零改动。
- **终树全量门禁补跑(2026-11-09 晚,树 `00a017d`,带跳过数)**:三轮
  `[Unreleased]` 增量欠下的验收债一次关掉,完整判词与归因见
  `benchmark/results/gate_evidence_20261109.md`。**四档 strict gate**:
  quick 64 sync **64 scored / 0 SKIP**、quick 64 async
  **63 scored / 1 SKIP**(同日早些补跑)、full 194 sync
  **194 scored / 0 SKIP**(344s,端口 18941)、full 194 async
  **182 scored / 12 SKIP**(343s,端口 18942),四档各 exit 0、
  FP0 / FN0 / ERROR0。**全量分批门** `--jobs 4 --quiet`
  **297/297 文件绿 / 459s / 失败 0**,**skip 13 例 / 6 文件
  (2 个整文件零贡献)** —— 三个数必须一起引用。**前两轮红是环境形态**:
  R1 265/297(32 红)、R2 261/297(36 红),35/35 失败日志含
  `SAFE_DELETE_BULK_CONFIRM_REQUIRED` 且 **0 个真实 pytest 失败**;
  A/B 单跑 121 passed 否证了「TEMP 路径」假设,R2 日志把真因指向工作区内
  `tests/_pytest_tmp` 的旧 numbered 目录清理撞上 50 次/turn 删除守卫。
  修法不改产品/测试代码:新增 `dev/batched_gate_scratch.py` 把日志重定向到
  工作区外,并用 `PYTEST_ADDOPTS='-o tmp_path_retention_policy=all -o
  tmp_path_retention_count=10000'` 关掉该清理 ⇒ R3 全绿。上面各 Phase
  当时写的「未跑」是带日期的历史记账,保留不改。
- **真实外部应用靶场(2026-11-09,树 `ba1016c`)**:用官方 OWASP Juice Shop
  v20.2.0 release(MD5 与官方一致 `1191bb6e…`,126,207,633 B)作第三方目标,
  `dev/juiceshop_external.py` 的 5 种投递方式全 exit 0:**4/5 面各 1 条
  `dom_dynamic` / high / `browser-executed`**,REST 面 0(`surfaces` 已测该面
  `reflects=False`),控制面零误报(`/redirect` 仅 HTML 转义、feedback 入库即被
  `sanitize-html` 剥离)。对照官方 `challenges.yml` 的 9 个 XSS 挑战,本轮
  **只覆盖 2 个**(DOM / Reflected),其余 7 个根本未投递 ⇒ 既非 TP 也非 FN,
  不得据此计算任何率。完整判词与复现命令见
  `benchmark/results/juiceshop_external_20261109.md`。**环境**:XSSMaze 因
  `wsl.exe` 被安全策略拉黑(明确不得重试或等价绕过)、Docker daemon 不可用而
  放弃;Juice Shop 的 `build/` + `node_modules/` 曾被工作区清空删除,本轮经
  GitHub API 查 release + `ghfast.top` 镜像取回官方包,解压 44,140 文件
  (`dev/_*` 已被 gitignore,不进版本库)。**未做跨工具同台对跑**:dalfox /
  nuclei 输出口径不同且 hash 路由非其设计输入面,仓促对比会误导,留作单列一轮。
  本报告不与 XSSMaze 1013 例、194 自编矩阵或商业工具并列。
- **Phase 380 / 跨工具事实表(2026-11-10 凌晨,树 `7d3b9f7`)**:上一条记的
  「未做跨工具同台对跑」是带日期的历史记账,保留不改;本轮已单列完成。
  5 个逐字相同的 URL、3 个工具、15 行,**只报事实不给分**(理由见
  `### Added` 与 `benchmark/results/juice_cross_tool_20261110.md` 的
  `## Why no score`)。实测 XSSentinel 检出 3 / 错误 0 / 23.07s,dalfox
  0 / 3 次 `rc=2` / 29.26s,nuclei 0 / 0 错误 / 902.82s —— **不得读作
  优劣或检出率**。守卫 `test_phase380_juice_cross_tool.py`
  **7 passed / 0 skip**,变异对照 `dev/phase380_mutations.py` **7/7**
  (每个变异只跑一个具名 test node,源码/产物字节已还原),口径/切片/架构
  回归组 **30 passed / 0 skip**,ruff 全仓 `All checks passed`;真实靶场
  `--tools XSSentinel` 复现抽验 5 例 22.88s,detected 3 / errors 0 /
  detected_on_server 0,与正式产物逐例一致。quick 双引擎 strict gate 本轮
  补跑**未完成**(sync 档挂起 11m34s 后终止,未做 A/B 归因 ⇒ 按未验证
  记账,不当绿也不当回归,详见 AGENTS.md「当前状态」补记);
  **`full 194` 两档与全量分批门禁本轮未跑**,判定面零改动、
  不拿 11-09 的门禁数字顶账。
- **Phase 381 / 逐例投递事实表(2026-11-10,树 `f9ec777`)**:真实靶场
  18900 上对 7 个未覆盖官方挑战各跑一次投递测量,7 行全有客观证据
  (HTTP 状态、解码后服务端回显、原因)。delivered 2 是
  `PUT /api/Products/1` 与 `True-Client-IP → /rest/saveLoginIp`;
  accepted_not_reflected 3 分别是 username 被改写、feedback 的
  `comment` 被 sanitizer 剥成空串、legacy 页不回显;
  `videoXssChallenge` 因缺 6 星前置能力**未发任何请求**;
  `xssBonusChallenge` 用官方 bonus payload 跑真实 CLI 得 1 条
  `dom_dynamic`(6.26s),但注入点在 URL fragment,HTTP 请求不携带。
  **三处测量口径自我纠正**:JSON 转义导致原文包含误判、历史持久化
  数据污染回读、沙箱内 `git` 被拒导致 `tree: "unknown"` ⇒ 分别改为
  解码字段比较、只认本轮响应、拿不到归属即 ABORT。守卫
  **9 passed / 0 skip**,变异 `dev/phase381_mutations.py` **11/11**
  (每个变异只跑一个具名 node,字节已还原),回归组
  **39 passed / 0 skip**,ruff 全仓 `All checks passed`。
  **四档 strict gate 与全量分批门禁本轮未跑**,判定面零改动,
  不拿 11-09 数字顶账。

### 验收(交付轮,2026-11-12;全部为本轮在 1.5.0 终树上的自跑)

- **口径**:重活串行(基准与套件不并行),全量分批用 `--jobs 4`;
  `TEMP`/`TMP` 指向工作区外可写 scratch、`PYTEST_ADDOPTS` 关闭 pytest
  tmp 自动清理(否则本机 safe-delete 守卫造出成片假红);除显式 A/B
  对照外一律 `env -u PYTHONPATH` 干净环境。**每个绿都连 skip 数一起报**。
- **静态**:ruff 全仓 `All checks passed`;结构/文档/本轮新守卫 7 文件
  **41 passed / 0 skip**;版本四处同源(`__version__` 1.5.0、dist 元数据
  1.5.0、`-V` 输出 `xssentinel 1.5.0`、CHANGELOG 最新章节 1.5.0)。
- **quick 64 双引擎 strict**:sync **64 scored / 0 SKIP**,
  TP36 / FP0 / TN28 / FN0;async **63 scored / 1 SKIP**,
  TP36 / FP0 / TN27 / FN0;两档 FP0 / FN0 / ERROR0、exit 0,合计 5m27s。
- **全量分批门禁(干净环境)**:301 文件 **301/301 绿**,468s,
  failures 0、exit 0;**skip 13 例 / 6 文件**,其中
  `test_oracle_default_sent.py`(3)与 `test_stored_e2e_acceptance.py`(3)
  是**整文件零贡献**、被 runner 计入绿。这两个数字必须一起引用。
- **唯一红的 A/B 归因**:首轮(带宿主注入的 `PYTHONPATH` shim)
  300/301、484s,唯一红 `test_phase360_cli_compat.py` 的
  `--version` / `-V` 两例断言 `stderr == b""` —— stderr 里是
  `sitecustomize.py` 的 PermissionError,来自
  `D:\Program Files\WorkBuddy AI\...\shim` 被 Low 完整性标签挡住。
  同树对照:原环境单跑 **2 failed / 32 passed / 2 rerun**,
  `env -u PYTHONPATH` 单跑 **34 passed / 0 failed**,CLI 输出
  `xssentinel 1.5.0`。⇒ 环境形态,不是本轮回归、也不是定版引起;
  交付口径取干净环境那轮。
- **full 194 双引擎 strict**:sync **194 scored / 0 SKIP**,
  TP113 / FP0 / TN81 / FN0,F1 **1.0000**;async **182 scored / 12 SKIP**,
  TP107 / FP0 / TN75 / FN0,F1 **1.0000**;两档 FP0 / FN0 / ERROR0、exit 0。
- **行为靶场(range3–6,均 `--engine both`、exit 0)**:range3
  sync TP19 / FP0 / TN7 / FN0 / SKIP0 / ERROR0,
  async TP17 / FP0 / TN7 / FN0 / SKIP2 / ERROR0;range4 双引擎各
  TP2 / FP0 / TN2 / FN0 / ERROR0,所有阳性 `browser-confirmed=12/12`;
  range5、range6 双引擎各 TP1 / FP0 / TN1 / FN0 / ERROR0。
- **打包冒烟**:`uv build --wheel` 得 `xssentinel-1.5.0-py3-none-any.whl`;
  元数据 Version 1.5.0 / Requires-Python >=3.10 / License-Expression MIT;
  解压后独立 import 与 `-V` 正常;wheel 内**不含**
  `llm_state.json` / `llm_providers.json`(修复前实测夹带了前者),
  8 个 data 语料齐全,两个 console script 入口齐全。本机
  `pip wheel` / `pip install --target` 仍挂起(与既有「pip 通路病态」
  同形),故构建与安装冒烟走 uv + 解压,不改产品/测试代码。
- **本轮新守卫与变异对照**:`test_package_data_hygiene.py` 3 例、
  `test_phase382_juice_render.py` 8 例,各做一次
  baseline 绿 → mutated 红 → 字节还原绿(前者 rc 0→1→0,
  后者 8 绿 → 2 failed → 8 绿);ruff 零基线。
- **边界**:同期邻项目 `D:\qoder\vuln-agent` 有并发测试批(已记账,
  未做跨项目停跑);Phase 382 浏览器事实表测于 `edfe91d`,
  **不是本终树**,只作外部效度补充;2 个整文件零贡献的 skip 与
  async 的 12 例 sync-only SKIP 均如实列出,不宣称「全都跑过」。

## [1.4.4] - 2026-11-08

> 缺陷修复与内部工程收敛为主，无破坏性变更；按版本策略「只修缺陷 /
> 补齐既有能力走 patch」定级。以下数字均来自本轮自己的运行。

### Fixed
- **Phase 368 / `javascript:` Location 跟随**：靶场把探针反射进
  `302 Location: javascript:...` 时，requests 自动跟随并把下一跳当成 URL，
  抛 `InvalidSchema` 并计入请求失败，使健康目标被标 `partial`。新增
  `core/url_safety.py` 共享白名单，`GuardedSession.get_redirect_target`
  在每一跳拒绝非 http(s) 目标。XSSMaze 86 例分层抽样实测：
  `partial 14 → 0`、`requests_failed 26 → 0`，而 TP59 / FP0 / findings 96
  逐位不变。
- **Phase 369 / 链接 scheme 契约漂移**：sync 与 async 的链接提取各手写一份
  scheme 黑名单且已不一致（async 漏 `tel:` / `data:`），两者都漏
  `vbscript:` / `blob:` / `file:` 与大小写·Tab 变形。统一到
  `is_crawlable_link` 白名单，合法相对 / 协议相对跳转行为不变。
- **Phase 371 / 层注册漂移**：Phase 364 新增的 3 个 layer id
  （`L1_srcdoc_entity` / `L1_js_callback` / `L1_param_name`）未注册
  `coverage.LAYERS`，`record_layer()` 走兜底导致统计、摘要与覆盖矩阵
  全部看不到它们。已按「两处同时注册」补齐 `coverage.LAYERS` 与
  `benchmark/layer_coverage.py`（矩阵用 `None` 如实标记无对应 case）。
  这是 AGENTS.md 记录的同一课第三次踩。
- **Phase 364 / 反射形状漏报**：补齐 srcdoc 实体拼写 handler、
  JavaScript 响应反引号回调、参数名注入三类形状探测；现位于
  `core/scanner_shapes.py`。

### Changed
- **Phase 367 / 引号逃逸契约**：sync / async 两处手写的探针构造与判级
  收敛到 `core/quote_escaping.py` 一个定义；无行为变化。
- **Phase 371 / 架构瘦身**：`scanner.py` 2793 → 2624 行（预算 2650），
  Phase 364 的 3 个形状方法**字节级原样**搬进 `scanner_shapes.py`
  （`ShapesMixin`），同步登记 `BUDGETS` 与 `HIERARCHIES`。纯搬运、零逻辑改动。
- **Phase 370 / dev 测试口径（非产品能力）**：`dev/_xssmaze/wrapper.py`
  增加 opt-in 的 `XSSMAZE_POST_AWARE`，让官方 runner 的 POST-only 端点拿到
  POST body。默认关闭，旧口径逐字节可复现；新口径数字**不得与旧口径直接
  比较，也不代表检测能力提升**。

### 验收
- 四档 strict gate 全 exit 0：quick 64 sync（0 SKIP）、quick 64 async
  （1 SKIP）、全量 194 sync（0 SKIP）、全量 194 async（12 SKIP），
  全部 FP0 / FN0 / ERROR0。
- 官方 XSSMaze 1013 例（旧 GET-only 口径）：TP 975 / FN 38 / FP 0，
  P 100%、R 96.2%、F1 0.981，27 条 controls 零误报。
- ruff 全仓零基线；架构、Mixin 契约、层注册、覆盖矩阵守卫全绿。

## [1.4.3] - 2026-11-06

### Fixed
- **Phase 363 / XSSMaze 漏报修复**:反射 profile 新增 `quotes_dead`
  与 `equals_dead` 两类形状判定;`bracket_dead` 命中时把全角括号语料
  (`unicode-fullwidth-001`)与裸 attr-name 形状一起前置;验证器增加
  NFKC 归一化候选。XSSMaze server 面 1013 例实测:TP 959 → 968,
  FN 54 → 45,FP 0 → 0。
- **Phase 363 / 存储型 high 档成本**:`scanner_stored` 在展开前先发一条
  引号探针,若目标把 `<`、`'`、`"` 全部实体化则跳过 polyglot 尾
  (bWAPP high stored 663 → 237 req、26.8 → 5.8 s);low/medium 行为不变。

### Added
- 语料:`url-008` / `url-009`(`java&#x09;script:` 变体)、
  `attr-name-noeq-001`(`=` 被剥离时的引号逃逸形状)、
  `unicode-fullwidth-001`(全角括号 + NFKC 形状)。

## [1.4.2] - 2026-11-06

### Added
- **Phase 358 / MCP 双协议接入**：现行规范 `2026-07-28` 已去掉 `initialize`
  握手并强制 `server/discover`；服务现在同时支持 legacy(2024-11-05 …
  2025-11-25) 与 modern(2026-07-28)，按请求是否声明
  `params._meta.io.modelcontextprotocol/protocolVersion` 自动分代。现代帧得到
  `resultType` / `_meta.serverInfo` / `ttlMs` / `cacheScope`，未知版本回
  `-32022` 附 `supported` 列表；HTTP 侧头与 body 不一致回 400 `-32020`、
  未知现代方法回 404 `-32601`，缺头仍放行。旧帧响应字节与状态码不变。
  守卫 `tests/test_phase358_mcp_dual_era.py`（21 例，含真实子进程 stdio
  握手与 4 组变异对照）。
- **Phase 359 / CLI 管道兼容**：`-o -` 把报告写进 stdout（UTF-8 字节；单目标
  一行 JSON、批处理 JSONL 且限 `-f json`），人类摘要/进度/错误全部改走 stderr；
  `-o PATH` 自动创建缺失父目录；`--batch` / `--batch-stdin` 接受 UTF-8
  （带/不带 BOM）、UTF-16（BOM）、GB18030/GBK 与 CRLF，无法解码时给明确错误。
  无目标时不再把 40KB `--help` 打到 stdout。退出码 0/1/2/3 语义由
  `tests/test_phase359_cli_compat.py`（13 例，真实 CLI 子进程 + 5 组变异对照）
  钉住。
- **Phase 360 / CLI 兼容性收口**：`--version` 与 `-V` 输出单行版本（读
  `__version__`，与包元数据同源）；`--ver` 作为 `--verbose` 的精确别名保留，
  新增 `--version` 不会让历史缩写变成「ambiguous option」。新增
  `xssentinel/cli_output.py` 统一「人类文本流」与「输入解码」两份契约。
  守卫 `tests/test_phase360_cli_compat.py`（34 例，真实 CLI 子进程 + 三个
  CLI 模块的源码级 AST 门 + 6 组变异对照，全部 baseline 绿 / 改回旧行为红 /
  restored 绿），取证脚本 `dev/cli_compat_probe.py` 与
  `dev/phase360_mutation_check.py`。
- **Phase 362 / 括号被剥页面的裸属性名语料**：画像显示 `<` 被剥时，
  `attr_name_injection` 家族新增 `ondblclick` / `onauxclick` /
  `marquee onstart` 三条裸形状并进入默认预算窗口（sync / async 双引擎接线）；
  XSSMaze eventhandler/3、4、level5 与 realworld-encoding/8 由 FN 变为
  诚实 TP（净 +8）。守卫 `tests/test_phase362_xssmaze_fixes.py`（22 例）。

### Fixed
- **XSSMaze 真实 query FN（Phase 361–362）**：Phase 361 从两轮原始 TSV
  重推 69 条 FN 的归因（4 预算挤占 + 4 path 产品缺口 + 31 合同结构性 +
  28 真实 query 缺口 + 2 超时伪影，方法自校验与官方 scorecard 一致）；
  Phase 362 修掉其中的可修项：`build_test_url` 的**子串**替换改为**整段**
  替换（官方靶 `/path/level1/a` 的终端段从未被探测，修后 4/4 检出）；
  event-handler 确认位点加 **UTF-7 charset 门**（无 `charset=UTF-7` 声明的
  页面不再把 UTF-7 解码当作浏览器事实）；bracket-dead 队列按实测排列注入。
  修后 194 例双引擎判定与改前逐位一致（`phase362_matrix_{sync,async}_r2.json`），
  27/27 控制例 FP=0。
- **`-o -` 在 `--diff` / `--verify-fix` 仍会写出名为 `-` 的文件**：这两个
  子命令自己拼报告，扩展名追加逻辑在 stdout 分支之前执行，`-` 被变成
  `-.json` / `-.html`。现统一走 `cli_output.write_report_frame`，并在
  CWD 留下 `-` 文件的形状由回归测试钉住（扫描 / diff 两个入口）。

### Changed
- **`-o -` 的报告流仍被人类文本污染**：Phase 359 的源码级守卫只覆盖
  `_main_impl`，`__main__` / `cli_runner` / `cli_commands` 另有 97 处裸
  `print`；实测 `--login-token` / `--login-basic` / `--ai-report` /
  `--fuzz` / `--discover` 与 `--har` 导入都会把人类行写进报告流。现全部
  显式走 `human()`，`--config` 里写 `"output": "-"` 也重新绑定该流；无
  `-o -` 时输出字节不变。
- **`--config` 的输入与优先级**：UTF-8 BOM 曾让 `json.load` 失败并被静默吞成
  **空配置**（报错成「No target specified」，把文件问题栽给使用者）；GBK 配置
  抛未捕获 `UnicodeDecodeError`（rc=1 + traceback）。现与 `--batch` 共用
  UTF-8-sig / UTF-16(BOM) / GB18030 解码器，坏文件一律 rc=2 + 明确原因；
  配置引用的 `batch_file` / `custom_payloads` 同样不再静默丢弃。
- **`--config` 的键被 argparse 默认值覆盖**：`format` / `timeout` / `output` /
  `method` 等凡带非空默认值的键写了也不生效（实测 `{"format":"json",
  "timeout":42}` 产出 HTML 报告、timeout 15）。现只把使用者**显式输入**的
  flag 交给合并逻辑，CLI 显式值仍优先于配置。
- **`-o - -f nuclei`（单目标）误报扫描失败**：格式错误直到报告写入才抛出，被
  当成「Report write failed」→ exit 3，而批处理同错是 exit 2。现两种形状统一
  在扫描开始前 rc=2，stdout 为空。
- **下游提前关闭管道被算成扫描失败**：`-o - | head` 曾把剩余每个目标标为
  failed、exit 3，并在解释器退出时留 `Exception ignored on flushing
  sys.stdout`（实测 rc=120）。现视为正常结束：rc=0、stderr 一行说明、无
  traceback、不谎报「扫描不完整」。
- **stdout 字节通道缺失时的编码兜底**：注入的纯文本流（IDE / 测试替身）在
  cp936 下遇非 ASCII 报告会 `UnicodeEncodeError` 丢帧；现文本回退统一用 ASCII
  转义，JSON 解析后仍还原原文。
- MCP stdio 帧在 Windows cp936/gbk 控制台代码页下写非 ASCII（靶场回显、
  中文/emoji）会抛 `UnicodeEncodeError`，导致客户端永远等不到那一帧；
  改为 UTF-8 字节写底层 buffer，stdin 同样按 UTF-8 解码，注入的文本流
  保留 ASCII 转义兜底。
- CLI 批处理列表带 UTF-8 BOM 时首行被当作 URL（`Invalid URL` rc=2），GBK 列表
  直接抛 `UnicodeDecodeError`（rc=1 + traceback）；`-o -` 被当文件名生成
  `-.json`；`-o reports/scan.json` 在父目录不存在时写失败并误报 exit 3。
  四项均已修，见上面 Phase 359 条目。
- **Phase 360 后续 / CLI 功能面审计**：用真实子进程把 29 个功能面用例与
  133 个 flag 各调一遍（`dev/cli_surface_probe.json` 留证），修掉 5 处
  「能解析但调不通」:
  - `--raw-request` 遇坏文件抛未捕获 `RawRequestError`(rc=1 + traceback);
    现与 `--config` / `--batch` 共用输入解码器,解析失败回 rc=2 + 明确原因。
  - `--resume` 指向「合法 JSON 但不是对象」的 checkpoint 抛
    `AttributeError`(rc=1 + traceback);损坏但存在的文件还会被当成「不存在」
    并静默丢弃恢复进度。现 `Checkpoint.load` 校验 schema / 共用解码器,
    CLI 区分「尚未创建」(正常从头开始)与「文件损坏」(rc=2 明确拒绝)。
  - `--self-test` 把 8899 硬编码在 `cli_commands.py` / `tests/vuln_server.py` /
    `tests/run_self_test.py` 三处;本机该端口被无关进程占用时功能完全不可达
    (「Vuln server did not start within 10 seconds」)。现由
    `XSSENTINEL_SELFTEST_PORT` 统一传递,未设置时优先 8899、被占则自动选
    空闲 loopback 端口;单独运行两个脚本仍默认 8899。
  - `--poc-dir` 的产物写入与报告写入共用 `except`,目录不可用时会把一次
    **已完成的扫描**报成「Report write failed」→ exit 3。现 PoC 是可失败
    的附加产物,失败只给 stderr 提示,不参与扫描 verdict。
  - `--ai-timeout` 已声明却没传给 `--ai-check` 的供应商探测(`LLMPool.probe`
    把 `timeout` 写死为 `None`);离线主机上该命令无法被限时。现 flag 生效。
  - 守卫 `tests/test_phase360_cli_surface.py`(26 例 / 0 skip)+ 5 组变异对照
    (`dev/phase360_surface_mutation.py`,全部 baseline 绿 → 改回旧行为红 →
    restored 绿)。修后审计:**29 功能面用例 0 崩溃、133 个 flag 0 崩溃 / 0 超时、
    8 种报告格式全部产出非空文件**。

### Changed
- `--config` 里带默认值的键（尤其 `format` / `timeout` / `output`）从「静默
  不生效」变为「生效」。**这是行为变化**：若既有脚本曾依赖这些键被忽略，请
  改用显式 CLI flag 覆盖（CLI 显式值仍优先）。按「版本策略」这属于修缺陷而
  非改参数语义/默认值，故不标 BREAKING，但在此明示以免下游误判。
- `-o -` 的报告帧写入改由共享的 `cli_output.write_report_frame` 负责；JSON
  紧凑化、UTF-8 字节通道、文本流 ASCII 兜底与管道关闭信号集中在一处。
  非 `-o -` 路径的 stdout 字节与退出码 0/1/2/3 语义不变。
- `--self-test` 不再固定使用 8899：CLI 会自动选空闲端口并告诉两个子进程。
  需要固定端口的脚本请设置 `XSSENTINEL_SELFTEST_PORT=8899`（或直接指定别的
  空闲端口）；`--config` 的「带默认值的键生效」见上一条 Changed。
- `--resume` 对一个**已存在但读不出**的 checkpoint 从「静默从头开始」变为
  rc=2 明确报错。文件不存在仍是合法的从头开始，行为不变。

## [1.4.1] - 2026-11-04

### Fixed
- async 引擎补齐 Phase 356 的引号形态 fan-out(bWAPP `security_level=medium`
  的 `addslashes` 曾让 reflected/header 24 组全漏报),并让每个变体使用自己的
  effective token 验证。
- `%00`/NUL 破损标签名改在**原始源码**上、先于 HTML 解析判定,消除 linux
  libxml2 与 Windows 解析器给出相反结论的 CI 红(run 41699972311)。
- numeric 别名形态 `alert(<10 位数字>)` 无法被 headless replay 归属,导致
  Range #3 的浏览器证据门误红(run 41799682389);`findings.
  extract_replay_token` 补齐该形态后 run 41809643713 全绿。
- `dependency-audit` 首次真实红(手动 dispatch run `41817920644`):runner 预装
  setuptools 79.0.1 触发 CVE-2026-59890 / GHSA-xmj3-9gf7-h52w 共 3 条告警,
  两次重试无效。在 audit job 所有 install 之后升级到 `setuptools>=84.1.0`,
  不给 pip-audit 加豁免;`docs/DEPENDENCY_AUDIT.md` 追加本节并澄清
  「0 advisories」历史口径只覆盖声明的 venv。守卫
  `tests/test_dependency_audit_setuptools.py` 钉住升级步骤、下限与门未被缩窄。

### Changed
- 中英 README 的全量门禁口径同步到 2026-11-04 夜间引用值(274/274 有效绿、
  skip 69/18 文件),CHANGELOG 1.4.0 条目补 skip 数;新增
  `tests/test_doc_gate_parity.py` 钉中英同源、与 AGENTS.md 证据同源、旧口径
  现在时回潮即红(变异对照 baseline 绿 → 三个变异红 → restored 绿),
  OPTIMIZATION.md §7 item 4 关闭。EN 版补 Beta 成熟度声明、194 例双引擎
  与真实应用 v2.2 口径,修正 15.4% 的语义误读与 `--no-stored-auto` 默认行为说明。
- 量化并落地 `OPTIMIZATION.md` §7 item 2 方案①:实测 schedule run 内 `tests`
  与 `nightly-gate` 重复跑同一全量文件门禁(45m36s + 29m38s),现由 `tests`
  在 schedule/workflow_dispatch 让位、`nightly-gate`(150min ceiling)独跑,
  `tests` 保留 ruff;失败证据步骤同步排除这两个事件,消掉同名 artifact 竞争。
  新增 `tests/test_ci_no_duplicate_gate.py` 钉「同一事件只有一个 job 跑全量
  门禁」(七组变异对照 baseline/restored 绿),同步 ci.yml 注释与
  `docs/ARCHITECTURE.md` 门禁表。
- 收掉方案①的残留开销:`tests` job 的 Install 拆成互斥两步,push/PR 装全套依赖,
  schedule/dispatch 只装 `.[dev]`(ruff 仍来自同一 dev extra),Lint 步骤恒定执行。
  CI #29 实测该 job 原为 56s、其中 Install 50s 只为跑 ruff。守卫增 4 例钉安装面,
  八组变异对照 baseline/restored 绿。

## [1.4.0] - 2026-11-04

存储自动发现与 marker-form 轮(Phase 345–356,含 Phase 347/348 的门禁与
runner 工作):存储注入点自动发现(sync 默认开,官方靶 9/9 双引擎 FP 0);
引号形态 fan-out + sha1 十位数字别名;DOM 静态层精度收敛(AST 优先、正则
兜底);认证会话 header canary 修复;真实应用回归集 v2.2(22 例 / 5 app,
xssentinel 13 TP / 0 FP / 9 TN);成熟度按实测降 Beta。
验证:194 例自编矩阵双引擎 FP0/FN0(f1=1.0);strict 64 例切片双引擎
exit 0;27 控制例双引擎 0 FP;全量分批门禁 274 文件有效绿(271 in-gate + 3 个
环境超时文件单跑复绿;skip 69 例 / 18 文件、其中 5 个整文件零贡献;
2026-11-04 夜间口径,证据链见 AGENTS.md)。

### Added

- **存储自动发现(Phase 352)**:存储注入点自动发现独立成 Mixin
  (`scanner_stored_auto.py` + `stored_discovery.py`),sync 路径默认开
  (`--stored-auto`;显式 `--stored-inject` 时自动让位,不重复证明已点名的
  写/读对)。官方靶实测 stored 自动发现 **sync 9/9、async 9/9,FP 0**;
  写表单 + 回读 + 指纹差分,死目标上熔断器正确早停(2026-11-04 门禁日志
  实测)。行数走「拆新 Mixin」不走抬预算。
- **marker forms 引号形态 fan-out(Phase 356)**:同一注入点先按引号形态各发
  一发 plain 探针,命中即返回——addslashes 型过滤杀单引号形态
  (`alert('tok')`→`alert(\'tok\')` 语法错误),杀不了裸/双引号/反引号形态;
  12 变换 × 4 形态连乘付不起,每形态一发付得起。unquoted 形态用 sha1 派生的
  10 位数字别名(`verifier.numeric_alias`,十位起避开页面日期);stored 路径
  每个 (form, transform) 对发新 token(共享 token 曾让死变体借用活变体的
  确认)。`XSS_MARKER_FORMS=0` 为 A/B 旧路径;`_detect_quote_escaping` 一发
  探针实测目标是否反斜杠转义引号,只在值得的地方开 fan-out。守卫
  `tests/test_phase356_marker_forms.py`。
- **真实应用回归集 v2.2 与 `benchmark/realworld/`(2026-11-03)**:22 例 /
  5 个 app(Juice Shop 匿名+unsafe、DVWA、bWAPP、自建四面靶),每例有官方
  challenge/源码/`bugs.txt` 或构造依据 + 独立 Playwright ground truth;
  四工具同靶对照 xssentinel **13 TP / 0 FP / 9 TN(recall 1.000)**、
  dalfox 0.571、nuclei 0.500(开源对照,非商业基线)。多角色:DVWA 三档
  权限矩阵、bWAPP bee+bwuser、Juice customer→deluxe 走官方
  `freeDeluxeChallenge` 路由(合法可达)。
- **分批 runner 并行档 `--jobs N`(Phase 348)**:`tests/run_all_batched.py` 的每文件
  循环体原样提取为 `_run_one`,`--jobs N` 用线程池并发跑文件子进程(每文件单元本就
  是阻塞的 subprocess.run);默认 1 = 历史顺序行为逐字节不变,verdict/重试/日志/
  耗时报告全同。A/B 实测(11 文件头部权重抽样,2026-11-02):顺序 465s → jobs=4
  **124s(3.75×)**,逐文件 verdict 与单文件耗时零漂移(test_pipeline 69.0s → 69.9s);
  全量门禁按 Amdahl 投影约 600–700s,**2026-11-02 全量实跑兑现 616s**(268 文件,
  exit 0,skip 13/6)。守卫
  `tests/test_runner_parallel.py`:解析契约(畸形 `--jobs` 响亮报错,绝不静默回退
  串行)+ 双模式端到端 verdict 对比(真子进程,不用替身)。
- **`pyyaml>=6.0` 进 dev extras(Phase 348)**:`test_nuclei_import.py` 整文件
  `importorskip("yaml")`,dev 安装缺 PyYAML 时它整文件跳过还计绿(零贡献;
  2026-10-29 hosted 门禁在 CI 加 [nuclei] extra 前就红过同一形状)。声明进 dev 后
  本地 = CI 同一套件;单文件实跑 16 passed。运行期 [nuclei] extra 保持独立
  (那是扫描器功能,不是测试依赖)。
- **失败原因进汇总与报告(Phase 347)**:`_Tally` 过去只累加 `failed`,把「为什么」
  丢掉。实测(关闭端口 + `--log-level debug`)五个请求全失败,输出只有
  `Scan incomplete: 5 of 5 request(s) received no response`,一个字的原因都没有;
  死主机、代理吃掉流量、TLS 没握上手三者输出完全相同,操作者只能猜。
  现在 `_Tally.note_failure(exc)` 按异常类名分组(低基数:`ConnectionError` x5,
  不是 5 条各带端口的字符串)、保留首条消息作样例,`Requester.failure_reasons`
  暴露它;CLI 在 `Scan incomplete` 之后打印 `[!] Why: ConnectionError x5` 与样例,
  JSON 报告新增 `request_failure_reasons` 字段(默认 `[]`,不是 `null`)。
  async 路径原本就 log 了 baseline 异常,这次是补齐 sync 的观测面对齐。
  守卫 `tests/test_failure_reasons.py` 15 例;真实入口验证:关闭端口实跑,
  输出 `ConnectionError x5`,报告字段同步。
- **环境代理生效时的显式提示(Phase 347)**:实测本机存在全局 `HTTP_PROXY`,
  扫描 `127.0.0.1` 时每个请求都被代理接管,结果是 `completed / 0 findings`——
  一个关于代理的正确结论被读成了关于目标的结论。现在启动时用
  `requests.utils.get_environ_proxies`(requests 自己的解析器,不另写一套
  `NO_PROXY` 匹配)判定,命中即在 stderr 打一行说明与退出办法;
  显式 `-x`/`--proxy-list` 静默(操作者已点名出口)。行为零变化,只是把
  已经发生的事说出来。
- **吞异常棘轮(Phase 347)**:项目在 `verifier.py` 里写过「静默抛出的门就是关着的门」,
  但只在 `SANDBOX_GATE_ERRORS` 一处执行。AST 实测(不是 grep:`except Exception: pass`
  写在同一行时 `grep -A1` 看不见)**34 个文件 110 处宽泛吞异常**,最多的
  `dom_engine.py` 17 处。新增 `tests/test_silent_except_ratchet.py`:每文件计数即上限,
  **只许降不许升**,且降了必须同步改数字(否则腾出的额度会被悄悄用掉,表和现实脱节);
  同时钉住两个反向形状——新模块有吞异常但不在表里、表里有条目但文件已不吞。
  判据收窄到「两边都认」:只数 `except` / `except Exception` / `except BaseException`
  且函数体**只有一个 `pass`**;`except ImportError: pass` 这类可选依赖守卫不算。
  变异对照两种形态均红(`bypass.py: 1 -> 2`、`_mutant_probe.py: 0 -> 1`),
  还原后 13 passed。不要求大重构:碰到哪处就修哪处,顺手把数字降下来。
- **架构行数上限门禁(Phase 347)**:`AGENTS.md` 的 Mixin 规则原先挂在一句
  带日期的实测数字上(2026-10-05:核心 1869 / stored 579),四周后实际是
  2246 / 982(核心 +20%、stored +70%),没有任何东西报警——散文里的数字不是
  仪器。新增 `tests/test_architecture_scale.py` 钉住**上限**(2400/1050/550/
  1100/450 与 async 侧 1600/2350/650/145/520),超限只能拆或显式抬预算;
  同时钉两个反向失效形状:新 Mixin 没进预算表(集合可增删无告警)、
  预算比实际高 25% 以上(棘轮被抬成摆设)。变异对照:把 `scanner.py` 预算
  改成 1000 → 红(`2246 > 1000`),还原 → 4 passed。该测试第一次运行就抓到
  自己给 `async_scanner_verify.py` 留的 68% 余量。
- **新维护者上手路径 `docs/ONBOARDING.md`(外部评审回灌,2026-11-01)**:AGENTS/ARCHITECTURE 是为作者自己的记忆服务的,本页补**顺序**——第 0 天环境(uv 三件套 + 秒级结构自检)、第 1 周真实门禁(全量分批 + 切片 + range3)、改动→必跑速查、历史去哪查;nightly 安装面教训写成 why-line:同一入口的两次门禁必须同依赖面,否则量的是两套套件。
- **文档计数守卫 `tests/test_doc_code_counts.py`(外部评审回灌,2026-11-01)**:`test_quick_gate_slice` 的数字闸只覆盖切片/矩阵类,README 的 REGISTRY 家族数(自称 23,实测 28)与能力条数(自称 36,实为 42)在多个 Phase 里无人看守地腐烂。新增守卫把「代码派生计数」钉住:README(中/英)写的家族数必须等于 `len(REGISTRY)`,历史烂账字符串禁入;会持续增长的能力条数改为去数字化表述(没有数字就没有数字可腐烂)。

### Changed

- **DOM 静态层精度收敛(Phase 354)**:AST 优先(esprima 跨语句污点链)、
  正则兜底;5 类真实框架写法(`document.title=`、`aria-label`、
  `.attr('title')`/`.val()`、`appendChild`)不再报 medium,真 sink
  (innerHTML/document.write/`attr('href')`/`setAttribute('onclick')`)保留;
  DVWA guestbook 页实测 120 low / 0 medium-high,low 一律不进告警。
  边界明示不假装解决:计算属性名、跨语句对象身份、外部 bundle 归浏览器臂。
  守卫 `tests/test_dom_static_precision.py`、`tests/test_dom_source_gate.py`。
- **成熟度声明降 Beta(2026-11-02)**:`pyproject.toml` 从
  `5 - Production/Stable` 降 `4 - Beta`,理由注释在文件内(存储需要可达的
  viewer、无商业工具对跑、当时真实应用集只有 7 例匿名 smoke);README 增
  「已具备/尚未具备/适用边界」实测口径声明——测过什么就声明什么。
- **PortSwigger 覆盖证据刷新(外部评审回灌,2026-11-01)**:README 现在时的 100%(52/52)此前在仓库内没有产物支撑——唯一产物停在 Phase 192 之前的 23.1%(12/52),同文档「缺口 top」又把同一批 40 个事件列为当前缺口,构成自相矛盾。用 2026-09-30 cheat sheet 快照复跑 `portswigger_corpus_coverage.py`:no_interaction 组三维 **100% 证实**,产物刷新;requires_interaction 事件 16/104 → 76/104(Phase 192 语料补齐的效果),缺口段落按复跑口径重写(主指标缺口清零,移到参考组)。
- **文档计数去数字化/实数化(外部评审回灌,2026-11-01)**:「36 项」去数字化;「23 种」→ 28 并由守卫钉住;「六种报告」→ -f 八种口径(六文档格式 + burp/nuclei 两种生态导出);README 指针摘要与 QUICKSTART 实际小节对齐(三条命令/四个退出码);`Authorization= Bearer XXX` → `Authorization: Bearer <TOKEN>`(原写法非合法 HTTP 头);L4→L6 层号笔误;AGENTS 快照刷新到当日实测。
- **CI:nightly-gate 安装面对齐(外部评审回灌,2026-11-01)**:nightly 连续三个 schedule run 红(11-01/10-31/10-30)而同一 run 的 push `tests` job(同一 `run_all_batched.py` 入口)全绿——唯一安装差异是少装 cryptography/playwright/chromium。本机用 import 屏蔽 shim 复现该环境:**6 个无守卫导入 playwright 的测试文件 23 failed + 16 errors**(range7_construct_browser / crawl_stats / phase196_csp_delivery / range6 / spa_crawler_fallback / spa_crawler_nav_recovery)。已对齐安装面,待下一次 schedule run 端到端确认。
- **CI:dependency-audit 翻为阻断(外部评审回灌,2026-11-01)**:REPORT-ONLY 是 DEPENDENCY_AUDIT.md 写明翻转条件的刻意设计;条件已满足(328d 后 3.10/3.11 push 全绿 + 两次全新安装审计 0 告警:2026-10-26 与 2026-11-01 复跑「No known vulnerabilities found」)。加一次传输重试——OSV 抖动不假红,真漏洞两次都红。
- **benchmark/results 产物瘦身(外部评审回灌,2026-11-01)**:落地「只保留被文档引用的证据与被脚本读取的输入」口径——27 个(约 3.3MB,含 corpus_gap/gate_cost 的 6 个输入固件)入库,338 个(约 16.5MB)去跟踪并移入 gitignored 的 `_local_archive/`(仅本机留档);仓库 tracked 文件 1129 → 791。

### Fixed

- **认证会话下 header canary 排除 Cookie(Phase 355)**:transport 层的
  header/cookie all-name canary 在有会话态的扫描里不再把 Cookie 列入注入面
  (避免打脏会话本身)。守卫 `tests/test_phase355_transport_canary.py` 14 例。
- **扫描在工作目录留下 0 字节 tmp 文件(Phase 347)**:本机工作区树带 Low
  完整性标签,`%TEMP%` 不可写,`tempfile.gettempdir()` 不报错而是回退到 CWD,
  依赖里的 `mkstemp` 于是在仓库根目录留下 `tmpXXXXXX`(实测:每次扫描两个;
  把 TEMP 指到可写目录后为零)。修复:`fsutil.ensure_writable_temp()` 在 CLI
  启动时探测并重定向 `TEMP`/`TMP`/`TMPDIR` 与 `tempfile.tempdir`,并在移动时
  明说。**第一版是错的且被实测抓住**:它只探 `gettempdir()` 是否可写,而
  回退后的 CWD 当然可写,泄漏原样存活;现在同时检查环境变量并拒绝任何
  落在 CWD 的候选。探针用真实创建/删除,不用 `os.access`(Windows 上它答 ACL、
  看不见完整性标签)。守卫 `tests/test_temp_dir_fallback.py` 11 例,含
  「CWD 回退不算健康」这条回归。
- **`.gitignore` 兜底**:`/tmp[0-9a-z_]*` 与 `/.xssentinel-tmp/`——根因已修,
  但第三方库仍可能绕过进程级设置。
- **`xssentinel/core/transform.py.bak` 归档(Phase 347)**:2026-10-17 的旧备份
  7973 字节留在包目录里,按 `dev/attic/README.md` 已有的 `bak/` 约定移到
  `dev/attic/bak/`。git 即历史,这类快照无回归价值,但也不该躺在 `xssentinel/` 里。

- **浏览器 launch 失败会泄漏 driver 与事件循环(Phase 346)**:`get_shared_browser()`
  里 `sync_playwright().start()` 成功后若 `chromium.launch()` 抛出(chromium 未装、
  杀软拦、沙箱拒 temp),`_TLS.pw` 因写在 launch 之后而从未赋值——实例无人登记,
  `shutdown_thread_browser()` 提前返回收不回来。实测:launch 失败后
  `_loop_running()` 为 True、driver 进程存活、shutdown 之后仍为 True,于是该线程
  后续每个 `asyncio.run()` 都报 "cannot be called from a running event loop"。
  修复:launch 包 try/except,异常路径先 `pw.stop()` 再 `raise`;`pw.stop()` 自身
  失败不替换原始 launch 错误。守卫 `tests/test_shared_browser_recovery.py`
  新增 2 例,变异对照摘掉 `pw.stop()` → 红,还原后 5 passed。
- **本机 `%TEMP%` 不可写导致真浏览器测试全红(Phase 346)**:工作区树带 Low 强制
  完整性标签并传给子进程,Low 进程写不进 Medium 的 `%TEMP%`,Playwright 的
  `tempfile.mkdtemp()` 因此 EPERM。`tests/conftest.py` 增加可写 TEMP 回退
  (`tests/_pytest_tmp/`,已 ignore),仅在 `%TEMP%` 真不可写时启用。
  探针两个陷阱都实测过并写进守卫:`os.access(W_OK)` 答 ACL 看不见完整性标签;
  `tempfile.gettempdir()` 不是 `%TEMP%`(Python 回退 CWD,node driver 直读环境
  变量)。`tests/test_temp_probe_contract.py` 6 例,两条变异均红(其中一条第一版
  守卫空转,补 `test_probe_believes_the_write_not_the_acl` 后转红)。
- **`.gitignore` 补 `tests/_pytest_tmp/`**:上述回退的运行期产物。
- **被动代理 drain 无时间上限(OPTIMIZATION.md §3.6 item 6,slowloris 形状)**:
  超限 body 的 drain 只有字节上限,声明大 `Content-Length` 后停滞的客户端可把
  一个 handler 线程钉死(`rfile.read` 无 socket 超时;ThreadingHTTPServer
  一线程一连接)。修复:drain 相位加墙钟截止 `_DRAIN_TIMEOUT=10s`(仅限该相位,
  正常路径与 413 写出行为零变化;Phase 74 走私语义不变——仍 413 + 关连接,
  绝不截断转发)。按"先补用例再改"落地:慢客户端用例修复前实测红、修复后
  2.59s 绿,变异对照(摘掉 settimeout 行)变红、还原逐字节一致;
  `test_passive_proxy.py` 全套 48 passed。
- **fresh 安装缺 `cryptography`**:CONTRIBUTING 记载的开发安装命令
  (`.[dev,async,ast,headless,api]`)不含 `cryptography`,而 `test_passive_mitm*`
  与 `--mitm-ca`(HTTPS 拦截)需要它——照文档装的 fresh 环境 5 个 MITM 测试
  在 setup 报 error,CI 靠一行手工 `pip install cryptography`(ci.yml)掩盖了
  这个缺口。修复:`cryptography` 进 `dev` extra,另立 `mitm` extra 供运行时
  按需安装(被动代理无它仍工作,HTTPS 保持盲透传)。
  `tests/test_passive_mitm.py` 的 `TestHttpsMitm` 补上类级 `@requires_crypto`
  (类 fixture 造 TLS 证书;此前仅 MitmManager 的 5 个测试有装饰,缺包环境下
  整类 error 而非按文件自身意图 skip)。
- **CONTRIBUTING 版本刻度失真**:开发环境一节仍写 "Python >= 3.9 可安装运行",
  与 README/pyproject 的 `>=3.10`(Phase 328d 弃 3.9)矛盾;已对齐。
  发现途径:2026-10-31 全量分批门禁 255/258,两个失败文件即上述缺依赖,
  复装后 12 passed/1 skipped;`test_engine_parity_gate` 双超时为同机环境
  形态,单文件复跑 4 passed in 353s。

## [1.3.0] - 2026-10-31

引擎归属与 CLI 可读性轮(Phase 343-344):报告产物恒带 `engine`(回退时另带
`engine_fallback_reason`)+ HTML 顶部 `ENGINE FALLBACK` banner +
`--require-async` 缺依赖时在任何流量之前 exit 3;push 切片按 ISO 周轮转
`--quick-offset`(offset 0 = 历史切片逐字节不变,49 次轮转覆盖全 194 例);
`xssentinel serve|selftest|mcp|scan` 子命令(前置分发,平铺写法逐字节不变)+
按模式分层的 `--help`(serve/selftest/mcp 一屏内,scan 保持完整并加导航段)。
验证:全量 194 双引擎审计 FP0/FN0(f1=1.0);quick strict 双引擎 exit 0;
全量分批门禁 258/258 文件绿(2576s,attempt 0 零重试);`xssentinel selftest`
ALL CHECKS PASSED。

### Added

- **子命令 + 分层 `--help`(Phase 344)**:`serve` / `selftest` / `mcp` 是长在扫描器
  CLI 里的另外三个程序,过去只能靠 flag 拼(`--serve` / `--self-test` / `--mcp`)。
  现在各有名字:`xssentinel serve|selftest|mcp|scan`。子命令是**纯语法糖**——在
  argparse 之前被替换成原本那个 flag,所以每个模式仍只有一条代码路径,不存在
  "`serve` 是另一套实现"的可能;平铺写法(`xssentinel --serve`、`xssentinel -u X`)
  逐字节不变。**只给程序模式起名**:`--passive` / `--sandbox` / `--fuzz-body` /
  `--verify-fix` / `--diff` 是 scan 能做的事,给它们起名会暗示它们不能和扫描参数
  组合。`--help` 按模式分层:`scan` 保持完整(完整列表——扫描确实要这么多,
  参数计数由 `--help` 构建时自算、不写死),`serve`/`selftest`/`mcp` 从 650 行
  的墙降到**一屏内**(上限 <60 行由 `tests/test_cli_subcommands.py` 钉住;
  行数随终端宽度浮动,故这里不记单值)。隐藏用的是
  `help=SUPPRESS`,**只影响显示**:`xssentinel serve --headless` 照常解析,这条
  契约由 `tests/test_cli_subcommands.py` 单独锁定(18 例),另有"每个模式都必须在
  epilog 里写明自己的调用形式""`_MODE_VISIBLE` 里的 dest 必须真实存在"两条防错。

- **`--help` 加导航段(Phase 343)**:157 个唯一参数、650 余行输出,一次刷屏——
  第一次用的人面对的是墙,不是文档。epilog 顶部现在给出"按工作流找参数"的六行
  索引(Target/HTTP/Crawl → Detection → Auth → Output → Passive → Fast checks)、
  一条 `grep` 用法,然后才是示例。参数计数**构建时算**(按 `dest` 去重,`-u/--url`
  算一个),不写死:写死的数字会像切片大小那样腐烂,而这个数字每次 `--help` 都
  展示给用户。`tests/test_engine_attribution.py` 锁住"渲染出来的数 == 实际数"。

- **基准切片按周轮转 `--quick-offset`(Phase 343)**:push 精度门禁的分层切片是
  **确定性**的(同一 manifest 永远同 64 例),这正是两次构建可比的原因——但它也
  意味着 push 永远只测 194 例里的那 64 例。迭代几百轮之后,这 64 例成了"每次修复
  都验证过"的那批,剩下 130 例只有 nightly 全量兜底,那里出回归最多等一天才发现。
  现在每个族取第几条由 `--quick-offset` 决定:offset 0 = 历史切片(**逐字节不变**),
  offset k 取每族第 k 条、模族长度回绕(rank 走 0..len-1,故每个成员恰好访问一次)。
  CI 按 **ISO 周**给 offset:同一周内所有构建仍是同一批用例(红绿差异可归因),
  跨周换一批。实测口径:切片 64 / 全矩阵 194,最大族 `vulnerable × html_element`
  = 49 例,故 **49 次轮转覆盖全部 194 例**(固定切片要 194 次 push);offset 0→1
  换掉 22 例。`tests/test_quick_gate_slice.py` 新增 7 例,其中一条是"N 次轮转的
  并集 == 全 manifest"(证明而非声称),另一条断言 49 < 194/2(轮转若比跑全量还贵
  就没有意义)。CI 的 `date +%V` 用 `10#` 强制十进制——第 8 周是 "08",bash 会把
  裸 08 当非法八进制。

- **引擎归属进产物 + `--require-async`(Phase 343)**:`--async` 在缺 aiohttp 时
  只往 stderr 打一条 WARNING,然后回退 sync 引擎跑完——产物与真正的异步运行
  **逐字节同形**(同字段、退出码 0),于是"这条流水线到底用了哪个引擎"事后
  无法回答。两种比较因此悄悄失效:sync 结果对上 async 基线,以及 CI 以为在
  压异步路径、实际跑的是同步。现在:① 报告顶层恒带 `engine`(sync/async),
  回退时另带 `engine_fallback_reason`;② HTML 报告 meta 行显示引擎,回退时
  顶部出 `ENGINE FALLBACK` banner(与 DEGRADED CRAWL 同级,不埋在字段里);
  ③ 新增 `--require-async`(隐含 `--async`),缺依赖时**在发出任何流量之前**
  以 exit 3 退出——与完整性闸门同码("这次运行支持不了你要的结论"),不写报告、
  不降级。`tests/test_engine_attribution.py` 14 例锁定四件事:字段存在性
  (含无 meta 时也必须是 null)、shim 反向标注(async 结果包在 sync Scanner 里
  时不得自称 sync)、banner 只在回退时出现、严格模式 exit 3。

### Fixed

- **可选依赖缺失时测试失败而非跳过(Phase 343)**:`sandbox._js_parses` 的三态
  是**设计**(`None` = 没有解析器、判不了,绝不等于 inert),但 5 个测试断言
  具体判定(`is True` / `state == "inert"`),在只装核心依赖(`pip install -e .`,
  无 `ast` extra)的机器上直接红。CI 装了 ast extra,所以这个红只在贡献者
  第一次跑时出现。现由 `test_sandbox.py::need_js_parser()` 与
  `test_sandbox_phase300.py` 就地 skip,skip 理由带安装提示。
  实测:无 esprima 时 `62 passed, 5 skipped`(此前 `5 failed`);装回后
  `67 passed`,判定面零变化。

- **`_run_async_scan` 的 docstring 归位(Phase 343)**:文档字符串被挤到函数体
  中部(第 845 行起已是语句),因此它只是一条无人使用的字符串字面量,
  `help()` 里该函数没有文档。移回首行,并补上"缺 aiohttp 时返回 None 让调用方
  回退"这一条契约说明。

- **DOM 执行载体网络无关化(Phase 341)**:唯一在部分框架页面存活的载体形状
  `<img src=x onerror=…>` 的执行要等图片请求失败 —— 一次真实 HTTP 往返;
  DOM 引擎在导航后固定 settle 读 dialog 通道,慢/争用靶上往返超过 settle 时,
  browser-confirmed 阳性会**静默降级**为 `dom_sink_reachability/low/not-fired`
  (range5 async 门禁 2/33 失败的根因,产品级 3/3 确定性复现)。`_CARRIER_SHAPES`
  新增 `<svg onload=…>` 形状 —— 插入即执行、无网络依赖,排第二不排第一
  (html 已弹时零成本,只在 html 的 dialog 迟到时付费)。外部靶 XSSMaze
  官方口径复测:server 944/69/0(-4 逐例归因:2 例 wrapper 超时单跑重放全恢复、
  2 例属已记档 polyglot 摆动家族)、client 24/0/0、控制例 0 FP、契约 NONE ——
  对外部效度双向零漂移(本地往返落在 settle 内,svg 载体按设计零付费)。
  守卫:`TestCarrierNeedsNoNetwork` 3 例(网络无关形状存在且无 src / 既有形状
  不被替换 / 顺序成本契约)。

- **托管 CI 门禁(Phase 340)**:五轮实跑把 GitHub Actions 推到全绿,改的全是
  "怎么跑测试"而不是判定面。① `tests/run_all_batched.py` 把 pytest 9 的
  **模块级 skip 退出码 5** 误判为红(合法依赖跳过被判失败,而空文件同码必须
  判红)—— 新增 `_module_skipped` / `_file_verdict` 三态,并修掉非 quiet 模式
  失败尾输出在 timeout 分支的 UnboundLocalError;② CI 的 `tests` job 装齐
  `api`/`nuclei` extras,skip 19 → 12,flask 与 nuclei 桥接测试首次在 push 门
  里真跑;③ 失败时上传 `benchmark/results/regression_logs/`(日志不再随
  runner 消失);④ `drills`(64 例 strict 切片 + range2..6)拆成独立并行 job
  —— 套件 45 分钟加上 drills 装不进 60 分钟上限,拆分后墙钟 46 分钟。
  托管 runner 实测:`tests` 256/256 文件绿(2692s,12 例声明式 skip)、
  `drills` 全绿(28.8 分钟)、3.10 地板烟测全绿。

## [1.2.3] - 2026-10-29

质量与外部效度维护轮:Edgecast WAF 指纹误报收口、双引擎对等缺口修复、
语料 18 个死槽全清 + 窗口活性常驻回归、死代码清理(净删约 810 行)、
表单填充值跟随 --marker-prefix。全量 194 双引擎 strict **FP0/FN0/ERR0**
与 1.2.2 基线逐项相同;外部靶 XSSMaze 官方口径 server **948/65/0**、
client **24/0/0**、控制例 0 FP;分发落地(私有 GitHub 远端,CI 首跑的
队列级失败定性为私有 Actions 额度,见 AGENTS.md Phase 339)。

### Fixed

- **表单填充值跟随 `--marker-prefix`(Phase 338)**:空表单字段的填充值原来是
  静态常量 `"xssentinel_test"`,不随 `--marker-prefix` 跟随——而其余全部
  marker 系统(DOM/probe/sink 词干)都经 `stealth.marker()` 归因到本次扫描。
  恢复其被死代码清理轮(Phase 336)删掉的懒读取访问器并接进两个填充入口:
  无前缀时字节等同历史常量(默认路径零行为变化),设前缀时填充值携带前缀
  (`tests/test_phase338_form_fill_marker.py`,变异对照:旧实现 2 failed)。

### Changed

- **语料死槽交换(Phase 337)**:把 Phase 334 定谳的 18 个窗口死槽(16 个
  审计定谳 + 活性网自己抓到的 2 个)就地替换为**浏览器 + 验证器双测活**的
  向量,零删除、家族尺寸不变、兄弟步长采样点零位移。要点:math 语料的
  HTML 集成点向量名**勘误**(`annotation` → `annotation-xml`,旧拼写是惰性
  的 MathML 文本元素);sq 字符串上下文的反斜杠自挫形态、event_handler 的
  2 条误归档 script-string 载荷、error_page/svg/css 的 legacy 死形态全部
  换活;点击类向量引入 `interaction` 语料标签(测试契约按标签跳过,非
  手写名单)。新增常驻回归 `tests/test_phase337_window_liveness.py`:
  40 个上下文主窗口逐载荷的忠实 harness 活性契约——死槽再进窗口当场红。

### Fixed

- **Edgecast WAF 指纹误报收紧(Phase 330)**:旧规则 `edgecast|ecd` 的三字符
  `ecd` 备选会命中扫描器自身的 8-hex marker token(实测 5000 中 7 次 = 0.14%)
  与 ECDSA/ECDH 等普通加密文本——marker 一旦反射进响应(含响应头,high 置信)
  就能让扫描自称"检测到 Edgecast WAF"并切换载荷梯子。现厂商词 `edgecast`
  保留为 body 可见指纹(medium),真实 CDN 指纹 `Server: ECD|ECS|ECAcc (dca/…)`
  (带括号机房形态,防 AWS ECS 等产品名)与 `X-EC-*` 头新增为 header-only
  (high)——此前从未被识别。测试带变异对照钉住旧规则必命中误报样本
  (`tests/test_phase330_waf_edgecast.py`)。

### Removed

- **死代码清理(Phase 336)**:删除 27 个全仓零引用的模块级函数/类与 1 个孤儿
  模块 `core/mxss_verify.py`(282 行,Phase 91 的浏览器 mXSS 验证 harness,早已被
  `core/sandbox.py` 的纯 Python 沙箱取代;本包为显式属性访问代码,全仓文本交叉
  引用为零即判死)。删除名单:`StreamResponse`(api/server)、`_is_integration` /
  `_svg_case`(sandbox)、`_reload`(fix_advice)、`_find_stored_url`(upload_probe)、
  `_text_value`(form_miner)、`all_bypass_payloads` / `bypass_for_waf` /
  `supported_wafs`(bypass)、`apply_mutation`(ctx_mutation)、
  `best_chain_for_context` / `supported_chains`(multi_encode)、
  `build_interactive_poc`(poc)、`build_pollution_payloads`(prototype)、
  `confirm_payload_for`(template)、`dangerous_char_test`(jsonp)、
  `error_indicators`(error_xss)、`is_bypassable`(csp)、`is_polyglot`(polyglot)、
  `list_known_wafs`(waf)、`marker_override_active`(stealth)、
  `dangerous_payloads` ×6(graphql_xss / postmessage / redirect_xss / sw_xss /
  websocket_xss / worker_xss)。行为无变化(全包 132 模块导入 OK;消费方测试批
  320 passed;strict quick 切片抽检)。

## [1.2.2] - 2026-10-27

交付收口:Agent 接面(MCP 七工具 / Streamable HTTP / 进度与取消)、判定顺序修复
(HPP 双序、XML 判决)、Python ≥3.10 与依赖修复版下限、恶意 sitemap 实体防护。
外部靶官方口径 XSSMaze server **946/67/0**(replay 948/65)、client 24/0/0,
控制例 0 FP;本机 3.12 + 新下限全量 194 双引擎 **FP0/FN0/ERR0**,range3/4/5/6
双引擎门全绿,`--self-test` ALL CHECKS PASSED。

### Changed

- **Python 3.9 支持移除 + 依赖下限抬到修复版(Phase 328d)**:3.9 无法安装
  requests≥2.33 / urllib3≥2.8 / aiohttp≥3.14.4 / soupsieve≥2.9 的修复版
  (均要求 Python≥3.10)。`requires-python` 改为 `>=3.10`,classifier、
  README 徽章/说明与 SECURITY 同步;运行时下限抬到上述修复版,API 额外要求
  Flask≥3.1.3 / Werkzeug≥3.1.9。CI 新增 3.10 下限冒烟 job。3.12 + 新下限
  验证 **228 passed**、`pip-audit` **0 条直接依赖告警**;3.9 安装被 pip 拒绝,
  wheel METADATA 实测 `Requires-Python: >=3.10` 且六个运行时下限在场。
  quick strict 双引擎在新环境下 **F1=1.0**(sync TP36/FP0/TN28/FN0/ERR0 414.1s,
  async TP36/FP0/TN27/FN0/ERR0 392.2s,1 SKIP);全量矩阵与全量套件尚未复跑。

### Fixed

- **HPP 双序判定回到 ordering 循环内(Phase 322 修复轮)**:Phase 315 的重构把确认
  检查留在循环外,只判最后一次 ordering —— 原始"先过滤后渲染"形状在第一次 ordering
  就渲染了 raw 却从未被看见;两次传输均失败时 `resp` 未绑定(UnboundLocalError
  被层内 except 吞成"HPP 没跑")。现在每个 ordering 独立判定,并点名真正渲染 raw
  的那一次。
- **text/xml 判决在 warnings-as-errors 下不再静默降级(Phase 322 修复轮)**:
  `verify_semantic` 的结构化解析抑制 bs4 的 `XMLParsedAsHTMLWarning`;此前
  pytest 的 `error::UserWarning` 让解析抛异常,被宽 except 吞掉后所有 XML 响应
  都退化成 raw fallback(实测 `a.href=javascript:` 的结构化确认只在 pytest 下
  变成"已转义")。
- **range3 门期望与产品契约对齐**:`r3-neg-json-echo` 的 `gt: low` 是 Phase 304
  (`91a98d3`)之前"保留 low JSON 反射"的旧契约,改为 `safe`;`r3-pos-utf7`
  限定 async 计分 —— sync 在该页只到 polyglot(medium/model-only),机制与
  `513fd21` 对照实测见 [docs/OPTIMIZATION.md](docs/OPTIMIZATION.md) 2.1.4。

- **MCP `untrusted_fields` 按工具补全(Phase 328e)**:原先只列
  `evidence/detail/param`,discover/profile/verify/param_mine/csp/propose 的
  目标派生字段未标注。现在每个工具有自己的字段契约(嵌套路径),
  `output_safety` 指向该列表;7 工具逐一断言 + `_TOOL_TABLE` 全覆盖守卫。
  16 例通过,ruff 零告警。

- **恶意 sitemap 的实体膨胀(Phase 328b)**:stdlib `xml.etree` 会展开内部实体,
  585 字节的 billion-laughs sitemap 实测 >720 MB RSS(8 MB 文档上限无效),
  `--sitemap` 可被一个极小响应打崩。`sitemap_import._parse_xml` 现在在
  `ET.fromstring` 前拒绝任何 `<!ENTITY` 声明(根/子 sitemap 两个解析点),
  AST 守卫钉死所有解析必须经过它;正常 sitemap(含无实体的 DOCTYPE)不变。
  HTML 侧实测为线性放大(100k 层嵌套/1.1 MB ≈1.09 s/67.7 MB),按已知边界记账。

### Verified

- **交付门禁(2026-10-27,Python 3.12 + 新下限,冻结树)**:全量 194 双引擎
  **sync TP113/FP0/TN81/FN0/ERR0(814.9s)、async TP107/FP0/TN75/FN0/ERR0
  (750.1s,12 SKIP = manifest sync-only)**,严格门双绿;`--self-test`
  **ALL CHECKS PASSED**;range3(sync TP18/TN7/SKIP1、async TP17/TN7/SKIP2)与
  range4/5/6 双引擎均 TP/FP0/TN/FN0。环境注记:PATH 的 Python 3.9 低于声明
  下限,门禁在 3.12 venv 跑;Playwright 1.64 需要的 Chromium 1248 下载不通,
  按本机缓存钉 1.60.0(仍满足 >=1.40,浏览器实测 Chromium 148)。

- **依赖审计基线(Phase 328c)**:本机 `pip-audit 2.9.0` 对 258 个已安装包量出
  **43 条 / 7 个直接或可选依赖**(aiohttp 3.13.3、urllib3 2.6.3、requests 2.32.5、
  soupsieve 2.8.4、Flask 2.2.5、werkzeug 3.1.8、pytest 8.4.2)。未盲升——aiohttp
  的跨源重定向/解压修复与本仓 egress、brotli 兼容面重叠,Flask 3.x 需 API 回归;
  已落 [docs/DEPENDENCY_AUDIT.md](docs/DEPENDENCY_AUDIT.md) 与 nightly 非阻断
  审计作业。**隔离 venv 对照**:3.9 全新安装仍 31 条/5 包(修复版均
  `Requires-Python>=3.10`),3.12 全新安装 **0 条**且兼容批 71 passed;
  README(中英)/SECURITY 已写明 3.9 风险,Python 下限是否抬到 3.10+ 待决策。

- **MCP 默认值对齐 + 输出信任边界(Phase 328)**:① **默认值**:`xssentinel_scan`
  此前强制 `dom_engine="off"`(除 `headless`)并硬编码 `max_transforms=8`,而 CLI
  normal 是 `auto`/12——Agent 用默认值会漏掉全部 DOM finding 和 1/3 变换变体,
  且 Skill 宣称 scan 覆盖 DOM。现在两个参数都暴露且默认与 CLI 对齐(`dom_engine`
  可选 auto/playwright/static/off;Playwright 缺失时 auto 自动降级 static);
  `headless` 只负责浏览器确认。② **信任边界**:finding 的 `evidence`/`detail`/
  mined `param` 是目标页面可控文本,MCP 会原样送给 LLM——恶意页面可在反射点附近
  写指令。所有成功结果现在带 `output_safety` 说明与 `untrusted_fields` 列表,
  `initialize.instructions`、scan 工具描述与 Skill 同步声明;证据本身不删除
  (删掉就看不到判定依据)。门禁:新 9 例 + MCP 回归 79 例;ruff 零告警。

- **报告产物私密化 + 重复 CSP 头实测(Phase 326,P2 收尾)**:① **重复 CSP
  头**(实测确认的假阳性):`requests` 把同一响应的多条
  `Content-Security-Policy` 头 join 成一个逗号串,旧 `csp.policies()` 当单条
  策略读 → strict 策略被吞 → 浏览器会拦的页面被判"可绕"(FP 方向)。修复
  `core/csp.py`:保守切分(逗号后须是已知指令名;`a,b.js` 这类源表达式不切),
  str/list 双形态接受;经 `policies()` 的全部判定路径一次修复,零调用方改动。
  ② **报告 0600**:`core/fsutil.secure_write_text`(POSIX chmod 0600;Windows
  明确跳过不做假承诺),接线 CLI 主报告 / PoC 目录 / nuclei 模板 / verify-fix
  与 diff 报告。③ **英文 README**:`README.en.md`(与中文版互链;压缩版按
  新用户视角组织,事实数字与中文版同源)。门禁:新 13 例 + CSP/报告回归 152 例;
  ruff 零告警。

- **MCP 进度/取消 + Agent Skill(Phase 325,P2 落地)**:stdio 传输此前在唯一
  耗时的调用(scan)期间完全失聪——取消通知读不到、Agent 没有进度信号。
  ① **进度**:`tools/call` 带 `_meta.progressToken` 即收到
  `notifications/progress`(progress=已发请求数、250ms 限频、起始 progress=0
  信标);HTTP 传输是请求/响应,明确不宣称有流。② **取消**:
  `notifications/cancelled` 按 request id 中止,在下一个请求前生效(单次在途
  请求为上界),被取消的请求**不回响应**(MCP 规范);`_ToolCancelled` 继承
  `BaseException`,不被 runner 的 `except Exception` 吞掉。③ **线程化
  serve()**:`tools/call` 进 2 线程池、读循环保持监听;响应/进度/错误同锁
  写出,EOF 后 `shutdown(wait=True)` 等全部 worker 写完再返回。④ **Agent
  Skill**:`skills/xssentinel-mcp/SKILL.md`(编排工作流、成本对照、假阴性
  陷阱、进度/取消用法、判定诚意边界)。门禁:新 11 例 + MCP 回归 51 例
  (含子进程 e2e);ruff 零告警。

- **MCP 远程接面(Phase 324,P1 清单落地)**:本周热门缺口 1/2 两条代码项。
  ① **structuredContent + outputSchema(dalfox v3.2.4 同款)**:七个工具在目录里
  声明 `outputSchema`(宽容模式:只钉稳定顶层字段,不 pin additionalProperties),
  `tools/call` 成功结果额外携带 `structuredContent` = 文本反序列化后的同一对象
  ——文本字节不变、只读 text 的 Agent 零感知,**错误结果不带**(不教 Agent 学
  一个永不出现的形状)。7 个 runner 零改动,统一由 `_attach_structured` 附加。
  ② **Streamable HTTP 传输(`POST /mcp` on `--serve`)**:抽取模块级
  `dispatch_message`,stdio 与 HTTP 共享同一实现(守卫测试钉死委托关系),
  两传输不可能答得不一样;GET/DELETE 显式 405(不提供 SSE 升级、无 session);
  批量数组逐条响应、全通知 202 空体、**畸形 JSON 回 JSON-RPC -32700**
  (规范要求,通用 HTTP 400 对 /mcp 路径放行)。安全层全部沿用并逐项测试:
  同一 `--api-key`(401)、同一同源门(跨源 POST 403——最新端点不是墙上唯一
  没砖的一块)、无 key 时 Host 限本机(带 key 远程合法,Phase 190 语义)。
  门禁:新 14 例 + MCP/API 回归 136 + desktop/api_ai_report 55,合计 205 passed;
  改动文件 ruff 零告警。**附记账(既有行为缺口,待后续 phase)**:
  MCP scan 对被过滤端口的快速失败缺失——Windows 对未监听但过滤的端口连接
  ~21s/请求(SYN 重传),扫描每层各试一次 → 单次工具调用分钟级;后续用连接
  超时或 scan 总预算处理,见 AGENTS.md Phase 324。

- **本周热门方向对齐三件套 P0(Phase 323,竞品吸收第十轮)**:来自
  `docs/TRENDING_20261026.md` 的差距清单,三项全部代码级落地:
  ① **MCP `tools/call` 参数校验——未知键拒绝,永不静默丢弃**(对标 dalfox
  v3.2.4 #1464/#1513 的语义级修复):此前 Agent 传错一个键名(如 `cookie`
  单数)会得到**不带认证的"无发现"**——假阴性穿着成功的衣服。现按各工具
  inputSchema 校验:未知键在错误文本里带上可接受键名清单(一轮自我纠正),
  已知同义拼写先归一——REST 名(`target`/`cookie`/`header`/`body`/`parameter`)
  与 JS 驼峰(`maxPayloads`)折叠到规范名;canonical 与 alias 并存时 canonical
  赢。类型面:integer 接受数字串(REST 面同款宽容)、enum 大小写不敏感归一到
  规范成员、bool 严格(bool 是 Python int 子类,显式排除);其余错误形状诚实报
  错。`_tool_call` 从七段重复 if 重构为 `_TOOL_TABLE` 表驱动,守卫测试钉死
  目录与表键集一致。测试 `tests/test_phase323_mcp_arguments.py` 13 例
  (归一化单元 + JSON-RPC 端到端 + 别名对活体反射页往返)。
  ② **终端转义序列剥离(ANSI/VT 注入)**:`core/term_safe.py`——控制台行携带
  目标派生数据(反射串、发现的 URL/参数名、报错文本),带 `\x1b[2J\x1b[H`
  的响应可清屏重写操作者已看到的结论行。三个咽喉点:日志 stream handler
  (`configure_logging`)、进度条(`ConsoleProgress`)、CLI 进程 print 守卫
  (`install_cli_print_guard`,装在 `main()` 包装器、try/finally 出栈卸载,
  `--mcp` 分支进协议前先卸载——stdout 是 JSON-RPC 通道,payload 字节必须
  精确)。剥离范围:CSI/OSC/DCS/ECMA-48 通用 ESC 序列(参数+终态整段),
  尾部裸 ESC,8-bit CSI(`\x9b` 同语法整段),C1 控制块。**存留的 findings/
  报告保持原始字节**——PoC 必须能重放真实参数名;剥离只发生在渲染到终端的
  那一刻。守卫修复了自身递归隐患(safe_print 持有原始 print 引用)。
  测试 `tests/test_term_safe.py` 12 例。
  ③ **CSP-bypass 发现场合并全部 enforcing 策略**(sync+async 双引擎 +
  `advanced_layers` 第三处同形):浏览器只在**每条** enforcing 策略都放行时
  才执行脚本,旧 break-on-first 把"头一条可绕"报成"CSP 可绕"——策略二更严的
  页面上是系统性假阳性。现 all-bypassable 才发 finding,evidence 聚合各策略
  weak,`csp_header` 展示字段用 ` || ` 连接全部策略(无程序化消费者,已核);
  `advanced_layers` 给 TT/nonce 层的解析从 `_enf[0]` 改为全策略 join——nonce
  只声明在第二条策略时原来不可见,TT 正则消费方对 join 串逐正则扫描语义不变。
  测试 `tests/test_phase323_csp_multipolicy.py` 13 例(FP 类双向、单策略字节
  等价回归、双可绕聚合、join 串到 nonce/TT 正则消费方的可达性、源形守卫)。
  门禁:定向批 **329 passed + 1 skip**(新 38 + MCP/CSP/logger 回归批 143 +
  CLI e2e 红队/async 管线 48 + 进程内 CLI 驱动 100)+ `test_benchmark.py`
  35 例全绿(双引擎全管线);改动文件 ruff 零基线。全量分批门禁按惯例未跑,
  「未验证」记账。

- **对齐 2026-10 安全热门方向的四线落地(Phase 322,竞品吸收第九轮)**:
  ① **MCP 工具面 3→7**(HexStrike/Deadend 式 Agent 细粒度范式):新增
  `xssentinel_verify`(单载荷回放+同一确定性判定器,Agent 的调整-重试循环;
  无执行点载荷诚实标注「可反射、不可确认执行」)、`xssentinel_param_mine`
  (Arjun 血统差分挖参,一次一名有界)、`xssentinel_csp_analyze`(一次请求读
  header+`<meta>` 双通道,按 script-src-elem/attr 分族报内联放行;Phase 196b
  契约)、`xssentinel_propose`(见④)。`tests/test_mcp_server.py` 20 例 +
  `tests/test_llm_propose.py` 17 例(假 pool 全桩无网)。
  ② **场景语料正式化**:`data/scenarios.json`(带 `_meta` 贡献契约;`--scenarios
  builtin` 别名直达),新增 `{self}` 占位符表达「写回同一页再读回」的 self-echo
  存储型 XSS(唯一不需要应用端点知识的通用存储形状);GET 写入变体经活体测量
  证明语义不成立(read 步会覆写自己的写入)已记入 `_meta.non_goals` 不发布。
  占位符三向闭合测试:语料广告的每个占位符必须在 `run_scenario` 源码里真实展开。
  ③ **nuclei dast 桥接 + `--custom-payloads` 死接线修复**:`core/nuclei_import.py`
  提取 XSS 相关字面载荷(模板不执行;interactsh 依赖载荷、DSL 占位符、路径形状
  字符串三类诚实跳过并计数)。接线时发现 `--custom-payloads` 自 CLI 进 Scanner
  后**零消费点零测试**——已复活:双引擎候选队列 prepend(操作者显式意图优先,
  max_payloads 仍封顶;无执行点载荷在门口丢弃),`verifier.has_execution_point()`
  公共助手供两引擎与 MCP verify 共用。**本机 dast 快照实测:251 模板 0 导入**
  (72 OOB + 81 DSL 占位符 + 228 非 XSS)——桥接正确但该快照无可导内容,诚实记账;
  XSS 专用模板集/未来月度增长才是消费面。
  ④ **LLM 提议-验证管线**(`core/llm_propose.py` + `xssentinel_propose` 工具):
  模型只提议,每条候选经 mark() 打新 token 后真回放,`verify_semantic`(可选
  verify_headless)是唯一裁判——confirmed=令牌执行,未确认=unverified 如实上报;
  确认的提议**不**自动晋升进交付语料(晋升是评审决策,Phase 318 纪律)。pool
  未配置/耗尽诚实报错。判定语义零变化:这是回放路径,不是检测路径。
  ⑤ **XSSMaze xsleak 记分契约版本化**(`benchmark/xssmaze_scoring.py` + 8 例纯
  函数测试):上游 v0.3.0「xsleak 全类是 cross-site leaks,报 0 才正确」的口径
  从 README+记忆钉进版本化代码;dev 归因工具每次跑官方 runner 结果都做交叉核对,
  上游若重新分类会响亮报 CONTRACT MISMATCH 而不是静默漂移 FN 分母。
  官方 runner 仍是唯一权威记分者,本模块不重记分。
  门禁:受影响面定向批全绿(MCP 20+17、场景 10、桥接 16、契约 8、async 管线/
  phase311 20);改动文件 ruff 零基线;引擎对等门与全量分批门禁结果见 AGENTS.md
  Phase 322 条目(未跑完的按「未验证」记账)。

- **第三方靶场(OWASP Juice Shop 20.2.0)五行矩阵全测(Phase 270,无出口代理)**:目标是官方
  20.2.0 树(`build/` + `node_modules/`,Node 22),ground truth 来自应用自身的 Angular
  路由与上游 `challenges.yml`,每行都走真实 CLI。同一目标、同一提交:

  | 行 | 命令要点 | findings | 请求 | 用时 |
  |---|---|---|---|---|
  | oneshot(交付目标) | `-u <root> -c --crawl-depth 1 --headless` | **1** `dom_dynamic` high/high browser-executed @ `#/track-result?id=xss` | 826 | 77s |
  | discover | `-u <root> -c --discover --headless` | **1** 同一 sink | 10,685 | 1059.7s |
  | dom-route | `-u <root>/#/search?q=apple` | **1** @ `#/search` | 39 | 12.0s |
  | dom-route-result | `-u <root>/#/search-result?q=apple` | **1** | 39 | 12.9s |
  | api-surface | `-u <root>/rest/products/search?q=apple` | **0**(该端点不是 XSS 面) | 53 | 2.4s |

  **能力与可发现性分开记账**:handed-route 行 12 秒命中;爬取行 77 秒也命中,说明路由矿机
  在真实 bundle 上确实工作(5 条 hash 路由)。`discover` 用 **13 倍请求、13 倍时间**换来
  同一结论 —— 该行目前是负收益,除非目标是"证明能自己找路"。
  交付目标行用 `--crawl-depth 1` 取证:深度 2 在本机 25 分钟 0 连接(楔死,Phase 219/269
  同形),不是产品结论。`discover` 跑完靶进程被 V8 OOM 打死(Phase 165 同形),属靶场容量。
  全程 **零非预期 finding**:四条命中是同一个已证实 sink,`api-surface` 正确保持沉默。
  前置条件:`NO_PROXY=127.0.0.1,localhost`(见 Phase 268 的代理假阴性)。

- **登录后的存储型 DOM 链路:第 7 条挑战确认,召回 3/9(Phase 275)**:`--stored-dom`
  早就支持 `--login-token` + `--browser-local-storage`,但那条路从没在真实应用上跑过
  (Phase 274 只走了 HTTP 视图)。实测(OWASP Juice Shop 20.2.0,管理员会话):

  ```
  --stored-inject /api/Feedbacks  --stored-view /#/administration
  --stored-param comment --stored-dom
  --stored-extra rating=5 --stored-extra captchaId=… --stored-extra captcha=…
  --login-token <JWT> --browser-local-storage token=<JWT> --headless
  => 1 finding: stored_dom high/high browser-executed
     sink Element.innerHTML @ #/administration,41 requests,29s
     payload "<<script>Foo</script>iframe src=\"javascript:alert('xssv_…')\">"
  ```

  **独立裁决**:同一条存储行用真实 Chromium 打开 `/#/administration` 并监听 dialog,
  得到 **两次 `alert('xssv_…')`** ⇒ 真执行,不是 taint 误报。服务端 sanitize-html 剥掉了
  `<img onerror>`/`<svg animate>`/`<script>` 的常见形状,却放过了 `<<script>` 前缀的
  polyglot —— 这正是"Server-side XSS Protection"要的那条绕行。
  召回账 2/9 → **3/9**。两条臂这次给出互补答案(JSON 视图 inert、登录 SPA 视图 fired),
  是"HTTP 臂 + 浏览器臂都要保留"的直接证据。未动判定语义,不触发全量 192 的规矩。

- **第 6 条确认,但扫描器那条载荷只到 sink 不到执行(Phase 276)**:同一套登录后
  浏览器链路换成注册接口:

  ```
  --stored-inject /api/Users --stored-param email --stored-json
  --stored-extra password=Passw0rd! --stored-extra passwordRepeat=Passw0rd!
  --stored-view /#/administration --stored-dom
  --login-token <JWT> --browser-local-storage token=<JWT> --headless
  => 1 finding: stored_dom high/high, sink Element.innerHTML, 41 requests, 32s
  ```

  **独立取证把这条件拆开了**。管理员页 DOM 里,扫描器 token 的实际形状是
  `<span class="error">&lt;<script>Foo</script>iframe src="javascript:alert('xssv_…')"&gt;</span>`:
  首字符被转义,`<script>` 是 innerHTML 插入的节点(**不会执行**,HTML 规范),所以它的
  token 没有任何弹窗。但同一页面用 `<iframe src="javascript:alert(2)">@juice-sh.op`
  注册的账号**真的弹了 `alert(2)`** ⇒ 端点确实可利用(挑战 #6 成立),
  而扫描器那条 finding 的证据等级是"到达 sink",不是"执行"。
  **记账**:`stored_dom` 的 `browser-executed` 目前把"到达 sink"和"弹窗执行"算成同一类;
  是否像 Phase 265 对 `dom_dynamic` 那样拆成 `stored_sink_reachability`,属于判定语义改动,
  要跑全量 192 并有明确决策,本轮**不做**,只把观测写下来。

- **Phase 279 尝试拆分 `stored_dom` 证据等级,已回退(全量门禁变红)**:照 Phase 265 对
  `dom_dynamic` 的做法,把"到达 sink 未观测到执行"从 `stored_dom`/high 拆成
  `stored_sink_reachability`/low(无 proof),并接进 report/SARIF/建议/合规/PoC/控制台。
  **全量 192 双引擎门禁结果**:async **FP0 FN0 ERROR0(182 例)**,sync **FN=2**
  (pos-stored-02 / pos-stored-03)。
  根因量到一半:`scan_stored_dom` **只取 3 个载荷、且第一个命中就返回**,语料顺序是
  `<<script>…iframe`(不可执行)→ `<script>`(innerHTML 内不执行)→ `<svg/onload>`,
  真正会执行的 `<img src=x onerror=…>` 排在**第 4**;引擎对这三个都回 `executed=False`,
  于是两个真漏洞页被降级成"投递线索" ⇒ FN。把候选放宽到 8 个后仍未在本轮内拿到执行证据。
  **处理:整体回退**(不交红门禁),判定语义保持原状;两条可选路径留给决策:
  ① 探测持续到出现执行证据(改探测策略,不动判定);② 拆分并把 `stored_sink_reachability`
  计入这两个 benchmark 用例的 `finding_types`(改基准口径,意味"低提示也算检出")。
  教训也留一笔:回退时用 `git checkout HEAD -- <file>` 会**连带抹掉该文件里别人的未提交
  WIP**(本次抹掉了 Phase 265 在 findings/report/poc/validation/compliance/fix_advice/
  控制台 六处的 `dom_sink_reachability` 接线),已逐项按原文恢复,41 例测试全绿。

- **Phase 280:存储型 DOM 探测改为"探测到执行为止",不动判定语义(回到路径 ①)**:
  Phase 279 回退后照路径 ① 修**探测策略**,finding 类型/等级一律不变:
  ① 命中不再是终止条件——`executed`(引擎自己的字段)/`sink == "dialog"` 才是;投递型命中
  只记下第一个作兜底,继续试后面的载荷。
  ② 候选面从 3 放宽到 **6**(`_STORED_DOM_PROBE_BASES`)。
  ③ 候选面**按可执行性重排**:带行内事件处理器(`<img src=x onerror=…>`、`<svg/onload=…>`
  `<details open ontoggle=…>`)排前面,`<script>` 与 `<<script>…iframe` polyglot 排后面
  —— 前者进 innerHTML 会真的建元素并触发,后者按规范不执行,而语料顺序偏偏把惰性形状放最前。
  **实测**:st02 由"只报惰性 polyglot"变成报 `<img src=x onerror=alert('xssv_…')>`,
  sinks `Element.innerHTML, dialog`,dialog 真把 token 带出来;单例耗时 32–35s(harness 每例
  预算 60s)。**全量 192 双引擎门禁**:sync **FP0 FN0 ERROR0 / 192 scored / 0 SKIP**;
  async **FP0 FN0 ERROR0 / 182 scored / 10 SKIP**(那 10 条存储型用例本就是 sync-only)。
  测试 `tests/test_stored_dom.py` 11 例(新增"探测不终止于投递型命中"
  与"执行证据落在第 N 个载荷上也要报那个载荷")。
  **真实靶场复测(Juice Shop 20.2.0)顺带解决了 Phase 276/278 留下的两条 caveat**:
  同一套链路重跑,#6 报 `<img src=x onerror=alert('xssv_fc4e81fa')>`、#9 报
  `<svg/onload=alert('xssv_45f68b71')>`,两者都用独立 Chromium 监听到了**自己的 token**。
  即"扫描器载荷只到 sink"从来不是判定问题,是**探测问题**——修探测即可,不需要放宽判定,
  这也是 Phase 279 的拆分最终没有必要的直接证据。

- **Phase 281:存储注入支持 PUT/PATCH(非 GET 方法都带 body)**:`--stored-method` 的
  choices 只有 GET/POST,而存储层把 PUT/PATCH 当成“非 POST”走 query 参数分支——REST 更新写入
  的载荷永远到不了 body 解析器(Juice Shop 的 API-only XSS 正是 `PUT /api/Products/:id`)。
  现在 choices 放开到 GET/POST/PUT/PATCH,层里改成“非 GET 即带 body”。测试 44 passed。
  **第 5 条实测(OWASP Juice Shop 20.2.0)**:`PUT /api/Products/1` + Bearer 管理员 ⇒ 200,
  `description` 原样落库(`<iframe src="javascript:alert(1)">` 读回原样);但渲染面是
  **点击产品卡片才开的详情对话框**,搜索页只渲染 name 且**已转义**
  (`alt="&lt;img src=x onerror=...&gt;"`),description 根本不进搜索页 DOM
  ⇒ 独立 Chromium 打开 `/#/search?q=…` 零弹窗、payload 不在 DOM。
  **结论:第 5 条的阻塞点从“需管理员会话 + 写”精确到“写入已通,但渲染面需要一次点击交互,
  URL 式 `--stored-view` 表达不了”**。可行方向:把存储型验证接进已有的场景 DSL(多步流),
  或给 `--stored-view` 加“打开后点击选择器”的可选动作。

- **Phase 282:`--stored-view-click`(打开视图后点一下),以及一个新发现的归因问题**:
  给 `--stored-view` 加可选动作 `--stored-view-click SELECTOR`:浏览器加载视图后、观测 sink 前,
  点**第一个**匹配元素(对话框/抽屉/手风琴都属"渲染在一次点击之后"的形状)。
  `DynamicDomAnalyzer.analyze` 新增 `click_selector`(默认 None,行为不变);测试 46 passed。
  **第 5 条复测仍没拿下,且暴露出比"点不到"更严重的问题**:
  ① 该页有 consent 遮罩(`cdk-overlay-backdrop … intercepts pointer events`),首卡点击被拦;
  ② **归因不干净**——`scan_stored_dom` 把同一个 token 同时当"存储载荷 marker"和引擎 URL 探针的
  marker,而 `_probes()` 会把 marker 注入 `location.hash/search/href/cookie/referrer/window.name/
  postMessage`。视图页只要把任一 URL 源反射进 sink,token 就到 sink 了,**这条 hit 可能整个来自
  URL 反射,与存储载荷无关**。回放也支持这个解释:把 finding 的载荷原样写回,页面上根本看不到那个
  token(点击前/后都不在 DOM,dialogs 为空)。
  **处理**:`--stored-view-click` 保留(能力成立、已测),第 5 条标**未确认**,修法记录在案:
  给引擎加"探针 marker ≠ 存储 marker"(存储路径传两个 token)。本轮最值钱的发现不是"点不到",
  是**同名 marker 让两种来源无法分辨**。

- **Phase 283:关闭存储路径的 URL 探针,消掉"假 stored 命中"(归因修复)**:
  `DynamicDomAnalyzer.analyze` 新增 `url_probes: bool = True`;`scan_stored_dom` 传
  `url_probes=False`——命中本身已经在页面数据里,引擎只做一次纯导航 + 交互分发,
  不再把 marker 推进 `location.hash/search/href`、cookie、referrer、window.name、postMessage。
  **修复效果(同一套链路复测)**:#5 API-only 的 `stored_dom` high **消失了**
  (Phase 282 里那条确实来自 URL 反射);#9 HTTP-Header **照旧报出**
  `<svg/onload=alert('xssv_be1ca9a9')>`——真存储命中不受影响。
  **全量 192 门禁**:sync **FP0 FN0 ERROR0 / 192 / 0 SKIP**(基准的存储型用例未受影响)。
  还要回头复核 Phase 275/276/280 那几条:它们当年的命中里**可能混有 URL 探针贡献**,
  需要在新行为下重测才算数。

- **`--stored-view-click` 现在可重复(按顺序点多次)(Phase 284)**:分页视图一次点击不够——
  存储的行落在第 3 页,"Next page" 得点两次。原来 `store_true` 式的单值开关做不到,
  现在 flag 改成 `action="append"`,`analyze(click_selector=[...])` 按**顺序**点。
  **实测边界(诚实记账)**:Juice Shop 管理员反馈表(10 行/页)上点两次 "Next page"
  **没能救回第 7 条**——该页 consent 遮罩让 Playwright 的可点击性检查超时(和 #5 同一个
  遮挡)。试过 `dispatch_event("click")` 兜底能"点成功",但应用其实没收到交互,属于
  **静默假成功**,比看得见的漏报更糟 ⇒ **故意不做这个兜底**,失败就报失败。
  能力本身留着(可重复点击是通用形状),测试 `tests/test_stored_view_click.py` 5 例。

- **同一靶场的召回账:9 条 XSS 挑战,当前可复现 5 条 + 1 条曾确认但已不可复现(Phase 270/275/276/278/285,283 后复核)**:
  上游 `data/static/challenges.yml` 共 **9 条 XSS**,逐条对照(不把"没测"算成"没漏"):

- **Phase 285:第 8 条(CSP Bypass)确认,根因是语料缺口**:`usernameXssChallenge` 的机制是
  用户名经**自家 RegEx 净化**后由 Pug 旧页 `/profile` 渲染,而该页的 **CSP 由
  `user.profileImage` 拼出来**(`img-src 'self' ${profileImage}; script-src …`)⇒ 可 CSP 注入。
  手工对照实测:`<script>alert('…')</script>` 被剥(或不执行),**`<<a|ascript>alert(…)</script>`
  实弹**(`dialogs ['xssv_c8b']`)。查语料:**没有这个形状** ⇒ 不是能力缺口是语料缺口。
  在 `data/payloads.json` 补 1 条(最小插入:1 增 0 删),置于 html_element 首位以进入
  `scan_stored_dom` 的探测面。补后扫描器实测:
  `stored_dom high/medium`、载荷 `<<a|ascript>alert('xssv_ab7ee4e3')</script>`、
  **sinks `dialog`**、`headless.fired` ⇒ 真执行证据(不是 sink 到达)。
  confidence 是 medium 而非 high:注入面 == 视图面(`/profile` 自视图),按既有口径
  "未证明对其他访客渲染"降级——这是对的,不是漏判。
  前置条件记清楚:该页 CSP 需先用 `POST /profile/image/url`(urlencoded)
  注入 `imageUrl=*; script-src 'unsafe-inline'`;写入用 `POST /profile` 且**要 cookie 认证**
  (`-b token=…`),`PUT /api/Users/:id` 是 `denyAll`(恒 401)。

  | # | 挑战 | 面 | 状态 |
  |---|---|---|---|
  | 1 | DOM XSS | `#/search?q=` | **已确认**(browser-executed) |
  | 2 | Reflected XSS | `#/track-result?id=` | **已确认**(browser-executed) |
  | 3 | Bonus Payload | 同 #1 的输入框,换载荷 | sink 已覆盖;该载荷变体未单独测 |
  | 4 | Video XSS | 促销视频 URL | 未测(需要另一条上传面先行) |
  | 5 | API-only XSS | `PUT /api/Products/:id` → 产品详情对话框 | **仍未确认(Phase 283)**:URL 探针已关闭，假命中消失；余下的阻塞是该页 consent 遮罩拦住点击（对话框打不开）——属于目标交互，非检测能力 |
  | 6 | Client-side XSS Protection | 注册用户 → 后台用户列表 | **已确认(Phase 276 → 280 升级)**:`POST /api/Users` 的 email 原样落库;Phase 280 探测修复后扫描器自己的载荷 `<img src=x onerror=alert('xssv_…')>` 在管理员页**实弹**(独立 Chromium `dialogs ['xssv_fc4e81fa']`),不再是“只到 sink” |
  | 7 | Server-side XSS Protection | Customer Feedback 评论 | **❌ 不可复现(Phase 283/284 复核)**:写入成功(API 里 33 条含 marker),但管理员 feedback 表只渲染 **≤10 行且 "Next page" 禁用** ⇒ 我们的行**从未进入 DOM**;翻页与点同意都无效(同意按钮点击超时)。Phase 275 那条命中**高度可能是 URL 探针贡献**(Phase 283 已关闭该行为) |
  | 8 | CSP Bypass | `/profile` 旧页(RegEx 净化 + CSP 由 profileImage 拼出) | **已确认(Phase 285)**:补语料后扫描器自载荷 `<<a|ascript>alert('xssv_…')</script>` 实弹(sinks `dialog`、`fired`);需 cookie 认证 + 先做 CSP 注入两步 |
  | 9 | HTTP-Header XSS | `True-Client-IP` → 最后登录 IP | **已确认(Phase 278 → 280 升级)**:`--stored-header` + `--stored-relogin` 写入后,Phase 280 让扫描器自己的载荷 `<svg/onload=alert('xssv_…')>` 在最后登录 IP 页**实弹**(独立 Chromium `dialogs ['xssv_45f68b71']`);此前(Phase 278)它只到 sink |

  准确读法:矩阵证明的是**精度与交付链路**(0 条非预期 finding);**当前可复现的召回是
  5/9**(#1/#2/#6/#8/#9),#7 已落到"不可复现:该视图不渲染扫描器写入的行"(见该行)。
  剩余 4 条里 #5 是被目标交互挡住(consent 遮罩),#4 依赖另一条上传链,
  #3 是同 sink 的载荷变体,#7 属目标视图不渲染 —— 都不是检测层漏报。
  #6/#9 在 Phase 280 后已由扫描器自己的载荷**实弹**(独立 Chromium dialog 复现),
  不再是"sink 到达"级别。
  **⚠️ 已确认的行要周期性重测**:#7 这次就是 Phase 283 关掉 URL 探针后复核出来的——
  一个"已确认"如果只在某种目标状态(空库)或某种引擎行为(探针开着)下成立,
  它就该被标注,而不是一直留在"已确认"栏里。

- **Phase 288:归档遍历写入载体(zip-slip)—— Juice Shop #4 从"依赖另一条上传面"到扫描器自载荷实弹,召回 5/9 → 6/9**:
  机理(实测,`dev/_p287_row4.py` + 独立 Chromium 单变量 A/B):`POST /file-upload`
  (multipart,免认证)的提取器不 sanitize 条目名 ⇒ zip 内 `../../` 条目可覆写磁盘文件;
  `/promotion` 把 promo .vtt **内联**进 `<script id="subtitle">`,文件内容里的
  `</script>` breakout 即执行。扫描器侧断点定位:上传探针(Phase 48/90)只发单文件、
  从不发归档 ⇒ **写原语缺失**;观测臂(stored-DOM 浏览器臂 + Phase 194 dialog 通道)
  已具备。上传端点自动发现(BP-1)与盲猜遍历目标(BP-3)按项目惯例**不做**——
  写入类原语保持操作者声明(opt-in),与 `--stored-*` 家族一致。
  落法:`scan_stored_dom` 增归档载体(`--stored-archive-entry PATH` +
  `--stored-file-field NAME`,**仅 sync**——该方法本无 async 对偶,manifest 存储型用例
  本就是 `engines:["sync"]``),zip 内存构建、multipart 文件名干净(遍历只在条目名里,
  **不存在 requests 对 `../` 的百分号编码问题**)、首探针为 `</script>` breakout 形状
  (模块常量,**不进语料**——Phase 285 教训:语料插入扰动共享探测预算)、伴生字段仍走
  `--stored-extra`;flag 缺 `--stored-dom` 时**告警不静默**(async 模式下
  `--stored-dom` 本就在 sync-only 警告列表里,两条路径都诚实)。
  基准锁定:服务端新 mode 三件套(不收 sanitize 的提取器 / 剥路径的安全孪生 /
  把目标文件内联进 `<script>` 的**共享视图**=单变量),manifest +2 例
  (`pos-upload-02` / `neg-upload-02`,矩阵 192 → 194),runner 增
  `stored_archive_entry` 字段翻译。
  证据:单测 `tests/test_stored_archive_write.py` 6/6;e2e 正例 `stored_dom` high/high
  browser-executed(dialog)、负例 0 findings、**反证**(去掉 flag 同一命令)0 findings;
  **全量 194 例门禁 FP0 FN0 ERROR0 / 0 SKIP**(`benchmark_20261021_185204.json`,
  含 pos-upload-02 TP / neg-upload-02 TN);**真实目标复现**:`stored_dom` high/high
  browser-executed,`proof.sinks=dialog`、
  `proof.archive_entry=../../frontend/dist/frontend/assets/public/videos/owasp_promo.vtt`,
  测后 vtt 按 sha256 还原并复验 byte-identical。
  **台账 #4 行**相应由"未测"改"已确认(Phase 288)"、可复现召回 6/9;该行修订随台账
  所有者的下一次提交(台账区当前是他人未提交 WIP,不代为改动)。

- **Phase 289:第 5 条(API-only XSS)确认,零新检测代码——UI 态门闩用 `-b` cookie 播种绕过,召回 6/9 → 7/9**:
  Phase 281–284 把 #5 的阻塞记作"consent 遮罩拦住点击"。本轮把机制钉死:遮罩不是
  cookie 同意横幅,是 Juice Shop 的 **Welcome 引导对话框**(`mat-dialog-container`
  + `.cdk-overlay-backdrop-showing`,关闭按钮 `.close-dialog`);点掉它写 cookie
  `welcomebanner_status=dismiss` 且跨加载持久化。而 `-b/--cookie` **本来就进
  requester jar、并经 auth_state 播种进浏览器臂**(Phase 150 的机制,只是没人往这个
  方向用过)——操作者知识就是输入,扫描器负责把它变成执行证据,与 `--stored-*` 家族
  同一哲学。完整配方(全部既有开关,无一行新检测代码):
  `-b welcomebanner_status=dismiss` + `--login-json --login-field-user email`
  (该端点要 `email`,默认 `username` 会让登录静默失败)+
  `--stored-inject POST /api/Products --stored-json --stored-param description
  --stored-extra name=<唯一名>` + `--stored-view "#/search?q=<唯一名>"` +
  `--stored-view-click mat-card` + `--stored-dom`。
  实测:`stored_dom` high/high browser-executed、`proof.sinks=Element.innerHTML`、
  载荷 `<svg/onload=alert('xssv_…')>`(详情对话框由 `[innerHTML]` 渲染;
  Phase 283 关掉 URL 探针后归因干净)。代码侧只做一件事:把 main.py 里
  "jar → 浏览器 cookie dicts"的内联推导式抽成 `_jar_cookie_dicts()(原不可测),
  3 个新单测锁住"操作者 cookie 与登录 cookie 同车进浏览器、且形状过 Phase 174 的
  url-vs-path 规则"(tests/test_auth_cookie_dicts.py)。
  **教训**:"目标交互挡住"的结论要先问"这是目标特性,还是操作者知识没喂进去"——
  Welcome 对话框有 dismiss cookie,`-b` 早就能表达它。
  台账 #5 行随之改"已确认(Phase 289)",可复现召回 **7/9**
  (#1/#2/#4/#5/#6/#8/#9;余 #3 变体读数在并行会话手里、#7 属目标视图不渲染)。

- **Phase 290:async 引擎接上覆盖记账——此前每份 `--async` 报告的 coverage 全是 0**:
  量到的三层断点:① `AsyncScanner` **根本没有 CoverageTracker**(sync 自 Phase 20-3 就有);
  ② 报告由**同步 Scanner shim** 组装,shim 自带一个空 tracker 且从未拷贝 async 的;
  ③ 58 个 sync 子层的 `touch_layer` 全落进 shim 的**内存 `_NullCoverage`**(Phase 63 的
  可运行占位),永远到不了报告。⇒ 一个刚产出 4 条 finding 的 async 扫描,报告写着
  "0 端点 / 0% 层 / 0 请求"(与 Phase 267「门禁看不见浏览器跑没跑」同族的**静默零仪表**)。
  落法:AsyncScanner 持真 tracker;shim 的 facade **委托**给它(保留 `touched` 供测试,
  签名改 `*a/**kw` 原样转发——窄签名曾把 `record_param(method=…)` 的 TypeError 喂进层的
  except,静默停掉整个 header/path 层,3 个测试因此变红);async 原生层补规范 ID
  (`L3_dom_static`/`L6_dom_dynamic`/`L7_csp`/`L7_jsonp`/`L7_cors`/`L7_xsleak`/
  `L9_upload_filename`/`L5_blind_oob`/`L1_reflected`/`L7_csp_nonce`/`L7_csp_gadget`/`L2_hpp`),
  `_touch_coverage` 对 `__new__` 构造的测试替身容错;finding 计数只走 `_add_finding`
  单一入口(facade 不转发,否则双计 7 对 4);请求计数**归因到当前端点**
  (模块级 `_set_current_scan_url`,path/error 层把载荷注入 URL 本身,按探针 URL 记会凭空
  多出 17 个端点行);session 边界 + 线程卸载的 sync Requester 两条通路都计数
  (后者用实例方法包装,`Requester.get/post` 不经过 `request`,逐 verb 包才全)。
  **实测(两页夹具,双引擎对照)**:async 4 findings / 3 端点 / 4 finding 计数 / 28 层,
  sync 4 / 3 / 4 / 27——端点与 finding 计数**逐项对齐**;请求数 async 计**全部传输请求**
  (168),sync 计层站点(83),两者语义不同、未强拉齐(如实记录,不在同一字段上假装可比)。
  **改坏过三处、都由测试/对照抓回**:① 计数包装写成 `async def` 破坏了 aiohttp
  `async with session.get(...)`(async 4 findings → **0**);② `isinstance(session,
  ClientSession)` 的 `_transport_is_real` 判定被包装类破坏 ⇒ 同步层降级离线
  (header/path 2 findings → 0);③ `Finding` 只有 `.data` 没有 `.url/.method`,
  `_add_finding` 的记账一直在 AttributeError 里静默为 0。新增
  `tests/test_async_coverage.py` 5 例;async 套件 **123 passed**(唯一失败
  `test_async_budget::…confirming_endpoint` 在干净 HEAD 上同样失败,预存非本轮)。
  边界:请求数字两引擎语义不同;`_NullCoverage.record_finding` 故意不转发。

- **Phase 291:WAF 指纹误检——CSS 里的 `surface-variant` 被当成 Cisco ACE,`const tsa` 被当成 F5**:
  Known limitations 第 5 条("Juice Shop 被判 Generic/Unknown WAF / Cisco ACE")本轮量到
  根因,不是泛泛的"误检":① Cisco ACE 规则的 `ace-` 命中了 Angular/Material 的 CSS
  自定义属性 `--mat-sys-on-surface-variant`(及 `interface-header`/`space-around`
  这类连字符类名);② F5 BIG-IP ASM 规则里的**裸 `tsa`** 命中 `const tsa = …` /
  `computeTsA(…)`——该 token 全仓库无任何依据(无文档、无测试),大概率是笔误。
  ⇒ 任何普通前端页面都可能被判成"在 WAF 后面",于是扫描器为一个**不存在的 WAF**
  生成 evasion 变体(白烧预算),报告也误导操作者去调 WAF 绕过。
  修法:两条规则收紧——Cisco 用 `\bace-` 锚定(保留真 `ACE-…` cookie/头,拒绝连字符
  散文),F5 去掉裸 `tsa`(真指纹 `BIGipServer`/`TS0…`/`f5ip`/`webshields` 都在;
  `ts01` 本就被 `TS0[0-9a-f]+` 以 re.I 覆盖)。
  证据:合成分片——CSS 变量/类名/JS 标识符 → `waf=None`(修前分别为 Cisco ACE /
  Cisco ACE / F5);真 `ACE-abc=1` cookie / `BIGipServerpool_80` / `TS01a1b2c3`
  / 正文含 "Cisco" → 仍正确命中。Juice Shop 实例(无 WAF)修后 `waf=None`。
  测试 +6(`tests/test_waf_detect_block_hints.py::TestFingerprintSpecificity`),
  WAF 单测 16 passed。全量门禁另跑(见提交信息)。

- **Phase 292(docs):Known limitations 五条按实测清算** —— ①②("两条通用证据规则")
  **已由 Phase 218 解决**(`cap_unverified_severity`,双引擎最终出口);③(DOM 参数名)
  **部分解决**(带参/hash 路由现在有 `param=q@hash`,无参页面 `None` 是诚实的);
  ④(async 爬取页层)**已由 Phase 214–216 解决**,Phase 290 双引擎逐项对照复核;
  ⑤(WAF 误检)**Cisco ACE 已修**(Phase 291),`Generic/Unknown` 待靶机可用时复测;
  ⑥(爬取宽度不稳定)**仍开放**。逐条状态与新判据见下方"Known limitations"节。

- **Phase 293:爬取宽度"双峰"的真相——loop 卡死后静默回退静态 BFS;修成"可修复 + 必可见"**:
  Known limitations ⑥(同命令 18 / 22 / 70 / 70 / 70 / 74 端点)本轮量到机制:
  **双峰 = 两种引擎**。浏览器爬取正常时 ≈70-74 端点;dom_engine 的**共享 sync 浏览器**
  一旦在进程里跑过(留下运行中的 asyncio loop),爬虫自己的 `sync_playwright()` 就报
  "Sync API inside the asyncio loop"→ 爬取中止 → **静默回退**静态 BFS(≈18-22)。
  直接复现:共享浏览器活着 → **0 端点 / 0.0s**;`shutdown_thread_browser()` 后 →
  **13 端点 / 30.5s**。
  修法两层:① **可修复**——识别 loop 卡死特征,先 `shutdown_thread_browser()` 再
  **重试一次**(实测:同一场景从"0 端点 + 回退"变成"13 端点、engine=spa、未回退");
  ② **必可见**——三条回退分支(Playwright 不可用 / 导入失败 / 爬取中止)不再只打
  verbose print,一律 `_log.warning`,并把 `engine_used`(`spa`/`static`/`static-fallback`)
  与 `fallback_reason` 写进报告(`crawl_engine` / `crawl_fallback_reason`)。
  **report.build_json 是固定 schema**——新键必须显式加进 `out`,否则 `meta` 里有也被丢弃
  (本轮实际踩到:字段"没出现"被误读成"没写入")。
  测试:新增 `tests/test_crawl_fallback_visibility.py` 5 例;既有
  `test_spa_crawler_fallback.py` 的 abort 断言从"捕获 stdout print"升级为"捕获
  warning 日志 + engine/reason 状态";爬取/SPA 整组 **104 passed / 9 skipped**。
  边界:HTML 报告的头部暂未展示该字段(JSON 已含);`Generic/Unknown` 复测与
  爬取宽度的**残余方差**(页面预算 8s 截断)属另项。

- **Phase 294:"blocked" 的证据精度——厂商名/主题词不再等于"被拦",这是静默 FN 源**:
  量 Known limitations ⑤ 尾巴时发现比"WAF 误检"严重得多的问题:`_BLOCK_BODY_HINTS`
  里混着**厂商名与主题词**(`waf`/`cloudflare`/`cf-ray`/`akamai`/`firewall`/
  `security policy`/`malicious`/`request id`/`rule id`/`protected by`,以及中文的
  `攻击`/`防火墙`/`安全策略`、日文 `ファイアウォール`、`pare-feu`/`Firewall`…)。
  而 `blocked=True` 会让 `_try_payload` **丢弃载荷**(Phase 122 记过的同族静默 FN)。
  实测:JS 变量 `wafEnabled`、CSS 类 `waf-banner`、单词 `wafer`、"What is a WAF?"、
  错误页 "Request ID: …"、营销页 "Next-gen firewall"、安全看板
  "malicious requests blocked this week"、中文安全文章 "攻击面与防火墙配置" ——
  **全部判 blocked**;更糟的是 **Cloudflare 前置站点的放行 200 响应**(CF 会注入
  Ray-ID 注释)也被判拦 ⇒ 真实世界所有 CF 站点的载荷被成批丢弃。
  状态路径同样过宽:`_BLOCK_STATUS` 含 401/404/400/500/502,只要带厂商头就把
  "缺页/要认证/源站崩"当"被拦"。
  修法:hint 表只留**拒绝类短语**(request blocked / access denied / blocked by /
  attention required / 访问被拒绝 …),厂商名归指纹(1-3 轮已用),不再当拦截证据;
  `_BLOCK_STATUS` 收窄为 {403,406,419,429,444,451,493,503,999}(401/404/400/500/502
  移出)。真拦网页(403+CF block page、200+"Request blocked by policy"、中文
  "访问被拒绝")仍判拦。
  证据:17 例矩阵全过(10 个良性样本全 `blocked=False`、CF 放行页 `waf=Cloudflare`
  但 `blocked=False`、404/401+CF 头不拦、4 个真拦网页仍拦);benchmark 端到端
  **pos-waf-01 仍 1 条 reflected**(naive WAF 升级绕过照常)、**neg-waf-01 仍 0 条**。
  测试 +6(`TestBlockEvidencePrecision`),WAF 单测 22 passed;全量门禁另跑。

- **Phase 295:WAF 规则的"良性语料回归网"** —— 291/294 两轮修的是**同一个形态**
  (规则在普通文本上误触发),而且都是手工逐个量出来的。补一张 20 样本的良性语料表
  (Material CSS 变量、Tailwind 类名、`const tsa`/`wafEnabled` 标识符、中/日/法
  安全文章、带 Request-ID 的错误页、安全看板、防火墙营销页、隐私政策、JSON/GraphQL
  响应、CF Ray-ID 注释、CDN 页脚),断言:**任何样本都不得 `blocked`**(FN 关键属性)、
  **不含厂商名的样本不得指纹出厂商**。并带**变异对照**:把 Phase 294 之前的 hint 表
  原样放进测试,断言它会在 ≥10 个样本上误触发(证明这张网真能抓住旧问题,而不是
  恒真的空断言)。`tests/test_waf_benign_corpus.py` 4 例;与 294 合计 22 passed。

- **Phase 296(docs):Known limitations ⑤ 关闭** —— 291(指纹)/294(blocked 证据)/
  295(良性语料网)三轮 + 本轮 8 面复测后,⑤ 从"部分解决"改为**已解决**,复测口径
  (哪些面、期望值)写进条目本身,不再留"待复测"这种无判据的尾巴。

- **Phase 297:降级爬取进 HTML 报告——JSON 有字段不代表人看得见** —— 293 把
  `crawl_engine`/`crawl_fallback_reason` 写进了 JSON,但 HTML 交付物只字未提;
  而"降级爬取"直接改变"0 findings"的含义(浏览器 70-74 端点 vs 静态回退 18-22)。
  现在:降级时页面顶部出 `DEGRADED CRAWL` 横幅(含引擎与原因,并明示覆盖不完整);
  健康爬取在 meta 行显示 `Crawl: spa`;没开爬取则什么都不显示。
  测试 +3(健康/降级/无爬取三态),`test_crawl_fallback_visibility.py` 8 passed。

- **Phase 298:爬取宽度的第三个静默——"为什么停在这里"进报告** —— 293 修了
  "哪个引擎跑的",但**同引擎内**宽度仍可能不同,因为爬取有三种静默收尾:① 撞
  `max_total_pages` 时队列里剩下的页面**直接丢弃**;② 每页 8s 预算到点未达
  networkidle → 链提取可能不完整(`except: pass` 吞掉);③ `goto` 失败 → 跳过
  (仅 verbose print)。现在三者都计数并进报告:`crawl_stats`
  (`pages_crawled` / `pages_goto_failed` / `pages_budget_truncated` /
  `pages_dropped_by_cap` / `max_total_pages` / `per_page_budget_s`),JSON 与 HTML
  meta 行同时呈现(HTML: `Crawl: spa (12 pages, 1 failed, 3 truncated, 40 dropped (cap 50))`)。
  测试 +5(`tests/test_crawl_stats.py`,fake-Playwright 驱动真实爬取循环:撞帽丢弃/
  预算截断/goto 失败/干净爬取零问题/HTML 后缀);爬取+SPA 整组 **121 passed**。
  边界:Juice Shop 本轮不可用(并行会话的靶机崩溃),**同引擎宽度方差的真实靶复测
  仍待靶机恢复**;本轮交付的是"下一次可直接从报告读出原因"的能力。

- **Phase 299(测量):载荷语料审计 + blocked 丢载荷的账(结论:后者无需改)** ——
  ① **blocked 丢载荷**:量得 `_try_payload` 在 blocked 时是 `continue`(换下一个
  变形),**不是整批丢弃**;benchmark `pos-waf-01` 实测 9 次尝试中 4 次被拦,阶梯仍
  拿到 finding;无 WAF 对照 `pos-elem-01` 9 次 0 拦截。⇒ Phase 122 的病根是"放行被
  误判成拦截"(294 已修),此条**无代码可改**,记录在案。
  ② **语料 vs oracle 覆盖**:`payloads` 共 **2827** 条(分上下文 1192 条、40 个上下文
  + 36 polyglots);`python -m benchmark.corpus_gap` 报 825 条 token-覆盖、**2002 条
  含从未被判过的 token**(冷门 HTML5/SVG/MathML: `<span ontransitioncancel>`、
  `<address onbeforematch>`、`<dom-module>`、`<mfrac>` 等)。
  更关键的切片:**默认会发出的 427 条(40 上下文 × 前 14)里 168 条(39%)带未判
  token**——即这批载荷的沙箱裁定没有 Chromium 对照。按上下文:interaction_events/
  portswigger_events/html5_new 全部未判,math_context 12/14、data_uri 12/14、
  script_gadget 11/14、error_page 10/12、framework_react 10/14、header_reflection 9/14。
  **这是验证债,不是当前检出缺陷**(门禁 194/194 绿);是否扩 oracle 由成本决定:
  按"168 载荷 × 其本上下文"补测约 168 格,按全矩阵补则 ~3360 格。

- **Phase 300:补 168 格 oracle——抓到沙箱 3 个真误判(1 个 FN 源 + 1 个 FP 源)** ——
  按 299 的结论补测"默认会发出但从未被判过"的载荷:`benchmark/oracle_default_sent.py`
  对每个家族取最合适的 HTML 宿主(映射表显式),Chromium 双 sink(parser/innerHTML),
  产出 `benchmark/results/oracle_default_sent.json`(160 格,8 条因宿主无法建模而**列出跳过**,
  7 条载荷无 `alert(1)` 形式无法挂哨兵——都如实记账)。
  **结果:MISSED=4 → 0、OVER=1 → 0**,三轮修复:
  ① **`--!>` 是合法注释结束符**(WHATWG comment-end-bang)。tokenizer 只认 `-->`,
  `<!--` + `--!><svg/onload=...>` 被当成一个注释 → 越狱载荷判 inert,浏览器实际执行
  (html_comment 家族 ×2)。**这是 FN 源**。
  ② **`onerror="__x()//"` 能编译**。`_js_parses(wrapped=True)` 拼的是
  `function __h(){ __x()// }`,`//` 把闭合括号注释掉 → 误判语法错误。而
  `alert(1)//` 是**语料里最常见的收尾写法之一**(markdown + html5_new 家族,双 sink)。
  **这也是 FN 源**。修法:包装时闭合括号单独一行(浏览器编译事件处理器时正文尾部本就有换行)。
  ③ **MathML 命名空间的 `<script>` 不执行**。浏览器实测:`<math><script>` 与
  `<math><annotation encoding=text/html><script>` 都 inert,`<svg><script>` 执行,
  `<annotation-xml encoding=text/html>`(集成点)执行。沙箱不看命名空间 → 把
  `<math><annotation …><script>` 判 live。**这是 FP 源**。
  测试:新增 `tests/test_sandbox_phase300.py`(6 例,三处修复 + 反例)与
  `tests/test_oracle_default_sent.py`(对账网:MISSED/OVER 必须为 0,且断言产物非空;
  含"无反例即失败"的空断言防护)。sandbox/mxss/verifier/context 组 **178 passed**,
  主 oracle 对账 `test_sandbox_fidelity.py` **8 passed**。
  边界:家族→宿主是**尽力映射**(40 家族 vs 20 宿主),不做全矩阵;跳过与无哨兵的
  条目在产物里列明,不假装已判。

- **Phase 301:range7——独立技术栈的第四类靶场,首跑双引擎全绿,并抓到一处 context 字段分歧**:
  现有 range3–6 与 194 例基准都在本仓库内写就,扫描器可能悄悄拟合自己的靶场。range7
  刻意在**每一处表层**都不同:纯标准库 `http.server` + SQLite、表格布局、无框架;
  四个注入面各带"按构造安全"的双胞胎——引号属性值、`<script>` 配置行、存储评论线程、
  hash 路由 DOM sink(先 `decodeURIComponent`,Phase 265 的教训)。构造效度先做:
  `tests/test_range7_construct.py` 对**服务端字节**断言(vulnerable 面必须原样回显、
  safe 面必须转义/`\x3c` 编码、stored 面必须真有内容、两个 profile 只因 sink 不同)。
  **首跑**:sync **TP4/FP0/TN4/FN0**,async **TP3/FP0/TN3/SKIP2(存储用例仅 sync)**;
  `r7-pos-dom` 的阳性有浏览器执行证据(fired),门禁同 range4 标准(任何 FN/FP/ERROR
  或"阳性无浏览器证据"即失败)。
  **顺带量到一处字段语义分歧**:`r7-pos-attr` 上 sync 的 finding 报
  `context=html_attribute_dq`(反射分类上下文),async 报 `context=script_block`
  ——因为 async 用**验证器观察到的**上下文覆盖了分类结果(`context=v.get("context") or context`)。
  两者都是 TP,但同一字段在两引擎含义不同。**未在本轮修改**:需要决定"哪个定义对"
  (mXSS 场景里验证器上下文更有信息量),倾向**新增 `sink_context` 并列报告**而非替换;
  另立一轮。
  边界:range7 尚未接入 CI(`.github/workflows/ci.yml` 目前在并行会话的未提交改动里,
  不动它);`results.json` 已入库,可直接与后续轮次对比。

- **Phase 303:range7 扩到 12 用例(JSON 配置块 + 二跳),并先抓出自己两个构造错误** ——
  新增两个形态:`<script type=application/json>` 配置块 → `innerHTML`;以及**二跳**
  (POST `/settings` 存 → 另一个页面 `/admin` 渲染),各带安全双胞胎。
  **新增面第一跑就暴露两处"靶场自身的错"**(扫描器都是对的):
  ① `preview-safe` 用 `\u003c` 转义 `<` —— 字节上看着安全,但 `JSON.parse` 会把它还原
  成 `<`,紧接着就是 `innerHTML` ⇒ **页面仍然执行**,扫描器给出**带浏览器证据的 high**,
  被记成 FP。教训:**按 sink 转义,不按载体转义**。
  ② `/settings` 的 POST 只读 `text`/`comment`,没读 `name` ⇒ 注入被静默丢弃、视图为空,
  被记成 FN。
  两处都修,并把**构造效度升级为浏览器双向实测**:`tests/test_range7_construct_browser.py`
  用 Chromium 断言 **vulnerable 面必须执行、safe 面必须不执行**(12 例)。途中还修了探针
  自身的两个空断言:① `__x()` 写的是 **pathname** 不是 `'1'`(`_read_hit` 恒 False);
  ② `/widget` 面的可利用点是**关闭 script 元素**而非引号越狱(引号已被转义)。
  **评分口径**:`range7/runner.py` 显式排除**建议型 finding 族**(`csp_*`、`trusted_types_*`)
  —— 与 range3/4/6 已有的 `csp_*` 惯例一致:"没有 Trusted Types 策略"是关于页面的加固建议,
  不是"我们的输入进了 sink"的证据;不排除的话任何用 innerHTML 的页面都会变 FP。
  终局:**sync TP6/FP0/TN6/FN0(12/12)**,async **TP4/FP0/TN4/SKIP4**(存储与二跳按声明仅 sync)。
  边界:同前(CI 未接);`test_range7_construct_browser.py` 需要 Playwright,缺失时由既有
  conftest 规则处理;浏览器夹具用**独立线程 + 任务队列**,避免 Phase 200 的 loop 卡死
  污染后续测试(曾 12/12 全 skip)。

- **Phase 302:range7 抓到的 context 分歧已修——"一个字段一个含义",两引擎对齐** ——
  async 的 finding 构造里是 `context=v.get("context") or context`:**验证器观察到的
  sink 覆盖了分类得到的反射上下文**,于是同一反射 sync 报 `html_attribute_dq`、
  async 报 `script_block`(都是 TP,但字段含义随引擎变)。落法:**`context` 一律回到
  分类上下文(与 sync 同义)**,验证器那份**新增 `sink_context` 并列呈现**(8 处构造点),
  HTML 报告的 Context 列在两者不一致时追加 `→ <sink>`(一致时不显示,普通行零变化)。
  这两个字段**不参与载荷选择**(选择用的是局部变量 `context`),所以只改报告、不动检测。
  实测:range7 `r7-pos-attr` 现两引擎**都报 `html_attribute_dq`**,async 另带
  `sink_context=script_block`。
  测试:`tests/test_range7_parity.py` 4 例(双引擎 context 必须一致 / async 必须带
  独立 sink 值 / 报告只在不一致时显示);async 套件 123 passed(唯一失败
  `test_async_budget::…confirming_endpoint` 为已核实预存失败)。
  边界:`.github/workflows/ci.yml` 仍在并行会话手里,range7 暂未挂 CI;本轮改动经
  全量门禁复核。

### Added

- **`--login-json` / `--stored-relogin`:写入后重新登录,让"快照式视图"渲染新值(Phase 278)**:
  Phase 277 量出 `True-Client-IP` 的载荷能落库但视图不渲染,根因是 **JWT 在登录时把
  `lastLoginIp` 快照进去了**,`whoami` 返回旧值。补上三个开关:`--login-json`
  (凭据以 JSON 发送,从 `--login-token-path` 默认 `authentication.token` 取 token)、
  `--stored-relogin`(每次注入后重跑登录,把新 token 同时刷进 HTTP session 的
  `Authorization`、`auth_headers` 与浏览器的 localStorage,再渲染视图)。
  实现:`core/session.login_json()`(返回 headers/storage/token 三态)+
  `scan_stored_dom(relogin=...)`。
  **真实靶场实测(OWASP Juice Shop 20.2.0)**:重登录前该 token 在页面里**根本不存在**;
  重登录后 `stored_dom high/high`、sink `Element.innerHTML` @ `/#/privacy-security/last-login-ip`、
  40 请求 —— **视图侧闭环了**。
  诚实记账:扫描器自己的载荷(`<<script>Foo</script>iframe …`)在 DOM 里仍是**转义文本**,
  独立 Chromium dialog 监听 `dialogs []`;同端点换 `<iframe src="javascript:alert(123)">`
  则 `dialogs ['123']` ⇒ 应用侧成立、扫描器这条仍是"sink 到达"而非"执行"
  (与 Phase 276 同一条 caveat)。召回账记 **5/9**(检测到面),载荷执行问题另行决策。
  测试 20 passed(新增 5:login_json 三点 + relogin 接线两条);未改判定语义,
  按规矩补跑 64 例 strict 切片回归。

- **`--stored-header` / `--stored-method`:存储注入能写请求头、能发 GET(Phase 277)**:
  又两个"能力早就存在、CLI 没接"的真空档。`scan_stored` 只会把载荷放进 body/query,
  `scan_stored_dom` 还硬编码 POST 且完全忽略 `--stored-header`——所以
  `GET /rest/saveLoginIp` + `True-Client-IP` 这种**头写入**表面根本表达不了。
  现在两条路径都支持:`--stored-header NAME` 把载荷放进请求头(伴生字段仍进 POST body),
  `--stored-method GET|POST` 控制写入方法。测试 13 passed(新增 3:请求头、GET 不泄漏到
  query、DOM 路径不再忽略头参数)。
  **真实靶场实测(OWASP Juice Shop 20.2.0)**:`lastLoginIp` 被写成
  `<svg/onload=alert('xssv_c6db15af')>` —— 写入确实发生;但扫描仍 0 findings,
  原因是 **JWT 在登录时就把 `lastLoginIp` 快照进去了**,`whoami` 返回旧值,
  视图页不会渲染新写入的内容。手工补一次重新登录后,同一页面立即
  `dialogs ['123']`、DOM 里 `<dd><small><iframe src="javascript:alert(123)"></small></iframe></small></dd>`
  ⇒ 第 9 条(HTTP-Header XSS)在应用侧成立,扫描器缺的是**写入后重新认证**,
  不是写入能力。召回账仍 4/9,但 #9 的阻塞点从"头写不了"精确到"会话不刷新"。

- **`--stored-json`:HTTP 存储路径能发 JSON 体与伴生字段(Phase 274)**:`scan_stored(data_json=...)`
  从 Phase 241 就在,`--stored-extra` 从 Phase 152b 就在——但 CLI 两个都没接:前者没有开关,
  后者只在 `--stored-dom` 分支里解析。于是"JSON 写入 + JSON 视图"的真实接口只能靠
  `--stored-dom` 表达,而那会强制走浏览器渲染。现在 `--stored-json` 直接落
  `data_json=True`,`--stored-extra` 在两条存储路径上都生效:伴生字段与载荷进同一个文档,
  载荷始终占 `--stored-param`(不会被 extras 覆盖)。3 例纯逻辑测试锁线格式。
  **真实靶场实测(OWASP Juice Shop 20.2.0)**:`POST /api/Feedbacks`
  (`comment` + `rating` + `captchaId` + `captcha`,JSON)132 次写入全部 201,库里能看到
  真实载荷 `<iframe src="javascript:alert('xssv_…')">`(服务端 sanitize-html 放行了
  javascript: URL);`L4_stored` 层执行,但 `verify_semantic` 判
  `url_javascript / no executable node carries the token` ⇒ **HTTP 视图 0 findings 是正确
  负结果**——JSON 文本本身不是可执行文档。
  **Phase 275 修正了这条的范围**:同一个落库载荷,在登录后的 `/#/administration` SPA 视图里
  被浏览器臂判为 `stored_dom` high/high,并用真实 Chromium 的 dialog 监听复现了两次
  `alert('xssv_…')`。该轮缺的不是载荷,是**已登录的浏览器视图**。
  环境记一笔:本机 `python -m xsssentinel` 在子进程里偶发 `No module named xsssentinel`
  (同 cwd/env 下 `-c "import xssentinel"` 正常),改用
  `-c "from xssentinel.__main__ import main; sys.exit(main())"` 后稳定;与产品无关。

- **SPA hash 路由发现(Phase 209)**:`js_miner.spa_query_params()` /
  `hash_route_urls()` 从应用自己的 bundle 里配对
  `navigate([/route], {queryParams:{…}})` → 产出 `origin/#/route?param=x` 端点
  (上限 12),接线到三条发现路径(sync 静态爬虫、sync SPA 爬虫、async 爬虫);
  端点签名去重把 **fragment 纳入**(否则同 host+path 的 45 条路由塌成 1 条)。
  动因是真实靶场实测:OWASP Juice Shop 20.2.0 上 `-u <origin> -c` 得到 74 端点、
  **0 个带 fragment**,而手工给 `/#/search?q=apple --headless` 11.4s 即拿到
  browser-executed high —— 缺的是可发现性,不是检测能力。
- **真实应用外部效度驱动 `dev/juiceshop_external.py`**:起服 / 表面探针 /
  写面探针 / 扫描矩阵;ground truth 取上游 `challenges.yml`(9 XSS / 69 non-XSS)。
  Phase 200 记的"外部效度需要一个本仓不具备的驱动器"至此结案。
- 新门 35 例(逐文件 `--collect-only` 实测):`tests/test_phase209_template_control.py`(9)、
  `tests/test_phase209_spa_hash_routes.py`(17)、
  `tests/test_phase209_spa_route_delivery.py`(4,**双引擎** × 阳性/safe 孪生,
  真 Chromium + 变异对照)、`tests/test_phase209_accept_encoding.py`(5,含反向对照)。

- **SPA 路由进入 Agent 面与 `--discover`(Phase 210)**:`harvest()` 从渲染后的 DOM 收
  `a[href^="#/"]`,`_normalize_harvest` 新增 `routes`(**fragment 原样保留**,与
  `resource_urls` 相反 —— 剥掉 fragment 就退回 Phase 209 那个"把路由当服务端路径"的错);
  `xssentinel_discover` 的 payload 多一个 `spa_routes` 字段。扫描集按**可探测性排序**
  (fragment 带 query 的路由 > 同源端点 > 无参路由;后者仍返回,只是不占 10 槽预算),
  并让 `--discover` 复用爬取侧的 bundle 矿机,于是
  `xssentinel -u <origin> --discover --headless`(**不带 `-c`**)在真实靶上给出
  `dom_dynamic` high/high **browser-executed**(`#/search?q=`)。
  新增 12 例(纯函数 5 + 真浏览器 1 + 排序 5 + MCP 链 1)+ 排序规则变异对照
  (退回"路由一律靠前" → 5 例里 4 例红)。

### Fixed

- **反射了 marker 但拒原始标签的解码端点补上编码重试（Phase 307）**：Phase 306 的
  有界编码探针只挂在"未反射"分支；XSSMaze `realworld-encoding` 1–3 / `decode`
  3–4 是明文 marker 回显、原始标签被拒的兄弟形状，而变换梯子因 Phase 157 的
  token 守卫跳过所有会改写 token 的编码。现在载荷循环失败后再跑一次，形态扩到
  `base64` / `double_base64` / `double_url_encode` / `triple_url_encode` /
  `html_escape` / `fullwidth`（单载荷、至多 6 请求/参数），双引擎同门同预算。
  新增 `double_base64` / `html_escape`（`&#x27;` 形态，匹配 lab level3 的自定义
  双解码器）。真实 lab 双引擎五端点全部命中且 transform 与形态对应，27 条控制例
  0 findings；sync/async 全量 194 均 F1 1.000；strict 64 双引擎 FP0/FN0/ERROR0。
  同时修掉同函数两处不一致：编码探针未过滤 `--skip-param`，以及
  `BudgetExhausted`/`CircuitOpen` 被裸 `except` 吞掉。全量 1013 端点 server
  群体（干净 worktree HEAD 1580f8c，官方 runner）：**TP925/FN88/FP0，F1 0.955**；
  4 条 100s wrapper 超时单跑 10–12s 命中（补齐口径 929/84），27 控制例 0 findings。

- **解码回显型 XSS 的漏报与 async 的"严格解码"盲区(Phase 306)**:应用先解码再回显
  (base64 / 多轮 URL 解码)时明文 marker 不回显,而候选与变换梯子都以"已反射"为前提,
  该参数在早退分支就被放弃。新增**有界编码优先探针**(GET query + HTML、单个载荷 ×
  base64 / double / triple,至多 3 请求/参数),sync 与 async 同门同预算,证据走既有
  verifier 与 `_record`。定向 lab:sync 与 async **各命中 2 条**(`realworld-encoding-level4`、`decode-level1`),其余 6 条需要
  家族特定形状;27 条控制例 0 findings。外部 server 群体 **TP920 / FN93 / FP0**
  (F1 0.952,4348.9s;六条编码 FN 恢复,四条既有检出因超时/polyglot 摆动本轮未中)。
  同步修掉一个更深的 async 缺陷:aiohttp 的 `text()` 严格解码遇到非 UTF-8 响应体
  (lab 的 `/decode/level1` 对不可解码输入回裸二进制)会抛错,被 `_probe_param` 的裸
  `except` 吞成"该参数无反射" —— sync 的 requests 用 `errors="replace"` 所以一直能
  扫。共享 `_read_text()` 让 async 退回 `read()` + `errors="replace"`,并接到引擎全部
  文本读取点(能正常解码的响应路径不变)。sync 全量矩阵 TP113/FP0/TN81/FN0/ERR0
  (F1 1.000),async 全量矩阵 TP107/FP0/TN75/FN0/ERR0(F1 1.000);新增 7 例(含 `_read_text` 双向与二进制
  回显端到端,变异对照证明两处 L1 读取都在承重)。

  无代理复测时 range4 跑成 **8m58s / 2 个 ERROR**、range6 **3m44s / 1 个 ERROR**
  (每次卡住的用例还都不同),range5 却 49s 全绿 —— 同一个提交、同一台机器。
  `benchmark/runner.py` 从 Phase 69 起就有 `_evaluate_with_retries`(Phase 176n 又把
  触发条件从 "verdict==FN" 改成"这行没有信息"),四个靶场 runner 却一直单跑一次。
  照同一语义补进 `range_gate.py`:`invoke_with_retries` 只重试**没有回答**的行
  (无 report,或 `requests==0`),**绝不把结论重试掉** —— 两次都没有报告仍然是 ERROR,
  因为"没跑完"不是"正确地没发现"。重试次数落进行的 `retries` 字段并打印
  `(retried Nx)`,`recovered` 与 `clean first time` 保持可区分。只给 1 次而不是基准的
  2 次:靶场单例超时是 180s,两次重试会把一个楔死 case 变成九分钟的红墙。
  测试 33 例(新增 7):`unanswered` 五态、一次超时后恢复、两次都超时仍 ERROR、
  干净报告不重试、**AST 断言四个 runner 的 main 都调用它**、以及 range3 `main()` 的
  端到端重试(`retries==1` 且 exit 0)。
  诚实记账:本轮两次复跑 `retries` 全是 **0** —— 机器恰好没楔死,所以 range6 回到
  1m01、range4 sync 回到 1m52 **不能记在重试头上**;重试本身由确定性假实现验证。
  另:关掉代理并不让这些靶场变快或变慢,楔死的成因是负载,不是代理。

- **外部效度复测被本机出口代理污染,差一步记成产品缺陷(Phase 268)**:shell 里
  `HTTP(S)_PROXY=http://127.0.0.1:4958` 时,扫描器取 Juice Shop 的 bundle 第一次正常
  (`main.js` 1.21 MB),随后 `polyfills.js`/`scripts.js` 拿回的都是 **9608 字节的
  index.html**,于是 `_js_hash_routes` 返回 **0 条**,`-u <root> -c` 得到 0 findings。
  这条链路看起来完全像"SPA 路由发现失效",实际是**测量通道被代理改写**。
  同一条链路加 `NO_PROXY=127.0.0.1,localhost`(以 `--crawl-depth 1` 取证,避开 depth 2 的
  楔死):三个 bundle 全部正常、**5 条 hash 路由**
  (`#/search`、`#/login`、`#/address/select`、`#/track-result`、`#/chatbot`)、
  **1 条 `dom_dynamic` high/high browser-executed @ `#/track-result?id=xss`**
  (22 端点,77s,`headless.outcome=fired`)。结论:外部效度成立,先前那个 0 是假阴性。
  驱动同步修两处:`XS_JUICE_BUNDLE` 可指向任意完整的 20.2.0 树(仓库自带副本的
  `build/`+`node_modules/` 已被 2026-10 的工作区清空移除);缺 `build/` 时 **1 秒内**
  报出原因,而不是健康轮询 90 秒后只说 "never became healthy"。docstring 写入
  NO_PROXY 要求与本次实测数字。
  附一条诚实记账:无代理的 `--crawl-depth 2` 跑 25 分钟仍 0 连接(Phase 219 记过的
  同形楔死),已停止,改用 depth 1 取证;它不是产品结论,也不当作通过。

- **靶场门禁看不见"浏览器到底跑没跑"(Phase 267,与 266 同族)**:range4/range5 每个正例都
  打印 `browser-confirmed=N`,门禁却只检查 TP/FP/TN/FN。实测:把
  `PLAYWRIGHT_BROWSERS_PATH` 指向空目录(等价于没装 Chromium),两个正例仍是 **TP**、
  `browser-confirmed=0`、`headless.outcome=errored`,门禁照打 "every case scored as
  ground truth requires"、**exit 0** —— 靶场存在的唯一理由(真实浏览器执行)整场没发生,
  而门是绿的。修法:规则收进 `range_gate.py` 单一实现(`failing_rows` + `evidence_gaps`),
  range3/4/5 三个 runner 调用;manifest 声明 `headless: true` 的正例必须至少有一条
  `fired`,否则 exit 1。**同一实验修复后 exit 1**;正常面:range5 双引擎 exit 0、
  range4 sync 单独 exit 0(`browser-confirmed=12`)、range3 async exit 0
  (`r3-pos-utf7` confirmed=11)。range3 的 utf7 用例同样声明 headless,一并纳入
  (它此前根本不记录 confirmed)。测试 `tests/test_range_gate.py` 13 例(含
  **AST 调用点断言**——函数体不会腐化,main 会不会继续调它才会)+
  `tests/test_range3_gate.py` 6 例("无浏览器证据 ⇒ 红")。
  诚实记账:本轮在负载高的机器上跑到过环境性超时(range4 sync 一个正例 180s、
  range3 async 每次一个不同负例 120s),单独复跑均 exit 0,不是本改动的行为;
  门禁把超时报成 ERROR 而不是 pass,正是它该做的。

- **range3 的 runner 永远返回 0,所以它从没被当成门禁(Phase 266)**:`main()` 打完
  TP/FP/TN/FN 表就 `return 0`,无论有没有 FN/FP/ERROR —— 这正是它出现在 Phase 223
  的"每道靶场都跑了"表格里、却没有任何 CI 步骤跑它的原因:**能跑不等于能拦**。
  现在与 range4/5/6 同一口径(FN/FP/ERROR ⇒ exit 1);manifest 声明的两例 sync-only
  (`r3-pos-stored`、`r3-pos-so2`)记 SKIP,不计失败——诚实声明不该被算成缺陷。
  挂进 CI(tests job,Range #2 与 #4 之间),产物 `range3/results_ci.json` 留档。
  新增 `tests/test_range3_gate.py` 5 例锁退出码契约:全绿 ⇒ 0、FN ⇒ 1、FP ⇒ 1、
  ERROR ⇒ 1,并显式断言 async 的 2 个 SKIP 不让门变红。HEAD(`4c53a4a`)实测
  sync TP20/FP0/TN6/FN0 · async TP18/FP0/TN6/FN0/SKIP2,**exit 0**。
  测试按路径加载 runner 后还原 `sys.path` 与 `sys.modules["server"]`:它插自己的
  目录到 `sys.path[0]` 是当脚本跑时的正确行为,但在整套 pytest 里会把
  `range3/server.py` 留成全局 `server`,污染之后收集的每个测试。

- **SVG 向量不再把兄弟 `<script>` 算成 SVG XSS(Phase 251,真 FP)**:`/fuzz/render`
  的 FP 臂抓到 2 例——反射已死(转义后)而页面带 `<svg>`+`<script>`(script 在
  `<svg>` 闭合**之后**)时,`svg_xss_svg_script` 照报 medium/high。根因在语料
  `xssentinel/data/svg_xss.json`:`<svg[^>]*>[\s\S]*?<script` 的 `[\s\S]*?`
  跨越了 `</svg>`。SVG 里的 `<script>` 只在 SVG 命名空间内执行,故 10 处跨越式
  pattern 改为"不得跨过自身闭合标签"的温和点;嵌套仍命中(不引 FN)、兄弟节点
  不再命中。发现手段:`dev/fn_net.py` 补上 **FP 臂**(验证器拒绝时也扫描——
  此前只记 neutralised 就跳过)与 **sink 维度**(端点参数 Phase 129 就有,网从未
  串上),198 组合首轮 covered=122/FN 0/FP 候选 33,逐 finding 回验后 3 真 FP。

- **TT 层"sanitizer 介导"流的两条 medium 无证据(Phase 225 续,range6 的第三条红因)**:
  `trusted_types_taint_flow`(层内注释自称 "concrete DOM-XSS finding")与
  `trusted_types_no_policy`("trivially exploitable")在 canonical 正确用法
  (当前版 sanitizer + innerHTML)的页面上照发 medium,而该页载荷被证明剥净
  (无活元素、无弹窗)。项目曾两次用变绕开这个形状(`m_sanitizer_safe` 用
  textContent;Phase 128b 用 DOMParser)——变绕正是它一直隐形的原因。现按证据分级:
  **识别到的 sanitizer 位于 source→sink 之间时**,flow 仍报(写入依然无 TT 保护,
  这是本层的本职)但降为 **low** 并在 title 点名 sanitizer;`policy.createHTML`
  仍整个丢弃 flow(不变,那才是 TT 的缓解);任一未介导的流存在 ⇒ 维持原级。
  顺带修掉新测试抓出的归因弱点:taint 源从"窗口内第一个"改为"离 sink 最近"
  (相邻语句的 `sanitize()` 曾会把另一条 raw 写入的流误标为介导)。sanitizer 词汇
  从 sanitizer 层导入,一处定义(Phase 207)。测试
  `tests/test_tt_sanitizer_mediation.py` 8 例,两条反证各验证。

- **净化器 mXSS 提示按证据分级(Phase 225)**:`sanitizer_output_to_innerhtml`
  此前对任何 `sanitize() -> innerHTML` 流**无条件**发 medium。于是"当前版 +
  正确用法"的页面会拿到一条 medium 的 "mXSS risk" —— 而该页上 CVE-2020-26870
  的载荷被证明剥得干干净净(无活元素、无弹窗,见新靶场 range6)。项目自己早就
  知道这个盲区并用变绕开了:`benchmark/server.py` 的 `m_sanitizer_safe` 注释原话
  是 "(The layer flags any sanitise->innerHTML flow, so changing only the
  version would still report.)",于是 negative 孪生被迫改用 textContent ——
  **canonical 正确用法(当前版 + sanitize→innerHTML)从来没有任何负面用例覆盖**。
  现在按证据分级:页面识别出的版本存在且**没有一个落在脆弱区间** ⇒ 降为 low 并在
  title 写明依据;版本未知或存在脆弱版本 ⇒ 维持 medium(先例:Phase 179 JSON
  反射 severity 连 confidence 一起降)。识别到的版本另在 `detected_versions` 回报。

- **共享 Chromium 崩溃后全进程静默丢失 DOM 确认(Phase 224)**:`get_shared_browser()`
  发现线程本地的 browser 已死(崩溃/被 OOM kill/主机压力)时,旧代码直接走重启路径,
  而那个死实例的 playwright 同步 API 已把 greenlet loop 停泊在本线程 ——
  `_loop_running()` 守卫于是对**后续每一次**启动抛 `RuntimeError`,
  `analyze()`/`harvest()`/`verify_headless()` 的裸 `except` 再把它吞成空结果:
  浏览器一旦死掉,本进程余下所有动态 DOM 确认静默变零(最坏的静默 FN 方向)。
  实测形态:13 小时全量套件里 `test_range5` 的实时 Lit 对败在
  `all findings: []`;`dev/_stale_browser_probe.py` 可确定性复现。
  现改为**先展开失活实例再重启**(`shutdown_thread_browser()` 会把旧 loop 停出道路,
  真浏览器端到端验证自愈成功),同时 `analyze()`/`harvest()` 的吞异常 except 补
  `_log.warning`(点名 URL 与异常)——"没有 finding"与"没有浏览器"从此在日志里
  不再同形。门:`tests/test_shared_browser_recovery.py`(3 例,含反向守卫:
  健康实例必须原样复用、绝不碰 `pw.stop()`;两条反证各验过)。
- **两个全量套件顺序依赖 flake 的测试侧(Phase 224)**:①
  `test_range5` 实时浏览器对在浏览器确实不可用时带原因 **skip**,不再报
  "无 browser-executed finding"(safe 孪生同理——没浏览器时它原是**假绿**);
  ② `test_passive_proxy::test_oversized_body_refused_413` 的 2.1 MB 传输预算
  15s→60s(13h 套件实测本机 ~20× 劣化,2 MB loopback 传输超过 15s,客户端收到
  `b''` 致走私安全断言败于环境),空响应时给出区分"主机劣化/代理从未应答"的
  诊断信息;断言本身一字未动。

- **`template_ssti_*` critical 假阳性(Phase 209)**:`detect_rendered()` 原为
  `"49" in response_text`。靶场把 `{{7*7}}` **原样回显**(无模板引擎),而 406
  错误页唯一的 `49` 是栈行号 `route.js:149:13`,于是发出 critical 发现且 evidence
  声称"rendered to 49"。现加**差分对照请求**(同参数发无数字值),并对该层
  直接 `append(Finding(...))` 缺失的 `confidence` 键补上(与 Phase 198 的
  polyglot 同类元数据缺陷),evidence 改为描述实测。
- **async 爬到即检查(Phase 209)**:`_crawl_and_scan` 对带 fragment 的端点改跑
  `_scan_dom_async` 并纳入去重(此前只跑反射层,而 fragment 参数只有浏览器读得到;
  `split("?")` 还会切掉 fragment 内的 query)。复测:`--async -u <origin> -c
  --headless` 在真实靶上给出 high/high browser-executed(`#/track-result?id=`,
  与 sync 的 `#/search?q=` 是两个不同 sink,均经独立 Playwright 复核为 parsed)。

- **async 只声明可解码的压缩(Phase 209)**:`safe_accept_encoding()` 实测
  aiohttp 自己的解码路径能否往返,再决定 `Accept-Encoding`;操作者显式设置不覆盖。
  修的是 `--async` 对整个真实靶场失效:`HAS_BROTLI=True` 于是声明 `br`,而解码器
  以 `process(data, max_length)` 调用只实现 `process(data)` 的 `Brotli` 包 →
  每个响应 `400 Can not decode content-encoding: br`(实测 374 请求 / 0 结果)。

- **文档种类进入判定(Phase 210b)**:新增 `xssentinel/core/document_kind.py` ——
  媒体类型优先、URL 后缀兜底(`.js` 答 `text/html` 判为页面而不是脚本)。
  两条页面形态判定按**证据能支撑到哪一档**各改各的:
  `trusted_types_no_policy` 在脚本资源上不再发出(它读的是**页面**的 CSP 头,
  脚本响应没有 → 对地球上每个 `.js` 恒真);`framework_*_xss` 在脚本上降为
  low/low 并在 evidence 里写明 "JavaScript resource (no page context)"
  (模式是真的:Juice Shop 的 chunk 确实调 `bypassSecurityTrustHtml()` ——
  留线索、撤音量)。接线在双引擎唯一的页面层入口 `run_page_layers()`,
  复用 CSP 判定已经要发的那次请求,**零额外请求、两引擎不可能不同步**。

- **静态层"自己给自己作证"(Phase 210b,`docs/OPTIMIZATION.md` 1.5 结案三类病因)**:
  ① `postmessage_xss` / `websocket_xss` 的判定谓词用
  `setTimeout\(\s*[^,)]*[a-zA-Z]` 声称"字符串实参",而该模式**同样命中传函数的正常形状**
  (真实靶 `main.js`:37 处 `setTimeout(` 全是函数,`addEventListener('message'` 出现 0 次,
  仍报两条 high)。改为共享谓词 `core/string_eval_sinks.py`(先认回调形状,再认字符串/拼接/`data`;
  裸标识符**故意不判**并钉成测试)。
  ② `open_redirect_xss` 是 Phase 113b 的**没修完**:113b 只遮了赋值式的左手边,
  调用式 `window.location.replace(` 没有左手边,而 `USER_INPUT_RE` 含 `window.location`
  → sink 自己算作用户输入;且固定 200 字符尾窗**伸进下一条语句**,压缩包里下一条通常又是
  同一个 sink → 邻居替它作证。现遮罩含 `window./self./globalThis.` 限定符、遮罩窗口内
  **全部** sink 跨度,并把判定区收窄为该 sink 自己的语句(调用式到配对右括号,赋值式到 `;`);
  RHS 完整保留 —— 模式里的 `[^;\n]` 会吃掉 `location.hash` 的首字母,整段遮罩会误杀真阳。
  **bundle 级取证**:同一批 28 个真实 JS 文档双臂(HEAD 模块 vs 现模块)对照,
  HEAD 6 条 exploitable → 现 0 条,真阳 fixture 两臂都报,且逐条打印被删项供归因。
  ③ 上面那条页面形态判定(文档种类)。
- 新门 **29 例**(`29 passed in 0.41s`)+ dispatch 契约门:
  `tests/test_phase210_string_eval_sinks.py`(9)、
  `tests/test_phase210_redirect_selfsource.py`(10,含样本表 ↔ `DANGER_SINKS` 双向覆盖,
  与 `_mask_span` 切片偏移断言)、
  `tests/test_phase210b_script_documents.py`(10,含用 AST 读 `run_page_layers` 的每条
  `run_layer(...)` 实参并 `inspect.signature().bind()` 核对 —— 防"层签名漂移被
  per-layer guard 吞成 DEBUG",本仓在 Phase 63/84/198 三次同一形状;
  以及**穿过 dispatch** 的一例)。
  变异对照 `dev/phase210b_mutation_control.py` **两次跑都报过 `guard_is_load_bearing=False`**:
  M1 锚点落在 `_statement_end()` 的赋值式分支(真实靶走调用式分支),M2 揭示
  "邻居落进 60 字符前瞻窗口"这个形状没被样本覆盖;M5(把 `content_type` 的读取打回
  大小写敏感)揭示**测试自己用了带 `.js` 后缀的 URL**,兜底规则替 bug 说话 →
  换成无扩展名路径后才有区分力。顺带据此修了一个真缺陷:`_hdrs` 是从
  CaseInsensitiveDict 复制来的普通 dict,现按 `k.lower()=="content-type"` 取。
  五项最终全部 `mutated_red=True / restored_green=True` + 逐字节还原自校验。

### Verified

- **真实靶复测(OWASP Juice Shop 20.2.0,同一目标版本、同一命令)**:
  `dev/_js_out/findings_p210b_discover.json` —— `-u <origin> -c --discover --headless`
  给出 **1 条** finding:`dom_dynamic` high/high **browser-executed**(`#/track-result?id=xss`),
  而 coverage 里 **4 个 JS 文档在扫描集内**(`main.js` `scripts.js` `polyfills.js`
  `rolldown-runtime-*.js`)却**一条不发** —— 对照改前同一 arm 的
  `findings_discoveronly3.json`(3 条 high + 2 条 medium 全落在 `.js` 上)。
  **两条引擎各自打同一个 bundle**:`p210b_mainjs.json` sync 52 请求 / **0 findings**、
  `p210b_mainjs_async.json` async 27 请求 / **0 findings**(改前该 URL 给 3 条 high)。
  靶的 `Content-Type` 实测为 `application/javascript; charset=UTF-8` ——
  即起作用的规则是**媒体类型**那一条,不是 URL 后缀兜底。
  注:该轮 `scan_status=partial`(14898 attempted / 8 failed),成因是靶进程
  **JS heap OOM 崩溃**(node 死在扫描中途,日志 `dev/_js_out/juiceshop.log`),
  属目标侧资源不足而非扫描器缺陷 —— 复测的单 URL 两臂均在健康靶上跑完。
- **精度门全复跑(降档改的是 severity,而打分器按 severity 过滤 —— `runner.py:329`
  只把 high/medium/critical 算作"检出",所以必须复跑全量而不是切片)**:
  64 例 strict 切片双引擎 sync **TP36/FP0/TN28/FN0/ERR0**、async
  **TP36/FP0/TN27/FN0/ERR0(1 SKIP)**,f1 均 1.000;全量 192 例 **sync
  TP113/FP0/TN79/FN0/ERR0 f1=1.000(902.9s)**、**async TP108/FP0/TN74/FN0/ERR0
  (10 SKIP)f1=1.000(786.7s)**,逐项等于既有基线。
  **诚实归因**:async 全量臂跑在同一 worktree 的并发会话正改 async polyglot 降档的期间
  (`async_scanner*.py`,属 Phase 208 那条 /r/url03 分歧的修复,不是本轮),
  该读数证的是"两件事叠加后仍零退化",不是"只有本轮改动为零退化";
  本轮改动的单独凭证是 sync 全量臂、双引擎切片与真实靶两臂
  (`benchmark/results/phase210b_{quick_sync,quick_async,full_sync,full_async}.json`)。
- 全量 192 例矩阵**双引擎**复测零退化(切片绿灯不等于全量没变):
  sync TP113/FP0/TN79/FN0/ERR0、async TP108/FP0/TN74/FN0/ERR0(10 例 SKIP 为
  manifest 声明 sync-only 的 stored/二阶),两引擎 f1 均 1.000;
  64 例 strict 切片亦 FP0/FN0/ERROR0。
- `--self-test` **ALL CHECKS PASSED**(93 PASS/0 FAIL),其中
  `L7 Template SSTI -> XSS fired (1)` 证明新加的差分对照杀掉假阳性但没杀掉真阳性。
- 真实靶场:range2 26/26(TP20/FN0/TN6/FP0)、range3 sync TP20/FP0/TN6/FN0 +
  async TP18/FP0/TN6/FN0/SKIP2、range4 双引擎 TP2/FP0/TN2/FN0 且 gate exit 0。
- 全量分批门禁 182/182 文件绿(2644s,failures: none);跳过口径按"绿≠跑过"一并给出:
  14 例 / 7 文件,其中 5 例是声明式跳过(`XSS_DOM_LIVE` opt-in 4 + POSIX 权限位 1),
  其余 9 例为负载诱发(抽跑 3 个文件即 `22 passed, 0 skipped`)。
- 同类竞品同靶对照在**冻结树**上重跑(`engine_stable=True`):60 例切片我方
  **f1 0.9859 / FP0**(复跑去掉一次性 ERR 后),dalfox v2.13.0 0.8254(FP1),
  nuclei v3.9.0 0.8387(25.2s);唯一 FN 仍是打分口径下的 `pos-xs-01`(XS-Leaks)。

- **全量分批门禁(`tests/run_all_batched.py`)本轮未跑 —— 按"未验证"记账。**
  跑前读进程表:同机 `D:\qoder\vuln-agent` 的 lab matrix/dvwa/scan 与本 worktree 另一会话的
  `benchmark/runner.py` 都在运行,即 Phase 187/200/201 三次记录过的同一形态。
  替代面(实测):新门 29 例 + redirect/DOM-源/客户端层 26 例 + layer-guard/TT/框架族 64 例
  + async 接线/层注册/coverage 奇偶 16 例 + **全部引用 `run_page_layers` 的测试文件
  118 passed in 14.11s**。

### Known limitations

- **[已解决 · Phase 218] 两条通用证据规则已立**:`docs/OPTIMIZATION.md` 1.5 的两条一般规则
  落地为 `findings.cap_unverified_severity()` —— "无浏览器证据(browser-executed / OOB /
  headless confirmed)、且无可核对 proof 的 `high`/`critical` 降为 `medium`"。
  **severity-only**:confidence 不动,评分分母不动(medium 仍算检出)。
  接线在双引擎的**最终出口**(sync `_add`;async `scan()` 的 yield 前、headless 复核之后),
  就地修改同一对象。驻留 population 是静态分析提示(trusted_types / policy_bypass 族),
  两引擎对称(Phase 217)。
  **未采用"硬拒绝"**:把不可核对的高危直接丢弃会把已检出的行变成 FN(评分口径里
  medium 算检出、丢弃不算),降档已消除"不可核对的高危",故按测量结论选降档。

- **[部分解决] DOM finding 的参数名**:真实靶上 browser-executed 的 `dom_dynamic`
  现在带 `param=q@hash`(Juice Shop 20.2.0,Phase 288/289 实测);**无参页面**的
  DOM sink 仍是 `param=None` —— 那种页面没有参数可命名,None 是诚实的。
  前提不变:fragment 投递服务端永远收不到,PoC 里自动导航的 HTML 才是正确重放。

- **[已解决 · Phase 214–216;Phase 290 实测复核] async 爬取页面的层覆盖**:
  爬到的非 fragment 端点现在跑全套页面层,与 sync 对齐。实测:同一"首页→DOM sink 页"
  爬取夹具上,双引擎产出**逐项相同**的 4 条 finding(含 evidence_class)。

- **[已解决 · Phase 291/294/295] 真实靶上的 WAF 误检**:两条指纹规则(裸 `ace-`、
  裸 `tsa`)在 291 收紧;294 又量到更严重的一层——`_BLOCK_BODY_HINTS` 里的**厂商名与
  主题词**(`cloudflare`/`waf`/`firewall`/`request id`/中文 `攻击`/`防火墙`…)与过宽的
  状态码集合(401/404/400/500/502)会把普通页面判成"被拦",而 `blocked` 会**丢弃载荷**
  ⇒ 静默 FN(CF 前置站的**放行** 200 响应也在其中)。
  **复测**:Juice Shop 8 个面(索引/搜索/API/401/404/未知路由/注入查询)全部
  `waf=None`、`blocked=False`、无 hint 命中;`Generic/Unknown` 未再出现;
  benchmark `pos-waf-01` 仍检出、`neg-waf-01` 仍无;295 的 20 样本良性语料网
  (含变异对照)持续守护这条边界。

- **[开放] 真实靶场上浏览器爬取宽度不稳定**(实测同命令 18 / 22 / 70 / 70 / 70 / 74 端点)。

## [1.2.1] - 2026-10-25

判定顺序与诚实性收口:case 归一化反射、async 主循环确认顺序、逐参数覆盖列,
以及三个跨引擎/外部靶实测台账。外部靶 XSSMaze server 复扫补齐口径
**932/81/0(R 92.0% / F1 0.958)**,控制例保持 0 FP。

### Fixed

- **case 归一化反射不再被判"未反射"(Phase 308)**:两引擎的反射判定从
  `marker in text` 精确匹配改为 `context.find_reflected_marker()`(先精确、
  再 ASCII-only 大小写不敏感,返回反射后的真实拼写);swap-case 服务器另有
  单载荷重试(`swap_case` 变换,sync/async 同门)。XSSMaze `casemanip` 家族
  3 条 FN 全部转正。
- **async 主循环的确认顺序对齐 sync(Phase 309)**:per-payload 的
  `build_polyglot` 附加探针会在上下文专属载荷之前确认并短路队列,五个
  benchmark 阳性例因此以 `polyglot_reflection` 记 FN;该味改为整个候选队列
  之后一次性发射。对等门扩到 17 端点(含 crawl 对)后 158 直达用例台账
  **0 分歧**。
- **--async 报告的逐参数覆盖列不再显示假零(Phase 310/311)**:
  `reflected`/`context`/`payloads_sent`/`confirmed` 接线,`payload_classes`
  记录每个派发载荷的真实语料族(tagged 采样器;派生载荷按设计记分类上下
  文)。此前任何 --async 报告读作 "0 payloads sent / reflected=False"。
- **预算传播测试契约随 309 更新**:`test_async_budget_propagation` 的
  confidence 断言原先钉的是被移除的 per-payload polyglot 评分。

### Added

- `context.find_reflected_marker()`、`swap_case` 变换、双引擎
  `_try_case_swap`、`cross_context_candidates_tagged` 采样器。
- **证据形状不变量门(Phase 312)**:high/critical 必须携带可查凭据
  (browser-executed / OOB / headless 已确认 / proof / evidence 五者其一),
  常驻门带帽变异对照(帽关掉实测咬出 4 条),211 路由全量 sweep 账本
  `benchmark/results/phase312_evidence_shapes.json`:164 条 high **0 违规**。
- **全量 parity 台账(Phase 313)**:158 直达用例 × 双引擎原始报告三元组,
  `phase313_parity_ledger.json`:**0 分歧**。
- XSSMaze 剩余 FN 重新归因(Phase 314,`dev/_xssmaze/`
  `FN_ATTRIBUTION_20261025.md`):delivery 切分 query 46 / 其他 35;唯一产品
  缺口 = HPP 首现位顺序;两条 dialog 模型结构性 FN(外链脚本 / 大写 JS)
  经 Chromium 实测定性。

### Verified

- XSSMaze v0.3.0 官方 runner 复扫(干净 worktree):server **TP931/FN82/FP0**
  in-run,补齐 1 条 wrapper 超时后 **932/81/0**(P 1.000 / R 0.920 /
  F1 0.958,4149s);27 条控制例 **0 FP**。与 1.2.0 的 929/84 相比 +3 全部
  来自 casemanip(投射逐条命中)。
- 内部 194 例矩阵双引擎 **F1=1.000**:sync TP113/FP0/TN81/FN0/ERR0,
  async TP107/FP0/TN75/FN0/ERR0;quick 严格切片双引擎 F1=1.0。
- 全量文件级套件 **169/170 绿**;唯一红是 309 的测试契约漂移(非产品回归),
  修复后复跑 7/7。
- 受影响面定点批与 ruff 全过;变异对照(310/312)实测咬合。
- `--self-test` **ALL CHECKS PASSED**(rc=0,~13 分钟)。

### Known limitations

- server 81 条实测 FN 的族分解与可修估算见 FN_ATTRIBUTION_20261025:语料可修
  ~16-20,产品缺口 1(HPP 首现位),结构性 2,DOM 通道 5,其余为逐上下文
  长尾;语料批次须遵守 instrument-first 协议(梯子预算已满)。
- 非 query delivery(25 body / 6 header / 4 path)受官方 runner 的 URL-only
  投递契约限制,不构成能力结论。
## [1.2.0] - 2026-10-23

外部靶场 XSSMaze v0.3.0 全量验证后的修复与发布收口。控制例假阳性从 13 降到 0,
双引擎在 194 例内部矩阵与第三方官方 scorecard 上均为 FP0。

### Fixed

- **补回 wipe 丢失的 `setHTMLUnsafe` sink 覆盖**:2026-10-16 加入但从未提交的
  `Element/ShadowRoot.setHTMLUnsafe` 与 `Document.parseHTMLUnsafe` 仪器在
  2026-10 工作区 wipe 后消失,client 群 `htmlunsafe-level1/5` 变为 0 findings。
  恢复后六级全部拿到 browser-executed 证据,client 群回到 TP24/FN0。
- **redirect landing 门**:302 落到另一路径且丢掉注入参数时,页面级静态提示
  (framework/Trusted Types/WebSocket/静态 DOM)不再归属被扫 URL。4 条
  redirect 控制例各 6 findings → 0;保留 query 的跳转不受影响。
- **CSP no-execution 门**:当强制 CSP 封死页面实际携带的全部脚本路由
  (无外链脚本、无 nonce/hash、无 bypass)时,mutation/DOM-clobber/静态 DOM/
  页面 hint 不再发射。3 条 CSP 控制例 3/3/8 → 0;`pos-csp-01/02` 与
  `neg-csp-*` 行为不变。
- **模板 SSTI 的 nonce 碰撞**:渲染值必须是独立 token(十六进制边界),随机
  nonce 里的 `49` 不再骗过差分产生 critical 假阳性。10 次重复扫描零
  template finding,12 条模板类阳性全部保留。
- **URL 属性 hint 标签感知**:`iframe/frame/embed/object` 的 `.src` 保留
  medium(真阳性 `dom-level18`),`img/media` 与无页面上下文的 JS 降为 low
  (`dom-level10` 控制例)。此前的无差别降档曾把 dom18 打成确定性 FN。
- **低噪声抑制**:数据型媒体(`application/json`、`text/plain`、`+json`)上的
  低档反射/polyglot 与 low 静态 DOM hint 不再发射;`application/javascript`
  (JSONP)与 `text/xml` 保留——`callback-level1` 与 `ctype-level1` 是仅靠
  low 反射成立的真阳性。`pos-jsonct-01` 更名 `neg-jsonct-raw-01`(safe),
  Phase 176g 的“保留 low 报告”契约被本版本取代;parity gate 的 incident-2
  变异仍可复现(sync 静默 / async 强制 high)。

### Added

- `core/page_relevance.py`(redirect landing 判定)、
  `csp.script_execution_blocked()`、`document_kind.is_data_only_media_type()`、
  `dom` 的 id→tag URL 属性分级。
- `tests/test_htmlunsafe_sinks.py`、`test_redirect_landing_gate.py`、
  `test_csp_no_exec_gate.py`、`test_url_property_sink_hint.py`、
  `test_low_noise_suppression.py`。

### Verified

- XSSMaze v0.3.0(官方 runner,ground truth 来自靶自身):client
  **TP24/FN0/FP0**(P/R/F1 1.000,418s),server **TP918/FN95/FP0**
  (P 1.000 / R 0.906 / F1 0.951,4195s);27 条控制例 **0 FP**。
  口径:对照例上的任何 finding 记 FP,population 上的 low finding 也计检出。
- 内部 194 例矩阵双引擎 **F1=1.000**:sync TP113/FP0/TN81/FN0/ERR0(858s),
  async TP107/FP0/TN75/FN0/ERR0(756s);async SKIP12 为 manifest 声明的
  sync-only(stored/upload/second-order/scenario)。
- 全量文件级套件 **229/229 绿(4787s,failures none)**;14 例/6 文件跳过,
  其中 opt-in 的 stored E2E(3 passed)与 DOM live(单跑通过)已显式复跑,
  `benchmark_fp` 单跑 94 passed。
- range4/5/6 双引擎门禁全绿(range4 TP2/FP0/TN2/FN0、range5 与 range6
  TP1/FP0/TN1/FN0);range6 首跑在起靶健康检查处读超时,重试绿。
- 全仓 `ruff check .` 通过;`python -m build --wheel` 与 CLI 烟测通过。
- `--self-test` **ALL CHECKS PASSED**(93 项);crawler 对 `/dom` 的发现检查已
  适配 Phase 265 的 `dom_sink_reachability` 投递证据,浏览器执行仍由 L6 独立断言。

### Known limitations

- server 95 条 FN:query 能力缺口 + 官方 runner 只给 URL 的 body/header/path
  投递契约形状;`stream-level1` 有一次 100s wrapper 超时。
- Phase 218 证据帽在非 CSP 页仍按 `proof/evidence` 豁免;TT 层对 `.src`
  有一次未复现的 medium 抖动;polyglot 确认存在运行间摆动(server TP 919/921/918)。

## [1.1.0] - 2026-10-09

Unreleased 段自 1.0.0(2026-09-29)起累积了 Phase 185–207 共二十余轮工作,
本版一次性收口。全部为新增能力与内部重构,**无对外 API 破坏性变更**
(`--sitemap` / `--skip-param` / `--wayback` / `--gql` / MCP 工具面均为新增;
语义变化只有一处:JSON 反射的 severity 现与 confidence 一同降级,
避免 severity-only 的消费者误判 —— 见 Phase 179)。

自编 192 例矩阵双引擎满分的口径不变:sync TP113/FP0/TN79/FN0、async
TP108/FP0/TN74/FN0,f1 均为 1.000;外部效度首次量出同靶三工具对照
(XSSentinel f1 0.986 / dalfox 0.825 / nuclei-dast 0.839,60 例分层切片),
其三条限定(我方唯一 FN 是打分口径而非判定错误、靶仍由我方构造、nuclei 用
49s 拿 0.839 而我方用 346s 拿 0.986)随该条目一并阅读。

### Added

- **DOMParser 重建链检测**(Phase 185):`DOMParser.parseFromString` /
  `importNode` / `adoptNode` / `cloneNode` / `appendChild` / `insertBefore` /
  `replaceChild` / `append` / `prepend` / `after` / `before` / `replaceWith`
  此前在 `dom_engine.py` 与 `sink_matrix.py` 里零匹配 —— "净化器处理后重建 DOM
  再插入"这条真实世界高频链完全没覆盖。实现走**污点传播 + 插入时复查**
  (不是"参数字符串含标记"),因此净化器摘掉 `onerror` 后天然不命中,
  且 `appendChild(createTextNode(...))` 这类实测不执行的对照形状不误报。
  `sink_matrix.py` 加 9 个契约形状,实测 must-confirm 21/21、no-exec 全静默。
- **jQuery sink 覆盖**(Phase 186):`.html` / `.append` / `.prepend` / `.after` /
  `.before` / `.replaceWith` 六个此前从未被测量过的方法接入;
  `benchmark/vendor/jquery.min.js`(3.7.1)vendored 进仓库,离线可跑。
  矩阵 must-confirm 27/27。
- **PortSwigger cheat sheet 技术面覆盖对照**(`benchmark/portswigger_corpus_coverage.py`):
  822 条向量按 cheat sheet 自身的分区分组,主指标只取 no_interaction 组
  (事件 23.1% / 标签 71.4% / 协议 100%)。三条局限写在脚本 docstring 里:
  字符串出现 ≠ 语义等价、覆盖 ≠ 能检出、忽略浏览器支持差异。
- **noqa 卫生门禁**(`tests/test_noqa_hygiene.py`):含 `F401` 的抑制必须带原因。
  `pyproject.toml` 早就这么声称,实测 47 条里 40 条是裸的 —— 约定只活在配置注释里。
- **CSP allowlist → 第三方 gadget 执行链**(Phase 187,吸收 nuclei csp-bypass
  模板族 / renniepak CSPBypass):`csp.SCRIPT_GADGETS` 表(35+ 条 Angular/Vue/
  JSONP gadget)从 Phase 20 起只作静态建议;现在 `register_gadget()` +
  `gadget_bypass_payloads()` + `gadget_chain_relevant()` 把链跑通 —— 严格
  script-src 且 allowlist 已知 gadget 主机(唯一脚本路由)时,双引擎在反射点
  直接注入 gadget 载荷:framework 型(Angular 模板表达式)经 `template_angular`
  静态 machinery 确认,JSONP 型(token 骑在 src 属性上、静态诚实沉默)由真
  Chromium 执行确认。本机靶场实测 JSONP gadget 全链 `browser-executed`
  (`tests/test_csp_gadget_chain.py`)。
- **竞品吸收第三轮(Phase 188,四项)**:① async JSONP gadget 对位补全 ——
  静态不确认但浏览器真实可用时发出 candidate(Phase-183 外层 wrapper 做
  headless 确认/否证),无浏览器保持沉默,与 sync 语义逐字一致;②
  kxss 式反射元字符 triage 落进 finding(`reflected_meta` 字段:哪些元字符
  被原样反射)与 HTML/JSON 报告;③ 盲打回调收集面 —— collector 载荷
  (cookie/localStorage/sessionStorage/referrer/URL/UA/DOM 片段,分段截断)
  + `SelfHostedListener` 记录 beacon query + `collect_oob` 落盘(ezXSS/
  XSSHunter 标配);④ `--wayback` CDX 输入源(gau/waymore 管道一键化:
  历史URL全部成为扫描目标,scope 分区与 --sitemap 同款)。
- **竞品吸收第四轮(Phase 189,四项)**:① **凭据 egress 守卫**(`core/egress.py`)
  —— 规则一条:凭据只跟着"操作者点名的源"走,顶层请求恒带,仅因响应
  `Location:` 才到达的源收不到同族 header;重定向仍跟随、body 仍解析,判定语义
  零变化(对标 Dalfox GHSA-mph2-gf5w-6f9f 的修复);② **CSP 交付家族粒度** ——
  `script-src-elem`/`script-src-attr` 按 CSP3 语义**替换** `script-src`,
  nonce 使 `unsafe-inline` 失效的规则改为逐家族判定,预算门控/gadget 相关性/
  verifier 内联门三处消费者统一走 `csp.inline_blocked(header, family)`;
  ③ **净化器语料现代化** —— DOMPurify 版本线从"停在 2020"扩成三段修复线
  (<2.0.8 / <3.1.3 / ≤3.4.15,编号取自厂商 advisory 列表实测),新增 2026 年
  全部利用面所指向的**配置项**检测(IN_PLACE / CUSTOM_ELEMENT_HANDLING /
  SAFE_FOR_TEMPLATES / setConfig() / USE_PROFILES / ADD_ATTR 里的 on* /
  ADD_URI_SAFE_ATTR / ALLOWED_URI_REGEXP / RETURN_TRUSTED_TYPE),同版本
  横幅与 npm 路径两种形态去重为一条;④ **source map 摄取**
  (`core/sourcemap.py`)—— `sourcesContent` 里的未压缩原始源码进既有 JS
  挖矿通道,可读回时另记 `source_map_exposed`(low);每脚本最多取一个 map,
  引用指向别的源即不取。
  测试:`tests/test_egress_guard.py` 15 例(双 origin 真回环,含"同族 header
  必须沉默"与"同族必须保留"两侧)、`tests/test_csp_families.py` 18 例、
  `tests/test_sanitizer_modern_corpus.py` 13 例(含加固页必须沉默的反向对照)、
  `tests/test_source_map_ingestion.py` 17 例(注入式 fetch + 一条真 HTTP 往返)。
- **`--stop-at-cross-origin` 授权边界(Phase 189 续,对标 Burp "不跟随越权重定向")**:
  同一条规则从"剥凭据"升级为"不投递载荷" —— 页面 `Location:` 指向未点名源时请求根本不发出,
  调用方拿到 3xx 本身,运行末尾列出被拒绝的跳转("0 findings" 不得暗中意味着"停在别人的源上没看")。
  实现走 requests 可覆写的 `Session.resolve_redirects`:`send` 以 `[resp for resp in gen]` 取
  最后一个 yield 作为响应,因此**不 yield 就等于停止跟随** —— 无需合成响应,也不碰私有 API。
  CLI 端到端实测对照:默认关时一次扫描把 40+ 个探针带到第三方 loopback 源(且落地请求确认无
  `X-Api-Key`),开启后落地源 0 命中;同域跳转照常跟随、照常带凭据。
  async 侧凭据剥离照旧生效,"停止跟随"仅 sync —— aiohttp 的跳转循环在
  `ClientSession._request` 内部,实测 `on_request_redirect` 改不了下一跳目标,故 CLI 显式警告
  而不是假装支持(`_warn_async_partial_flags`)。
- **`--mcp` MCP stdio server(Phase 192,dalfox v3 parity)**:JSON-RPC 2.0
  逐行 stdin/stdout,实现协议稳定核心(initialize 版本协商 / notifications
  静默 / tools/list / tools/call / ping),stdout 只走协议、诊断只走 stderr。
  单工具 `xssentinel_scan` 同步驱动与 REST API 同款扫描路径,finding 压缩
  交付(proof/PoC 摘除、长字段截断、上限 200 条);找零结果是成功、扫描
  失败才 isError。测试 11 例含真子进程 stdio e2e。
- **PortSwigger 事件处理器语料补齐(Phase 192)**:新语料家族
  `portswigger_events` 48 条(40 个缺失的 no-interaction 事件 + 6 个缺失
  标签作宿主 + other 组 6 事件),参照基准 no_interaction events
  **23.1%→100%**、tags 71.4%→100%。不动 `html_element` 主族(205 条步长
  采样点零位移),双引擎各取样 2 条只花剩余预算;家族大小入测试钉。
- **HPP 探针 + 交互事件可测量化(Phase 193)**:① 同参数投递两次的
  HPP 探针(dalfox `--hpp`;首现 benign 次现 payload,只查首现的过滤器被
  绕过),双引擎 WAF 门控 + 标准验证 machinery;② requires-interaction
  事件可测量化 —— `interaction_events` 语料 27 条 + DOM 引擎/
  verify_headless 在 token 承载元素上派发合成事件集,headless 确认与
  dom_dynamic 命中从此覆盖 onpointerdown/onclick/ondragstart 族
  (参照基准 requires_interaction events 15.4%→49.0%)。门禁抓到并修复:
  派发 JS 自身含 marker 被 eval 钩子记为命中(12 个 strict 切片 FP),
  按既有 harness 旗标契约隔离。
- **stored-XSS dialog 闭环 + session 失效策略(Phase 194)**:①
  stored-dom 增加 opt-in 的 dialog 通道(dalfox --sxss / nuclei
  waitdialog 语义)—— 纯 `<script>alert('token')</script>` 存储载荷执行
  时不经过任何被钩 sink,曾是盲区;dialog 消息含 token 即记执行证据,
  仅作 sink 命中为空时的 fallback,且只对"marker 在注入代码里"的调用方
  开放(URL 源探针的 alert 只是显示,不是 XSS)。② `--session-check
  REGEX` 把失效探测扩展到响应体(200 页"请先登录" defeating 状态码检
  查),`--on-session-loss {relogin,abort}` 让死会话可以诚实停扫而不是
  无限重登;abort 走既有 BudgetExhausted 优雅停机。
- **GraphQL introspection 输入面 + 交互事件长尾(Phase 195)**:①
  `--gql ENDPOINT` introspect GraphQL schema,String 型 mutation 参数 /
  input-object 字段 / query 参数 / 字段名按写入侧优先合并进挖矿词表,
  端点成为扫描目标(inQL 对位;库存清单最后一个命名输入面缺口);②
  DOM 引擎合成事件集 25→~60 型、interaction_events 语料 27→63 条,
  requires_interaction events **15.4%→73.1%**(剩余为设备传感器/导航
  生命周期等不可诚实派发项,记账不追)。
- **浏览器渲染输入发现 + HPP body 位(Phase 196)**:① `--discover`
  渲染目标一次收割 LIVE 输入面 —— SPA 表单字段名并入挖矿词表,页面
  自己 fetch 的同源 API 端点(严格同源过滤)作为附加目标扫描(库存
  清单最后一个命名缺口:"无基于浏览器渲染后的动态输入发现");② HPP
  扩展到 form 体(裸 urlencoded 字符串重复参数,dict 无法携带重复键),
  JSON 载体仍归 pre-encode 管线。后续修复:sync body 位 finding 的
  `param_in` 曾硬编码 query(PoC 重放错位),已修并加 async 专项回归锁。
- **双引擎行为对等门(Phase 198,OPTIMIZATION 2.1 落地)**:12 端点反射
  切片双引擎同预算对跑,比较 (type, severity, confidence) 多重集 ——
  验收按 2.1 硬要求双向通过(摘掉 async 的 content-type 降置信 / concat
  重试,门各自变红)。门当天抓到第一类新分歧:async L7 层 shim 的
  findings 视图缺主循环裁定,polyglot fallback 只在 async 误发 —— 已修
  (shim seed + param_confirmed 哨兵),并修复两引擎 polyglot finding
  缺 confidence 键的报告元数据缺陷。
- **async 测试密闭性守卫(Phase 200,OPTIMIZATION 3.8 结案)**:3.8 记录的
  ~55s/_probe_param"判定 CPU"被实测推翻 —— 真凶是 L7 层载荷探针经
  独立 sync Requester 泄漏真网络(桩 session 的测试里每次不可解析域名
  DNS 超时 7-11s)。`_get_sync_requester()` 现在要求活跃的真实 aiohttp
  传输(`scan()` 置旗),否则拒绝、层如实降级。14/12 预算
  _probe_param 62.7s→0.44s。
- **报告层性能基线(Phase 199,OPTIMIZATION 2.2)**:1000 条真实形状合成
  finding 八格式实测 —— html 0.053s,比 2s 验收线快 38 倍,报告层不是
  瓶颈,不做重写;基准脚本 `benchmark/report_load.py` 与结果入库可复跑。
- **MCP 侦察工具 + unsafe-hashes 评估关闭(Phase 202)**:`xssentinel_discover`
  (headless 渲染收割 SPA 输入面)与 `xssentinel_profile`(kxss 式单请求
  反射画像,raw=/stripped=/encoded= 元字符分类)加入 MCP 工具面,Agent 可
  按 discover → profile → scan 链式侦察;unsafe-hashes 的"利用"经评估确认
  无反射面可行路径(精确 hash 匹配 = preimage 不可行),检出即终点。
- **GraphQL mutation 注入目标(Phase 204,--gql 收尾)**:每个含 String
  参数的 mutation 生成一个 JSON-carrier 扫描目标(query 模板 + variables
  对象),既有逐叶探针把全量 payload 梯子注入每个 String/ID 参数;
  必需的非 String 参数给样本值使 mutation 真正执行,selection set 用
  恒合法的 `{ __typename }`。
- **测试套件自身的两条门禁 + loopback 靶场端口卫生(Phase 206)**:
  - `tests/test_loopback_gate_placement.py`(5 例)**禁止模块级 loopback 门禁**。
    `pytestmark = skipif(not SOCKETPAIR_OK, ...)` 活在 Module 节点上、**无法按用例
    豁免**:主机劣化时整文件连"一个网络请求都不发"的用例一起跳过(实测
    `test_verify_carriers_live.py` 21 skipped 全跳,其中 6 条正是守 paramless
    兜底的纯断言)。正确形状是把门下沉到真正依赖 loopback 的用例,本条把该形状
    固化(含反证:注入违规用例必须变红,否则门本身是空转的)。
  - `tests/test_fixture_port_hygiene.py`(4 例)**loopback 靶场必须绑
    `("127.0.0.1", 0)`**。起因是 `test_xs_leaks.py` 解除模块级门后立刻转红,
    而根因不在 XS-Leaks 判定:源站**确实**发了 `Cross-Origin-Opener-Policy`,
    客户端却没在跟它说话 —— `netstat` 显示一个 2 小时前泄漏的 python 仍占着
    9002,`http.server` 的 `allow_reuse_address = 1` 在 Windows 上让**第二次
    bind 直接成功**(没有 `OSError` 可捕),所以 `for port in range(9002, 9014)`
    的探测循环自以为拿到了端口,实际连的是别人的服务器。代价是**一绿一红同时
    产生**:同文件的 `test_surface_found_when_opt_in` 本来就期望 1 条 finding,
    对着错误服务器也是绿的。**10 个**靶场改为 ephemeral 绑定 —— OS 保证独占,
    "被占"这个状态根本不存在,不需要探测也不需要回退。规则不给
    "看起来安全"的固定端口开口子(18xxx 段也不行:碰撞概率低 ≠ 不碰撞,
    而失败同样静默);唯一例外是客户端 *connect* 到已知端口,那不是 bind。
  - 顺带收尾了上轮 WIP 遗留:20 个文件下沉门禁后未删的 `SOCKETPAIR_OK` 导入
    让 `ruff check` 报 11 条 F401,已清(现全库 `All checks passed`)。
- **修复建议语料补齐 + 报告类型表对齐(Phase 207)**:从"用户唯一直接消费的
  产品面"往回查,量出三个独立缺口。
  - **① 8 个真实发射的 finding type 掉进通用兜底建议**。判据是三方交叉:
    `report.py` 认不认(它有 SARIF rule id 就叫认)+ 代码真的会不会发
    (`core/*.py` 里的 `"type": "..."` 字典与 `type="..."` 关键字两种形态都算)。
    结果是 `cors_misconfig` / `xs_leak_surface` / `upload_xss` /
    `stored_upload` / `stored_dom` / `source_map_exposed` / `bav` / `scenario`
    —— 八个全部在跑真实扫描时见过(有的直接出现在 `benchmark/results/*.json` 里)。
    后果不严重也不无害:**报告对一个 CORS 头回显问题、一个源码泄漏问题,
    给的建议是"对输出做上下文编码"** —— 方向错了,而且没有任何测试会红。
  - **② 四个类型在 report 的类型表里缺席**。`stored_dom` 由
    `scanner_stored.py` 发射、带真浏览器证据(`headless.outcome="fired"`),
    Burp/Nuclei 导出却渲染成 fallback slug `"stored dom (XSS)"`,SARIF 更是
    塌成通用 `XSSENTINEL-XSS` —— 一个存储型、浏览器确认的 finding 在
    code-scanning 里的可区分度**与一个反射型完全相同**;`upload_xss` /
    `stored_upload` 有 interop 名但没有 SARIF rule id;`scenario`
    (`core/scenarios.py`,`--scenarios` DSL 确认的多步链)**三张表里全都没有**,
    导出成 `"scenario (XSS)"`。四个类型的三处表已全部补齐。
  - **③ 新门 `tests/test_fix_advice_coverage.py`(12 例)把三条不变量都钉住**,
    含两条反证:注入"删掉 `source_map_exposed` 语料"与"合成一张只在 interop
    表里出现的报告表",门必须各自变红;**另有真实注入验证** —— 把 `scenario`
    从三张表里移掉,`test_every_finding_construction_is_report_visible`
    立刻红并指名 `['scenario']`。门自带防空转断言(表提取必须解出 ≥25 键、
    交集非空、`Finding(...)` 构造点 ≥8),因为"提取器静默返回空集"
    正是它要防的那种静默失效。
  - **判据收窄是关键,而且分两层**:`"type": "..."` 也会出现在 JSON schema 里
    (`"type": "object"`),所以第一层"发射集"刻意取宽,只在**与 report 的
    两张面向浏览器的表求交**之后才判定 —— 于是 `dom_sink` / `inline_handler`
    这类会被扫描器折叠成 `type: "dom"` 的子结果名天然出局,**不需要豁免名单**。
    第二层单独用更严的判据(`Finding(...)` 调用的 `type=` 关键字)抓
    "**根本不在任何表里**"的类型 —— `scenario` 正是这种,求交式判据看不见它。
  - 头一版提取器只走字典字面量,`cors_misconfig` 直接隐身(两个引擎都是
    `Finding(type="cors_misconfig")` 关键字形态)。**门漏掉一个类型就报不出它**,
    这正是本文件存在的理由,已补上关键字形态并写了注释。
  - 语料 123 → **131** 条;`_meta.entry_count` 由测试锁死与实际条数一致。
- **192 例全矩阵复测(Phase 206,与 9-24 基线同口径 10/6/90)**:sync
  **TP113 / FP0 / TN79 / FN0 / ERR0,f1=1.000**(742s);async
  **TP108 / FP0 / TN74 / FN0 / ERR0,f1=1.000**(912s,182 例计分 —— 10 例
  manifest 声明 `engines:["sync"]` 的存储型/二阶链路记 SKIP,不记通过也不记漏报)。
  产物 `benchmark/results/p206_full_{sync,async}.json`。**一处如实记账**:async
  `pos-elem-04` 前两次 attempt 都是 **FN 且 `requests=0`**(第二次直接 180s 超时),
  第三次 TP(20.33s / 29 请求)—— 按 Phase 97 口径这是环境形 FN,runner 的替换
  完整留在 `fn_retry` 注记里可审计(`first` + 三次 `attempts`),不是"跑绿就算数"。
- **外部效度对照第一次量出来(Phase 196b)**:`benchmark/run_cross_tool.py` 让
  XSSentinel / dalfox / nuclei 在**同一批靶**上跑分。文档 1.0 长期写"第三方对照
  需换机器",本机复核推翻了它:GitHub API 与 raw 可达、Go 代理(goproxy.cn)能
  构建 `hahwul/dalfox` v2.13.0(落 `C:\GoWorkspace\bin`,适配器的 `_find_tool`
  本来就按 GOPATH 解析)、nuclei v3.9.0 与完整 `nuclei-templates/dast` 早在机上
  —— 不可达的只有 github.com 的 release 资产下载。**60 例确定性分层切片**
  (按 `(ground_truth, context)` 每族先各取一条,不靠随机种子):
  XSSentinel TP35/FP0/TN24/FN1 **f1=0.986**(346s);dalfox v2.13.0
  TP26/FP1/TN22/FN10/ERR1 **f1=0.825**(1173s,3.4× 慢);nuclei v3.9.0 dast
  TP26/FP0/TN23/FN10/ERR1 **f1=0.839**(49s,7× 快)。产物
  `benchmark/results/phase196_cross_tool.{json,md}` 带工具版本与逐例矩阵。
  我方唯一那条 FN(`pos-xs-01`)是**打分口径**不是判定错误:XS-Leaks 审计层按
  设计给 low/firm,而这里"检出"定义为 high/medium/critical 的 XSS 级 finding;
  该层两个第三方工具根本没有。

### Fixed

- **DOM 汇聚点面:先问浏览器,再决定跟不跟竞品清单**(Phase 197 测量,
  `dev/_p197_sinkoracle/probe_sink_oracle.py`)。dalfox v3.2.0 宣称新增
  `FileReader` / `setAttributeNS` / `parseHTMLUnsafe` / 拖放 / 剪贴板 / 间接
  `eval` 一批 sink;把每条形状在真 Chromium 里用可归因源(location.search /
  hash)实测后:
  `setAttributeNS(null,'onclick', 攻击者串)` **执行**(下次点击即触发)、
  `var f = eval; f(串)` 与 `window['eval'](串)` **执行**、`setTimeout(串)` /
  `new Function(串)()` **执行**;而 `document.parseHTMLUnsafe(攻击者串)` 后
  append 进文档 **不执行**,`dataTransfer` / `navigator.clipboard.readText()`
  的源不是扫描器可归因的位置。所以"竞品加了"里有一条是我们不该加的
  (加了就是给浏览器否认的东西背书的静态主张),而有一条我们真的看不见:
  DOM 通道只 hook 了 `setAttribute`,`setAttributeNS` 投递的 `on*` 处理器
  全程无痕迹。已补 hook 并配**双层测试**(`tests/test_phase197_dom_sinks.py`:
  纯断言 hook 在位且顺序不破坏既有 hook + 真浏览器端到端报命中),
  守卫另做**变异对照**:把 hook 摘掉重跑同一条活体路径,命中集合变为空 ——
  证明这条测试依赖改动本身,不是"修好之后当然过"。
- **基准靶场自己把用例打成 ERROR**(Phase 196b,`benchmark/server.py`):
  `neg-header-01` 的 mode 是 `header_only` —— 把 query 值原样写进**响应头**;
  而全角变形族 `transform.t_fullwidth` 把 0x21-0x7E 整段映射到 U+FF01..U+FF5E
  (整条载荷都越过 U+00FF)。HTTP 字段值按 RFC 7230 只能是 latin-1,stdlib 的
  `send_header` 用 strict 编码 → 处理器内 `UnicodeEncodeError` → **连接在没有响应
  的情况下关闭** → async 侧把 90s 预算全花在一条它根本没拿到答案的用例上,
  严格门因此报 ERROR1。错的是尺子不是扫描器:加 `_safe_header_value()`,
  ≤U+00FF 逐字节原样通过(既有 header 反射期望一个都没动),>U+00FF 转百分比
  转义。**守卫带变异对照**(`tests/test_benchmark_fixture_header.py` 5 例):
  把 helper 打回恒等函数后同一请求必须仍然炸连接 —— 只测"修好之后"的测试
  证明不了任何东西。修后双引擎 strict 切片 **FP0/FN0/ERROR0**
  (sync TP36/TN28,async TP36/TN27 + 1 例 sync-only SKIP),产物
  `benchmark/results/phase196d_quick_{sync,async}.json`。
  范围说明:覆盖靶场 `_respond` 这条汇聚路径(GET `header_only` 模式实测触发);
  POST 与自定义头走同一个 `_respond` 因此同样受保护,但未单独设例。
  range3/range4 靶场当前没有任何"把请求值写进响应头"的模式,该缺陷对它们是
  潜在而非现实,未预先加代码。
- **`<meta http-equiv="Content-Security-Policy">` 不在判定视野里,造成一类 FP**
  (Phase 196b):阻断问询、nonce 复用、gadget 相关性全都只读响应头,而 Chromium
  对 meta 策略与头策略一视同仁。**先实测再改**(五条形状 × 真浏览器,
  `dev/_p196_csp_delivery/probe_csp_delivery.py`):头 enforcing 与 meta enforcing
  都让 dialog 沉默;头/meta 两种 report-only 都不阻断 —— 所以漏看 meta 是**过报**
  而不是漏报。`csp.policies(headers, html)` 把两条通道收进一个结构并区分强制模式,
  `csp.blocks_family()` 读**全部** enforcing 策略(多条同时生效时任一条阻断即阻断,
  不是取第一条就完事);`verifier` 的 inline / attr / js-uri 三个门与 sandbox 的
  升级门同改(sandbox 那条原先把 report-only 也算成"有策略",于是拒绝对一个根本不
  生效的策略做升级 —— 反向的 FN)。报告侧:`scanner_layers` 的 L7 不再拿
  report-only 当"可绕过的 CSP"(没有生效的保护,谈不上绕过),同时第一次能看见
  meta-only 页面的弱策略。测试 `tests/test_phase196_csp_delivery.py` 17 例,
  含 4 例真 Chromium 对照,把判定钉在浏览器行为上而不是钉在这份文件自己的意见上。
  **双引擎同步闭合**:`_scan_csp_async` 加 `html` 形参、调用点
  (`async_scanner.py:503`)传页面 body,两条引擎走同一个 `csp.policies()` 解析;
  测试按 (header, meta) 六种组合逐对比较 finding 数与 `csp_header`,防止再退化成
  "async 只读头"——本仓为这类漂移付过 concat 重试、content-type 降置信、
  JSONP gadget 三次账。
- **被扫页面可以选择接收操作者凭据的源**(Phase 189,工具自身安全):实测
  (requests 2.32.5 / urllib3 2.6.3)跨 host 302 只剥 `Authorization` 与
  header 形 `Cookie`,且按 **host 字符串**判跨源(`localhost→127.0.0.1` 算跨,
  `h:8080→h:9090` 不算),自定义 `X-Api-Key` 与无 domain 的 `--cookie`
  原样送达;aiohttp 3.13.3 则 header 与 jar cookie 全送。现由
  `requester.GuardedSession.send`(逐跳 —— requests 在 `send` 里重入处理重定向)
  与 `async_scanner._session_kwargs`(`on_request_redirect` 剥 header +
  `CookieJar.filter_cookies` 门控 jar,因 aiohttp 在该 hook **之后**才套 jar)
  双侧收口。另:`llm_pool` 的 provider `Bearer` key 改为 `allow_redirects=False`
  (OpenAI 兼容端点不重定向,3xx 落进既有失败分类)。
- **CSP 只读 `script-src` 造成双向判定错误**(Phase 189):
  `script-src 'self'; script-src-attr 'unsafe-inline'` 被整体判为"内联全禁"
  → 反射 `onerror` 被否证(FN)且 payload 预算被 `is_strict_inline` 切到早停档;
  `script-src https://cdn.example.com`(无 `'unsafe-inline'`)里的反射
  `<script>` 判为可执行(FP)。`script-src 'nonce-x' 'unsafe-inline'` 的
  nonce 还会越界吃掉 `script-src-attr` 的 `unsafe-inline`。三处消费者统一到
  家族判定,`verifier` 事件处理器分支改走 `_csp_blocks_attr()`,原文兜底分支
  改为"两家族都封死才否证"。
- **postMessage 探针的同源伪影**(Phase 187,吸收 DOM Invader origin-spoof):
  DOM 引擎的合成消息原以 `origin = location.origin` 派发 —— 带 origin 校验的
  handler 照样触发 sink 被判为跨源可利用,而浏览器永远禁止跨源消息冒充本源。
  改为只派发攻击者可达源(`https://attacker.example` + 沙箱 iframe 的
  `null`),有效 origin 校验的页面测量为沉默;`window.onmessage` 赋值形态
  一并覆盖;命中的 detail 显式写明攻击者源语义。

- **满分的考试里藏着一个陈旧答案**(Phase 189,全量 sync 矩阵抓到):
  `neg-sanitizer-01` 从 TN 变 FP —— 该 safe twin 用"DOMPurify 3.0.6 = 当前版本
  + textContent 安全汇聚"来表达"干净",而 3.0.6 自 CVE-2024-47875(嵌套 mXSS,
  3.1.3 才修)起**确实是易受攻击版本**。判定为真、**靶场时基陈旧**,所以改的是
  靶场不是判定:版本改 3.4.16(`integrity` 保留,否则会触发 sri_bypass
  "跨源脚本无 SRI" high,把一个 FP 换成另一个 FP;该哈希属 3.0.6,已在 docstring
  标明是装饰值)。定点复测 pos/neg-sanitizer-01 = TP/TN。
  同批把 `tests/vuln_server.py` 里两处"用 3.0.0 代表现代版本"的 sanitizer
  fixture 一并升到 3.4.16。

- **`adoptNode` 静默漏报**:它把节点**迁出**原文档,调用一返回 `node.ownerDocument`
  就已变成主文档,污点若在调用之后判定恒为 False,整条 adoptNode 链不报。
  `importNode` 不移动源节点所以踩不到,**正是它掩盖了这个问题**。改为先判污点再调原生。
- **jQuery 两个 FP**:`.text()` 只写文本、`.val()` 只写表单值,HTML 不解析,
  而 `wrapJQ` 判的是"参数字符串含标记" → 一直命中。两者已从包装列表摘掉。
  (`.attr()` 保留:属性值可以是可执行载体,收紧会引入 FN。)
- **jQuery 一整批 FN(更严重)**:`wrapJQ()` 只在 init 与 `DOMContentLoaded`
  各调一次,页面里同步执行的脚本在那之前就用 `$.append()`,6 个形状里 5 个整批 MISS;
  `jQuery.html` 因为内部走 `innerHTML` setter 而命中,正好掩盖了这个问题。
  改为拦截 `window.jQuery` 赋值,一挂上就包装。
- **lint 基线清零**:313 条 ruff(E/F/W:未使用导入、未定义名、死变量等)清零,
  并固化为 CI fail-fast 步骤,防止回潮。
- **README 基线表过期**:async 行仍写"TP104 / FN6 / recall 0.9455"(
  177 Phase 之前的旧账),已更正为 asyncfix 的 TP108/FP0/TN74/FN0。

- **push 精度门禁看不见 43% 的检测面(Phase 190)**:`benchmark.runner --quick`
  的 `per_class=5` 在按上下文字母序轮转的过程中就撞到上限停下,于是每次 push 只测
  5 正 + 5 负、且永远是排在最前面的那几个上下文 —— `html_element` 一家占 48 正 +
  34 负(矩阵的 43%),在 push 门禁里被测量 **0 次**。切片改为"每个
  `(ground_truth, context)` 取一条" = 64 例,正/负两条臂各自覆盖全部 36 / 28 个
  上下文。同时新增 `--strict-gate`(FP0/FN0/ERROR0 才过),取代在 10 例规模上
  "容忍 1 个误报 + 2 个漏报仍绿灯"的 `FPR>20% / recall<50%` 旧阈值;ERROR 也判失败,
  因为"没测到"不能让门禁显得"测过了"。本机(劣化 loopback)实测双引擎零容错通过:
  sync TP36/FP0/TN28/FN0/ERR0 370.3s、async TP36/FP0/TN27/FN0/ERR0(1 SKIP)267.3s,
  产物 `benchmark/results/phase190_quick_{sync,async}.json`。
  CI 侧:push 门禁从"只跑 sync"改成**双引擎都跑且带 --strict-gate**(历史上每一次
  "async 漏了 sync 的修复"都发生在 push 看不见的位置),`benchmark-full` 补 async 臂,
  `nightly-gate` 与 `benchmark-full` 的安装口径对齐 requirements.txt(此前缺 `ast`,
  声称"与作者本机同一入口"的作业里 AST 通道测试其实一直在静默 self-skip)。
- **文档口径与代码脱节**:`ci.yml`、`CONTRIBUTING.md`、`docs/OPTIMIZATION.md` 三处
  把 `--quick` 写成"98 例"(实际长期是 10 例),`run_benchmark.py` 写"10 cases",
  `run_benchmark_batched.py` / `run_dalfox_only.py` 把矩阵写成"98 用例"(现为 192)。
  新增 `tests/test_quick_gate_slice.py`(6 例)把这件事变成门禁:切片必须覆盖每个
  (ground_truth, context) 对、必须确定性、且**文档里写的数字必须等于代码实际产生的
  数字**,陈旧说法以禁止字面量的方式列出。


- **`tests/test_async_hidden_param_mining.py` 自 Phase 189 起就是红的(2 例),且失败
  位置随测试顺序漂移**:该文件的 `_FakeAiohttp` 桩没有 `CookieJar`/`TraceConfig`,
  而 Phase 189 的 async 凭据守卫开始用这两个名字。单跑在 `_egress_cookie_jar_cls`
  的 `aiohttp.CookieJar` 就炸;和别的 async 测试同跑时因为 `_EGRESS_JAR` 已被真
  aiohttp 填过缓存,报错点后移到 `_session_kwargs` 的 `TraceConfig` —— 也就是说
  **结果是顺序决定的**,而这正是"定点批次没跑到这个文件"能把它带到今天的原因。
  补齐两个桩 + 在换 fake 时隔离/还原模块级缓存,并新增一例
  `test_fake_aiohttp_leaves_the_cached_egress_jar_alone` 锁住污染方向:fake 造的 jar
  类若泄漏给后面的 `test_egress_guard.py`(它验的正是**真** `CookieJar.filter_cookies`
  闸门),那套测试就会变成"通过但什么都没测"。
- **source-map 披露发现的 emit 形状(Phase 189 遗留,`test_evidence_coverage` 2 例红)**:
  两处 `Finding(url=..., method=..., **fields)` 让静态审计看不见证据层级
  (helper 其实已经声明了 `evidence_class`,但混在 `**` 里读不出来)。改为
  `sourcemap.disclosure()` 返回**完整** kwargs(含 url/method),两处站点退化为
  可识别的 `Finding(**fields)` 纯转发,并按守卫自己的规矩把这两个 pass-through
  站点登记进豁免名单(带原因)。**层级仍然只声明一处,判定语义零变化**;
  `test_source_map_ingestion.py` 17 例含真服务器端到端,全过。

### Security

- **对外暴露但没设密钥 = 静默**:`--host` 的 help 明写"use 0.0.0.0 to expose
  externally",而 `--api-key` 是可选项,`_check_api_key` 在未配置时直接放行。
  这样起出来的服务会替调用方抓取任意 URL(还带着操作者的 `-b`/`-H` 凭据)并把
  扫描结果回吐给任何能连上端口的人 —— 一个 SSRF 预言机加一个漏洞信息泄露点。
  现在这种组合启动时打一条明确告警(不拒绝:挂在反向代理后面做认证是合法部署)。
  Phase 70 的同源防御**不是**这里的访问控制层:它是浏览器形状的(页面伪造不了
  `Host`/`Origin`),脚本客户端自己挑一个 `Host` 就能过 —— `curl -H 'Host: localhost'`
  实测可通,所以这条结论是量出来的,不是推的。
- **`--host 0.0.0.0 --api-key X` 此前对每个合法远程客户端返回 403**:Phase 70 的
  `Host` 白名单无条件生效,而远程客户端的 `Host` 必然是它真正访问到的地址
  (实测 `Host: 192.168.1.5:8000` → `cross_origin_blocked`),宣传的对外部署模式
  因此根本不可用。改为:**配置了 API key 时 `Host` 白名单让位于密钥**(密钥才是
  那道门),未配置 key 时白名单照旧全量生效;`Origin` 那一半(跨站状态变更)保持
  无条件。四条新测试锁住这个边界,含两条反向对照:无 key 同样请求仍 403、
  有 key 但带外来 `Origin` 的 POST 仍 403、有 key 不带 key 头的请求 401。
- **Flask 前端此前一道同源门都不执行**(Phase 196b,dalfox #1356 同一条修复的
  我方版本):Phase 70 的防 DNS 重组 / 跨站状态变更门写在 `StdlibServer` 里,
  而 `--use-flask`(以及"挂进现有服务"这条文档化用法)走 `FlaskServer`,在未配置
  `--api-key` 时(190 起会告警但仍允许的默认形态)重组页面可以直接 GET 读走扫描
  结果、跨站表单 POST 可以起扫描。测试套件里没有一条走 Flask 路径,于是这个不对称
  活了八个 phase。门抽成共享纯函数 `same_origin_ok()` 由两条前端各自调用(改一次门
  = 改所有对外形态),并补 `Sec-Fetch-Site: cross-site` 拒绝 —— 重组攻击下 `Host`
  与 `Origin` 都"看起来同源",只有浏览器说的这句不是。OPTIONS 预检走例外:它是
  协商不是状态变更,stdlib 的 `do_OPTIONS` 从不经过这道门,拦下来只会让
  `--cors-origins` 明确放行的源连真实请求都到不了(这条功能回归是我落地后实测
  才发现的,已修并补测试)。测试 12 例:共享函数五态 + 两条前端**逐用例同构**断言 +
  反向对照(本地客户端与不带浏览器头的 curl/SDK 不受影响)。MCP 走 stdio,不适用。


### Changed

- **async 引擎 Mixin 化(Phase 191,纯移动)**:`async_scanner.py` 3124 行 →
  **1534 行核心** + `async_scanner_layers.py` 991(预编码/DOM/高级层/请求层/CSP/
  CORS/XS-Leaks/上传/JSONP/盲打)+ `async_scanner_crawl.py` 321(隐藏参数挖掘 +
  端点/source map 挖掘 + BFS)+ `async_scanner_common.py` 270(共享 helper)+
  `async_scanner_verify.py` 136(Phase 183 的 headless 确认外层)。它当时是全库最大
  文件、已是当年拆掉的 `scanner.py` 核心的 2.5 倍,违反本项目第一条约定;而
  "async 漏了 sync 的修复"已经付过两次账(concat 重试、content-type 降置信)。
  **"纯移动"是被量出来的,不是被声称的**:`dev/_p191_baseline.py` 把 42 个方法的
  `inspect.getsource` 逐个哈希存档、搬完再比 —— 25 个换了归属文件、源码逐字节相同、
  无方法丢失;被裁掉的模块级名字逐个验证"全仓零外部引用"才允许消失。
  `_EGRESS_JAR` **刻意不再导出**:`from x import name` 拷的是值,一旦做别名,
  "重置缓存"的测试就会写在别名上而真实缓存照旧 —— 一个不再守卫任何东西的守卫。
  行为侧:64 例 async 切片**逐用例** verdict + findings_count 与拆分前全等,
  **请求数 7415 → 7415**(发包行为都没变),产物
  `benchmark/results/phase191_async_after_split.json`。
- **三个"按文件路径锁定调用点"的守卫改为遍历 async 引擎全部模块**:`test_async_wiring`
  (此前只读 `async_scanner.py` 一个文件)、`test_layer_accounting` 的 SITES 路径、
  `test_evidence_coverage` 的 committed 名单。这三个守卫拆完都**响亮地红了**而不是静默
  放行 —— 正是它们该有的行为;每个还补了一条前提断言(文件数 == 5、每个文件非空、
  必须找到调用点),防止"扫描集合空了"退化成空转。同轮把
  `test_the_guard_sees_the_real_lazy_call_sites_not_just_the_synthetic` 的变异目标
  改为按 (模块, 行) 定位,并修掉 `[^#]*` 跨行正则造成的 5 个假"悬空引用"。
- 40 处裸 `noqa: F401` 补上原因(Mixin 运行时引用 / 可选依赖探测 / re-export
  三类);4 处 `noqa: BLE001` 摘除 —— `select = ["E","F","W"]` 下 BLE 永不触发,
  那些是死注释(其中"reaper never dies"这类设计说明作为普通注释保留)。
- `docs/OPTIMIZATION.md` 修订:现状数字按当前工作树重取(三个大文件原偏差
  100~220 行)、1.1(ruff CI 门禁)标记为已完成、新增 1.0 外部效度章节。

- **对照尺子的四处失真,每一处都先让尺子自证(Phase 196b)**:
  ① 适配器用 `--max-payloads 10 --max-transforms 6` 而门禁跑 14/12 —— 对照里测的
  是比发布口径更弱的自己;预算改为 `benchmark/runner.py` 单一定义
  (`DEFAULT_MAX_PAYLOADS` / `DEFAULT_MAX_TRANSFORMS`),适配器 import 而不是再抄。
  ② 适配器把所有目标拼成 `<path>?q=test`,丢掉了 cookie-tossing 用例需要的
  `sub.localhost` host 别名与 6 条用例的 per-case 旗标(`--oob self` /
  `--audit-xs-leaks`);改为共用 `runner._build_target_url` + `_case_extra_args`。
  **这一改直接改写了结论**:首跑我方 3 个 FN 里有两个(`pos-ctoss-01`、`pos-tb-01`)
  是尺子造成的,修完变 TP —— 差一点就被当成"检测面漏了"去改判定。
  ③ 子进程输出按 locale(本机 GBK)解码,第三方工具吐一个非 GBK 字节就在
  `subprocess.run` 里抛异常;旧错误记账只认两种形状,其余被当成"未检出"计分。
  现在显式 UTF-8 + `errors="replace"`,且**任何** error 一律记 ERR("没测到"),
  不再伪装成 TN/FN。④ 默认端口 8896 落在 Windows 动态保留段的惯用区间(179 的
  教训)→ 迁 18896;新增 `--sample N` 确定性分层切片、被比工具版本戳,以及
  `engine_fingerprint_start/end` —— 我方每条用例都是新起子进程重新 import 引擎,
  树在动的时候逐例数字没法归因,本轮两次作废的 run 就是靠它确认的。
- **依赖双源治理(`requirements.txt`,2026-10-01)**:改为 `-e .[dev,async,ast,api]`
  单行委托,版本约束只留 `pyproject.toml` 一处。此前它把 aiohttp / playwright /
  flask / esprima / pytest* 全部平铺成必装,与 pyproject 的 core + extras 分组
  **语义不一致** —— 两条安装路径装出来的环境不是同一种(按 requirements.txt 装
  会连 dev 测试依赖一起装上)。比文档原建议的 `-e .[dev]` 多带三个 extra,是为了
  与旧文件的**实际安装结果等价**,避免治理顺手把别人的环境降级;刻意不含
  `headless`,因为 playwright 还需 `playwright install chromium`,CI 与 README 都
  把它当独立可选步。已用 `pip install -r requirements.txt --dry-run` 验证可解析
  (`Would install xssentinel-1.0.0`),四个 extra 名与 pyproject 逐字核对无缺失。
- **死代码清理(2026-10-01)**:删 `tests/test_param_miner.py::_crawl_self`
  (重构残留 —— 同一个类里两个真实测试各自内联构造 fake,全库零调用方;删后该
  文件 21 例全过);`tests/_test_coverage_demo.py` → `dev/coverage_demo.py`,并把
  它自带的端口 **8898 → 18456**(8898 正落在 Windows 保留段 8810-9109 内,与上条
  端口迁移是同一个坑);`dev/verify_*_20260902.py` 三个一次性验证脚本归档进
  `dev/attic/`。
- **sandbox.py 第一刀拆分(纯移动,docs 1.3)**:2395 行 → `sandbox_common.py`
  (136 行,两边共用的 Node / Doc / VOID / serialize_text 等 7 个名)+
  `sandbox_parser.py`(1125 行,`_Parser` 与其 32 个专属表)+ `sandbox.py`
  (1320 行,判定半边与 CLI)。依赖严格单向 `common ← parser ← sandbox`,无循环。
  选**兄弟模块**而非 `sandbox/` 包(沿用 `scanner.py` + `scanner_crawl.py` 的既有
  惯例),是为了**外部 import 路径一行不改**,包括 `benchmark/probe_svg_case.py`
  直接引用的私有名 `_SVG_ATTR_CASE` / `_MATHML_ATTR_CASE`,以及 `probe_breakout.py`
  读的 `sandbox.FOREIGN_BREAK`。
  搬运过程中识别并修掉三个"搬家伤":① 定义上方的 `#:` 来源注释会随行区间被丢掉
  (第一版丢了 362 行,而那正是写着"MEASURED, not recalled from the spec"和数据出处
  benchmark 的部分);② 文件尾的 `if __name__ == "__main__":` 不属于任何
  def/Assign,第一版直接删掉了 `python -m xssentinel.core.sandbox` 这个 CLI,
  **而没有任何测试发现**;③ 分区顺序必须**先取 common 闭包再划 parser**,反过来会让
  `serialize_text → NO_ESCAPE_TEXT` 变成 common 对 parser 的反向依赖,直到运行时
  才炸 `NameError`。验收:`ruff check .` 全绿、引用 sandbox 的 12 个测试文件
  **174 例全过**(与拆分前基线逐条一致)、CLI 实跑通过(`state=LIVE`)。

## [1.0.0] - 2026-09-29

首个正式版本。以"检测维度最全、架构最干净、最易扩展"为定位的多层级 XSS
检测框架。

### Added

- **双流水线引擎**:sync(线程池)与 async(aiohttp)两条扫描管线,192 例
  精度矩阵双引擎对齐(async f1=1.000,TP108/FP0/FN0);`--headless` 真无头
  确认双引擎同等可用(async 走专用线程池 + 重放三元组去重,range4 实测
  browser-confirmed 23/23)。
- **九层检测体系**:反射探测、WAF 自适应绕过(23+ 变形家族 REGISTRY)、
  DOM 静态污点 + JS AST 数据流、存储型(注入→展示页)、盲打 OOB
  (自托管监听器 / interactsh)、无头浏览器真实执行确认、模板 SSTI、
  框架 DOM sink(React/Vue/Svelte/Lit/Angular)、传输层(CORS / XS-Leaks /
  header / path / cookie / error-page)。
- **上下文感知注入**:20+ 种反射上下文分类,多反射点按执行优先级选主上下文。
- **场景 DSL**:Nuclei 风格声明式多步检测流;CSP nonce 泄露自动利用链。
- **输入面导入**:批量文件/stdin、HAR、OpenAPI/Swagger、Burp/ZAP 原始请求、
  被动代理(--passive,含可选 MITM HTTPS 拦截)。
- **六格式报告**:HTML / JSON / CSV / SARIF 2.1.0 / JUnit / Markdown,外加
  Burp XML 与 nuclei YAML 模板导出(按 finding 真实载体重放)。
- **HTML 报告统一设计系统**(`core/report_theme.py`):明暗双主题、严重度
  筛选/搜索/排序、payload 一键复制、可复现 PoC 目录、截图证据、覆盖率与
  合规映射章节;零外部依赖,离线可开。
- **verify-fix 复测 / diff 基线对比**:CI 友好的 PASS/FAIL 门禁语义。
- **benchmark 套件**:98 / 192 例精度矩阵、分批抗劣化跑法、range3(SQLite
  应用靶场)与 range4(React/Vue 真实框架 SPA 靶场)双引擎评分。
- **API 服务**(`--serve`,flask extra):任务化扫描、指标、通知;LLM 池
  (`--ai-report`)可选增强。
- MIT LICENSE、CONTRIBUTING.md、SECURITY.md。

### Fixed

- 版本号单一源(pyproject dynamic version;SARIF driver 版本不再硬编码)。
- fresh-clone 可复现:`report_theme.py`、`mxss_verify.py` 入库,本地
  git 排除项升入共享 .gitignore。
- CI benchmark-full / nightly-gate 补 `async` extra;esprima 版本下界对齐。
- HTML 报告自身不成为 XSS 载体:载荷全转义、仅 http(s) URL 可点击、
  客户端 JS 零数据插值(测试锁定)。
- markdown 报告的 GFM 表格注入与围栏击穿;UTF-7 语料条目编码错误;
  header 载荷交付 PoC 编码错位;XHR 去重泄漏(详见 AGENTS.md 178b)。

### Security

- LLM provider 密钥移出版本控制,仅保留脱敏模板。
- 全仓库密钥模式扫描通过(仅合成测试键)。
