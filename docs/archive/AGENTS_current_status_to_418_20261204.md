# AGENTS.md 当前状态归档：Phase 418 及更早（截至 2026-12-04）

从 AGENTS.md 的「当前状态」段原样移动而来（2026-12-04 文档瘦身）。
带日期的历史记录，保留不改；AGENTS.md 原位置留有指针。
最新状态仍以 AGENTS.md「当前状态」为准。

---

- **[Unreleased] / Phase 418(2026-12-04,FP 门与评分器同源)**:Phase 417 后全量门
  **331/332**,唯一红 `test_benchmark_fp.py`:2/81 负例(`neg-clobber-01/02`,
  Phase 411 改回 `innerHTML` 的 safe twin)被判误报——该测试自己抄了一份过滤
  条件,没走 `is_scored_xss`。两处改用统一判定;变异 1/1;单文件 94 passed。
  Phase 415 没抓到是因为那轮该文件被 loopback 健康门整文件跳过 82 例。
- **[Unreleased] / Phase 417(2026-12-04,dom_engine 拆分)**:`dom_engine.py`
  2620 → **1383**,搬出 `dom_assets.py`(941,JS 层)与 `dom_probes.py`(400,
  纯谓词)。**不拆成包**:测试 `monkeypatch.setattr(dom_engine, "get_shared_browser")`
  打补丁、类在本模块查全局名,包会让补丁静默落空。搬走的每个名字重新导出,
  `dom_engine.X` 公共面不变。搬运脚本第一版漏了 `AnnAssign`(`_ALL_BROWSERS`)
  与装饰器行(`@atexit.register`),被 ruff 抓出;第二版加「每语句恰好一次 +
  名字集合相等」校验。等价性:16 个纯函数逐输入相同;DOM 15 文件 165 passed /
  4 skipped(含全部打补丁用例)。预算 2880→1520 + `dom_assets` 1035。
- **[Unreleased] / Phase 416(2026-12-04,大模块纳入预算)**:新增
  `LARGE_MODULE_BUDGETS`——11 个 >1000 行、此前零测量的模块(`api/mcp_server`
  3234、`core/dom_engine` 2620、`__main__` 2268、`core/verifier` 1784、
  `api/server` 1619、`cli_runner` 1601、`core/sandbox` 1456、`core/report_ai`
  1191、`core/sandbox_parser` 1166、`core/csp` 1042、`core/passive_proxy`
  1031),上限=实测+~10%。覆盖由目录遍历派生(越过 1000 行未登记即红),
  三张表不许重叠;变异 3/3。**不改产品代码、不拆文件**。
- **[Unreleased] / Phase 415(2026-12-04,全量门 328/332 定因)**:Phase 411–414
  之后的首轮全量门。唯一本轮回归是 `test_fix_advice_coverage`(Phase 413 拆包
  后仍 `open(core/report.py)`)→ 改为遍历包并去 future-import 后拼接,变异 1/1
  (跳过 sarif → 4 红)。另 3 个红逐个定因:`test_p27_api` 单跑 87 passed(批内
  loopback 超时)、`test_phase209_spa_route_delivery` 单跑 4 passed/31s(批内
  2×540s 超时,4 个浏览器文件抢 CPU)、`test_spa_stored_persistence` 在 pre-412
  工作树上同用例同错(本机 Playwright loop-leak)。**等效 331/332,不宣称原生
  PASSED**;skip 110 / 14 文件,其中 2 个整文件零贡献。精度门同轮双引擎 PASSED
  (sync 36/0/28/0、145.7s/330s;async 36/0/27/0、1 SKIP、302.8s/350s,零重试;
  墙钟随负载变化,不作性能声明)。
- **[Unreleased] / Phase 414(2026-12-04,HTML 报告写不出)**:`dom_dynamic_finding`
  把裸探针标记存进 `proof`(字符串),HTML 摘要行却按 dict 读
  `(d.get("proof") or {}).get("viewer_url")` ⇒ 任何含 DOM finding 的扫描
  `-f html` 都 `AttributeError`、exit 3、不落文件,自 `a57b71f`(2026-10-17)
  起七周无人发现(报告测试只喂 `proof=None` / dict)。改 `isinstance` 判定;
  守卫 2 例(真实形状 + 7 个导出器逐个不假设 dict),变异 1/1;8 种格式端到端
  全绿(html 56,097 字节)。
- **[Unreleased] / Phase 413(2026-12-04,report 拆包)**:`report.py` 1630 行 8 种
  格式拆成 `core/report/` 包(最大模块 394 行),纯 AST 切片搬运,36 个顶层块各
  出现一次;9 个出口对新旧实现对同一批 finding **逐字节相同**。拆出两处静默失效:
  ① 函数内 `from . import compliance/fix_advice/report_ai` 拆包后指向包自身,
  ImportError 被 `except Exception` 吞掉,HTML 静默少一节 → 改 `from ..` 并加
  禁单点导入守卫;② `[tool.setuptools] packages` 显式列表缺新子包,wheel 会漏
  → 补上并加派生守卫。新增 `REPORT_BUDGETS` 与 6 条包守卫,变异 4/4。
  **已知红**:html 端到端因 `proof` 为字符串时崩溃(自 `a57b71f` 2026-10-17),
  下一轮修。
- **[Unreleased] / Phase 412(2026-12-04,预算文档同源)**:Phase 356 抬预算到
  2650/1200 时,`BUDGETS` 改了而 AGENTS 规则句与 ARCHITECTURE 组合表仍写
  2400/1100,八周无人报警——旧守卫 `test_doc_points_at_this_gate` 只测文件名
  出现过,没测数字。两处复述改正;新增 `test_docs_quote_the_budget_table`,
  期望串由 `BUDGETS` 拼出,抬预算而散文不同步即红(变异 2/2:文档回退 1 红、
  预算抬高 1 红,字节还原 5 绿)。邻接 61 passed、ruff 零。
- **[Unreleased] / Phase 411(2026-12-04,hygiene 通道)**:§8.35 的待拍板项定案为
  「独立 hygiene 通道」——`tt_no_policy` / `tt_policy_unused` 进报告、不进 XSS
  判定。`Finding.__init__` 默认 `category="xss"`(约 40 个构造点不逐个改,新
  finding 不会静默进错通道);runner `_is_detected` 三处过滤 hygiene;JSON 用
  `xss_count`/`hygiene_count`,HTML 加 badge+卡片,CSV 末尾追加列,SARIF/JUnit
  不导出,Markdown 单列 `## Hygiene Notes`;MCP `_compact_finding` 保留
  `category`。**靶场恢复真实形状**:`_CLOBBER_SCRIPT` 从 `dl.href` 改回
  `dl.innerHTML`(当初为躲 TT 层才写成 href),三条 clobber 复测 TP/TN/TN。
  端到端:literal innerHTML 的 safe 页 ⇒ `xss_count=0 / hygiene_count=1`、
  1 条 medium hygiene、判 `(False,0)`。守卫 12 + 变异 3/3(3 红 / 1 红,字节
  还原后 12 绿)。门禁 quick 双引擎 PASSED(sync 36/0/28/0、0 SKIP、146.1s/330s;
  async 36/0/27/0、1 SKIP、211.7s/350s)。async 首跑 471.5s FAILED 系浏览器超时
  重试(270s 不进逐例耗时却进性能预算),同树复跑与 HEAD A/B 均 211.8s ⇒ 环境
  事件非回归;该口径缺陷记入 §8.42 遗留。**待办**:REST 聚合 `hygiene_count`。
- **[Unreleased] / Phase 410(2026-12-04,全量门 4 红收口)**:
  把「全量门口径从 2026-11-04 的 274 文件刷新到当前树」先当测量做:修前
  `run_all_batched.py --jobs 4` **326/330**,4 个失败文件。三类定因:
  ① Phase 409 回归 8 例——`_scan_raw` 硬访问 `session.cookie_jar`,
  测试替身没有该属性,`_CountingSession.__getattr__` 转发后 `AttributeError`,
  scan 在首请求前死;修 `getattr(session, "cookie_jar", None)`,与 Phase 409
  自己写的「jar 缺失非致命」对齐。② Phase 408 判定变更后过时载体 2 例——
  `test_phase362` 的 UTF-7 正例用 `div[onstart]`,而 408 已用真 Chromium
  定它 inert;换 `onclick`,gate 判据与负例不变。③ 环境 stderr 污染 2 例——
  `test_phase360_cli_compat` 断言 `--version` stderr 为空,而 `PYTHONPATH`
  注入的 sitecustomize 每次启动写 PermissionError;清空后转绿,产品/测试不改。
  变异 3/3(`getattr` → 硬访问:8 红;字节还原:23 绿)。门禁修后
  **330/330 全绿,exit 0**,470s,**skip 13 例 / 6 文件**(2 个整文件零贡献)、
  0 个文件需要单跑复验;证据 `full_gate_20261204{,_after}.log`。
- **[Unreleased] / Phase 409(2026-11-26 / 12-01,async headless 重放继承 live jar)**:
  按 Phase 403 自己写的「要改须先拿认证靶场 A/B 量出真漏报」执行了同宿主对照,
  把「aiohttp/requests 架构差异」定谳**收窄**为可修缺口:async 每 scan_target
  只有一个 ClientSession(不是每请求新建),但 live jar 从未交给外层 headless
  wrapper。修后 localhost `async:bootstrap_vulnerable`
  browser-refuted→**browser-executed**、headless `[]`→`[sid]`,该臂请求数
  **9→9**;sync 与全部对照逐位不变。IP 源 async 仍检不出,实测为 aiohttp
  3.14.5 `_unsafe=False` 拒收 IP 源 Set-Cookie,**单列为依赖事实**。守卫 8 +
  变异 3/3 + 邻接 70p/0skip。门禁:quick 双引擎原生 PASSED(sync 36/0/28/0、
  0 SKIP、141.5s/330s;async 36/0/27/0、1 SKIP、144.8s/350s);full 原始均
  FAILED(sync 112/0/81/1、async 105/0/75/2 + 12 SKIP),3 个失败 case repro
  3/3 clean ⇒ 等效 113/0/81/0 与 107/0/75/0,**不宣称 full 原生 PASSED**。
  证据 `phase409_cookie_ab_evidence_20261201.md`,§8.41。
- **[Unreleased] / Phase 408(2026-11-24~25,onstart 11 个过判形状归零)**:
  承接 401 定谳,同一 15 臂语料在提交树 `b3a7239` 复测:修前 11 verifier-only、
  修后 0,controls_valid=True、oracle error 0。`INERT_HANDLER_PAIRS` 由单个
  marquee pair 扩为实测 10 宿主 × onstart 精确 pair;不做全局黑名单,未测宿主
  与其它 handler 不动。守卫 8 + 变异 3/3 + 邻接 145p/0skip。full sync 原始
  两轮因 loopback 劣化 FAILED,8 个失败 case repro 8/8 clean ⇒ 等效
  113/0/81/0;full async 106/0/73/0 + 3 超时 repro clean ⇒ 等效 107/0/75/0、
  12 SKIP。quick 双引擎原生 PASSED(性能 136.0s/330s、135.6s/350s)。
  **原始红与 repro 等效同时报,不宣称 full 原生 PASSED;full 性能 UNBUDGETED/
  劣化期不可比**。证据 `phase408_gate_evidence_20261125.md`,§8.40。

- **[2.2.1] / 交付收口轮(2026-11-23)**:把悬在未提交树上的 Phase 400–407
  (11-17~21)按依赖闭包拆分入库,定版 **patch 2.2.1**(全部为缺陷修复/测量
  工具,无产品契约破坏;404 竞品 runner 属 benchmark 工具非产品能力)。
  收口动作:CHANGELOG 补 **400-headless** 条目(此前缺失)、390–398 明细
  归档回 `[2.2.0]`(该节早已声明随版发布却留在 Unreleased);OPTIMIZATION
  两个 §8.31/§8.32 重号顺移为 §8.33–8.38 并同步全部交叉引用;
  **Phase 400 编号撞车**(GET 缓存写条件 `4339e8e` 与 headless 认证重放
  两条独立流)如实记账、不追溯改名,以标题后缀与文件/提交为准。
  凭据处置:`benchmark/results/llm_state.json`(运行期状态)与
  `llm_local_glm53_20261119.json`(含真实 API key)进 .gitignore;
  DVWA AI 报告证据中的 key 为产品自身脱敏形式(`sk-369***f3cb`)可入库,
  16 份报告与脚本/交接文档逐一 grep 确认无完整密钥/PHPSESSID。
  v2.2.0 补 tag(399 终树 `fddff54`),v2.2.1 打终树。**门禁数字见
  CHANGELOG [2.2.1] 验收节与 OPTIMIZATION §8.39**。
- **Phase 407(2026-11-21,async 无反射 L1 穷举收敛)**:全量 async 20564
  请求 vs sync 7915(2.6×)定位到无反射参数 fall-through 满预算 ladder。
  修法严格解耦:独立信号 `marker_absent` 只把 `_build_probe_candidates`
  的 cand_budget 14→3,**绝不进 `marker_escaped` 总开关**(第一次折叠尝试
  致反射正例 pos-elem-01/neg-filter-01 FN,单 case repro 2 分钟抓出、
  完整回滚);另补 sync 的 `find_prefix_encoded_marker` 零请求保底。
  无反射 case 245→~96 请求、检出不变,反射正例请求逐位不变。守卫 5 +
  变异 3/3。**债**:async 分批全量门只跑 71/194(loopback 劣化,原 runner
  重试放大成 19h hang),交付轮补跑;性能墙钟劣化期不可比不宣称提速。§8.38。
- **Phase 405(2026-11-20,onload 资源加载失败高估修复)**:真 Chromium 148
  探针证明 onload 只在资源真正加载成功时触发(无效 scheme/相对 404/空 src
  全走 onerror)。sandbox 仅对资源元素 onload 的 src 带**显式不可加载
  scheme** 降 inert;onerror/相对/绝对/data/blob/iframe 无 src/svg onload
  一律不动。守卫 15 + 变异 3/3 + 全量 194 双引擎质量门绿(async 性能
  860.9s/840s 超 2.5% 如实记——请求量 2.6× 是本机 async 吞吐边界非回归)。
  竞品 M1 原 2 例 overstated 复测归零。§8.37。
- **Phase 404(2026-11-20,竞品测试文件三类接入)**:6 家竞品源码按资产形态
  分流——payload 库 1516 条带来源实测(M1 1884 页 missed 0 / overstated 2,
  后者由 405 修)、官方靶用例记录不打分、单元测试只做契约对照不转嫁分数。
  E2E 4 臂:baseline/XSStrike 7/7、dalfox/XSSer 6/7(竞品载荷集覆盖差异,
  非我方检测回归)。事实表非分数,不与 194/XSSMaze 并列;runner
  `benchmark/run_competitor_corpus.py` + 守卫入库。§8.36。
- **Phase 403(2026-11-19,证据分级修真)**:`llm_propose` 改走
  `findings._grade_evidence` 唯一权威——真浏览器弹窗确认不再被标最弱的
  `model-only`。async cookie「不等价」定谳为 **aiohttp/requests 会话生命
  周期架构差异**(async 每请求新建 session,jar 本就不跨请求),不是可修
  adapter 漂移,不改;要改须先拿认证靶场 sync/async headless A/B 量出真
  漏报。§8.34。
- **Phase 402(2026-11-19,三项零争议收口)**:MCP `_abs_http_url` scheme
  白名单(`file://`/`gopher://` 不再进 `page.goto`)、截图只在 confirmed
  采集(反证路径不再白吞 2MB 含会话数据的图)、DVWA PHPSESSID 改写到系统
  临时目录 + .gitignore 兜底 + 不回显。判定层零改动。§8.33。
- **Phase 401(2026-11-18,onstart 悬案定谳)**:Phase 391「证据冲突」定谳为
  **假冲突**——XSSMaze level5 真页面是纯静态 `<div #{query}>` 无脚本无派发
  (拿真源码核实),Phase 362 那条 marquee onstart 是 `browser-unavailable`
  从不是浏览器执行。有效对照(load+hover)复测:三个 onstart 形状浏览器
  全不执行而 verifier 全确认。**定谳≠修复**:扩 `INERT_HANDLER_PAIRS`
  覆盖其余 11 形状属判定语义变更,**仍开放**,须独立轮 + 对照矩阵 + 全量门。§8.32。
- **Phase 400-headless(2026-11-18,认证重放注入会话 Cookie)**:
  `verify_headless` 无 cookies 参数 + 调用方只传 headers( Cookie 在
  `session.cookies` 不在 headers)⇒ 浏览器重放撞登录墙、诚实 high 被误判
  `browser-refuted`。修:`session_cookies()` 唯一收口、`_browser_cookie_entries`
  合并显式 cookies 与 Cookie header(拆 `;`、按 name 去重)、Cookie 剔除后
  Authorization 存活、POST `data=`→`form=`;sync 3 点 / async / MCP
  verify+propose / llm_propose 全链透传。DVWA high 真靶
  browser-refuted→**browser-executed**;全量 194 双引擎绿(11-18)。
  交接 `docs/PHASE400_HANDOFF_20261118.md`。
- **Phase 400-cache(2026-11-17,`4339e8e` 已推送)**:`Requester.get()`
  缓存**写**条件漏 `not headers`(读条件有)⇒ canary 被弹回登录页时把
  LOGIN 写进裸 URL LRU,之后所有默认裸 GET 静默读脏页。修源头一处保护
  所有读者(396 读者侧修复保留作纵深);仅 sync(async 无此 LRU)。§8.31。
- **开放项(2026-12-01)**:① 默认模式是否开浏览器自证(handoff §6 P1,
  **需拍板**);② `trusted_types_no_policy` 算不算 finding(§8.35 三选项,
  **需拍板**,改报告契约连带 benchmark 分母);③ async cookie「架构差异」
  **已由 Phase 409 收窄并修复**,不再是开放项(剩 IP 源边界见 ⑥);④ async
  全量官方性能判词(待 loopback 稳定期补跑);⑤ PyPI Trusted Publisher、
  wsl.exe 解封(XSSMaze 复测前提)——归属者外部待办;⑥ async 对 **IP 源**
  目标是否放开 aiohttp `_unsafe`(默认拒收 IP 源 Set-Cookie ⇒
  `http://<IP>/` 认证扫描在 async 下拿不到会话,**需拍板**,本轮只测量未改)。
  onstart 11 形状已于 Phase 408 修复,不再是开放项。
- **[2.2.0] / Phase 399(2026-11-17,REST `dom_engine` 值域校验——BREAKING)**:
  闭合 §8.28/§8.29 连续两轮记下的「REST 对 `dom_engine` 无值域校验,
  `bogus` 202 直通并静默构造真 Chromium」(与 397「off 被忽略」同族)。
  **先量再修**:同一量具 12 臂调真实 `_handle_create_scan`,修复前基线
  沿用 Phase 398 带日期快照(本轮不伪造基线)。修法:值域从 MCP
  `_TOOL_SCAN_SCHEMA` enum 读取(lazy import 避循环,**不在 REST 手抄
  第五份**),大小写不敏感归一复刻 MCP `_check_type`,非法值 400
  `invalid_request` 不再到 Scanner。守卫 6 例(含 AST 断言 REST 无
  字面量重声明 + REST/MCP 逐位一致)+ 变异 baseline 绿→2 红→还原绿
  + 邻接 138p/7s + ruff 零基线。**版本**:BREAKING + minor 2.2.0
  (operator 裁决;注意与 Phase 383 走 major 的先例有意偏离,依据影响面
  为零)。**quick 双引擎 strict gate 本树重跑全绿**:sync
  36/0/28/0(0 SKIP)、async 36/0/27/0(1 SKIP),FP0/FN0/ERROR0、
  性能预算 PASSED;全量未单独重跑(只改 REST 边界,398 full 仍成立,
  不冒充 399 全量)。环境事件:TEMP 指 system temp 时扫描子进程报告
  写入被拒致反复重试「满 CPU 无结果」,TEMP/TMP 指到
  `.cache/xssentinel/tmp` 即恢复(159s)。事实表
  `benchmark/results/phase399_rest_dom_engine_20261117.json`,
  详见 CHANGELOG `[2.2.0]` 与 OPTIMIZATION §8.30。
- **[Unreleased] / Phase 398(2026-11-15,CLI `--dom-engine off` 契约对齐——N 处声明收口)**:
  承接 397 明确留下的观察项(§8.28「本轮不扩 CLI 面」)。**先量再修**:
  `dev/_p398_contract_probe.py` 用真实入口量 5 值 × 5 面(CLI
  `build_parser` 的真实 action、MCP 真实 schema、REST 真实
  `_handle_create_scan` + 只回答 `create`/`start` 的替身、两侧真实
  `_resolve_dom_engine()` 哨兵、中英 README),事实表
  `benchmark/results/phase398_dom_engine_contract_20261115.md`。
  **`off` 被 CLI 以 `invalid choice` 拒(rc=2)而 MCP 接受**;中文
  README 只列三个值。**量出记账外的一处**:REST 对 `dom_engine`
  无值域校验,`bogus` 也 202 直通 `Scanner` 并静默构造真 Chromium
  (与 397 修掉的「off 被忽略」同形)——收紧会拒绝今天被接受的
  请求,**列独立一轮,本轮不修**。修:`__main__.py` choices 补
  `off` + help 对齐 MCP 描述,中英 README 同步用法;**不改默认值
  `auto` / 判定层 / 语料 / 预算 / REST 契约 / 其它 CLI 参数**,
  只增合法值 ⇒ 新增能力非 BREAKING。**同一量具复测**(另存
  `...after...` 不覆写修复前证据):`off` 从拒 → 接受、`bogus`
  仍拒、default 不变,MCP/REST/core 逐位不变,真实 CLI 子进程
  rc=0 / rc=2 / `--help` 显示四值。守卫
  `tests/test_phase398_dom_engine_contract.py` **6 例**(从真实
  parser / MCP schema / README 花括号读值域断言三处集合相等、
  集合增删即红、真实 `parse_args` 接受每个声明值、两侧解析器对
  每个值逐位一致、两处描述都解释 off、英文同步;「两边都认」
  不引入豁免名单)+ 变异 `dev/phase398_mutations.py` **4/4**
  (CLI/MCP/中英 README 各删 off,baseline 绿→mutated 红→
  restored 绿,字节还原)。`README.en.md` 故意不列全量值域以避免
  第五处声明。**仍开放**:REST `dom_engine` 值域校验(独立轮)。
  四档 strict gate / range4 / ruff 数字见 CHANGELOG Phase 398 验收节;
  range3/邻接组/全量分批门本轮未跑(只改 CLI choices 与 README,
  不碰判定层/语料/预算/REST),理由与口径同见该节。
- **[Unreleased] / Phase 397(2026-11-15,`dom_engine="off"` 契约修复——parity 红门归零)**:
  396 留下的第二个红门(parity 全矩阵 `pos-sri-01`)定谳并关闭,**同时推翻
  396「390–395 期间某轮使其复现 / 环境时基观察项」的定性**。8 臂同量具
  对照(`benchmark/results/phase397_bisect_20261115.json`):把 2.1.0 以来
  改过的 4 个产品文件**全部**还原仍分歧且逐位一致,只有两侧补 `off` 分支
  的 `off_fixed` 臂收敛 ⇒ 与版本无关。根因是**公开契约从未实现**:MCP
  input schema 白纸黑字写 `"off" disables the DOM layer`,`AsyncScanner`
  默认就是 `off`,而 sync / async 两份手写 `_resolve_dom_engine()` 只处理
  `static`/`auto`,`off` 直接落到 `DynamicDomAnalyzer` 构造 ⇒ operator
  说「不要浏览器」,只要 Playwright 可导入照样跑真 Chromium;sync 侧被
  Phase 353 `_browser_pointless` 门掩盖、async 无此门(390 已记账的
  设计),一侧暴露 —— 同一族「同一契约手写两遍」。390 测到「不复现」
  是那次浏览器构造失败被 `except Exception` 吞掉(`available()` 只查
  `find_spec`),时基成分来自这里,但触发开关是可修契约而非不可控噪声。
  修:两侧各补 `if de == "off": return None`(不改默认值、不改 CLI/MCP
  默认 `auto`、不改 353 门 / 判定层 / 语料 / 预算 / CLI 契约)。
  **行为面勘误(全量门实测)**:`AsyncScanner` 默认就是 `off`,隐式路径
  同样受影响,不是初稿写的「只在显式 `off` 时」;产品 CLI/MCP/REST
  显式 `auto`、`evidence_shape_sweep` 显式 `static` 不受影响,full
  194 双引擎验证 `auto` 路径不变。守卫 6 例(哨兵 analyzer 把「是否
  构造浏览器」与本机 Chromium 可用性解耦;第 6 例源码级钉住三个 DOM
  交付守卫的 async 构造点必须显式 `auto`)+ 变异 2/2
  + 邻接 65 passed / 0 skipped;事实表
  `benchmark/results/phase397_dom_engine_off_20261115.md`。**两处刻度自
  纠正**:事实表曾引用不存在的 `phase397_sri_control_*.json` ⇒ 改注为
  396 带日期的 `phase396_sri_control_20261115.json`,不冒充本轮产物;
  守卫 docstring 的「7 arms」⇒ 7/8 臂(第 8 臂 `off_fixed` 收敛)。
  **全量分批门首轮 315/319 / RC=4 / skip 13 例 6 文件**:3 个红是
  **真回归**(`test_phase215` / `test_phase209` / `test_phase214` 的
  async 臂直接构造 `AsyncScanner` 用默认 `off` 却断言 `dom_dynamic`),
  A/B 三臂(红→绿→红、字节还原)定谳 **FIX-CAUSED**,修法只给三个
  测试构造点补 `dom_engine="auto"` 与 sync 臂对齐、复跑 14p/0s;
  第 4 个红是 `PYTHONPATH` shim 的 `sitecustomize` 权限错误污染 CLI
  stderr 断言,清空后单文件 34p/0s。**仍开放**:CLI `--dom-engine`
  choices 无 `off` 而 MCP schema 有(同一契约两处声明的既有漂移),
  本轮不扩 CLI 面。**修后全量门重跑 319/319 文件绿 / 470s /
  0 失败 / skip 13 例 6 文件(2 整文件零贡献)**,与首轮 315/319
  一起报;四档 strict gate、parity 门转绿与**环境事件**见
  CHANGELOG Phase 397 验收节。带日期的 396 / 390 原文保留不改,
  以本条与 Phase 397 勘误为准。
- **[Unreleased] / Phase 396(2026-11-15,NodeGoat 存储流——零请求静默退出归零)**:
  395 记账 (c) 的推测**推翻**:真实 CLI 入口打点证明 `_send` 从未被调用,
  stored pass 确实跑了,是页面抓取 `cache_get=True` 命中**被污染的 GET LRU**
  (L8_cookie canary 合法弹回的 7208 字节登录页 200 被按 URL 唯一 key 缓存)
  ⇒ `discover_write_faces` 只见登录表单 ⇒ `faces=0 / ran=0`。修:该处改
  `cache_get=False`,与 `scanner_stored.py` 所有 view GET 一致(同一契约手写
  两遍家族漏掉的那一份)。**同一量具四臂**:baseline 3 findings→真实产品
  改动后 4 findings,层集合多出 **`stored`**,认证页存储型 XSS 端到端打通。
  395 记账 (a)(预算耗尽跳过 stored-auto)在 `--max-requests 12` 下**未复现**
  (47 次 BudgetExhausted 被层内消化,异常没冒泡置 `stopped=True`),不动预算
  语义、不宣称已修。守卫 4 例 + 变异 1/1 + 邻接 59p/3s;事实表
  `benchmark/results/phase396_stored_flow_20261115.md`。终树电池数字与
  **两个红门的如实交代**见 CHANGELOG Phase 396 验收节。
- **[Unreleased] / Phase 395(2026-11-15,parser 收口轮——最后一行漏报归零)**:
  394 留下的唯一语料漏报(polyglot 级联嵌套)根因实锤:**`<!-->` /
  `<!--->` 是 WHATWG 13.2.5.6 的空注释立即闭合**(abrupt-closing-of-
  empty-comment),旧规则只认 `-->`/`--!>` 结尾,把 `/*<!-->…` 之后的
  全部余量当未终结注释吞掉——`<K/contentEditable/autoFocus/OnFocus=…>`
  在解析树里根本不存在。修:`<!-->`(i+=5)与 `<!--->`(i+=6)立即闭合,
  `<!--x` 未终结语义不变(带 note → judge 走 unknown 诚实延迟)。
  **同一量具复测(r5)**:missed 1→**0**(understatement 2.1%→**0.0%**),
  overstatement 0.34%(7 行 handler-执行-但-无-对话框,口径边界非缺陷)
  ——**分类器在 202 向量 × 12 上下文上与 Chromium 对话框 oracle 完全
  对齐**,unknown 190 为诚实延迟。守卫 `test_phase395_empty_comment.py`
  4 例 + 变异 1/1。**NodeGoat 存储流调查(记账,不修)**:394 cookie
  粘性修复后端到端会话存活已验证(jar 单值 pin、主扫描认证成功),但
  存储检测仍未触发——trace 定位三个独立机制:(a) 预算耗尽时 stored-auto
  整段被跳过(间歇),(b) L8_cookie canary 合法弹回一次(设计行为,394
  回 assert 已恢复),(c) auto fetch 零请求静默退出(`_send` 未抛,
  逐请求打点 40 行在案)——stored-auto × 预算 × 认证交互网,**独立
  一轮**。§8 项 8–11 复核:已在 Phase 383–385 全部收口(#8 已做、#9
  评估为不做、#11 NO ECHO),无新工作。环境:NodeGoat 门禁端口随排除段
  漂移(18946 今日 10013 → 改 20506),run_nodegoat 内部烤页服务改
  port 0。终树电池数字见 CHANGELOG Phase 395。
- **[Unreleased] / Phase 394(2026-11-15,验证驱动综合优化轮——三流)**:
  承接 392/393 的验证结果,一次收口。**①勘误**:392 的 CLI 缺陷候选
  「`--batch -o FILE` 静默无输出」**撤销**——干净实验实测为 Phase 88
  设计行为("Report path **or directory** for --batch":带扩展名时每目标
  报告写入 FILE 父目录,392 轮当"残渣"删掉的 `http_127.0.0.1_18946_*.json`
  就是那些报告,当时只检查了 FILE 本身);契约由
  `test_phase394_cli_batch_output.py` 钉住。**②Fixed:`-b` 会话被探针
  Set-Cookie 静默顶掉**(候选②):`Requester` 构造时快照操作者 cookie,
  `_send`(两引擎唯一请求收口)每响应后回 assert;未 pin 的 jar 照常
  采纳新 Set-Cookie(回归钉),刻意重登录走全新 Requester 不打架。
  **③Fixed:sandbox 分词器 invalid-first-character 恢复**(WHATWG
  13.2.5.1,`<<SCRIPT>` 语料行 oracle 弹窗而 sandbox 报 inert 的根因):
  `<` 后非字母非 `?` 只吐 `<` 文本并重新消费;宿主 iframe 加入可聚焦
  集合(srcdoc 引号 breakout 后 autofocus/onfocus 落在 iframe 上,实测
  弹窗;`<frame>` 未测量故意不加)。**同一量具复测(r4)**:missed 3→**1**
  (understatement 2.1%→**0.69%**)、overstatement 保持 **0.34%**;
  最后一行漏报 = polyglot 级联嵌套,列下一 parser 轮唯一残余。验收:
  三流守卫 10 例 + 变异 3/3 + sandbox 套件 34 passed + requester 邻接
  29 passed + 终树电池(range3/range4 + quick/full strict 双引擎 +
  全量分批门)数字见 CHANGELOG Phase 394 验收节。
- **[Unreleased] / Phase 393(2026-11-14,判定修复轮,sandbox.py 五处)**:
  承接 392 量出的差距,按「测量 → 修 → 同一量具复测」落地。**先仲裁再修**:
  裁决探针证明 392 记录的"过判"族(svg onload 未引号属性/autofocus/
  animate onend)在浏览器里确实执行 ⇒ 392 的 r1 oracle(共享 context
  分块并发)自身有假 inert 偏置(169 争议行 14 行 inert→exec)⇒ oracle
  升级(每页独立 context + context 级对话框 + about: 放行)并全量重跑
  r2(2433 页 / 1003s;r1/r2/r3 备份,oracle 变量与 sandbox 变量分开
  归因)。真正成立的五类缺口全修:① token-less script 归属缺口 →
  **unknown**(defer;引擎恒带 token 不受影响,verifier.py:734);
  ② 空 src 的 onerror → live(旧"no load attempted"是推断,实测
  `<audio src/onerror>`/`<img src/onerror>` 都弹窗;src **缺席**保持
  inert);③ `<source>` 子元素启动 load → onloadstart live;④
  `<template shadowrootmode=open>` 是声明式 shadow root,内容不再按
  死区;⑤ contenteditable 使任意元素可聚焦 + 属性名大小写折叠(旧
  attrs 字典漏驼峰)。**同一量具复测(r3 = `--resandbox`,oracle 不动)**:
  overstatement 6.0%→**0.34%**(123→7)、understatement 12.4%→**2.1%**
  (18→3),其余走 unknown 诚实延迟(+124)。残余 7 过判 = handler 执行
  但无对话框(fetch/eval 型)+ srcdoc 引号解析分歧;残余 3 漏报 =
  解析器级 gap(`<<SCRIPT>`、srcdoc 属性续接等)——引擎 CLI 在去重页
  0 findings(烤页不在检出面上),**解析器不动,修复列下一 parser 轮**。
  验收:Phase 393 守卫 7 例 + 变异 5/5 + sandbox 邻接回归 69p/3s +
  range3/range4 行为契约 exit 0 + quick strict 双引擎全绿(sync 64
  scored 0 SKIP / async 63 scored 1 SKIP,FP0/FN0/ERROR0)。**环境新
  事实**:Windows 排除段已覆盖 18923–19822 连续区间(Hyper-V),传统
  门禁端口 18931/18932 与多数 18xxx 全 10013 ⇒ runner/oracle 默认改
  port 0 动态分配,range4 走 `XS_RANGE4_PORT=20504`;终树门禁(full 194
  双引擎 + 全量分批门)见 CHANGELOG Phase 393 验收节。
- **[Unreleased] / Phase 392(2026-11-14,外部测试语料轮,产品代码零改动)**:
  应「全方面找别的开源项目的测试来测本项目」——把五个第三方语料
  (PortSwigger 2026 cheat sheet、SecLists 六个 XSS 表、PayloadsAllTheThings
  四份、OWASP Filter Evasion、html5sec/Mario)的 **202 个唯一向量**逐条投进
  反射上下文,M1 用引擎 verify gate 的同一个 `judge(page, token="",
  sink="parser")` 分类,再拿真 Chromium load 态对话框逐页定谳(oracle
  1146s / 2635 页,控制页健全性不过就 ABORT 不发布);重算后
  **understatement 13.0%(16/123)、overstatement 6.5%(134/2067)、
  activation_inert 234 单列**(href-javascript: 的 load 态 inert 是诚实
  语义)。可行动差距已量出:script 体无编译检查即判 live(x97,最大
  over-statement 族)、srcdoc 整文档解析(x19)、audio error/loadstart
  事件、声明式 Shadow DOM slot onslotchange、可选链 `alert?.(1)`
  (本条差距清单的归因随后被 Phase 393 仲裁修正:最大过判族实为
  token-less 归属缺口 + r1 oracle 假 inert,见上条)。
  M2 上下文孪生页端到端:**vuln 8/8 high 检出、context-correct 安全孪生
  4/4 干净**(naive 转义 href 孪生被报 high 是引擎对、孪生错——HTML 转义
  不中和 javascript: URI,与 367/369 同课);同台事实表:nuclei 8/8 检出
  且安全孪生 0 误报(0.4s/例)、dalfox 0 检出(2 例 45s 超时)。M3 接入
  **OWASP NodeGoat**(官方 zip+官方种子,本机无 Docker/WSL/Java11+/PHP
  下唯一可跑的真实第三方应用):官方源码答案键 + oracle 定谳 7 形状
  (5 exec / 1 inert=marked sanitize 实测 / 1 activation),引擎带
  `-b` 会话实际扫的是登录页(**探针 Set-Cookie 污染 jar 顶掉操作者会话**,
  认证静默丢失家族),dalfox/nuclei 事实行全 0。**两个 CLI 缺陷候选**
  已实测记录:`--batch -o FILE` rc=0 且无文件无 stdout(静默无输出)、
  上述 cookie jar 污染;本轮只记账不修(修要走自己的门禁轮)。
  (候选①随后被 Phase 394 **撤销**:实测为 Phase 88 设计行为——每目标
  文件写入 FILE 父目录,当时只检查了 FILE 本身;候选②由 Phase 394 修复,
  见上条。)
  h5sc/vectors.txt 与 SecLists XSS-Vectors-Mario.txt 实测同一捆绑,
  只采一份不重复计数。证据 `benchmark/results/phase392_external_corpus_20261114.{json,md}`、
  `phase392_nodegoat_20261114.{json,md}`;守卫 `tests/test_phase392_external_corpus.py`
  + `test_phase392_nodegoat.py` 共 **24 例**,变异 `dev/phase392_mutations.py`
  **8/8**(其中三例先暴露守卫盲区:改数据定义不影响冻结证据,改为源码级
  钉子后全过);首轮测量代码两处自我纠正(classify 拆 activation_inert、
  script_dq 退出 escaped 孪生)以 `--recompute` 重算完成,原始测量行未变、
  弃用行留档 `recompute_discarded`。**不与 XSSMaze/194 矩阵/bWAPP/Juice
  Shop 任何数字并列**;nodegoat 运行期向靶场写入 1 条 memo + profile 覆写
  (runner 内已披露)。
- **[Unreleased] / Phase 390(2026-11-14,勘误轮)**:把 2.0.1 / 2.1.0 记下的
  parity 全矩阵 2/194「行为性分歧 / sync 侧潜在挖矿 FN」用四臂测量定谳为
  **量具缺陷**——opt-in 门给 manifest 声明无可见参数的用例塞了合成
  `q=probe`,触发 sync 的 Phase 353 自适应挖矿门而 async 无此门;换成
  runner 的真实形状(`params={}`)或任一文档化 env 逃生舱,双引擎逐位一致。
  另一例 `pos-sri-01` 的 `dom_dynamic high` 在 2.1.0 终树四臂**不复现**,
  不宣称已修、留作环境/时基相关观察项。只改 opt-in 量具
  (`tests/test_parity_full_matrix.py` 的 `_gate_params`,10 例受影响、
  184 例逐字节不变),**产品代码零改动**;守卫 + 变异 + 全量 194 复测数字
  见 OPTIMIZATION §8.21 与 CHANGELOG `[Unreleased]` 勘误。带日期的
  2.0.1 / 2.1.0 / §8.17 原文保留不改。**仍开放**:`pos-sri-01` 是否在别的
  树/环境复现(观察项)、`<div onstart>` 等未测形状、PyPI Trusted
  Publisher(归属者外部待办)。
- **2.1.0(2026-11-13,minor,交付轮)**:承接 Phase 387–389。按「新增能力走
  minor」定级(strict gate 新增墙钟预算维度),无破坏性变更。**387**:四档
  实测基线 + 推导 ceiling + 未测量组合一律 UNBUDGETED,守卫/变异/源码断言
  齐全。**388**:推翻 2.0.1 记下的「fn_net 2 个真 FP / L7 降档」——用
  finding 自己载荷 + 真 Chromium 的 72 臂矩阵证明 8/9 形状是真阳性,按
  原方案修会制造 FN;带日期原文用 `[Unreleased]` 勘误 + §8.17 旁注纠正,
  不改写历史。**389**:把唯一 verifier-only 的 `marquee/onstart` 在沙箱
  事实表标 `inert`,让既有 veto 收回确认;元素 × 属性 pair(不误伤
  Phase 362),语料集合不动;同量具重测 `verifier_only` 1→0、
  `true_detection` 8→8,全量 194 两档 FP0/FN0/ERROR0。逐项见
  OPTIMIZATION §8.18–8.20 与 CHANGELOG [2.1.0] 验收节。**仍开放**:parity
  全矩阵 opt-in 门 2/194 存量分歧、`<div onstart>` 等未测形状、PyPI
  Trusted Publisher(归属者外部待办)。
- **2.0.1(2026-11-13,patch,优化测试轮)**:承接 Phase 386——重跑
  Phase 334 窗口审计量出 `<svg><a xlink:href=javascript:...>` 被分类器误判
  `html_attribute_dq`,而 sandbox 的 `JS_URI_ACTIVATION` 早已按测量建模该
  sink(Chromium oracle 真实点击复测弹窗)⇒ 分类器把 `xlink:href` 并入
  URL 上下文(执行语义仍在验证器元素+属性表;非 anchor 的 xlink 形状
  假阳防护钉守卫)。svg_context 该死槽转激活类活槽。守卫 5 例 + 变异 1/1 +
  邻接组 54 绿 + 四档 strict gate 全绿 + 全量分批门 **305/305**(skip 13 例
  /6 文件,2 整文件零贡献)。同一测量轮以实测关闭三个遗留:Phase 334 死槽
  处置(引擎忠实口径重测 + oracle:无可换活向量,html_comment 候选为审计
  伪影)、Phase 251 UTF-7 href 遗留(fn_net fn_candidates=0)、§1.1 lint
  缺口(四目录全绿)。新记账:fn_net 的 2 个 polyglot FP 候选(浏览器证伪,
  L7 降档列下轮候选)、parity 全矩阵 opt-in 门 2/194 存量分歧(A/B 定谳非
  386 引入,sync 挖矿 FN 归因列下轮)。逐项见 OPTIMIZATION §8.17 与
  CHANGELOG [2.0.1] 验收节。
- **2.0.0(2026-11-13,major,交付轮)**:唯一遗留 P0 清零 + P2 评估收口。
  **#1 授权范围默认策略已由归属者拍板为 TOFU(首用钉定)** 并落地
  (Phase 383,`feat(mcp):` 提交):operator 启动时以 `--allow-host` /
  `XSSENTINEL_MCP_ALLOW_HOSTS` 钉定范围(或 `--allow-any-host` 显式回
  open 并强披露),默认首个**成功**的带 url 调用钉定其 origin,跨 origin
  调用拒绝且**零请求外发**;legacy 帧同拒;范围配置时 sync 重定向边界随之
  开启,被拒跳转入结果的 `boundary_stops`。**破坏性变更**:MCP 多 origin
  会话需显式配置,按版本策略走 major ⇒ 2.0.0(单靶工作流、CLI、REST
  `/api/v1/scans` 契约不变)。Phase 384 凭据回显审计结论 **NO ECHO**
  (守卫钉住),其 unreachable 臂量出并修复 `xssentinel_discover` 对不可达
  目标谎报成功的真缺陷(补 `_preflight`,Phase 327「假无发现」家族)。
  Phase 385 成功结果带 `run_id`/`elapsed_ms`(双通道同源),`budget_used` /
  `next_actions` 评估为不加、#9 评估为不做(P2 全部收口)。三个 Phase 各有
  守卫(13/4/5 例,0 skip)与变异对照(6/6、2/2、3/3),MCP 回归组全绿,
  ruff 全仓零基线。门禁实测数字记 CHANGELOG [2.0.0]「验收(交付轮)」,
  不在本文件复制。历史 tag 缺失已补齐(v1.4.2/1.4.3/1.4.4/1.5.0 +
  本版 v2.0.0);**PyPI Trusted Publisher 仍是外部待办(归属者在 GitHub
  仓库设置里配)**。
- **1.5.0(2026-11-12,minor)**:承接 Phase 372–381 的 MCP 接入面增量与
  Phase 382 的独立浏览器事实表。Phase 376 新增客户端超时协商、
  Phase 377 新增 2 个仅现代帧异步扫描工具,按「新增能力走 minor」定级;
  无破坏性变更(legacy MCP 帧逐字节不变、CLI 契约不变、判定层零改动)。
  `__version__` 与 CHANGELOG 最新章节同源,`test_doc_gate_parity`
  的版本守卫绿。**仍是 `[Unreleased]` 的旧条目已全部归入 1.5.0 章节**,
  文件顶部保留空的 `[Unreleased]` 段(守卫要求)。
- **交付轮收口(2026-11-12)**:5 个此前未跟踪产物按性质拆开——
  `benchmark/run_juice_render.py` + `juice_render_20261110.{json,md}`
  入库(Phase 382 事实表,守卫 `tests/test_phase382_juice_render.py`
  8 例,变异对照 baseline 绿 → 改 counts 红 → 字节还原绿);11-10 的
  两份 HTML 报告移进 gitignore 的 `benchmark/results/_local_archive/`,
  仅本机留档。Phase 382 的测量树是 `edfe91d`,**不是 1.5.0 终树**,
  只作外部效度补充、不冒充终树跑分。
- **交付轮发现的打包缺陷(已修)**:`pyproject.toml` 的 `data/*.json`
  通配把 gitignore 掉的 `llm_state.json` 打进了本机实测 wheel(同类
  `llm_providers.json` 含密钥,存在时也会被带走)——`.gitignore`
  对构建没有约束力。新增 `exclude-package-data` 与守卫
  `tests/test_package_data_hygiene.py`,把 `.gitignore` 与排除清单
  逐项钉在一起(单向漂移 / 集合增删 / 名单被掏空都红);变异对照
  baseline 绿 → 改一个排除项红 → 字节还原绿。
- **交付前门禁(2026-11-12,终树自跑)**:逐项数字与 skip 数统一记在
  CHANGELOG [1.5.0]「验收(交付轮)」与交付验收报告,不引用 11-10
  在 `edfe91d` 旧树上跑出的 299 文件 / 194 例数字。同期邻项目
  `D:\qoder\vuln-agent` 有并发测试批,按既有协议对红项做 A/B 归因。
- **本机环境新事实(2026-11-12)**:`%TEMP%` 对本进程不可写,
  `tempfile.gettempdir()` 会静默回退到仓库根;而精度门
  `dev/gate_run_scratch.py` 直接读 `os.environ["TEMP"]`,结果目录
  写不进去。本轮把 `TEMP`/`TMP` 指到工作区外的可写 scratch 再跑门禁。
  `pip wheel` / `pip install --target` 在本机仍是数分钟级挂起(与
  「pip 通路病态」同一形态),构建验证改用 `uv build --wheel`
  + 解压 wheel 做等价安装冒烟,不改产品/测试代码。
- **1.4.4(2026-11-08,patch)**:承接 Phase 364–371(反射形状补齐、Agent 接入面两处
  FN 修复、契约收敛、`javascript:` 重定向与链接 scheme、测量口径、架构瘦身与
  层注册补齐),无破坏性变更,按「只修缺陷/补齐既有能力走 patch」定级。
  `__version__` 与 CHANGELOG 最新章节同源,版本同源守卫
  `test_doc_gate_parity.py::test_changelog_latest_version_matches_package_version` 绿。
- **交付状态(2026-11-08 收口后)**:收口前工作区实测 20 M + 36 未跟踪;现已按
  **依赖闭包**拆成 5 个本地提交(`f1126bf` 形状/引号契约/架构搬运、
  `e071677` Agent 接入面、`da5ee89` 重定向与链接 scheme、`d07717b` 测量口径与
  靶场证据、本条所在的 release 提交)。未按单个 Phase 做 hunk 级拆分:
  `scanner.py` / `verifier.py` 同文件跨 364/367/371,拆开会出现
  「Scanner 引用尚不存在的 ShapesMixin」的不可运行中间树;理由写进首个提交信息,
  每个提交都是可导入可运行的完整闭包并在信息里列全所含 Phase。
  **已推送(2026-11-08 晚)**:`git push origin main` 把这 14 个提交推到
  `origin/main`(`67a1a80..13b0227`),远端不再停在 Phase 358 时代。
  ⇒ 11-07/11-08 的全部跑分仍是**测量当时的 WIP 树**数字,不是已发布 1.4.3
  的成绩(与是否推送无关)。Phase 372–374 为之后的 `[Unreleased]` 增量
  (代码提交 + 文档收口共 2 个,见下条),完成后一并推送到 `origin/main`。
- 口径复测(2026-11-08,含本轮 4 个新源码文件与 7 个新守卫):源码
  **140 文件 62,332 行**;测试按 tracked + 本轮待提交 `test_*.py`
  **290 文件 65,530 行**。口径仍是 `wc -l` 物理行、排除 `__pycache__` /
  `tests/_pytest_tmp/`,包含未跟踪的本轮文件(与 11-06 那行「tracked +
  本轮待提交」一致)。带日期的历史记录保留不改。
- Phase 364–371 落地(逐轮报告见 `benchmark/results/*_2026110{7,8}.md`):
  - **364**:三类反射形状漏报(srcdoc 实体拼写 handler、JS 响应反引号回调、
    参数名注入),现位于 `core/scanner_shapes.py`;守卫 `test_phase364_shapes.py`。
  - **365/366**:由外部 CLI 型智能体 e2e(`agent_cli_e2e_20261107.md`)量出的
    两处接入面缺陷——MCP `profile` 工具对 GET 已有同名参数应替换而非追加
    (否则首参遮蔽探针、假阴性跳过整次扫描)、`propose` 生成超时改由
    `llm_timeout` 配置驱动(硬编码 60s 会把 68.5s 的正常响应误报成
    「LLM pool exhausted」)。守卫 `test_phase365_mcp_url_parity.py` /
    `test_phase366_propose_timeout.py`。
  - **367**:sync/async 两处手写的引号逃逸探针与判级收敛到
    `core/quote_escaping.py` 一个定义,守卫同时钉行为与两引擎调用点源码。
  - **368**:`302 Location: javascript:...` 被 requests 自动跟随并抛
    `InvalidSchema`,健康目标被标 `partial`;新增 `core/url_safety.py` 共享
    白名单,每跳拒绝非 http(s) 目标。XSSMaze 86 例分层抽样实测
    `partial 14→0`、`requests_failed 26→0`,TP59/FP0/findings 96 逐位不变。
  - **369**:sync/async 各手写一份 scheme 黑名单且已漂移(async 漏 `tel:` /
    `data:`,两者都漏 `vbscript:` / `blob:` / `file:` 与大小写·Tab 变形),
    统一为 `is_crawlable_link` 白名单;合法相对/协议相对行为不变。报告先纠正
    上一轮「静态扫描列缺口」的误判(上游已有防线),不为修而修。
  - **370**:`dev/_xssmaze/wrapper.py` 增加 opt-in `XSSMAZE_POST_AWARE`,
    让官方 runner 的 POST-only 端点拿到 POST body;默认关闭、旧口径逐字节可复现。
    **这是测量口径修复,不是检测能力提升**,新数字不得与旧口径直接比较。
  - **371**:`scanner.py` 2793→2624 行(预算 2650),Phase 364 三个形状方法
    **字节级原样**搬进 `scanner_shapes.py`(`ShapesMixin`,7650 B / 171 行
    sha256 一致),同步登记 `BUDGETS` / `HIERARCHIES`,纯搬运零逻辑改动;
    广回归顺带抓到 Phase 364 的 3 个 layer id 未注册 `coverage.LAYERS`
    (统计/摘要/覆盖矩阵全看不到),按「两处同时注册」补齐——AGENTS.md 记的
    同一课**第三次踩**,根因是前几轮回归组漏了层注册守卫。
- **Phase 372–374(2026-11-08 晚,`[Unreleased]` 增量)**:按
  `docs/OPTIMIZATION.md` §8.5 的建议顺序先做零争议的三件,全部落在
  `api/mcp_server.py`,**不碰扫描判定、不改 legacy 帧字节**:
  - **372 / §8.1-2**:`tools/call` 的错误结果追加
    `structuredContent.error{code,message,field,accepted_keys,hint,retryable}`,
    分类只认本模块自己生成的句子(精确前缀 + 窄子串),覆盖未知工具/未知键/
    缺必填/非法 URL/参数类型/超时/执行失败。**仅 modern 帧附加**:
    `test_phase324_mcp_http.py` 钉住 legacy 错误结果没有 `structuredContent`,
    Phase 358 的逐字节契约优先。
  - **373 / §8.1-3**:`run_scan_tool` 的 `[:200]` 补
    `total_findings` / `truncated` / `truncation_hint`;`run_param_mine_tool`
    同类切片补 `total_discovered` 等并把 `discovered_count` 统一为
    **实际返回条数**(此前是总数却只返回前 200 行);两个 `outputSchema`
    同步扩字段。
  - **374 / §8.1-5**:7 个工具补 `title` + `annotations`
    (readOnly=false / destructive=true / openWorld=true / idempotent=false),
    **只在现代 `tools/list` 附加**,`TOOL_DEFINITIONS` 本身不变。
  - 守卫 `test_phase372_mcp_structured_errors.py`(16 例)、
    `test_phase373_mcp_truncation.py`(9 例)、
    `test_phase374_mcp_annotations.py`(4 例),各有 AST 钉子锁 modern-only 接线。
    变异对照 `dev/phase372_374_mutations.py` **3/3 通过**
    (baseline 绿 → 删结构化字段 / 置 `truncated=False` / 关掉 modern 分支
    各自红 → restored 绿),源码字节已还原。
  - 回归口径(2026-11-08,本机):17 文件 **167 passed / 1 failed**、1 rerun,
    97.8s;唯一的红是
    `test_phase327_mcp_scan_budget.py::test_scan_against_a_blackholed_port_fails_fast`
    —— `_ToolTimeout` 在 30s deadline 到期时冒出(单跑 68.8s)。**A/B 对照**:
    把源码换回 `HEAD`(改动前)跑同一用例,同样 FAILED、同样异常与耗时
    ⇒ 定性为本机 loopback 劣化期环境形态,不是本轮回归;按「未验证」记账,
    不当绿也不当回归。ruff 全仓 `All checks passed`;三守卫恢复后单跑
    **29 passed / 0 skip**。**未跑全量分批门禁与四档 strict gate**:
    本轮是 MCP 接口层纯增量,判定面零改动,但按「绿和跑过是两个词」不拿
    旧 run 的数字顶上,下轮环境干净时补跑。
- **Phase 375 / §8.2 #6(2026-11-08 晚,`[Unreleased]` 增量)**:进度通知补
  `total` 与单位说明。`_tool_call` 用 scoped emit 包装:估算
  `max_payloads × params`(复用 Phase 365 的 `split_target_url`,不另写 URL
  解析;`param_mine` 用 `max_params`),`total` 只是**估计上界**,真实请求超过
  估算时自动抬高,保证 `progress <= total` 恒成立;每条通知带 `message`
  说明单位。`progress` 语义仍是「已发请求数」,起始信标仍是 0,
  无 `progressToken` 时 `emit=None`、**零通知**;`_RequestGuard` / runner /
  transport 一律未改。守卫 `test_phase375_mcp_progress_total.py`(4 例,
  真实 stdio 会话),变异对照 `dev/phase375_mutation.py` **1/1**
  (删掉 `total` → 红 → 还原绿,源码字节已还原)。回归口径(2026-11-08):
  19 文件 **182 passed / 1 failed**、1 rerun,102.3s;唯一的红仍是上一条
  A/B 已定性的 `test_phase327` 环境形态——该用例直接调 `run_scan_tool`,
  不经过 `_tool_call` 的 emit 包装。ruff 全仓零基线。未跑全量分批门禁与
  四档 strict gate,理由同上条。
- **Phase 376 / §8.2 #4 ①②(2026-11-09,`[Unreleased]` 增量)**:客户端超时
  协商 + HTTP 断连中止。`server/discover` 声明 `recommendedTimeoutMs` /
  `defaultMaxSeconds` / `clientBudgetMetaKey` / `budgetPolicy`;现代帧的
  `params._meta['io.xssentinel/clientTimeoutMs']` 按 `min(client,
  max_seconds)` 折进**既有**预算(只能缩短、不能抬高),成功结果回显
  `effective_max_seconds`,超时错误点名客户端旋钮;默认 300s 收敛为单一常量
  (schema / runner / discover 同源)。legacy 帧行为不变,非法或过小的声明
  显式结构化报错且**不启动扫描**。HTTP 侧新增 opt-in
  `_ClientDisconnectWatcher`:仅 `tools/call` + 真实 socket 时用 `MSG_PEEK`
  窥探 EOF(pipelined 数据不误判),命中后复用 stdio 既有的 `cancel_event`,
  在 `_RequestGuard._tick` 的下一请求边界停止外发;Flask 适配器与单测上下文
  无 socket ⇒ 完全不武装。守卫 `test_phase376_mcp_timeout_contract.py`
  **29 passed / 0 skip**(真实 dispatch + 真实 socketpair + 零外发对照),
  变异对照 `dev/phase376_mutations.py` **4/4**,广回归 18 文件
  **296 passed / 0 failed**、102.4s,ruff 全仓零基线。**未跑全量分批门禁与
  四档 strict gate**:判定面零改动,不拿 11-08 的数字顶账;11-09 基线组
  109 例与广回归 296 例全绿、昨晚 A/B 定性的 `test_phase327` 环境形态红
  已转绿 ⇒ loopback 环境已恢复,补跑条件具备。**已补跑 quick 双引擎
  strict gate(2026-11-09 自己跑,带跳过数)**:sync 64 scored **0 SKIP**、
  async 63 scored **1 SKIP**,各 exit 0、FP0 / FN0 / ERROR0(端口
  18931 / 18932)。**full 194 两档与全量分批门禁仍未跑**,不拿 11-08
  的四档数字顶账。
  **#4-③(异步工具)未做,单独一轮**:新增 2 个工具会撞 `len(tools)==7`
  三处守卫与 README「七个工具」声明,且 Phase 358 的 legacy `tools/list`
  逐字节契约要求新工具不能进 `TOOL_DEFINITIONS`,改动面与 ①② 不同
  ⇒ 已于 Phase 377 单独一轮完成(见下条)。
- **Phase 377 / §8.2 #4 ③(2026-11-09,`[Unreleased]` 增量)**:新增 2 个
  **仅现代帧**工具 `xssentinel_scan_async`(提交即返回 `scan_id`、零目标请求)
  / `xssentinel_scan_status`(轮询、`cancel=true`、`include_findings=false`)。
  复用既有 REST `JobManager` 状态机(模块级 lazy 单例,stdio 与 HTTP /mcp 共用,
  不是 REST server 那个实例),worker 直调 `run_scan_tool` ⇒ 轮询结果就是同步
  扫描同一份 compact findings,截断与预算元数据一并透传。`Job` 加可选
  `result_meta`(不进 `to_summary` / `to_detail` / SQLite,REST 契约零变化)。
  **legacy `tools/list` 仍逐字节 7 个工具**,legacy 帧调新工具仍是 unknown
  tool;modern 为 9 个,title / annotations / 双 schema 齐全(4 个既有守卫
  随能力更新、强度不降)。取消或断连的 job 一律 `failed` + 明确原因,
  绝不记成零 findings 的「干净扫描」。`server/discover` 增 `asyncTools` /
  `asyncWorkflow`,中英 README 与 SKILL.md 同步补齐编排说明。守卫
  `test_phase377_mcp_async_tools.py` **17 passed / 0 skip**,变异对照
  `dev/phase377_mutations.py` **6/6**,21 文件广回归 **336 passed / 0 failed**、
  115.0s,ruff 全仓零基线。**full 194 两档与全量分批门禁仍未跑**:判定面
  零改动,不拿旧数字顶账。
- **Phase 378 / §8.2 #7(2026-11-09,`[Unreleased]` 增量)**:现代帧的相同
  `tools/call` 在 TTL(默认 60s,上限 300s)内复用最近一次**成功**结果,
  不再重复外发攻击载荷。键 = `tool + 归一化参数`(schema 默认值先填满、
  别名已折叠、含 headers/cookies),或客户端 `params._meta.requestKey`;
  `cacheScope='none'` 关闭。成功结果 text 与 `structuredContent` 同步带
  `cache_hit` / `cache_scope` / `cache_ttl_ms`,可缓存工具的 outputSchema
  同源声明;`server/discover` 增 `resultReuse`。**失败 / 超时 / 取消一律
  不缓存**,`xssentinel_scan_status` 轮询永不复用,legacy 帧逐字节不变;
  缓存 LRU 上限 128、加锁、进程内,不提供 `public` 作用域(取其他值显式报错)。
  **测试隔离是根因修法**:模块级缓存会让两个同参守卫互相命中,首个实测
  有 10 个 MCP 守卫因此变红 ⇒ `tests/conftest.py` 加 autouse fixture 在
  测试边界调 `_clear_result_cache()`,产品路径零改动。守卫
  `test_phase378_mcp_idempotency.py` **22 passed / 0 skip**,变异
  `dev/phase378_mutations.py` **7/7**,22 文件广回归 **358 passed / 0 failed**、
  116.3s,ruff 全仓零基线。**full 194 两档与全量分批门禁仍未跑**:判定面零改动。
- **终树全量门禁补跑(2026-11-09 晚,树 `00a017d`)**:上面三轮「未跑」的债
  已关闭,完整判词与归因见 `benchmark/results/gate_evidence_20261109.md`。
  四档 strict gate 各 exit 0、FP0/FN0/ERROR0,带跳过数:quick 64 sync
  **0 SKIP** / quick 64 async **1 SKIP**(同日早些)、full 194 sync
  **194 scored / 0 SKIP**(344s,18941)、full 194 async
  **182 scored / 12 SKIP**(343s,18942)。全量分批门 `--jobs 4 --quiet`
  **297/297 文件绿 / 459s / 失败 0**,**skip 13 例 / 6 文件
  (2 个整文件零贡献)**。R1(265/297,32 红)与 R2(261/297,36 红)
  是**环境形态**:35/35 失败日志含 `SAFE_DELETE_BULK_CONFIRM_REQUIRED`、
  **0 个真实 pytest 失败**;A/B 单跑 121 passed 否证 TEMP 假设,
  真因是工作区内 `tests/_pytest_tmp` 的旧 numbered 目录清理撞上
  50 次/turn 删除守卫。修法零产品改动:`dev/batched_gate_scratch.py`
  重定向日志 + `PYTEST_ADDOPTS` 关掉清理 ⇒ R3 全绿。
  **带日期的历史「未跑」记账一律保留不改**,本条只追加新证据。
- **Phase 379 / 真实外部应用靶场(2026-11-09,树 `ba1016c`)**:用官方 OWASP
  Juice Shop v20.2.0 release(MD5 校验一致)作第三方真实目标,
  `dev/juiceshop_external.py` 5 面全 exit 0:**4 面各 1 条 `dom_dynamic` /
  high / `browser-executed`**,REST 面 0(该面独立测得 `reflects=False`),
  控制面 FP 0。对照官方 `challenges.yml` 的 9 个 XSS 挑战**只覆盖 2 个**
  (DOM / Reflected),其余 7 个未投递、既非 TP 也非 FN ⇒ **5 是同一应用的
  5 种调用形态,不是 5 个独立靶,任何率都不得计算**。证据与不可比项见
  `benchmark/results/juiceshop_external_20261109.md`。环境:XSSMaze 因
  `wsl.exe` 被安全策略拉黑 + Docker daemon 不可用而**放弃**(需仓库归属者
  到安全中心解除黑名单);Juice Shop 的 `build/`+`node_modules/` 曾被清空,
  经 GitHub API + `ghfast.top` 镜像取回官方包、MD5 校验、解压 44,140 文件
  (`dev/_*` 被 gitignore,不进版本库)。**跨工具同台对跑未做**(口径与
  hash 路由适配问题,单列一轮),不与 XSSMaze 1013 例 / 194 矩阵 / 商业工具并列。
- **Phase 380 / 真实外部应用上的跨工具事实表(2026-11-10 凌晨,树 `7d3b9f7`)**:
  承接 §8.12「跨工具同台对跑未做」(带日期的历史记录保留不改),在**同一个**
  官方 Juice Shop v20.2.0 真实目标上给 XSSentinel / dalfox v2.13.0 /
  nuclei v3.9.0 喂逐字相同的 5 个 URL,只记各工具实际输出,**不出分数**:
  - 5 面 = 官方 `challenges.yml` 的 2 个挑战 + 2 个独立测得的控制面
    (`/rest/products/search` `reflects=False`、`/redirect` 仅 HTML 转义)
    + 1 个 `pos-derived` 补充观察(`/#/search-result`,**不进分母**)。
    runner `benchmark/run_juice_cross_tool.py`,产物
    `benchmark/results/juice_cross_tool_20261110.{json,md}`。
  - 实测 15 行:XSSentinel 检出 3 / 错误 0 / 23.07s,dalfox 0 / 3 次
    `rc=2` / 29.26s,nuclei 0 / 0 错误 / 902.82s(每例约 180s)。
    **这不是胜负也不是率**:3 个正例的注入点在 URL fragment,HTTP 请求
    根本不携带 ⇒ 请求型工具的 0 是「未测量」不是漏报;两个服务端可达面
    都是真阴性 ⇒ 无 server-deliverable positive,TP / 召回率无分母;
    工具配置亦不同(nuclei DAST 含浏览器模板、本仓适配器无 `--headless`)。
    `scoring_policy` 明确 `FACT TABLE ONLY. No TP/FP/TN/FN or F1`。
  - 守卫 `tests/test_phase380_juice_cross_tool.py` **7 passed / 0 skip**:
    钉住口径全文、summary 无分数字段、每行 fragment 形状必须由
    `_delivery_shape(url)` 真实函数推导(AST 反查函数体不得出现工具名
    白名单)、官方答案键不丢失、`pos-derived` 不进分母、summary 由 rows
    重算、MD 与 JSON 经 `to_markdown` 逐字节同源。变异对照
    `dev/phase380_mutations.py` **7/7**,每个变异只跑一个具名 test node
    (避免「另一条断言红了」的假绿),源码/产物字节已还原。
  - 真实靶场复现抽验(18900 在跑):`--tools XSSentinel` 5 例 22.88s,
    detected 3 / errors 0 / detected_on_server 0,与 00:31 产物逐例一致;
    复现产物落 `benchmark/results/_local_archive/`(gitignore),不覆盖
    正式证据。收口顺手删 runner 一处未使用的 `import time`(零行为变化)。
  - **边界**:商业工具仍零对跑、ZAP 仍 unavailable;本表不与 XSSMaze
    1013 例 / 194 矩阵 / Phase 379 的 `--headless` 结果并列,不改变唯一
    官方跑分口径。验收(本轮自己的运行):守卫 7 passed / 0 skip、
    变异 7/7、回归组 30 passed / 0 skip、ruff 全仓零基线、
    真实靶场复现抽验 5 例;门禁补跑判词见下条。
- **Phase 380 验收补记 / quick strict gate 本轮未完成(2026-11-10)**:
  本轮尝试补跑 `--quick --strict-gate` 双引擎(sync,端口 18931),
  sync 档启动后 **11m34s 仍停在单引擎**:进程 CPU 持续满载
  (624s→681s),scratch 目录无任何逐例报告落盘、无扫描器子进程,
  遂终止,async 档未启动。**未做 A/B 归因 ⇒ 按「未验证」记账,
  不当绿也不当回归**;判定面本轮零改动(只删一个未使用 import),
  不拿 11-09 的四档数字顶账。`full 194` 两档与全量分批门禁
  **本轮未跑**,下轮环境干净时一并补跑并诊断该挂起形态。
- **Phase 381 / 官方 XSS 挑战逐例投递事实表(2026-11-10,树 `f9ec777`)**:
  承接 Phase 379「9 个官方挑战只覆盖 2 个」的空白,在**同一个**官方
  Juice Shop v20.2.0 真实目标上对另外 7 个逐例测量「能不能投递、
  服务端回读成什么」,仍**不出任何率**:
  - runner `benchmark/run_juice_challenges.py` 从目标自带的
    `data/static/challenges.yml` 读 9 个 `category: XSS` 挑战的
    key/name/difficulty/disabledEnv 与 bonus payload(不凭记忆手写);
    产物 `benchmark/results/juice_challenges_20261110.{json,md}`。
  - 实测 7 行:**delivered 2**(`restfulXssChallenge` PUT
    `/api/Products/1` 的 `description` 原样回读、`httpHeaderXssChallenge`
    `True-Client-IP` → `/rest/saveLoginIp` 的 `lastLoginIp` 原样回读);
    **accepted_not_reflected 3**(`persistedXssUserChallenge` 201 但
    username 被改写成 `rc="javascript:alert(...)">`、
    `persistedXssFeedbackChallenge` 201 但 `comment` 被 sanitizer 剥成空串、
    `usernameXssChallenge` legacy 页 200 但 username 参数不回显);
    **blocked 1**(`videoXssChallenge` 官方 hint 要求先拿到另一个 6 星
    文件写入能力,本轮**零请求**、写明原因、不进任何分母);
    **fragment_only 1**(`xssBonusChallenge` 注入点在 URL fragment,
    用官方 bonus payload 跑了一次真实 CLI,1 条 `dom_dynamic`,6.26s)。
    **delivered 只表示「本轮请求自己的响应里字段值等于 payload」,
    不表示浏览器执行**;SPA 渲染与跨工具可达性未测。
  - **三处自我纠正(都是测量口径,不是产品问题)**:① JSON 里引号被转义,
    `payload in r.text` 会把原样存储误判成未回显 ⇒ 改为解析后比较
    **解码字段值**;② 首版用 `/api/Users` 列表与 JWT 快照作回读,
    命中了**前几轮试跑写入的持久化状态** ⇒ 判据收紧为「只认本轮
    请求自己的响应」,列表/快照降为补充字段;③ 本沙箱 Python 子进程
    调 `git` 被 `WinError 5` 拒绝,`_git_head()` 首版静默写
    `tree: "unknown"` ⇒ 改为**拿不到归属就 ABORT**,由调用方传
    `--tree f9ec777`;守卫钉住不得回潮。
  - 守卫 `tests/test_phase381_juice_challenges.py` **9 passed / 0 skip**:
    钉住口径全文与 counts 无分数字段、9 个官方 key 集合与 `PLANS`
    同源、投递形状客观、verdict 只认本轮响应、`_carries` 必须比较
    解码值(AST)、`_git_head` 不得静默 unknown、MD/JSON 逐字节同源、
    bonus CLI 只是事实。变异 `dev/phase381_mutations.py` **11/11**
    (每个变异只跑一个具名 node),源码/产物字节已还原。
  - **边界**:7 个不是 7 个独立靶、更不是 7 个可比用例;不与 XSSMaze
    1013 例 / 194 矩阵 / Phase 379 的 5 面 / Phase 380 的跨工具表并列,
    不改变唯一官方跑分口径。靶场被本轮写入 3 个 throwaway 用户、
    2 条 feedback 与 lastLoginIp,产品 1 的 `description` 已恢复;
    `dev/_*` 不进版本库。验收(本轮自己的运行):守卫 9 passed / 0 skip、
    变异 11/11、回归组(含 Phase 380 守卫)**39 passed / 0 skip**、
    ruff 全仓零基线。**四档 strict gate 与全量分批门禁本轮未跑**
    (判定面零改动;上轮 quick 补跑挂起仍记为未验证),不拿旧数字顶账。
- **验收(本轮自己的运行,引用带跳过数)**:四档 strict gate 全 exit 0——
  quick 64 sync **0 SKIP**、quick 64 async **1 SKIP**、full 194 sync
  **0 SKIP**、full 194 async **12 SKIP**,全部 FP0/FN0/ERROR0;官方 XSSMaze
  1013 例(旧 GET-only 口径)**TP 975 / FN 38 / FP 0,P 100% / R 96.2% /
  F1 0.981**,1959.1s,27 controls 零误报;POST-aware 新口径 TP 987 / FN 26 /
  F1 0.987(2039.6s),**两口径不可比**且不代表能力提升;五靶场 50 例 sync
  TP31/FP0/TN19/FN0、5 门 exit 0,OOB 回连 e2e 成立(`blind/high/oob-confirmed`);
  ruff 全仓零基线,架构/Mixin/层注册/覆盖矩阵守卫全绿。产物
  `benchmark/results/xssmaze_full_20261108.{json,md}`、
  `xssmaze_full_post_aware_20261108.{json,md}`、`gate_p364_*`、
  `redirect_scheme_fix_and_xssmaze_full_20261108.md`。
- **外部效度清单** `benchmark/results/external_validity_20261108.md`:
  强证据=官方靶+官方答案键+官方评分器;194 矩阵/range/bWAPP 属自证;
  商业工具(Burp/Acunetix/Netsparker)、真实授权目标**零对跑**,ZAP 永久
  `unavailable`,性能仍比 nuclei 慢一个量级。**三个时点(10-24 / 10-30 /
  11-08)不可连成进步曲线**:代码树、wrapper 超时、loopback 状态都不同;
  自证矩阵 F1=1.0 不得与 XSSMaze 并列展示为「两个满分」。
- **已定(2026-11-08,保守默认)**:POST-aware **不**定为新官方口径,GET-only
  仍是唯一官方口径(F1 0.981 那套);POST-aware 只作 opt-in 诊断口径,
  历史数字一律不改、不制造口径断点。理由:切换需重跑全部历史跑分或标注断点
  (`external_validity_20261108.md` §7 第 4 条),而当前收益只是补齐测量盲区。
  将来要切换须显式决定并整体重跑,不靠单轮数字改口径。
- **开放项(需拍板,不擅自做)**:① `docs/OPTIMIZATION.md` §8.1-1 授权范围默认策略
  (默认拒绝 vs 默认放行)——§8.5 明确「拍板前不要动这一条」,**仍未动**;
  #2 / #3 / #5 / #6 已按建议顺序完成,#4 的 ①② 于 Phase 376 完成(见上条),
  **#4 三子项(376/377)与 #7(378)均已完成 ⇒ P1 已清空**,下一步是
  **评估 8–11**;P0 仅剩 **#1 授权范围默认策略**,仍未拍板、继续不动。
  ② PyPI Trusted Publisher 未配。**环境阻塞**:2026-11-08 傍晚起本机
  `wsl.exe` 被安全策略拦,Docker Desktop 后端起不来,XSSMaze 复测当前无法进行;
  同晚 loopback 劣化还造成 `test_phase327` 超时用例的环境形态红(见上条 A/B)。
- 下一节起为**带日期的历史状态记录**,保留不改;「当前状态」以本节为准。

