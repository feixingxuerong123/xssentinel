# xssentinel

## 项目说明

XSS 漏洞自动化扫描器:双流水线架构(scanner Mixin 化 + advanced_layers 域拆分)、场景 DSL(Nuclei 风格声明式多步检测流)、CSP nonce 泄露自动利用链;附 benchmark 跑分与 HTML 报告。

定位:在开源工具中做到**检测维度最全、架构最干净、最易扩展**(见 README「定位与诚实声明」)。

**文档地图**(2026-10-31 起本文件只保留规则与状态,过程日志全部归档):

| 要找什么 | 去哪 |
|---|---|
| 逐 Phase 过程日志(176f–345,每项改动的归因、门禁证据、自我纠正) | `docs/archive/AGENTS_phase_log_to_20261031.md` |
| README 历史 Phase 叙事(基线演化、缺陷家族、自我纠正;2026-11-01 蒸馏出库) | `docs/archive/README_phase_log_to_20261101.md` |
| Phase 350–357 轮次报告(345 之后的逐轮实测数字与归因) | `benchmark/results/round2..round5_*_20261103.md`、`zap_unavailable_20261103.md`;Phase 357 证据见 `benchmark/results/benchmark_full_{sync,async}_20261104.json`、`bwapp_matrix_pre_fix_20261103.md` 与提交 `f80af43` |
| Phase 364–371 轮次报告(2026-11-07~08) | `benchmark/results/*_20261107.md`、`*_20261108.md`;外部效度证据分级与不可比项见 `external_validity_20261108.md` |
| Phase 400–409 轮次记录(2026-11-17~12-01)与 2.2.1 交付收口 | `docs/OPTIMIZATION.md` §8.31–8.41、CHANGELOG `[Unreleased]`/`[2.2.0]`/`[2.2.1]`、`benchmark/results/*2026111{7,8,9}*`/`*2026112{0,1,4,5}*`/`*2026120{1}*`、`docs/PHASE400_HANDOFF_20261118.md` |
| 开发约定 / 回归靶场 / 架构约定 | `CONTRIBUTING.md` |
| 门禁体系如何运作 / Mixin 隐式契约 | `docs/ARCHITECTURE.md` |
| 优化 backlog(含明确不做清单) | `docs/OPTIMIZATION.md` |
| 安装、使用、能力清单 | `README.md` |
| 新维护者上手路径(第一周怎么跑) | `docs/ONBOARDING.md` |

## 规则约定

### 架构硬规则

- scanner.py 已 Mixin 拆分(2026-11-01 实测:核心 2246 行 + layers 936 + crawl 483 + stored 982 + findings 377):新增能力进对应 Mixin,不堆回主文件。**行数上限由 `tests/test_architecture_scale.py` 钉住**(核心 2350 / layers 1050 / crawl 550 / stored 1200 / findings 505);超限只有两条路——拆,或显式抬预算并在提交信息里写明理由。上一版(2026-10-05)的实测数字是 1869/769/406/579/216,即四周内核心涨了 20%、stored 涨了 70% 而无人报警,这就是把数字改成上限的理由:被测量的规则才是规则
- async_scanner.py 已同样 Mixin 化(2026-11-01 实测:核心 1434 行 + layers 2148 + crawl 588 + verify 119 + common 490,Phase 191):新增 async 能力进对应 Mixin,不堆回主文件;**搬代码与改逻辑绝不混在同一轮**。上限同由 `tests/test_architecture_scale.py` 钉住(1600 / 2350 / 650 / 145 / 520)
- fix_advice.py 数据化(2026-10-05 实测:127 行引擎 + JSON 语料):改建议优先改语料
- 多步检测优先写场景 DSL,而非过程式代码
- 报告输出按格式拆在 `core/report/`(`html` / `structured` / `sarif` / `junit` /
  `markdown` / `burp` / `nuclei` / `poc` + `common`):改一种格式只碰它自己的
  模块;行数上限由 `tests/test_architecture_scale.py` 的 `REPORT_BUDGETS` 钉住,
  与 Mixin 表同契约。包内**禁止** `from . import X`——那是指「包内兄弟」,原
  `core.X` 必须写 `from .. import X`,否则 `ImportError` 会被 `except Exception`
  静默吞掉(Phase 413 实测:HTML 少掉一整节且无红测)。新子包必须同时进
  `pyproject.toml` 的 `packages`:editable 安装看不出来,wheel 里会缺。
- 行数预算分三张表,按引入理由分开:`BUDGETS`(scanner Mixin 家族)、
  `REPORT_BUDGETS`(报告包)、`LARGE_MODULE_BUDGETS`(其余 >1000 行的模块)。
  **>1000 行的模块必须在其中一张表里**——覆盖由遍历 `xssentinel/**/*.py`
  派生,新长胖的文件直接红,不靠谁记得;同一文件不得出现在两张表(两条上限,
  低的会静默生效)。数字只存在测试里,文档不复述(复述就要第二条同源断言)。

### 工程纪律(从 300+ 个 Phase 的实测教训蒸馏;完整论证见归档对应段落)

**测量先行**

- 让判定有测量支撑,而不是让基准更好看;**没量过的东西不进门禁,量过是不需要的更不该进代码**。
- 引用门禁数字必须来自自己的运行;「最新的目录」不是「我的目录」,证据先确认归属;证据不存在时删掉佐证,不找现成的顶上(Phase 201 续十二)。
- 「绿」和「跑过」是两个词:引用门禁结果必须同时给出跳过数(`env_gated_tests`);整文件 skip 的门禁什么都不曾贡献(Phase 201 续十三)。
- 零永远不是通过:`passed==0 and failed==0` 必须单列成独立 verdict,不能落进 `failed==0` 的分支;没有摘要行 ≠ 没有失败(归档「五条新规则」)。

**测试与守卫**

- 变异对照:先断言文本存在再变异(找不到就 ABORT,绝不「跑一遍看看」),跑 baseline/mutated/restored 三遍,只有 mutated 红且 restored 绿才算数(Phase 201 续三)。
- 守卫空转的五种失效形状:测了表示没测被测物 / 对照集用并集 / 只测单向漂移 / 凭信念列名单 / 集合本身可增删无告警(Phase 201 续四~七)。
- 探针必须调**真实入口**,不是听起来合理的那个;替身保真度要量——替身能响应真实代码不可能发出的调用,是最危险的假绿(Phase 201 续二)。
- 清单分散在 N 处时,缺的不是细心,是把它们钉在一起的测试;判据收窄到「两边都认」,不引入豁免名单;反证要用真的检测函数跑(Phase 207「三条可复用规则」)。

**文档刻度**

- 文档里的数字必须与代码一致:`tests/test_quick_gate_slice.py` 钉住切片/矩阵数字,新增数字声明时同步加钉;历史数字允许留在带日期的记录里,不允许以现在时出现(Phase 190)。
- 全量分批门的运行时口径(文件数 / 两组数 / skip 数)另由 `tests/test_doc_gate_parity.py` 钉中英 README、CHANGELOG 与 AGENTS.md 同源:引用门禁结果必须带跳过数,旧口径不许以现在时回潮(2026-11-04 文档一致性收尾,处置记录见 `docs/OPTIMIZATION.md` §7 item 4)。带日期的历史记录不受该闸管辖,禁止为过闸去改它们。

**层注册**

- 新增检测层必须**同时**注册 `coverage.LAYERS` 与 `layer_coverage` 矩阵(Phase 187/192 两次被门禁抓到的同一课)。

## 当前状态(2026-12-04)

- **[2.3.0] / Phase 421(2026-12-04,REST hygiene 计数 + 判定统一)**:§8.42 的
  遗留项收口。补 REST 时发现同一规则被手写了**七遍**(JSON/HTML 各一个 `_cat`、
  Markdown `_fcat`、SARIF/JUnit 内联推导、MCP 内联、REST 缺失)⇒ 新增
  `findings.finding_category` / `split_finding_counts` 作唯一定义,七个读取点
  全部改为调用它。REST 的 `Job.hygiene_count` 进 summary/detail/webhook;
  `jobs` 表加列并引入**本项目首个迁移机制**(`_ADDED_COLUMNS` +
  `PRAGMA table_info` 自省 + `ALTER TABLE ADD COLUMN`,幂等,老行读回 0,
  不需要 `user_version`)。顺带修两处存量不一致:MCP 的 hygiene 计数原本在
  **截断前**取数,与截断后的 `finding_count` 口径不同 ⇒ 超限时
  `finding_count - hygiene_count` 可为负;异步 job 视图的输出 schema 自 411
  就声明了 `hygiene_count` 而实现一直没给。
  守卫 `tests/test_phase421_rest_hygiene_count.py` 16 例:三类输入形态、旧产物
  兼容、REST/webhook、持久化往返、**老库迁移**(手工建 pre-421 表)、
  **七个调用点的源码断言**(只测函数本体挡不住某处又抄回去)、「定义只允许出现
  一次」。变异 3/3;邻接 190 passed、MCP 65 passed、ruff 零。
  **门禁(2.3.0 树,`--jobs 2`)**:全量 **333/333 文件全绿**、**exit 0**、
  **2520s**、**333 文件 in-gate 绿**、**0 个文件需要单跑复验**、
  **skip 19 个 / 10 文件**(其中 **2 个整文件零贡献**:`test_oracle_default_sent`
  / `stored_e2e_acceptance`)。首轮全量门 332/333——`test_phase376` 批内
  2×540s 超时(日志 20 个点、零失败标记),单跑 4 次 1.8s 全绿、与最慢邻居
  `phase209_spa_route_delivery` 并行 3.0s 绿、该文件七轮历史均 2.3–3.2s ⇒
  环境事件;次轮原生绿。精度门 sync 36/0/28/0(161.2s/330s)、async
  36/0/27/0 1 SKIP(163.0s/350s,零重试);async 首跑 513.9s 被性能门判
  FAILED,逐例耗时之和仅 243.9s + 3×90s 重试 ⇒ §8.42 记的口径缺陷第二次
  显形,复跑 163.0s 证明非回归。**定版 2.3.0**。
- **[Unreleased] / Phase 420(2026-12-04,全量门原生 PASSED + 口径刷新)**:Phase 419
  之后的首轮全量门(树 `2b607cf`,工作树干净,`--jobs 2`、scratch 重定向、关
  tmp_path 清理):**332/332 文件全绿**、**332 文件 in-gate 绿**、**0 个文件需要
  单跑复验**、**skip 22 个 / 11 文件**(其中 **4 个整文件零贡献**:
  `test_oracle_default_sent` / `phase309_polyglot_order` /
  `phase310_async_param_coverage` / `stored_e2e_acceptance`)、墙钟 **1878s**、
  **exit 0**。这是 411–419 九轮重构后的首个**原生 PASSED**(此前每轮都是「等效
  331/332,不宣称原生」)。
  **同档位红绿对照(本轮最硬的证据)**:`2056ae4` 记录的 jobs=2 是 331/332、
  1846s、唯一红 `test_dom_sink_matrix`(批内 2×540s 超时,单跑 176s);本轮**同
  配置、同墙钟(+1.7%)、零失败** ⇒ 批内浏览器红是**环境抖动**,不是产品回归。
  此前只能靠「失败 case 单跑复验干净」间接推断,现在是同配置下红绿各一次的直
  接对照。
  **不宣称门禁已稳定**:一次绿不证明下次也绿;`2056ae4` 提的「playwright 文件
  独立串行阶段」仍是**未实现候选**,本轮不为它背书,也不因这次绿就删掉那条。
  **口径刷新**:README 中英 / 本文件 / `tests/test_doc_gate_parity.py` 四处的
  330/330 全套换成 332/332 全套,旧口径(330/330、13 skips/6 文件、
  2 整文件零贡献)**进 `_STALE_LIVE_CLAIMS`**,再以现在时出现即红。
  注:本轮**不改产品代码**;Phase 410 的 330/330 历史记录保留在本节下方,不作修
  改。
- **[Unreleased] / Phase 419(2026-12-04,mcp_server 拆 schema)**:`mcp_server.py`
  3234 → **2477**,搬出 `mcp_schemas.py`(809:全部输入/输出 Schema、
  `TOOL_DEFINITIONS`、`_INSTRUCTIONS`、三段导入期装饰循环)。按**连续行区间**
  搬(区间内含 `for`/`del` 导入期语句,按名字搬会漏);34 个名字全部重导出,
  `__all__` 保留。校验:顶层块零丢失、9 个输出 schema 装饰齐全、7 个定义挂
  `outputSchema`。MCP 13 文件 186 passed;唯一红
  `test_scan_against_a_blackholed_port_fails_fast` 在 HEAD 上同样失败(本机
  loopback 黑洞 127.0.0.1:1),与拆分无关。预算 3560→2725 + `mcp_schemas` 890。
- **更早期的 Phase 记录（418 及更早，含 400–417 的重构与门禁归因）** 已原样归档至 [docs/archive/AGENTS_current_status_to_418_20261204.md](docs/archive/AGENTS_current_status_to_418_20261204.md)。 带日期的历史记录保留不改，不以现在时引用。
- 未结案优化项见 docs/OPTIMIZATION_BACKLOG.md（≤100 行）， 完整 backlog 与处置历史见 docs/OPTIMIZATION.md。

## 历史状态(2026-11-06 及更早,带日期记录保留不改)

> 本节全部为带日期的历史记录(门禁、CI、规模快照、开放项),按规矩保留不改,
> 不以现在时引用。最新状态见上一节。

- **1.4.2(2026-11-06,patch)**:承接 Phase 358–362(MCP 双协议、CLI 管道
  与功能面收口、XSSMaze 残余 FN 归因与三修),无破坏性变更(唯一行为变化是
  `--config` 带默认值的键现在生效,CHANGELOG Changed 已明示),按「只修缺陷/
  补齐既有能力走 patch」定级。版本同源仍由
  `test_doc_gate_parity.py::test_changelog_latest_version_matches_package_version`
  钉住(`__version__` == CHANGELOG 最新章节号)。`pyproject.toml` 用 attr 动态读
  `__version__`,无需单独改。
- 版本 1.4.2;最新 Phase 362。源码 135 文件 60,440 行 / 测试 275 文件 62,544 行
  (2026-11-04 复测)。Phase 350(`757e58f`)已提交;351–356 已随 1.4.0
  (`bad66b2`)发布,过程记录在 `benchmark/results/round2..round5_*_20261103.md`
  与 `zap_unavailable_20261103.md`;Phase 357 为 2026-11-04 的收口轮
  (`f80af43`),本文件只留结论。门禁体系不变:Phase 347 四门禁 + Phase 348
  并行档(`--jobs 4`),机制见 `docs/ARCHITECTURE.md`。
- 口径复测(2026-11-04 晚间,含本轮 3 个 CI/文档守卫与 1.4.1 版本同源守卫):
  源码 **135 文件 60,440 行**不变;测试按 tracked `test_*.py` 物理行为
  **278 文件 62,926 行**。上一行 275 / 62,544 是当日早间的带日期记录,
  保留不改,引用时以本行为准。口径说明:
  未跟踪的 `tests/_pytest_tmp/` 等临时脚本不计入(若按全 `*.py` 会是 317 文件),
  源码侧与本行同为 `wc -l` 物理行。这类规模快照与切片/矩阵常量不同,不设守卫
  (自指守卫会让「加一个测试文件」反过来要求改文档),改动时按本行口径重测。
- 口径复测(2026-11-05 晚间,含 Phase 358 MCP 与 Phase 359 CLI 两个守卫):
  源码 **135 文件 60,797 行**;测试按 tracked `test_*.py`(含本轮新增
  `test_phase358_mcp_dual_era.py`、`test_phase359_cli_compat.py`)
  **280 文件 63,447 行**。带日期的历史记录,保留不改。
- 口径复测(2026-11-05 深夜,含 Phase 360 的 `cli_output.py` 与
  `test_phase360_cli_compat.py`):源码 **136 文件 61,042 行**;测试按同口径
  (tracked + 本轮待提交的 `test_phase359_cli_compat.py`、
  `test_phase360_cli_compat.py`)**281 文件 63,869 行**。带日期的历史记录,
  保留不改;口径仍是 `wc -l` 物理行、排除 `__pycache__` / `tests/_pytest_tmp/`。
- 口径复测(2026-11-06,含功能面审计的 `test_phase360_cli_surface.py` 与
  `core/llm_pool.py`、`core/checkpoint.py` 的修法):源码 **136 文件 61,138 行**;
  测试按同口径 **282 文件 64,173 行**。**引用以本行为准**。
- 1.4.0 轮落地的能力(Phase 351–356,全部带回归,数字与归因见上列报告):
  - **Phase 352** 存储自动发现独立 Mixin(`scanner_stored_auto.py` +
    `stored_discovery.py`),官方靶 stored 自动发现 sync 9/9、async 9/9、FP 0;
    `--stored-auto` 为 sync 默认(显式 `--stored-inject` 时让位);行数走
    「拆新 Mixin」不走抬预算;死目标上熔断器正确早停(2026-11-04 门禁日志实测)。
  - **Phase 354** DOM 静态层精度收敛:AST 优先(esprima 跨语句污点链)、正则
    兜底;5 类真实框架写法(title/aria-label/.attr('title')/.val/appendChild)
    不再报 medium,真 sink(innerHTML/document.write/attr('href')/
    setAttribute('onclick'))保留;DVWA guestbook 页实测 120 low /
    0 medium-high,low 一律不进告警。边界明示不假装解决:计算属性名、跨语句
    对象身份、外部 bundle(归浏览器臂)。守卫:`tests/test_dom_static_precision.py`、
    `tests/test_dom_source_gate.py`。
  - **Phase 355** 认证会话下 header canary 排除 Cookie(`transport_layers.py`);
    `tests/test_phase355_transport_canary.py` 14 例。
  - **Phase 356** marker forms:同一注入点先按引号形态 fan-out,一发 plain 探针
    命中即返回(addslashes 杀单引号形态,杀不了裸/双引号/反引号);unquoted
    形态用 sha1 派生的 10 位数字别名(`verifier.numeric_alias`),stored 路径
    每个 (form, transform) 对发新 token。守卫:`tests/test_phase356_marker_forms.py`。
- **Phase 357(收口轮,`f80af43`)** 同一族问题又出现两次:「同一契约被手写两遍」
  与「判定依赖页面特征而非原始字节」:
  - async 仍用 `verifier.mark(payload, marker)` 单形态并以 base marker 验证,
    sync 的引号形态 fan-out 没过去 ⇒ bWAPP medium(PHP `addslashes`)的
    reflected/header 24 组全是 FN。补齐 `_detect_quote_escaping_async`(每参数
    一次探针)、主形态保留载荷自身的 alert 参数风格、extra 形态作为
    `marker:<form>` plain 变体、**每个变体用自己的 effective token** 验证
    (numeric 形态是 10 位别名)。健康目标 budget 仍为 1,请求数不变。
  - CI run `41699972311` 唯一红 `test_phase356_marker_forms.py`:
    `<svg%00/onload=…>` 在 linux libxml2 里保留为带 handler 的元素、Windows
    wheel 丢整个标签 ⇒ 依赖解析树的结构规则给出跨平台相反结论。
    `verifier._token_in_mangled_tag_head` 改在**原始源码**上、且**先于**
    BeautifulSoup 解析判定,只看 tag name(属性里的 `%00` 不算)。
  - 守卫 `tests/test_phase357_async_marker_parity.py`(22 例):AST 钉住双引擎
    调用点(共用 helper / effective token / budget / concat 闸门 / raw-source
    检查位置)、真实 `_probe_param` 行为、A/B 开关、numeric replay token;
    变异对照 baseline 绿 → 改回 base marker + 关闭 helper 红 3 例 →
    restored 绿;numeric 规则另做一次变异(`\d{10}`→`\d{11}`)红 2 例。
  - **本轮首次推送 CI run `41799682389`:tests job 绿,drills 的 Range #3 红**
    (上次 `41699972311` 的 drills 是 success ⇒ 真回归,非环境抖动)。
    async 主形态改成 `alert(<10 位别名>)` 后,
    `findings.extract_replay_token` 只认引号 token / `xss` 前缀 token,
    取不到别名 ⇒ `_headless_verify_finding` 以「不可归属复验」整段跳过,
    range3 唯一的 `fired` 行消失(本地复现 TP17/FP0/TN7/FN0 但
    `confirmed=0`)。修法:共享契约补 numeric 形态
    `(?:alert|confirm|prompt)\(\d{10}\)`(只认 10 位,`alert(999)` 不算),
    sync/async 两侧同时受益;本地 Range3 gate exit 0,async fired 11/11。
    **教训:新增 marker 形态时,凡是「从 payload 反推 token」的消费者都要
    一起过一遍**——Phase 356 补了 stored 成本守卫与浏览器对话通道,漏了
    headless replay 提取器,这一课与「同一契约手写两遍」同族。
  - 证据:全量 **194 例** strict 门双引擎 exit 0(sync 113/0/81/0、0 SKIP、
    389.7s;async 107/0/75/0、12 SKIP、394.1s;产物
    `benchmark/results/benchmark_full_{sync,async}_20261104.json`);quick 64
    双引擎 F1=1.0、27 控制例 0 FP;bWAPP 72 组矩阵修前/修后
    (`bwapp_matrix_pre_fix_20261103.md`)medium 24 FN→TP、high 24 TN 不变;
    关联测试 60 passed。manifest 现为 **194 例**,旧记录的「192 例全量」是
    历史口径,引用时以本次产物为准。修复 headless replay 后按同规矩再跑一次
    全量 194 双引擎(产物 `benchmark_full_{sync,async}_20261104_r2.json`):
    381.6s / 388.9s,TP/FP/TN/FN 与上一轮完全一致、exit 0;
    Range3 本地 gate exit 0(async r3-pos-utf7 fired 11/11)。
- **Phase 358(MCP 双协议接入,2026-11-05)** 起点是「被智能体 MCP/CLI 链接」
  的兼容性:现行规范 `2026-07-28` 已去掉 `initialize` 握手、把版本放进每请求
  `params._meta`、强制 `server/discover`,而服务只认到 `2025-06-18`;实测
  `server/discover` 回 `-32601`,声明 `1900-01-01` 也照常应答。另一处是
  Windows cp936 下 `ensure_ascii=False` 写文本 stdout,遇靶场中文/emoji
  直接 `UnicodeEncodeError` ⇒ 帧丢失、客户端永远等不到响应。
  - 改法:**dual-era**,按请求是否声明现代版本自动分代。legacy 帧的响应字节
    与 HTTP 状态码一律不变;现代帧带 `resultType` / `_meta.serverInfo` /
    `ttlMs` / `cacheScope`,未知版本回 `-32022` 附 `supported` 列表(不再静默
    降级)。HTTP 头/体不一致 `400 -32020`、未知现代方法 `404 -32601`,
    缺头放行(兼容实现不完整的 CLI)。stdio 改 UTF-8 字节通道:有 buffer 走
    字节写、stdin 按 UTF-8 解码,注入的文本流保留 ASCII 转义兜底。
  - 守卫 `tests/test_phase358_mcp_dual_era.py`(21 例):新旧两套帧、真实
    子进程 stdio 握手、cp936 读写、HTTP 状态码;4 组变异对照
    (去掉 discover / 回退旧 `_write` / 改错误码 / 回退文本 stdin)各自红、
    restored 全绿。
  - 证据:相关测试组 25 文件 **343 passed / 0 skip**;ruff 全绿;既有 MCP
    88 例在改动前后全绿(legacy 契约未破);文档/架构守卫 24 passed。
  - 全量分批门禁(2026-11-05,本机劣化期):`--jobs 4` 两轮分别
    **252/279 与 247/279 文件 in-gate 绿**,exit 27 / 32,
    **12 skip / 5 文件**(2 个整文件零贡献)。红文件 stdout 全是
    `100%` 断言通过,唯一失败原因是本 agent turn 的
    `[safe-delete]` 50 次删除/覆盖配额被 pytest 临时目录清理
    (`.lock` / `garbage-*` )吃光,属环境形态、不是回归;
    32 个红文件按劣化期协议分 4 组单跑全绿
    (**504 passed / 1 skipped**)。引用时两组数一起报。
  - **明确不做**:2026 规范的 MRTR、`subscriptions/listen`、SSE 流属于新能力,
    本轮只解决「连得上」,不引入新传输。
  - 教训:协议代际与控制台编码都是「接得上」的前置条件;跑分/判定全绿不代表
    Agent 能连上,接入面必须有真实子进程 e2e,而不只是注入流单测。
- **Phase 359(CLI 管道兼容,2026-11-05)** 以真实 CLI 子进程对照测出的五个硬缺口:
  ① `--batch` / `--batch-stdin` 带 UTF-8 BOM 时首行 `\ufeff# c` 被当 URL
  (`Invalid URL` rc=2);② GBK 列表抛未捕获 `UnicodeDecodeError`(rc=1 +
  traceback);③ `-o -` 被当文件名写出 `-.json`,stdout 只有人类摘要;
  ④ `-o reports/scan.json` 父目录不存在时写失败并误报 exit 3;
  ⑤ 无目标时把 40KB `--help` 打到 stdout、错误却在 stderr。
  - 修法:输入侧按 UTF-8-sig → UTF-16(BOM) → GB18030 解码、CRLF/BOM/注释统一
    清洗,无法解码给诚实错误;输出侧 `-o -` 为 UTF-8 字节 stdout 通道(单目标
    一行 JSON,批处理 JSONL 且限 `-f json`),人类摘要/进度/错误全部改走
    `_human` 流,自动创建父目录;用法错误只回 stderr 短提示。退出码
    `0/1/2/3` 语义不变,由测试钉住。
  - 守卫 `tests/test_phase359_cli_compat.py`(13 例):真实 CLI 子进程 +
    loopback 靶场、注入流的解码单测、**AST 断言 `_main_impl` 内所有 print
    都显式指定流**(防未来新增 print 污染 stdout);5 组变异对照各自红、
    restored 全绿。
  - 证据:CLI/报告相关 13 文件 **158 passed / 0 skip**;文档/架构/MCP 守卫
    6 文件 **65 passed**;ruff 全绿;既有 MCP/CLI 契约未破。
  - 教训:「管道公民」和「终端程序」是两套输出契约;只修输出通道不够,
    必须把人类文本统一到 stderr,并用源码级断言锁住新增打印点。
- **Phase 360(CLI 兼容性收口,2026-11-05 深夜)** 起点是一轮**真实子进程
  探针矩阵**(`dev/cli_compat_probe.py`,修前/修后 JSON 留证),不凭代码观感
  列清单。量出的六组硬缺口:
  ① `--version` / `-V` 不存在(rc=2 + 5.6KB usage 到 stderr);
  ② **Phase 359 的 AST 门只钉 `_main_impl`**,`__main__` / `cli_runner` /
  `cli_commands` 另有 **97 处裸 print**,实测 `-o -` 下 `--login-token` /
  `--login-basic` / `--ai-report` / `--fuzz` / `--discover` / `--har` 导入
  都把人类行写进报告流;
  ③ `--config` 带 UTF-8 BOM 被静默吞成**空配置**(报「No target specified」
  把文件问题栽给使用者),GBK 配置 rc=1 + traceback;另外凡带非空 argparse
  默认值的键(`format` / `timeout` / `output` / `method`)写了也不生效;
  ④ `-o - -f nuclei` 单目标扫完才在报告写入处抛 ValueError,被当成
  「Report write failed」→ exit 3,而批处理同错是 exit 2;
  ⑤ `-o - | head` 把剩余每个目标标 failed、exit 3,退出时还留
  `Exception ignored on flushing sys.stdout`(实测 rc=120);
  ⑥ stdout 无 `.buffer`(注入的文本流 / cp936)时非 ASCII 报告丢帧。
  - 改法:新增 `xssentinel/cli_output.py` 收拢两份契约——`human()` 流
    (默认 stdout,`-o -` 时 stderr,`main()` 的 finally 复位,不是全局
    `sys.stdout` patch)与 `decode_input_bytes`(UTF-8-sig / UTF-16 BOM /
    GB18030)。97 处 print 全部显式 `file=human()`;坏配置改抛 `ConfigError`
    → rc=2 明确原因;`_explicit_cli_values()` 用「默认值置 None 的第二遍
    parser」区分显式输入与 argparse 默认值(避免手写默认值清单);
    `--config` 自带 `output: "-"` 时在 merge 之后重新绑定流;`-o -` 的
    nuclei / 批量非 JSON 统一为扫描前 rc=2;`OutputPipeClosed` 从 per-target
    与并行批量的 `except Exception` 里单独冒到 `main()`,rc=0 + 一行说明。
    `--version` 用 `__version__` 同源;`--ver` 作为 `--verbose` 的**同一个
    action 的精确别名**保留(单独注册隐藏 action 会与 `verbose` 共享 dest,
    被 `test_cli_subcommands` 的 dest→action 映射当场抓到)。
  - 守卫 `tests/test_phase360_cli_compat.py`(**34 例 / 0 skip**):真实 CLI
    子进程 + loopback 靶场覆盖 5 类污染、HAR 导入、config 三种编码与四种
    坏形状、配置优先级、config 驱动的 stdout 通道、nuclei 门、BrokenPipe、
    cp936 文本流兜底;源码级 AST 门覆盖**三个 CLI 模块的所有 print**(不再
    只钉一个函数)且禁止硬编码 `file=sys.stdout`。取证脚本
    `dev/phase360_rewrite_prints.py`(AST + 字节偏移改写,CRLF 与非 ASCII
    列偏移两个坑)、`dev/phase360_mutation_check.py`。
  - 变异对照**首次运行 6/6 通过**(版本 / 裸 print / 静默吞配置 / nuclei 门 /
    管道吞异常 / 默认值覆盖,baseline 绿 → 改回旧行为红 → restored 绿)。
    **最终代码上两次重跑,后 4 组未完成**:前 2 组(版本 / 裸 print)每次都
    baseline 绿 → mutated 红 → restored 绿,第 3 组 baseline 两次都被本 turn
    的 `[safe-delete]` 50 次删除/覆盖配额(count 51 > threshold 50,pytest
    临时目录 `garbage-*` 清理吃光,与 Phase 358 记录的环境形态相同)中止。
    ABORT 发生在写 mutated **之前**,源码已核实干净(无 `MUTATED` / `-Vx` 等
    残留),不是回归;配额按 turn 计,下轮环境干净时补跑后 4 组。首轮 6/6 与
    最终代码的唯一差异是 `--ver` 注册方式(同一 action 的精确别名),与 6 个
    变异锚点均无关,但不拿首轮结论冒充最终代码的全量结论。
  - 证据:CLI / MCP / 报告 / 文档 / 架构 13 文件 **115 passed / 1 skipped**
    (唯一的 skip 是 `test_no_undefined_names.py` 因 pyflakes 未安装的**整文件
    零贡献**,按规矩不当绿算);Phase 360 守卫单跑 34 passed / 0 skip;
    文档 / 架构 / 刻度守卫 5 文件 34 passed / 0 skip;ruff 全仓全绿;
    Phase 358 / 359 既有契约未破。按「引用带跳过数」的口径,两组数一起报。
  - **本轮未跑全量分批门禁**(`--jobs 4`):同一 turn 的 safe-delete 配额被
    变异对照与回归组的 pytest 临时目录清理占用(下条),全量跑只会产出
    Phase 358 记录过的环境形态红,而不是判定。按「绿和跑过是两个词」不以
    「跑过」充当「绿」,也不拿旧 run 的数字顶上;下轮环境干净时补跑。
  - **明确不做**:shell completion、`version` 子命令、位置参数形式的目标
    URL、`--config` 的 YAML、禁用 argparse 缩写(会破坏既有脚本)。
  - 教训:与 Phase 357「同一契约被手写两遍」同族,这次是**守卫覆盖面没跟着
    能力面走**——修了 `_main_impl` 的流,却让另外两个模块继续自由打印;
    有效做法是「共享函数 + 全模块源码级门 + 真实子进程行为门」三者同时在场。
    另一课:探针里把 `--version` 改名不算变异(argparse 缩写仍能命中),
    变异必须真正改变行为,否则守卫绿是对的。
- **Phase 360 后续:CLI 功能面审计(2026-11-06)** 追问「CLI 是否都能正常
  调用里面的所有功能」,答案不能凭代码观感给。写了
  `dev/cli_surface_probe.py`:29 个功能面用例(4 个子命令 help、9 个程序
  模式、6 个输入面、8 种报告格式、长驻服务启动检查)+ 从 `build_parser`
  自动枚举的 **133 个 flag**(161 actions / 174 option strings 中排除 31 个
  需外部条件或已单测的,每个都带合理占位值真实跑一次),判定口径是
  「有没有未捕获异常 / traceback」,而不是「feature 是否语义正确」——后者
  由 194 例基准与各功能专属测试负责。
  - 修前实测:**2 处崩溃**(`--raw-request` 坏文件抛 RawRequestError、
    `--resume` 非对象 JSON 抛 AttributeError),1 处功能不可达
    (`--self-test` 的 8899 被本机一个无关的 `python -m http.server` 长期
    占用,三处硬编码同一端口),2 处契约漏接(`--poc-dir` 写失败被算成
    exit 3、`--ai-timeout` 声明了却没传给 `--ai-check`)。另有若干
    **探针 fixture 自身**的形状(fuzz-body 需 `@` 前缀、verify-fix 需非空
    findings、sitemap 需 `--allow-host`、ai-check 需网络超时上限),逐个
    归因后修正探针,不拿它们冒充产品缺陷。
  - 修后同探针复测:**29 功能面 0 崩溃**(24 rc=0、3 个长驻模式 running、
    1 个 verify-fix 的 CI 门 rc=1、1 个 self-test 人为 8s 超时但
    `ready=True`)、**133 flag 0 崩溃 / 0 超时**(129 rc=0,其余是占位值
    导致的诚实用法错误或 CI 门 rc=1)、**8 种报告格式全部产出非空文件**。
  - 守卫 `tests/test_phase360_cli_surface.py`(**26 例 / 0 skip**):
    真实子进程 + 三个文件共享端口的 AST 门 + `--ai-timeout` 转发的
    源码级断言 + fake probe 行为单测。变异对照
    `dev/phase360_surface_mutation.py` **5/5 通过**,且这轮改为**纯子进程
    驱动、不经过 pytest**,避开上一轮把 safe-delete 配额吃光的临时目录清理。
  - 证据:CLI / MCP / PoC / LLM / Checkpoint / 文档 / 架构 21 文件
    **247 passed / 0 skipped / 0 failed**(337s);ruff 全仓全绿。
    **仍未跑全量分批门禁**,理由同上一条(本轮同样用 pytest 临时目录,
    配额按 turn 计),下轮补跑。
  - 边界(如实说):审计覆盖的是**入口可达性**,不是 2^161 种参数组合的
    语义正确性;`--wayback` / `--gql` / `--headless` / `--webhook` / OOB
    监听等需外部服务或浏览器的 flag 未逐个实测,由各自专属测试覆盖;
    `--serve` / `--passive` / `--mcp` 只验证「能启动并留在前台」。
  - 2026-11-06 收口:`--diff` / `--verify-fix` 自己拼报告时同样把 `-` 当
    文件名(`-.json` / `-.html`),现与扫描入口共用
    `cli_output.write_report_frame`;回归测试在临时 CWD 断言不出现
    `-` / `-.json` / `-.csv`(扫描与 diff 两个入口)。根目录历史残留
    `-.json`(14,748B)/`-.csv`(518B,2026-11-05 23:11)已删除。
- **Phase 361–362(XSSMaze 残余 FN 归因 + 三修,2026-11-06)** 回答「检测
  功能还能不能提升」这个问题时,先做了 Phase 361 归因:不重跑全靶,用
  `dev/_xssmaze/fn_delta_p310_p341.py` 从两轮原始 TSV 重推差集(方法自校验:
  p341 重推 = 69 整,与官方 scorecard 一致;「最新目录不是我的目录」在这一步
  直接兑现为「最新归因报告归因的是旧一轮」——10-25 的
  `FN_ATTRIBUTION_20261025.md` 归因的是 p310 的 81 FN,Phase 315–322 修复波
  关闭 16 个后,当前 69 的残余归因没人做过)。归因结论(全部有实测证据,
  报告 `dev/_xssmaze/FN_ATTRIBUTION_20261106.md`):69 = 4 预算挤占 + 4 path
  产品缺口 + 31 合同结构性(body 25 + header 6,dalfox 与 nuclei 在同一
  URL-only 合同下同样全 0,不归检测逻辑)+ 28 真实 query 缺口 + 2 超时形态。
  三个「新 FN」逐一验明:2 个是 p341 轮 wrapper 100s 超时的环境形态(当前树
  1.3s 复验 TP),1 个(eventhandler/level3)是真回归。
  - Phase 362 三修(全部靶场活体验证,默认预算):
    ① `build_test_url` 首次**子串**替换改**整段**替换(核心 `path_xss.py`)——
    官方靶 `/path/level1/a` 的第一个 `a` 在目录名 `path` 里,探测从未碰过终端
    段(`docstring` 把 bug 写成了契约);dalfox 3/4、nuclei 4/4 同合同可检出,
    修后 4/4 `path_xss` medium;
    ② verifier event-handler 确认位点加 **UTF-7 charset 门**——mp40 轮的
    「确认 high」实为 oracle 伪影(页面无 UTF-7 charset 声明,浏览器不会解码,
    扫描器自己的 `poc_verify` 都拒了同一 finding,`not_reproduced`);
    range3 真 UTF-7 页声明 `charset=UTF-7`(server.py:192),诚实案例不受影响;
    ③ bracket-dead 队列注入——画像显示 `<` 被剥时,语料新增的三条
    `attr_name_injection` 裸形状(`ondblclick` / `onauxclick` /
    `marquee onstart`)进默认预算窗口(sync `_prioritize_bases` 与 async
    同型点接线,Phase 357 双引擎教训)。eventhandler/3、4 以
    `ondblclick=alert('xssv_...')` 诚实确认 high,level5 以
    `marquee onstart=alert(...)` 确认(level5 连裸 handler 名也剥,括号被剥
    后 `onstart=...` 才是真属性),realworld-encoding/8 确认 high。
    净变化:**+8 诚实 TP**(p341 基线上全 FN),27/27 控制例 FP=0。
  - 自纠正四笔(都钉在测试与报告里):① 队列顺序——「裸形状最先」的直觉
    排列把 level5 的语料 polyglot 条目挤出 14 窗口(其早前 medium 是不可
    复现的队列巧合,40 预算主循环 0 确认),落定为 lab 实测 8/8 的排列
    (注入在 generative prepend 之前);② 守卫空转——`if False and` 变异
    从源码子串钉子上滑了过去(Phase 201 续四形状),sync 接线改**行为测试**
    (monkeypatch 画像探针驱动真 `_prioritize_bases`)+ 精确语句钉子,
    三个锚点全部 baseline 绿 → mutated 红 → restored 绿;③ **bracket_dead
    两道前置**——首轮全量门禁抓到 5 个真回归后归因:`profile_reflection`
    对「探针未被回显」返回 `chars_kept: []`,第一版据此把「过滤未知」误判
    为 bracket-dead,裸形状占满 Phase 315 async HPP 的 `cands[:2]` 重发位、
    hpp finding 消失;escaped 页的 `<` 走**编码**(Phase 311 夹具),同样不在
    kept,3 条裸形状吃光其 3 槽预算。落定:探针必须回显(`reflected`)且
    `<` 必须在 `chars_stripped`(编码≠被剥);④ HPP 层 outright 跳过
    `attr_name_injection` 形状(双引擎)——两种 HPP 排序位置都无法把
    裸形状变成活属性,重发位只该花在能确认的形状上。
  - 守卫 `tests/test_phase362_xssmaze_fixes.py`(22 例):build_test_url
    精确等值锚(排除 append 分支侥幸)、UTF-7 门三态(header/meta/无依据)+
    helper 直测 + 双位点源码钉、bracket_dead 三态单测(被剥/未回显/被编码)、
    语料形状、双引擎接线。`test_portswigger_events_corpus` 常量按其自带
    协议抬 209→212(附日期与矩阵复测依据);语料 3 条移至 html_element
    家族尾部(stride 位移最小化)。ruff 全绿;架构行数门绿。
  - **第一轮全量门禁的战果**:exit 0 但 per-file 日志带 5 个红
    (ratchet×2、portswigger 契约、Phase 315 async HPP、Phase 311
    escaped-echo)——单文件复跑定性全部为真回归(非环境形态),即上面
    ③④ 的来源;修后同组 75 例全绿。教训:exit 0 不等于可以只引总数,
    失败/重试日志才是证据来源。
  - **终树门禁(2026-11-06,本节引用口径)**:全量分批门禁 `--jobs 4`
    **283/283 文件绿(956s,失败 0)**,skip **37 例 / 13 文件**(2 个
    整文件零贡献),2 个文件首跑超时重试后复绿(test_phase209_
    accept_encoding / spa_route_delivery);194 矩阵双引擎(14/12/90
    标定口径)sync **TP113/FP0/TN81/FN0/ERR0**(524s)、async
    **TP107/FP0/TN75/FN0/ERR0**(537s;12 SKIP 为 manifest 声明
    sync-only 的 `neg-stored-02` 口径),双双与改前基线逐位一致,F1 均
    1.000,产物 `benchmark/results/phase362_matrix_{sync,async}_r2.json`
    (r1 为修 5 回归前的树,数字同,留档)。测试规模口径随之 +1 文件
    (283 含本轮 `tests/test_phase362_xssmaze_fixes.py`)。
- 真实应用回归集 v2.2(22 例 / 5 app:Juice Shop 匿名+unsafe、DVWA、bWAPP、
  自建四面靶):xssentinel **13 TP / 0 FP / 9 TN,recall 1.000**;dalfox 0.571、
  nuclei 0.500(开源对照,3 FN 均为 Juice `#` fragment 形状;**非商业基线**)。
  bWAPP 双角色三面(官方 `bugs.txt` 对齐);多角色:DVWA 三档矩阵、Juice
  customer→deluxe 走官方 `freeDeluxeChallenge` 路由(合法可达;accounting 该
  版本不存在)。结论已定不再投入:Juice 持久化反馈(服务端 `sanitize-html`
  入库即剥离,18 载体 0 可执行)、ZAP(环境不可达,永久 `unavailable`)、
  XVWA(镜像源 not found,一次放弃)、async 提速(洁净复测 19.2s vs 15.9s
  = 1.21×,≤2× 达标不动代码;旧 101.1s/7× 为受污染测量,不混算)。
- 成熟度:`pyproject.toml` 降 **Beta**(理由注释在文件内);README 增
  「已具备/尚未具备/适用边界」实测口径声明。
- **门禁拦下的三件事(2026-11-04 全量门禁与单文件复跑实测)**:
  ① `test_architecture_scale.py`:scanner.py 2438>2400、scanner_stored.py
  1107>1100。按预算表自身约定(ceiling = 实测 + ~10%,历史校验
  2400/2246=+6.9%、1100/982=+12%)抬至 **2650 / 1200**,理由钉在 BUDGETS
  注释:marker-form fan-out 在 `_try_payload` 内部,方法的一半搬不走;
  `_detect_quote_escaping` 与 `_probe_reflection_profile` 同族同文件——拆半
  方法=改写本轮新逻辑,违反「搬代码与改逻辑绝不混在同一轮」。
  ② `test_layer_registry_parity.py` + `test_coverage_matrix_parity.py`:
  Phase 356 新层 `L1_marker_forms` 只注册了 `coverage.LAYERS`,漏了
  `benchmark/layer_coverage.py` 矩阵——Phase 187/192 同一课第三次触发,两处
  已同时注册。
  ③ `test_stored_matrix_cost.py`:stored 路径开始提交 numeric 别名形态
  (`alert(4856344953)`,无 `xssv_` 前缀)。核实该形态**可确认**——别名就是
  `stamp_form` 记录的 effective token,`verify_semantic` 子串匹配、浏览器臂
  对话通道(dom_engine Phase 226)都按数字匹配;是守卫的 `xssv_` 正则比新
  行为窄。守卫改为认「`xssv_` token 或 10 位数字别名」两种可确认形态,对
  mangled token 的牙齿不变(被改坏变体不会凭空出现 10 位数字串);总成本
  仍由同文件 ≤520 预算测试钉住。
- benchmark strict 64 例切片双引擎 F1=1.0(async 的 1 个 SKIP 是 manifest
  声明 sync-only 的 `neg-stored-02`);27 控制例双引擎 0/27 FP。
- 最近全量分批门禁(2026-12-04,Phase 410 树,`--jobs 4`,清空 `PYTHONPATH`
  以排除 WorkBuddy shim 的 stderr 污染):**330/330 文件全绿,exit 0**,470s;
  **330 文件 in-gate 绿**、**0 个文件需要单跑复验**;
  **skip 13 个 / 6 文件**(2 个整文件零贡献)。
  修前同一脚本 326/330、4 红:Phase 409 的 jar 硬访问 8 例
  (`test_async_budget` 5 + `test_async_hidden_param_mining` 3)、Phase 408 后
  UTF-7 测试载体过时 2 例(`test_phase362`)、环境 stderr 污染 2 例
  (`test_phase360_cli_compat`)。证据
  `benchmark/results/full_gate_20261204.log`(修前)与
  `full_gate_20261204_after.log`(修后)。旧口径 2026-11-04 的
  274/274(271 in-gate + 3 单跑)/69 skip/1412s 是历史,不再以现在时引用。
- CI(`.github/workflows/ci.yml`):7 个 job(6 个 ubuntu-latest +
  `windows-smoke` 走 windows-latest)—— tests(全量分批 + ruff)、drills(双引擎
  strict 切片周轮转 + range2–6 门禁;range7 走 tests job 的 pytest 契约测试)、
  min-python(3.10)、benchmark-full、nightly-gate、dependency-audit、
  windows-smoke;push 门 = 双引擎 strict 切片。2026-11-04 起全量分批门每次 run
  只跑一次:`tests`(push/PR,60min ceiling)或 `nightly-gate`(schedule/dispatch,
  150min ceiling),事件条件互补由 `tests/test_ci_no_duplicate_gate.py` 钉住
  (此前 schedule run 会把同一入口跑两遍,CI #18 实测 45m36s + 29m38s)。
  `tests` 的安装面按同一组事件分流:push/PR 装全套,schedule/dispatch 只装
  `.[dev]` 跑 ruff(CI #29 实测原为 56s job 里 50s 安装),由同一守卫钉住。
- **本轮 CI 复验**:`41799682389`(`f80af43`)tests 绿、drills 的 Range #3 红
  (归因见 Phase 357 段);修复 `906ed11` 后 `41809643713` **整体 success**
  (tests / drills / windows-smoke / min-python 全绿,其余按设计 skipped)。
- **1.4.1 轮 CI 证据(2026-11-04 晚间,只记已定论的 run)**:`41809643713`
  之后的 push 链 #24 `41813166800`(`156561b`)、#25 `41816092611`(`e4b6f31`)、
  #26 `41817487077`(`dc5ad1f`)、#28 `41819901219`(`9e62ba2`)、
  #30 `41830007477`(`d5a69e2`)全部 **success**;手动 dispatch
  #29 `41820071633`(`9e62ba2`)**整体 success、7 个 job 全绿**
  —— `nightly-gate` 的全量文件门禁 + evidence-shape sweep、
  `dependency-audit`(setuptools 升级后 `No known vulnerabilities found`)、
  `drills`、`benchmark-full` 全 194 例,以及 `tests` 的 ruff;这是方案①
  「每次 run 只跑一次全量门禁」与审计修复的闭环证据。#27 `41817920644`
  的 failure 已定性为修前 runner setuptools 告警,由 `9e62ba2` 修复并在
  #29 复验绿;  #31 `41830062679` 是误触发的重复 dispatch run,已 cancelled。
  补记(21:14 复查):#32 `41830070682`(`d5a69e2`,dispatch)与 #33
  `41832221185`(`9b9ff2f`,push)随后均 **整体 success**;#32 的
  `nightly-gate` 全量门禁 + evidence-shape sweep、`benchmark-full` 全 194 例、
  `dependency-audit` 全绿,`tests` 的 `Install (lint only)` 9s,是安装面
  拆分的闭环证据。
  本行不写「进行中」的 run(会立刻腐烂),引用门禁结论一律以 run 页面为准。
- 开放项:无。SECURITY.md 的举报渠道已定为 **GitHub 私密安全通告**(仓库 → Security →
  Report a vulnerability,流程与 72 小时时效已写在 SECURITY.md,无需额外邮箱即可生效);
  原「联系方式待仓库归属者填写」一项于 2026-11-01 关闭。如需增加邮箱等第三方渠道,
  由仓库归属者自行补充,不阻塞发布。既有 backlog 无未决项
  (OPTIMIZATION.md §3.6 item 6 被动代理 drain 时间上限已于 2026-10-31 关闭;
  其余均为"有意不做/需外部条件"清单)。
- **新增开放项(2026-11-06,仅评估、未实现)**:OPTIMIZATION.md §8「Agent
  接入面 backlog」,11 项按 P0/P1/P2 排序,来自 `dev/agent_surface_probe.py`
  的真实 MCP 帧测量(产物 `dev/_agent_surface_probe.json`)。P0 三件:授权范围
  缺服务端强制、错误结果只有纯文本无结构化、200 finding 静默截断;
  P1 四件:默认 `max_seconds=300` 与 Agent 平台超时错位且无异步入口、7 个工具
  全无 `title`/`annotations`、进度通知无 `total`、重试不幂等。**其中授权范围
  的默认策略(默认拒绝 vs 默认放行)需仓库归属者拍板,拍板前不动。**
- 环境事件(2026-11-04 凌晨):① 邻项目 `D:\qoder\vuln-agent` 同时段并发
  跑自己的测试批(污染一轮门禁,该轮不引用);② 负载抖动贯穿夜间——同一
  文件单跑 2.2s~176s、门禁内可 1080s×2 超时,skip 数 59→69→134 随 conftest
  探针摆动,失败一律按劣化期协议单文件复跑定论、不当回归(`test_batch_input`
  拒连红即此形态,复跑 5.4s 全绿);③ 出现一个外部迷你 runner(00:45 /
  02:23 两次,各 1s,只跑 `test_quick_gate_slice` + `test_doc_code_counts`,
  0 失败,来源未确认,疑似另一个会话的观察进程);④ runner 本体一次无总结
  退出(exit 1,见上条);⑤ `benchmark/server.py` 二度被外部进程删除后恢复,
  来源仍未确认,再现时用 `git show HEAD:benchmark/server.py` 恢复;
  ⑥ 2026-11-04 16:09 该文件第三次被删(关联测试收集期报
  `OSError [Errno 9] Bad file descriptor`)。恢复用
  `git cat-file blob HEAD:benchmark/server.py` 或
  `git checkout -- benchmark/server.py`;注意 `core.autocrlf=true`,直接
  `git show HEAD:... > file` 落 LF 会产生 2704 行整文件级假 diff,
  只有 `git checkout --` 会还原工作区应为的 CRLF。

## 环境配置

- 本机装依赖走 **uv**(`uv pip install --python .venv/Scripts/python.exe ...`):
  2026-10-31 实测 pip 通路病态(TLS 已建立但近零吞吐,2MB 自升级 15min /
  461s CPU 空转,同址 curl 1s 可达;直连与清华镜像同病),uv 10s 完成。
  venv 建法照旧 `py -3.12 -m venv .venv`(默认 `python` 是 3.9,项目已弃)。

- 依赖: requirements.txt;测试: `python tests/run_all_batched.py --quiet`(裸跑单进程会卡死,
  必须分批;runner 对个别慢文件带 per-file 超时 override,失败/重试才写日志)。
  **日常全量门禁加 `--jobs 4`**:2026-11-02 实测 268 文件 616s(顺序档 1 保留为默认,
  两档逐文件 verdict 一致;并发只换墙钟,不改判定)。
  2026-10-31 实测 258 个 test_*.py 文件 / 59289 行;本机 loopback 劣化期的失败先单文件复跑,
  按「未验证」记账而不是当回归(2026-10-05 实测形态,归档 Phase 201 有完整归因)。

- benchmark: benchmark/ 目录;报告产物: report.html;strict 切片产物在 `benchmark/results/`。

- 三方对照(dalfox / nuclei)本机可跑:`go install github.com/hahwul/dalfox/v2@latest`
  经 goproxy.cn 构建到 `$GOPATH/bin`(本机为 `C:\GoWorkspace\bin`),nuclei v3.9.0 与
  `~/nuclei-templates/dast` 已在位;github.com 的 release 资产下载仍被拦(v3 Rust 版装不上)。
  跑法见 README「同类开源扫描器同靶跑分」一节;产物 `benchmark/results/phase196_cross_tool.json`。

- 本机 Windows 侧环境事实:端口走 **18xxx 段**(Windows 保留段 8810-9109 教训,Phase 179);
  测试 fixture 用 port 0;loopback 健康度由 `tests/conftest.py` 的 socketpair/loopback 探针
  决定(可用 `XSSENTINEL_FORCE_SOCKETPAIR=bad|good` 强制),劣化时测试按门禁跳过而非假绿。

- **完整性标签(Phase 346 实测)**:本工作区树带 **Low 强制完整性标签**
  (`icacls` 见 `Mandatory Label\Low Mandatory Level`,`.venv` 与其中全部 `.exe` 同),
  Windows 会把它传给子进程 —— **Low 进程写不进 Medium 的 `%TEMP%`**。三解释器对照:
  树外 `python.exe` = HIGH 可写;同一 exe 复制进树 = LOW 拒写;同副本
  `icacls /setintegritylevel Medium` = 可写。后果是 Playwright 的
  `tempfile.mkdtemp()` 全挂(真浏览器测试必红)。
  `tests/conftest.py` 因此装了**可写 TEMP 回退**(仅在 `%TEMP%` 真不可写时启用,
  落到 `tests/_pytest_tmp/`,已 ignore)。
  **探针有两个陷阱,都实测过**:`os.access(W_OK)` 答 ACL、看不见标签;
  `tempfile.gettempdir()` 不是 `%TEMP%`(Python 自己回退到 CWD,而 node driver 直接读
  `TEMP` 环境变量)。改这块前先读 `tests/test_temp_probe_contract.py` 的 docstring。
