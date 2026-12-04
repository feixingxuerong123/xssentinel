# 参与开发

围绕 XSSentinel 做开发的实操指引。安装与使用见 [README](README.md);规则与当前
状态见 [AGENTS.md](AGENTS.md),逐 Phase 过程日志在
`docs/archive/AGENTS_phase_log_to_20261031.md`。

## 开发环境

```bash
git clone <repo> && cd xssentinel
python -m venv .venv && .venv/Scripts/pip install -U pip   # Windows; POSIX 用 .venv/bin/
pip install -e ".[dev,async,ast,headless,api]"
playwright install chromium        # 仅 headless 确认层需要
```

- Python >= 3.10(3.9 已 EOL,自 Phase 328d 起不再支持——见 README 与 pyproject
  的 `requires-python`;CI 跑 3.11,另有 3.10 下限冒烟门)。
- core 仅依赖 requests / beautifulsoup4 / lxml,其余能力全部走 extras,按需安装。
  `dev` 已含 `cryptography`(test_passive_mitm* 与 `--mitm-ca` 需要它)与 `pyyaml`
  (test_nuclei_import 不再因缺 PyYAML 整文件跳过,本地 = CI 同一套件);
  单独部署被动代理 HTTPS 拦截时装 `mitm` extra。

## 测试

**必须用分批 runner,不要裸跑单进程 pytest**——个别长预算文件在单进程下会
互相拖垮:

```bash
python tests/run_all_batched.py --quiet   # 全量逐文件门禁(本机约 60-75 分钟)
python tests/run_all_batched.py --jobs 4  # 并行档(可选,见下)
python -m pytest tests/test_report.py -q  # 单文件快速迭代
```

**Windows 本机的 safe-delete 守卫(每 turn 限 50 次工作区内删除)**:项目把 pytest
tmp 根钉在工作区内的 `tests/_pytest_tmp`,`--jobs 4` 的数百个子进程会共享它并
互相清理旧 numbered 目录,累计撞线后把「stdout 全绿」的进程改判 rc=1。
2026-11-09 实测 R1/R2 分别 32 / 36 个**假红**,35/35 失败日志含
`SAFE_DELETE_BULK_CONFIRM_REQUIRED` 且零真实 pytest 失败。本机跑全量请用下面
两个开关(不改产品/测试代码),R3 随即 297/297 绿:

```bash
export PYTEST_ADDOPTS='-o tmp_path_retention_policy=all -o tmp_path_retention_count=10000'
python dev/batched_gate_scratch.py --jobs 4 --quiet   # 日志重定向到工作区外
```

完整归因、A/B 对照与四档精度门证据见
`benchmark/results/gate_evidence_20261109.md`。

- 并行档 `--jobs N`(可选,默认 1 = 历史顺序行为逐字节不变):N 个文件子进程并发,
  每文件的预算/重试/verdict/日志/耗时报告语义不变。A/B 实测(2026-11-02,11 文件
  头部权重抽样):顺序 465s → jobs=4 **124s(3.75×)**,逐文件 verdict 与单文件耗时
  零漂移(test_pipeline 69.0s → 69.9s)。全量门禁按 Amdahl 投影约 600–700s(头部
  三个重文件串行收尾),**2026-11-02 全量实跑兑现 616s**(268 文件,exit 0,skip 13/6)。
  默认不开的原因:
  本机 loopback 在负载下会劣化——开低档(2–4),绿数与 skip 数照旧两个一起报。
  解析契约:畸形 `--jobs`(缺值/非整数/0/负数)响亮报错,绝不静默回退串行;
  守卫见 `tests/test_runner_parallel.py`。

- **浏览器类文件与 `--jobs` 的冲突(2026-12-04 实测,连续三次全量门)**:同一棵树、
  同一 `--jobs 4`,`test_dom_sink_matrix` / `test_phase209_spa_route_delivery` /
  `test_range7_construct_browser` / `test_spa_stored_persistence` 会在不同轮次
  **随机**超时或抛 Playwright `Error`;每次单跑都干净——`dom_sink_matrix`
  17 passed/176s(批内 739s,另一轮直接 2×540s 超时)、`range7` 16 passed/10s
  (批内 91s)、`phase209` 4 passed/31s(批内 2×540s)。三次门禁的失败集合互不
  相同,只有一次是真回归(`test_fix_advice_coverage`,已修)。
  **批内浏览器红先单文件复验,不当回归**。

- **`--jobs 2` 已实测,同样不稳定(2026-12-04)**:331/332、墙钟 1846s(比
  `--jobs 4` 的 ~1420s 慢 30%),唯一红仍是 `test_dom_sink_matrix`(2×540s
  超时,单跑 176s)。**结论:瓶颈在浏览器层,不在并发档位**——降档换不到稳定
  判词,只换来更慢的门禁。目前拿原生 full PASSED 的可行方向是把「导入
  playwright 的文件」放进独立串行阶段(与并行阶段分开跑),这需要单独一轮实现
  与实测,尚未做。

- runner 对每个文件独立 540s 预算(可覆盖),失败/超时才写日志到
  `benchmark/results/regression_logs/<时间戳>/`。
- `tests/test_benchmark.py` 在部分 Windows 机器会挂满 2×540s 预算(安全软件
  间歇性掐 loopback TCP,见 `dev/WEDGE_test_benchmark_20260927.md`);runner
  按失败记账。CI 的干净 runner 上它正常通过——以 CI 为准,本机红灯先判断
  是否为环境伪影(复跑、隔离跑)。
- `pyproject.toml` 已配置 pytest-timeout / rerunfailures(本机 loopback 抖动
  由一次自动重跑吸收;真回归会连续两次失败)。

## 回归靶场(改判定层必跑)

```bash
python -m benchmark.runner --quick   # 64 例分层切片(每个 ground_truth×context 一条,覆盖全检测面;双引擎口径见 --engine)
python -m benchmark.runner --quick --quick-offset 1   # 同一批族的另一批代表(CI 按 ISO 周轮转;0=历史切片)
python range3/runner.py --engine both    # 异形应用靶场,ground truth 独立撰写
python range4/runner.py --engine both    # React/Vue 真实框架 SPA 靶场(FN/FP/ERROR ⇒ exit 1)
```

改动上下文分类、payload 选择、判定/评分路径时,这三个靶场是行为契约;
只改报告 UI / 导出格式时跑 `tests/test_report*.py` 系列即可。

`--quick-offset` 的用途:固定切片只覆盖 194 例里的 64 例(最大族 49 例,故 49 次轮转
覆盖全矩阵)。定位"nightly 红了但 push 绿"的用例时,用对应 offset 本地复现那一批。

## 架构约定(改代码前必读)

- **scanner.py 已 Mixin 拆分**(主文件 + `scanner_layers` / `scanner_crawl` /
  `scanner_stored`):新增检测能力进对应 Mixin,不要堆回主文件。主文件顶部的
  层模块导入看似 F401,是 Mixin 运行时引用的故意导入,不要"清理"。
- **多步检测优先写场景 DSL**(`scenarios.py`),而非过程式代码。
- **fix_advice.py 数据化**(引擎 + JSON 语料):改修复建议优先改
  `xssentinel/data/fix_advice.json` 语料。
- **HTML 交付物统一走 `core/report_theme.py`**(主报告 / verify-fix / diff /
  benchmark 四处共享):改 UI 改主题模块,不要在报告生成器里内嵌样式拷贝。
- **报告自身的 XSS 安全契约**:所有动态内容必须 `_esc()` 转义;URL 只有
  http(s) 才渲染为链接(`_safe_url`);客户端 JS 全静态、零数据插值。
  `tests/test_report.py` / `test_p23.py` / `test_report_formats.py` 锁住这些,
  改报告必跑。
- 主流程里任何"看起来没用"的调用可能是诚实话术的一部分(scan_status /
  BOUNDED READ / coverage 失败路径),动手前先读注释——这个仓库的注释写的
  都是"为什么",不是"是什么"。

## 仓库约定

- `_` 前缀文件/目录 = 探针 / 日志 / 一次性产物,不入库(根目录与 dev/ 同规)。
- `benchmark/results/*.json` 历史跑分证据保留入库;新的跑分产物自行决定是否提交。
- LLM provider 配置带密钥:**绝不入库**,模板是
  `xssentinel/data/llm_providers.example.json`(运行期状态 `llm_state.json`
  同样被忽略)。
- 提交信息:一行主题说清"什么 + 结果",正文列要点(参考 `git log`)。

## CI

`.github/workflows/ci.yml` 七个 job(ubuntu-latest + windows-smoke):

| job | 触发 | 内容 |
|---|---|---|
| tests | push / PR / 手动 / 定时 | ruff(E/F/W 零基线)+ 全量分批 pytest(`run_all_batched`,含 range7 契约测试)+ 失败证据上传 |
| drills | push / PR / 手动 / 定时 | 双引擎 64 例 strict 精度切片(ISO 周轮转,FP0/FN0/ERROR0)+ range2–6 靶场门禁(各 100%/100%) |
| min-python | push / PR / 手动 / 定时 | Python 3.10 下限冒烟(CLI + transport + MCP + API gate + sitemap) |
| benchmark-full | 手动 / 定时 | 完整 194 例双引擎矩阵(sync + async) |
| nightly-gate | 定时 / 手动 | 全量逐文件门禁(`run_all_batched` 同口径)+ evidence-shape sweep(全路由双引擎) |
| windows-smoke | push / PR | Windows 平台地板:CLI 构造 + 无 loopback 依赖的静态门(架构行数/切片数字/吞异常棘轮/文档计数/子命令)——`OS Independent` 从声明变成被测量 |
| dependency-audit | 定时 / 手动 | 依赖审计(2026-11-01 起阻断;翻转依据与两次 0 告警实测见 `docs/DEPENDENCY_AUDIT.md`) |

PR 需保证 tests / drills / min-python 三个 job 绿; nightly 红灯先看是否为已知
环境问题。门禁体系各层如何协作见 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)。
