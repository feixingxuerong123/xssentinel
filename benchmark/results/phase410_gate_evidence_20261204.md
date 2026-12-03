# Phase 410 全量门禁证据（2026-12-04）

任务：把 README/AGENTS 引用的全量门口径从 2026-11-04 的 `274/274`
刷新到当前树。先测量、再定因、再修，最后以终态树重跑。

原始日志在本机 `benchmark/results/`（`*.log` 与 `regression_logs/` 被
.gitignore 忽略，故把关键汇总行原文抄录如下，作为入库快照）。

## 1. 修前（提交树 `43b282b` + 未提交改动为空）

命令：`PYTHONPATH= PYTHONNOUSERSITE=1 python tests/run_all_batched.py --jobs 4`

原始汇总：

```
326/330 files green in 502s; failures: ['test_async_budget.py', 'test_async_hidden_param_mining.py', 'test_phase360_cli_compat.py', 'test_phase362_xssmaze_fixes.py']
skipped tests: 13 across 6 file(s)
! 2 file(s) contributed nothing to this gate while counting as green.
```

失败明细（逐文件）：

| 文件 | 例数 | 定因 |
|---|---|---|
| `test_async_budget.py` | 5 | Phase 409 在 `_scan_raw` 硬访问 `session.cookie_jar`；测试替身无该属性，`_CountingSession.__getattr__` 转发后 `AttributeError` |
| `test_async_hidden_param_mining.py` | 3 | 同上 |
| `test_phase362_xssmaze_fixes.py` | 2 | UTF-7 正例载体 `div[onstart]` 已被 Phase 408 用真 Chromium 定为 inert；测试预期与判定契约脱节 |
| `test_phase360_cli_compat.py` | 2 | 运行环境 `PYTHONPATH` 注入的 sitecustomize 每次启动向 stderr 写 `PermissionError`；测试断言 `--version` stderr 为空 |

## 2. 修复

- `xssentinel/core/async_scanner.py`：`session.cookie_jar` →
  `getattr(session, "cookie_jar", None)`。与 Phase 409 自己写的
  「jar 缺失/已关闭非致命」对齐。
- `tests/test_phase409_async_live_cookies.py`：源码文本断言同步到
  `getattr` 写法，保留「赋值在 ClientSession 块内、清理在 finally」的顺序断言。
- `tests/test_phase362_xssmaze_fixes.py`：UTF-7 正例载体换成
  `onclick`（Chromium 真正支持），UTF-7 序列仍在 value 里，gate 判据不变；
  负例（无 charset 拒绝）与 meta/header 正例行为逐位保持。
- `test_phase360_cli_compat.py` 不改：清空 `PYTHONPATH` 后 2 例转绿。

## 3. 变异对照（3/3）

目标：`self._active_cookie_jar = getattr(session, "cookie_jar", None)`

```
MUTANT   rc=1 | 8 failed, 15 passed, 8 rerun in 18.28s
RESTORED byte-identical=True rc=0 | 23 passed in 1.35s
VERDICT: 3/3 OK
```

变异体为 `session.cookie_jar`（硬访问）；先断言目标文本存在且唯一，
找不到即 ABORT。

## 4. 修后首跑（同一脚本）

```
330/330 files green in 474s; failures: none
skipped tests: 13 across 6 files
! 2 file(s) contributed nothing to this gate while counting as green.
```

## 5. 终态门（文档与守卫表同步后）

命令同上，产物 `full_gate_20261204_final.log`：

```
330/330 files green in 470s; failures: none
skipped tests: 13 across 6 files
  SKIP test_dom_engine_probe_urls.py: 4 skipped
  SKIP test_oracle_default_sent.py: 3 skipped  (WHOLE FILE -- contributed nothing)
  SKIP test_parity_full_matrix.py: 1 skipped
  SKIP test_passive_mitm.py: 1 skipped
  SKIP test_phase209_accept_encoding.py: 1 skipped
  SKIP test_stored_e2e_acceptance.py: 3 skipped  (WHOLE FILE -- contributed nothing)
```

**引用口径：330/330 全绿、skip 13 例 / 6 文件（2 个整文件零贡献）、
470s、exit 0。** 两个整文件 skip 仍计绿，不与「全部跑过」混为一谈。

## 6. 邻接与静态检查

- `ruff check`（4 个改动文件）：All checks passed。
- `pytest tests/test_architecture_scale.py tests/test_doc_gate_parity.py
  tests/test_phase409_async_live_cookies.py tests/test_phase362_xssmaze_fixes.py
  tests/test_async_budget.py tests/test_async_hidden_param_mining.py`：
  62 passed。
- `async_scanner.py` 1501 行，低于 1600 上限。
