# Phase 408 全量门证据（2026-11-24~25，提交树 `b3a7239`）

事实表。产品判定改动只有一个 `sandbox.py`，提交后零改动；测试/文档与证据
回填不改变被测产品。**原始 FAILED 与 repro 后等效矩阵同时保留，不把红改写成绿。**

## 同量具判定矩阵

`phase408_onstart_shapes_{before,after}_20261124.json`：同一 15 臂语料、同一
alert token、每臂独立 Chromium context，controls_valid=True、oracle page
error 0。修前 11 verifier-only / 0 live；修后 verifier-only 0 / live 0，
11 个非控制形状全部 sandbox=inert / verifier=False，browser_dialog 与
html_sha256 逐臂不变。onerror 正对照仍 confirmed，onclick 激活语义保留。

## 全量质量门

| 引擎 | 原始报告 | 原始 TP/FP/TN/FN | ERROR | SKIP | repro | 等效 TP/FP/TN/FN |
|---|---|---:|---:|---:|---|---|
| sync raw1 | `phase408_full_sync_raw1_20261124.json` | 110/0/80/3 | 1 | 0 | 4/4 clean | 113/0/81/0 |
| sync raw2 | `phase408_full_sync_raw2_20261124.json` | 111/0/79/2 | 2 | 0 | 4/4 clean | 113/0/81/0 |
| async | `phase408_full_async_batch_20261124.json` | 106/0/73/0 | 3 | 12 | 3/3 clean | 107/0/75/0 |

统一 repro：`phase408_gate_repros_20261125.json`，真实 `evaluate_case` 单次
运行，无重试，expected verdict 从 manifest ground_truth 推导，**11/11 clean、
controls_valid=True**。async 的 12 SKIP 是 manifest 声明 sync-only 的 stored
用例。原始 full sync 两轮官方 strict 判词均为 **FAILED**；等效矩阵只表示
所有失败行已由真实单 case repro 定性为环境伪影，不冒充原生 PASSED。

## Quick 双引擎（原生 PASSED）

| 引擎 | TP/FP/TN/FN | SKIP | 性能 | 报告 |
|---|---:|---:|---|---|
| sync | 36/0/28/0 | 0 | PASSED 136.0s/330s | `phase408_quick_sync_20261125.json` |
| async | 36/0/27/0 | 1 | PASSED 135.6s/350s | `phase408_quick_async_20261125.json` |

均 FP0/FN0/ERROR0。

## 量具与环境边界

- 本机 loopback 对死端口的 ConnectionRefused 也固定延迟约 **2.04s**；安全
  软件/ TCP 状态劣化会使请求超时。官方 runner 的两轮错误重试将单个未完成
  case 放大成多小时 hang。
- full sync 使用 `dev/phase408_gate_no_retry.py`：仅设置
  `runner._ERROR_RETRIES=0`，评分、分母、报告与预算逻辑不变；超时仍 ERROR。
  并发 4 的 full sync 墙钟被 runner 标为 **UNBUDGETED**（647.4s / 781.8s），
  **不作性能声明**。
- full async 使用无重试、逐例落盘的分批门；劣化期 elapsed 6927.1s，墙钟
  **不可比、不宣称提速**。3 个 ERROR 均 repro 干净。
- 此前 WIP 树 full sync 曾有 322.4s/795s 的原生 PASSED，但为严格归属，最终
  验收改用提交树 `b3a7239` 的原始报告 + repro，不拿 WIP 数字冒充终树。

## 短守卫与变异

- 新 Phase 408 守卫 **8 passed**；邻接 13 文件 **145 passed / 0 skipped**。
- `dev/phase408_mutations.py` **3/3**：删 div pair / 加未测宿主 / 全局
  onstart 黑名单，baseline 绿→mutated 红→字节 sha256 还原绿。
- ruff 全仓 `All checks passed!`。
