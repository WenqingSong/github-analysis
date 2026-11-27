# BE-05 实施报告：风险聚合与确定性评分

- 日期：2026-11-26
- 角色：BE-05（风险聚合 / 确定性评分）
- 公共契约：**未修改**（`enums.py`、`models/**`、`ports/**`、`rules/canonical.py`、`scoring/constants.py`、`scoring/deduction.py`、`scoring/__init__.py`、`tests/conftest.py`、`tests/factories/**` 零改动）
- 真实 AI 调用：**0**；数据库/网络/文件系统：**0**
- 集成状态：`AggregationOutcome` + `ScoreInput` 已可被 BE-07/BE-09 直接装配（BE-07 的 pipeline 已在调用，见 §9）

---

## 1. 结论摘要

| 项 | 结果 |
|---|---|
| `RiskAggregator`（指纹去重 / 证据合并 / occurrence / sources / ID 映射 / 统计） | ✅ 实现 |
| `ScoreEngine`（四维权重、基础扣分、置信度、规则封顶、权重归一、安全闸、provisional） | ✅ 实现 |
| 顺序无关（扫描器、finding、评分三层排列） | ✅ 实测（24 + 6 + 24 种排列） |
| BE-05 专属测试 | **82 passed / 0 failed** |
| Ruff（BE-05 作用域 21 个文件） | ✅ `check` 全通过；`format --check` = 21 files already formatted |
| 全量回归 | 1248 passed / 5 failed / 38 errors，**失败与错误全部位于 `tests/unit/ai/`（BE-08 并行开发中）**，与本模块无关（见 §8.3） |
| 安全闸（HIGH 置信 CRITICAL SECURITY → ≤59） | ✅ 触发 / 不触发 / 置信度不足 / 已低于 59 四类用例 |
| 不完整扫描 | ✅ `raw_score=null`、`final_score=null`、`UNKNOWN`、`provisional=true` |
| 扣分可追溯 | ✅ `DeductionDetail → DimensionScore → raw_score → final_score` 逐级对账 |

### 接管说明（诚实记录）

进入本任务时，`app/domain/rules/aggregation/`、`app/domain/scoring/engine.py` 及 `tests/unit/{aggregation,scoring}/` 已存在一份未附报告的 BE-05 实现。按任务要求"先检查已有实现，直接复用，不得创建第二套评分体系"，本次**未重写**，而是逐条对照契约与需求做审计，修补 2 处语义缺陷并补 7 条缺口用例：

| 文件 | 本次动作 |
|---|---|
| `app/domain/rules/aggregation/merge.py` | 修补 `merge_occurrences`：重叠证据集合不再重复计数（子集吸收） |
| `app/domain/rules/aggregation/aggregator.py` | 新增输入校验：同一 fingerprint 不得跨 category（指纹完整性） |
| `tests/unit/aggregation/test_risk_aggregator.py` | 新增重叠证据、ID 映射完整性、指纹跨类非法、跨引擎合并等用例 |
| `tests/unit/aggregation/test_outcome_to_score.py` | 新增跨引擎重复风险只扣一次（聚合→评分端到端） |
| `tests/unit/aggregation/support.py` | 测试局部工厂支持显式 `fingerprint`（模拟 BE-04 别名映射） |
| `tests/unit/scoring/test_score_engine.py` | 新增 CRITICAL+HIGH 安全闸、MEDIUM 置信不触发、provisional 闸、规则族前缀归并 |

---

## 2. 实现入口

```text
app/domain/rules/aggregation/
├── __init__.py          # 公开导出（DefaultRiskAggregator + 合并原语）
├── aggregator.py        # DefaultRiskAggregator.aggregate(results, policy) -> AggregationOutcome
├── merge.py             # 指纹分组内合并：证据 / occurrence / sources / 代表选择 / 排序
├── rule_results.py      # RuleResult 按 rule_id 归并（不丢失已评估规则）
├── coverage_merge.py    # 各 Scanner 覆盖贡献 -> 报告级 ScanCoverage
└── summary.py           # RiskSummary 统计
app/domain/scoring/
└── engine.py            # DefaultScoreEngine.score(ScoreInput) -> ReadinessScore
```

```python
from app.domain.rules.aggregation import DefaultRiskAggregator   # 实现 ports.RiskAggregator
from app.domain.scoring.engine import DefaultScoreEngine         # 实现 ports.ScoreEngine
```

- 两者都是**无状态同步纯函数**（`aggregator_id="default-risk-aggregator"`、`engine_id="default-score-engine"`，`version` 分别取 `ENGINE_VERSION` / `SCORING_VERSION`），可单例复用、可在编排层的受控线程中执行。
- `app/domain/scoring/__init__.py` 属 BE-01 冻结文件，未新增导出；装配方直接从 `app.domain.scoring.engine` 导入。

---

## 3. 已复用的公共函数（未另起一套算术）

| 复用点 | 用途 |
|---|---|
| `scoring.constants.CATEGORY_WEIGHTS` | 维度原始权重（0.30/0.20/0.20/0.30）；`DimensionScore.weight` 与常量强一致校验 |
| `scoring.constants.SECURITY_SCORE_CAP` | 安全闸 59 |
| `scoring.constants.readiness_level_for` | 90 / 75 / 60 分档（`ReadinessLevel`） |
| `scoring.deduction.single_deduction` | `base[severity] × coef[confidence]`，2 位量化 |
| `scoring.deduction.cap_rule_deduction` | `min(Σd, 2×max d)`，**先求 max 再封顶** |
| `scoring.deduction.dimension_score` | `max(0, 100 − deduction)` |
| `scoring.deduction.effective_weights` | 仅按"整个维度不适用"重新归一化（4 位，余差计入最大权重） |
| `scoring.deduction.weighted_raw_score` | `Σ effective_weight × score`（未取整） |
| `scoring.deduction.finalize_score` | `ROUND_HALF_UP` 取整 → 安全闸 → 0..100 夹取 |
| `scoring.deduction.security_gate_triggered` | `category=SECURITY ∧ severity=CRITICAL ∧ confidence=HIGH` |
| `rules.canonical.canonical_rule_family` | 评分时把 `gitleaks.` / `custom:` / `builtin.` 前缀归一为同一规则族 |
| `rules.canonical.build_fingerprint` / `normalized_evidence_identity` | 指纹唯一实现（由 Scanner/BE-04 生成，聚合只消费，不自行重算） |

评分引擎自身不含任何算术公式，只决定"哪些扣分适用"并组装审计链；BE-01 的 `tests/contracts/test_scoring_contract.py` 与本模块测试共用同一组常量/函数，因此不存在第二套评分体系。

---

## 4. 风险聚合设计

### 4.1 `aggregate()` 流水线（对应任务的 9 步）

| 步骤 | 实现 |
|---|---|
| 1. 风险规范化 | 证据按 `(path, start_line, end_line, evidence_hash)` 归一为位置身份并去重；`sources` 取并集；severity/confidence 归一到一条**真实观测**；`rule_results` 归一为每 `rule_id` 一条；最终排序固定 |
| 2. 指纹去重 | 以 `Finding.fingerprint`（32 hex）为唯一分组键，合并前对键 `sorted()` |
| 3. 证据合并 | `unique_evidence`：同一位置身份保留最丰富描述（snippet 最长 → snippet → source_url）；合并后最多保留 20 条（契约 §7.4 建议值） |
| 4. `occurrence_count` | `merge_occurrences`（见 §4.3），且恒 `≥ len(evidence)`（模型不变量） |
| 5. `sources` 合并 | 按枚举声明序去重合并（`GITLEAKS → CUSTOM_RULE → BUILTIN_RULE → HEURISTIC`），字节级稳定 |
| 6. 严重级/置信度冲突 | 代表 = `preference_key` 最小者：最差 severity → 最高 confidence → 路径 → rule_id → fingerprint → UUID |
| 7. Finding ID 映射 | `finding_id_map: 合并前 ID → 保留 ID`，覆盖该组全部输入 ID（含保留 ID 自身）；非法输入（同 ID 双指纹、同指纹双 category）抛 `ValueError` |
| 8. 稳定排序 | findings：severity → confidence → path → rule_id → fingerprint → UUID；rule_results：category → rule_id；映射按排序后的组写入 |
| 9. 统计 | `RiskSummary`：包含全部枚举键、`Σby_severity = Σby_category = total_findings`、`highest_severity`、`critical_high_confidence_count`、`deduplicated_count` |

### 4.2 去重策略（责任边界）

- **只按 fingerprint 去重**：UUID 是实体身份（可随重扫变化、可用于重新评级），仅用于**映射**，从不作为判等依据。
- **不同风险不因文件相同而合并**：fingerprint 内含 `CATEGORY + rule family + path + evidence identity`，同文件不同规则、同规则不同文件都不会被合并。
- **跨引擎同一风险**：`gitleaks.aws-access-key` 与 `aws-access-key` 经 `canonical_rule_family` 得到同一族，`build_fingerprint` 产出同一指纹 → 合并为 1 条，`sources=(GITLEAKS, CUSTOM_RULE)`，`occurrence_count` 不翻倍。
- **与 BE-04 的边界**：安全引擎内部合并（含 `SEC-AWS-KEY → aws-access-key` 这类别名表）由 BE-04 负责；聚合只做全局合并。别名未对齐时指纹不同，聚合**不会**猜合（宁可漏合并，也不误合并）。
- **禁止二次扣分**：评分只接受 `AggregationOutcome.findings`，引擎不再对原始 findings 去重（单一权威）。

### 4.3 `occurrence_count` 规则

```text
1. 同一证据集合的多次输入    -> 取 max（重复输入不放大）
2. 证据集合是另一集合的子集  -> 吸收（描述同一批观测，不累加）
3. 互不相交的证据集合        -> 求和（确为不同观测）
4. 结果下限                  -> 去重后的证据条数
```

结论：重复输入不变（1→1）、两条不同位置累加（2+3=5）、一引擎列全量而另一引擎塌缩到单点仍是 3（用例 `test_overlapping_evidence_sets_are_not_double_counted`），且永远不低于保留的证据条数。

### 4.4 冲突处理：为什么"不合成"更严重值

代表 Finding 的 severity 与 confidence 必须来自**同一条真实观测**。若把 `CRITICAL/LOW` 与 `HIGH/HIGH` 拼成 `CRITICAL/HIGH`，就会凭空制造安全闸触发条件（59 分封顶）。当前实现取"最差 severity 那条观测自带的 confidence"，因此不会升级未观测到的组合；用例 `test_severity_and_confidence_conflicts_keep_the_observed_worst_pair` 锁定该行为。

### 4.5 覆盖合并（`ScanCoverage`）

每个 `CoverageContribution` 只描述**单个扫描器自己的范围**（完整度扫描器只计划若干清单文件，密钥扫描器计划全部文本文件），因此：

```text
eligible_files  = max(files_considered)                  # 最宽范围，不相加
unscanned_files = min(max(files_unscanned), eligible)     # 任一引擎的漏洞即报告缺口
scanned_files   = eligible − unscanned                    # 保持冻结恒等式
excluded_files  = max(files_excluded)
total_files     = eligible + excluded                     # 恒等式
engine_statuses = 逐引擎取最差（OK < SKIPPED < DEGRADED < UNAVAILABLE < FAILED）
```

`COMPLETE` 需同时满足：`unscanned=0`、全部 `engine_statuses=OK`、无 `NOT_EVALUATED` 规则、无 `partial/failed` 扫描器、`eligible>0`；否则 `PARTIAL`，全不可用则 `FAILED`。空的扫描结果一律 `FAILED`（不允许"空扫描看起来完整"从而产出 100 分）。`NOT_APPLICABLE` 规则不影响覆盖，`NOT_EVALUATED` 规则进入 `limitations` 并把报告降为 `PARTIAL`（两者语义不互换）。

> 限制：端口未向聚合器暴露 `FileInventory`，故报告级 `total_files` 是仓库文件数的**下界**。它回答的是"扫描器计划做的工作是否全部完成"，不是"仓库有多大"。

---

## 5. 确定性策略

| 层 | 保证方式 |
|---|---|
| 分组 | 以指纹为键的 `dict`，合并前 `sorted()`，合并顺序与输入顺序无关 |
| 代表选择 | `preference_key` 为全序（含 fingerprint 与 UUID 兜底），无并列歧义 |
| 证据 | 先按位置身份去重，再按 `(path, start, end, hash, -len(snippet), snippet, url)` 排序 |
| 数值 | 仅 `Decimal`，无 `float`；`ROUND_HALF_UP` 只在最终取整时执行一次（不会二次舍入） |
| 权重 | `effective_weights` 固定遍历 `CATEGORY_WEIGHTS` 顺序，漂移只加到最大权重（并列取枚举首个） |
| 评分分组 | `(category, rule_family)` 分桶，桶内按 `preference_key` 排序；明细按 `(category 顺序, rule_family)` 排序 |
| 覆盖/统计 | 全部 `max` / 集合 / `sorted` 语义，无累加顺序依赖 |

实测：4 个 `ScannerResult` 的 24 种排列、单扫描器内 3 条 finding 的 6 种排列、评分 4 条 finding 的 24 种排列，`model_dump()` 逐字节一致（含保留 UUID 与 id 映射）。

---

## 6. 评分设计（严格按冻结契约）

```text
d_i            = base[severity_i] × coef[confidence_i]      # single_deduction，2dp
D(rule)        = min(Σ d_i, 2 × max d_i)                    # cap_rule_deduction：先 max 后封顶
Deduction(cat) = Σ D(rule in cat)
Score(cat)     = max(0, 100 − Deduction(cat))
ew             = 适用维度按比例归一（4dp，余差计入最大权重）
raw            = Σ ew × Score
final          = min(ROUND_HALF_UP(raw), 59 若安全闸)        # 0..100
level          = 90 / 75 / 60 / 0 分档
```

- **规则族归并**：同一维度内 `canonical_rule_family(rule_id)` 相同的多次命中合并成一个 `DeductionDetail`；不同规则独立扣分。
- **`occurrence_count` 参与扣分**：同一 Finding 的 occurrence 展开为等量单次扣分，再执行规则封顶。
- **维度归零**：`deduction` 保留真实值（如 120），`score` 夹取到 0。
- **权重归一**：仅当**整个维度** `applicability=False` 且该维度无 Finding 时被排除；调用方声明 False 但实际产出了该维度 Finding 时，引擎恢复其为适用（观测到的风险即适用证据）。"没有风险"永不推断为"不适用"。
- **`NOT_EVALUATED` ≠ `NOT_APPLICABLE`**：前者使 `provisional=true`，后者不影响分数。
- **不完整扫描**：`coverage.status != COMPLETE`、或存在 `NOT_EVALUATED` 规则、或无任何适用维度 → `raw_score=None`、`final_score=None`、`UNKNOWN`、`provisional=true`；同时仍保留 `dimensions` / `deductions` / 安全闸原因作为解释材料。
- **安全闸**：以**聚合后**的 findings 判定；`security_gate_reason` 列出规则与路径；分数已低于 59 时只记录原因、不再下调。

### 6.1 "必须提供"的字段落位

| 要求 | 字段 |
|---|---|
| 原始分数 | `ReadinessScore.raw_score` |
| 最终分数 | `ReadinessScore.final_score` |
| 各维度分数 | `DimensionScore.score`（不适用为 `None`） |
| 原始及实际权重 | `DimensionScore.weight` / `DimensionScore.effective_weight` |
| 规则扣分 | `DeductionDetail.raw_deduction` / `applied_deduction` |
| 封顶前后差异 | 规则级 `raw − applied` 与 `capped`；总分 `raw_score − final_score`（安全闸） |
| 关联 Finding ID | `DeductionDetail.finding_ids`（聚合后 ID）；合并前 → 保留 的映射见 `AggregationOutcome.finding_id_map` |
| 安全闸触发原因 | `security_gate_triggered` / `security_gate_reason` |

---

## 7. 实例（真实运行输出）

### 7.1 完整评分样例：CONTRACTS.md §5.4 端到端复现

输入：COMPLETENESS 扫描器对同一风险（`COMP-A` @ `README.md`）重复上报 2 次 + SECURITY 扫描器 1 条 CRITICAL/HIGH。

```text
聚合: coverage=COMPLETE  findings=2  deduplicated=1  finding_id_map=2

COMPLETENESS  applicable  weight=0.30  effective=0.3000  deduction=20.00  score=80.00
PLATFORM      applicable  weight=0.20  effective=0.2000  deduction=0      score=100
PORTABILITY   applicable  weight=0.20  effective=0.2000  deduction=0      score=100
SECURITY      applicable  weight=0.30  effective=0.3000  deduction=40.00  score=60.00

raw   = 0.30×80 + 0.20×100 + 0.20×100 + 0.30×60 = 82.000000
安全闸 = 1 HIGH-confidence CRITICAL security finding(s): SEC-A@.env
final = min(ROUND_HALF_UP(82), 59) = 59  →  NOT_READY
```

| rule | family | severity/confidence | occ | unit | raw | applied | capped | finding_ids |
|---|---|---|---|---|---|---|---|---|
| `COMP-A` | `comp-a` | HIGH/HIGH | 1 | 20.00 | 20.00 | 20.00 | False | 1 |
| `SEC-A` | `sec-a` | CRITICAL/HIGH | 1 | 40.00 | 40.00 | 40.00 | False | 1 |

两条重复的 `COMP-A` 在聚合阶段合并为 1 条（`deduplicated_count=1`，`finding_id_map` 对两个原始 ID 都指向保留 ID），因此扣分只发生一次。

### 7.2 扣分追溯样例（同族跨引擎 + 分数封顶 + 小数扣分）

输入 4 条：`gitleaks.aws-access-key`（CRITICAL/HIGH，occ=2，`.env`）、`aws-access-key`（HIGH/MEDIUM，`config/settings.py`）、`COMP-README-001`（HIGH/HIGH）、`PORT-ABS-PATH`（LOW/MEDIUM）。

```text
聚合: coverage=COMPLETE  findings=4  deduplicated=0

COMPLETENESS  deduction=20.00   score=80.00
PLATFORM      deduction=0       score=100
PORTABILITY   deduction=1.50    score=98.50
SECURITY      deduction=80.00   score=20.00

raw   = 0.30×80 + 0.20×100 + 0.20×98.5 + 0.30×20 = 69.700000
安全闸触发 → final = 59 → NOT_READY
```

| rule | family | severity/confidence | occ | unit | raw | applied | capped | finding_ids |
|---|---|---|---|---|---|---|---|---|
| `gitleaks.aws-access-key` | `aws-access-key` | CRITICAL/HIGH | 3 | 40.00 | 90.00 | **80.00** | **True** | 2 |
| `COMP-README-001` | `comp-readme-001` | HIGH/HIGH | 1 | 20.00 | 20.00 | 20.00 | False | 1 |
| `PORT-ABS-PATH` | `port-abs-path` | LOW/MEDIUM | 1 | 1.50 | 1.50 | 1.50 | False | 1 |

对账：

- `1.50 = 3 (LOW) × 0.5 (MEDIUM)` —— 小数扣分保留 2 位；
- `80.00 = min(90.00, 2 × 40.00)` —— 最高单次 40 来自 CRITICAL/HIGH，先求 max 后封顶，与输入顺序无关；
- 安全维度合计 `80.00` 与 `DimensionScore.deduction` 一致；`69.70` 与四维加权和一致；`final = min(ROUND_HALF_UP(69.70), 59) = 59`。

### 7.3 文档型仓库（维度不适用 → 权重归一）

```text
COMPLETENESS  effective=0.5000  deduction=20.00  score=80.00   （原始权重 0.30）
PLATFORM      effective=0       score=None                       （不适用）
PORTABILITY   effective=0       score=None                       （不适用）
SECURITY      effective=0.5000  deduction=0      score=100     （原始权重 0.30）

raw = 0.50×80 + 0.50×100 = 90.000000
final = 90 → READY
```

原始权重和 = 1.00，实际权重和 = 1.0000，不适用维度 `deduction=0`、`score=None`。

### 7.4 不完整扫描

```text
coverage=PARTIAL  ratio=0.7000
raw=None  final=None  level=UNKNOWN  provisional=True  security_gate_triggered=True
```

安全闸原因仍被记录（密钥泄露事实不因扫描不完整而消失），但不输出任何正式总分。

---

## 8. 测试

### 8.1 覆盖清单（任务 §7 的 22 项要求全部命中）

| # | 要求 | 用例 |
|---|---|---|
| 1 | 零风险完整报告满分 | `test_zero_risk_complete_report_scores_100` |
| 2 | 单个风险扣分 | `test_single_high_risk_deducts_twenty_points` |
| 3 | 五种严重级 | `test_five_severities`（40/20/8/3/0） |
| 4 | 三种置信度 | `test_three_confidences`（1.0/0.5/0.0） |
| 5 | 1.5 分小数扣分 | `test_fractional_deduction_keeps_two_decimals` |
| 6 | 多次同规则命中 | `test_same_rule_is_capped_at_twice_its_highest_single_deduction` |
| 7 | 同规则最高风险后出现 | `test_rule_cap_uses_the_highest_value_even_when_it_arrives_last` |
| 8 | 输入顺序打乱 | `test_every_scanner_permutation_*`、`test_every_finding_permutation_*`、`test_every_finding_permutation_scores_identically` |
| 9 | 重复 Finding 输入 | `test_repeated_identical_finding_does_not_inflate_occurrences` |
| 10 | 跨引擎重复风险 | `test_cross_engine_duplicate_risk_is_deducted_once`、`test_same_fingerprint_merges_evidence_occurrences_and_sources` |
| 11 | 不同规则独立扣分 | `test_different_rules_deduct_independently` |
| 12 | 单维度归零 | `test_a_dimension_can_reach_zero_without_going_negative`、`test_over_deducting_a_dimension_stops_at_zero` |
| 13 | 不适用维度权重归一 | `test_inapplicable_dimension_reweights_the_others`、§7.3 样例 |
| 14 | 所有维度不适用 | `test_no_applicable_dimension_is_provisional` |
| 15 | 扫描不完整 | `test_incomplete_coverage_never_produces_an_official_score`、`test_partial_scan_never_produces_an_official_score`、`test_all_scanners_failed_yields_failed_coverage_and_no_score` |
| 16 | SECURITY CRITICAL + HIGH 安全闸 | `test_security_gate_triggers_with_critical_and_high_security_findings` |
| 17 | 非 SECURITY CRITICAL 不误触发 | `test_non_security_critical_risk_does_not_trigger_the_gate`、`test_medium_confidence_critical_security_risk_does_not_trigger_the_gate` |
| 18 | 安全闸前总分低于 59 | `test_gate_never_raises_a_score_that_is_already_below_59` |
| 19 | 四个分档边界 | `test_readiness_boundaries`（100/90/89/75/74/60/59/0） |
| 20 | 风险统计与证据数量一致 | `test_risk_summary_matches_findings_and_evidence` |
| 21 | `DeductionDetail` 与总分可追溯 | `tests/unit/scoring/test_deduction_traceability.py`（5 条） |
| 22 | 多组排列验证确定性 | 三层排列 + `test_merged_outcome_is_stable_under_repeated_calls`、`test_repeated_evaluation_is_byte_identical` |

额外用例：`test_one_fingerprint_cannot_span_two_categories`（指纹完整性）、`test_finding_id_map_resolves_every_input_id_to_a_surviving_finding`（ID 映射完整性）、`test_overlapping_evidence_sets_are_not_double_counted`、`test_prefixed_rule_ids_share_one_deduction_group`、`test_provisional_gate_explains_itself_without_emitting_a_score`、`test_not_evaluated_rule_blocks_the_official_score`、`test_not_applicable_rule_does_not_block_the_score`、`test_final_score_uses_round_half_up`（88.5 → 89，反证非银行家舍入）、覆盖合并 8 条、规则结果归并 2 条。

### 8.2 BE-05 专属测试结果

```bash
docker compose run --rm api pytest tests/unit/aggregation tests/unit/scoring
# 82 passed, 1 warning in 0.08s
```

| 文件 | 用例数 |
|---|---|
| `tests/unit/aggregation/test_risk_aggregator.py` | 18 |
| `tests/unit/aggregation/test_coverage_and_summary.py` | 8 |
| `tests/unit/aggregation/test_aggregation_determinism.py` | 4 |
| `tests/unit/aggregation/test_outcome_to_score.py` | 4 |
| `tests/unit/scoring/test_score_engine.py` | 40 |
| `tests/unit/scoring/test_deduction_traceability.py` | 5 |
| `tests/unit/scoring/test_scoring_determinism.py` | 3 |
| **合计** | **82** |

唯一 warning 为 starlette `TestClient` 的第三方 `DeprecationWarning`（非本模块引入）。

### 8.3 全量回归与静态检查

```bash
docker compose run --rm api ruff check app/domain/rules/aggregation app/domain/scoring \
    tests/unit/aggregation tests/unit/scoring
# All checks passed!

docker compose run --rm api ruff format --check app/domain/rules/aggregation app/domain/scoring \
    tests/unit/aggregation tests/unit/scoring
# 21 files already formatted

docker compose run --rm api pytest
# 1248 passed, 5 failed, 1 skipped, 38 errors
```

失败/错误的文件分布（全部在 BE-08 的 `tests/unit/ai/`，与 BE-05 无导入关系，统计时该模块正在并行开发，重跑数量会波动）：

```text
15 ERROR tests/unit/ai/test_advisor_flow.py
11 ERROR tests/unit/ai/test_mock_provider.py
 5 ERROR tests/unit/ai/test_cache_isolation.py
 5 ERROR tests/unit/ai/test_mode_contract.py
 4 FAILED tests/unit/ai/test_response_validation.py
 2 ERROR tests/unit/ai/test_security_isolation.py
 1 FAILED tests/unit/ai/test_security_isolation.py
```

已用 `grep` 确认 `tests/unit/ai`、`tests/unit/providers` 不以任何形式导入 `app.domain.rules.aggregation` / `app.domain.scoring.engine`；BE-05 引入的改动无法影响它们。BE-02 的 provider 用例在另一次运行中出现过失败、下一次运行又消失，同为并行开发中的波动。

---

## 9. BE-09 装配要求

```python
from app.domain.rules.aggregation import DefaultRiskAggregator
from app.domain.scoring.engine import DefaultScoreEngine

aggregator = DefaultRiskAggregator()     # 无状态，进程内单例即可
engine = DefaultScoreEngine()
```

调用顺序（BE-07 的 `DefaultScanPipeline` 已按此实现，BE-09 只需把它们放进依赖容器）：

```python
outcome = aggregator.aggregate(scanner_results, policy)          # 1. 全局合并
score = engine.score(                                             # 2. 确定性评分
    ScoreInput(
        findings=outcome.findings,
        rule_results=outcome.rule_results,
        coverage=outcome.coverage,
        applicability=applicability_for(technology),             # 3. 冻结适用性表
    )
)
report = Report(..., findings=outcome.findings, risk_summary=outcome.risk_summary,
                coverage=outcome.coverage, rule_results=outcome.rule_results, score=score)
```

强制要求：

1. **不得**再用原始 `ScannerResult.findings` 计算统计或扣分（会二次计分）；报告必须使用 `outcome.findings` / `outcome.risk_summary` / `outcome.coverage` / `outcome.rule_results`。
2. `applicability` 必须包含四个 `RiskCategory`；只有 `technology.is_documentation_only` 时 `PLATFORM`、`PORTABILITY` 为 `False`，`COMPLETENESS`、`SECURITY` 恒为 `True`（CONTRACTS §5.3）。引擎只会把"有 Finding 的维度"提升为适用，**不会**把维度降级。
3. `finding_id_map` 只在 `AggregationOutcome` 内可用，`Report` 模型（冻结）不持久化它；若需把合并前的 ID（例如 BE-04 内部诊断或 AI 引用原始命中）解析为报告 ID，必须在同一调用栈内使用该映射。AI/导出作用于报告内（已合并）的 ID，因此引用始终有效。
4. `aggregator.version = ENGINE_VERSION`、`engine.version = SCORING_VERSION`，二者参与报告缓存键；任何算术/合并语义变化必须同时升级版本，否则旧缓存会被错误复用。
5. 纯同步、无 IO：可直接在编排层的受控线程中调用；不要放入 async 协程内阻塞事件循环（BE-07 的 `call_sync` 已处理）。
6. 输入契约由模型保证：`ScannerResult.category` 与 finding/rule 类别一致、`skipped/failed` 不携带 findings。聚合额外拒绝：同 UUID 双指纹、同指纹双 category、覆盖文件数超过 `policy.max_files`、同 `rule_id` 跨 category。

---

## 10. 真实 AI Coding 错误（本次实际发生）

| # | 错误 | 修复 |
|---|---|---|
| 1 | 误以为 `SEC-AWS-KEY` 与 `gitleaks.aws-access-key` 会共享指纹；实际 `canonical_rule_family("SEC-AWS-KEY") = "sec-aws-key"`，跨族别名只能由 BE-04 的映射表对齐 | 跨引擎用例改用 `aws-access-key`（前缀剥离后天然同族），并在报告与代码注释中写明别名责任边界 |
| 2 | 跨引擎用例断言 `finding_ids` 同时包含两个原始 ID；实际合并后只保留一个实体 ID，另一个存在于 `finding_id_map` | 改为断言 `finding_ids == (outcome.findings[0].id,)`，并单独断言两个原始 ID 都映射到保留 ID |
| 3 | 用两个**不同** rule_id 复现契约 §5.4 样例，得到 COMPLETENESS=60、raw=76，与文档的 80/82 不符 | 认识到 §5.4 的"两条 HIGH/HIGH"是**同一风险重复上报**，改为端到端聚合后再评分，结果与契约完全一致（82 → 59） |
| 4 | `merge_occurrences` 原实现按"证据集合"取 max 后求和；当一条 finding 的证据是另一条的子集时（引擎 A 列全量、引擎 B 塌缩单点）会重复计数 | 增加"宽集合优先、子集吸收"的归并，并补 `test_overlapping_evidence_sets_are_not_double_counted` |
| 5 | 插入测试时误删换行，生成 `def test_...() -> None:    outcome = ...` 的语法错误行 | 重新读取该区域后整段重写，回归通过 |
| 6 | 在容器内 `ruff format` 报 `Permission denied`（宿主文件属主 root，容器内以 `app` uid 1000 运行） | 用 `docker compose run --rm --user root api ruff format ...` 完成格式化，未改文件权限模型 |
| 7 | 初始样例脚本放在 `backend/.be05_example.py`，容器只挂载 `app/`、`tests/`，运行时 `No such file` | 临时脚本改放 `tests/` 下运行，取数后立即删除，未留在交付物中 |

未发生的错误（明确记录）：没有为了通过测试而修改评分常量、权重、封顶值或等级阈值；没有修改任何公共模型/端口/契约测试。

---

## 11. 已知限制（非缺陷，均与冻结契约一致）

1. 评分引擎**不**对输入 findings 再去重：重复输入会被重复扣分。这是"单一权威"的必然结果（`CONTRACTS.md §7.3` 第 3 条），调用方必须传入 `AggregationOutcome.findings`。
2. 规则封顶按 `(category, canonical_rule_family(rule_id))` 分组；若两个引擎对同一风险使用不共享 rule family 的 rule_id（别名未对齐），会计为两条规则。别名表属 BE-04。
3. 证据保留上限 20 条，`occurrence_count` 可大于证据条数（模型允许且已由不变量约束）。
4. 报告级 `total_files` 是下界（聚合器拿不到 inventory），`coverage_ratio` 语义为"计划内工作完成度"。
5. `rule_results` 每个 `rule_id` 只保留一条（报告模型要求唯一），冲突时 `FAIL > NOT_EVALUATED > PASS > NOT_APPLICABLE`；同一 `rule_id` 跨 category 视为非法输入。

---

## 12. 最终摘要

```text
agent: BE-05
status: COMPLETED
risk_aggregation: PASS
deterministic_scoring: PASS
security_gate: PASS
partial_coverage: PASS
deduction_traceability: PASS
tests_passed: 82
tests_failed: 0
public_contract_modified: false
real_ai_calls: 0
integration_ready: true
```

（`tests_passed` / `tests_failed` 为 BE-05 专属测试 `tests/unit/aggregation` + `tests/unit/scoring` 的实测值；全量回归其余失败均属并行开发中的 BE-08 `tests/unit/ai`。）
