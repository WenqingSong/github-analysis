# RepoLens 后端公共契约 V1.0（BE-01 冻结）

> 状态：**FROZEN**。本文件描述 BE-01 交付的公共契约。任何字段/枚举/签名变更必须提交变更申请，由 BE-09 仲裁后统一修改，禁止各业务 Agent 自行改动公共模型来适配实现。
>
> 代码即契约的入口：`backend/app/domain/`（模型/枚举/端口）、`backend/app/core/`（配置/错误/上限/版本）、`backend/app/api/schemas/`（HTTP DTO）。

---

## 1. 分层与依赖规则

```text
api  ─────────────► application ─────► domain ◄───── infrastructure
（HTTP/DTO）         （编排/用例）      （纯模型+端口）   （适配器实现）
```

强制规则（可用 `grep`/review 检查）：

| 规则 | 说明 |
|---|---|
| D1 | `app/domain/**` 不得 import `fastapi`、`starlette`、`sqlalchemy`、`httpx`、`uvicorn` |
| D2 | `app/domain/**` 不得执行网络、文件系统、数据库、子进程操作 |
| D3 | 领域模型一律 `frozen=True`、`extra="forbid"`；禁止 `dict[str, Any]` 字段 |
| D4 | 事务性/IO 能力只能通过 `app/domain/ports` 的 Protocol 暴露 |
| D5 | API 层只做 DTO 转换与异常映射，不做业务判断 |
| D6 | `Scanner`、`ScoreEngine`、`RiskAggregator` 为**同步纯函数**；`RepositoryProvider`、`LLMProvider` 为 `async`；`*Store` 为**同步**（由编排层放入受控线程执行） |
| D7 | 公共枚举成员名与序列化值一致（`AIMode.mock == "mock"`），例外见 §2.3 |

---

## 2. 枚举（21 个，`app/domain/enums.py`）

### 2.1 冻结基线枚举（10）

| 枚举 | 值 |
|---|---|
| `RiskCategory` | `COMPLETENESS` `PLATFORM` `PORTABILITY` `SECURITY` |
| `Severity` | `CRITICAL` `HIGH` `MEDIUM` `LOW` `INFO` |
| `Confidence` | `HIGH` `MEDIUM` `LOW` |
| `RuleStatus` | `PASS` `FAIL` `NOT_APPLICABLE` `NOT_EVALUATED` |
| `ScannerStatus` | `success` `partial` `failed` `skipped`（小写成员名） |
| `ScanStatus` | `QUEUED` `FETCHING` `INDEXING` `SCANNING` `SCORING` `GENERATING_REPORT` `COMPLETED` `PARTIAL` `FAILED` `CANCELLED` |
| `ReadinessLevel` | `READY` `MOSTLY_READY` `NEEDS_REMEDIATION` `NOT_READY` `UNKNOWN` |
| `CoverageStatus` | `COMPLETE` `PARTIAL` `FAILED` |
| `AIStatus` | `NOT_CONFIGURED` `NOT_REQUESTED` `GENERATING` `COMPLETED` `FAILED` |
| `AIMode` | `disabled` `mock` `real`（小写成员名） |

`NOT_APPLICABLE`（规则不适用于该仓库）与 `NOT_EVALUATED`（规则未能完成检测）**语义不可互换**，且 `NOT_EVALUATED` 必然导致覆盖率不完整。

`ScanStatus` 不包含 `PENDING`、`RUNNING`、`SUCCEEDED`、`REUSED`、`INTERRUPTED`。应用重启遗留任务统一置为 `FAILED` + `error_code=SCAN_INTERRUPTED`。

### 2.2 辅助枚举（11）

| 枚举 | 用途 |
|---|---|
| `RepositoryProviderName` | `GITHUB`（值 `github`，唯一允许的 provider） |
| `TechnologyKind` | `LANGUAGE` `FRAMEWORK` `RUNTIME` `PACKAGE_MANAGER` `BUILD_TOOL` `DATABASE` `CONTAINER` `OTHER` |
| `Ecosystem` | `PYTHON` `NODE` `GO` `JAVA` `RUST` `PHP` `RUBY` `DOTNET` `OTHER` |
| `ManifestKind` | `REQUIREMENTS` `PYPROJECT` `SETUP_PY` `PIPFILE` `PACKAGE_JSON` `GO_MOD` `POM` `GRADLE` `CARGO` `COMPOSER` `GEMFILE` `CSPROJ` `SOLUTION` `DOCKERFILE` `COMPOSE` `OTHER` |
| `ProjectKind` | `APPLICATION` `LIBRARY` `SERVICE` `MONOREPO` `DOCUMENTATION` `UNKNOWN` |
| `ExcludedReason` | `BINARY` `EXCLUDED_PATTERN` `TOO_LARGE` `SYMLINK` `UNSAFE_PATH` `DUPLICATE` `UNSUPPORTED` |
| `EngineStatus` | `OK` `DEGRADED` `FAILED` `UNAVAILABLE` `SKIPPED` |
| `FindingSource` | `GITLEAKS` `CUSTOM_RULE` `BUILTIN_RULE` `HEURISTIC` |
| `DiagnosticLevel` | `INFO` `WARNING` `ERROR` |
| `ScanEventType` | `scan.started` `scan.progress` `scan.completed` `scan.partial` `scan.failed` `scan.cancelled` `heartbeat` |
| `ExportFormat` | `json` `markdown` |

### 2.3 例外

`RepositoryProviderName.GITHUB == "github"`、`ScanEventType.STARTED == "scan.started"` 采用"成员名可读、值规范化"模式，序列化一律使用 value。

---

## 3. 公共模型（40 个，`app/domain/models/`）

通用约定：

- 所有 ID 为 `uuid.UUID`；时间字段为 **timezone-aware UTC**，JSON 序列化为 `...Z`（`UtcDateTime`）。
- 路径字段 `PosixRelativePath`：必须是相对路径、POSIX 分隔符、已剥离归档顶层目录，禁止绝对路径/`..`/盘符/反斜杠/控制字符。
- 金额/分数类使用 `Decimal`（Python）→ JSON 数字（`FixedDecimal`）；展示精度 2 位，比率 4 位。
- 分页统一 `Page[T]{items,total,page,page_size,total_pages}`，`total_pages` 必须等于 `ceil(total/page_size)`。
- `_` 前缀表示内部派生，不属于字段。

### 3.1 Repository（`repository.py`）

| 模型 | 字段 | 不变量 |
|---|---|---|
| `RepositoryRef` | `provider`, `owner`, `name`, `canonical_url` | `owner/name` 构造时小写归一（`^[a-z0-9][a-z0-9._-]*$`）；`canonical_url` 必须 `https://`；`full_name` 为派生属性 |
| `RepositoryMetadata` | `provider`, `provider_repository_id`, `owner`, `name`, `full_name`, `default_branch`, `description?`, `is_private`, `is_archived`, `is_fork`, `primary_language?`, `license_spdx_id?`, `stars`, `size_kb`, `html_url`, `fetched_at` | `provider_repository_id > 0`；`scannable == not is_private`（私有仓库不得进入扫描） |
| `Repository` | `id`, `provider`, `provider_repository_id`, `owner`, `name`, `full_name`, `default_branch`, `created_at`, `updated_at`, `last_scanned_at?` | `updated_at >= created_at`；`last_scanned_at >= created_at` |
| `CommitInfo` | `sha`, `branch?`, `committed_at`, `message`, `author_name?` | `sha` 为 40 位小写 hex；扫描全程以 sha 为锚点 |

> `provider_repository_id` 是外部仓库的**稳定身份**；`owner/name` 仅用于查询与展示，不作为永久唯一 ID（仓库可能改名/转移）。

### 3.2 Snapshot（`snapshot.py`）

| 模型 | 字段 | 不变量 |
|---|---|---|
| `RepositorySnapshot` | `snapshot_id`, `repository`, `commit`, `snapshot_ref`, `root_prefix`, `archive_size_bytes`, `extracted_size_bytes`, `file_count`, `fetched_at`, `expires_at?` | `snapshot_ref` 是相对 `WORK_DIR` 的服务端引用（不得为绝对路径）；不得持久化压缩包本体；`expires_at > fetched_at`；`extracted_size_bytes>0 ⇒ file_count>0` |
| `FileEntry` | `path`, `size_bytes`, `extension`, `is_text`, `encoding?`, `line_count?`, `content_hash?`, `eligible`, `excluded_reason?`, `truncated`, `read_error?` | `eligible=True ⇒ excluded_reason is None`；`eligible=False ⇒ excluded_reason` 必填；二进制不得有 `encoding/line_count`；`truncated ⇒ eligible` |
| `FileInventory` | `commit_sha`, `root_prefix`, `files`, `total_size_bytes`, `text_size_bytes`, `built_at` | `files` 路径唯一；`total_size_bytes == Σsize_bytes`；`text_size_bytes == Σsize_bytes(is_text)`；**必须包含完整文件索引**（含二进制/被排除项） |

`FileInventory.build(...)` 是唯一推荐构造方式（自动汇总字节数）。

### 3.3 Technology（`technology.py`）

| 模型 | 字段 |
|---|---|
| `Technology` | `name`, `kind: TechnologyKind`, `version?`, `evidence_paths`, `confidence` |
| `DependencyManifest` | `path`, `ecosystem`, `kind`, `parsed`, `dependency_count?`, `parse_error?` |
| `DetectedProject` | `name`, `root_path`（`""` 表示仓库根）, `kind`, `languages`, `technologies`, `manifests`, `entrypoints`, `is_monorepo_member` |
| `TechnologyProfile` | `projects`, `primary_language?`, `is_monorepo`, `is_multi_language`, `is_documentation_only`, `is_library_only`, `has_known_technology`, `detector_version`, `detected_at` |

不变量：`parsed=False` 必须有 `parse_error` 且不得有 `dependency_count`；`is_documentation_only ⇒ 非 has_known_technology`；`is_multi_language` 要求 ≥2 种语言。

可表达的仓库形态：单项目、多项目、同语言 Monorepo、多语言工程、纯文档仓库、库型项目、未知技术栈（`has_known_technology=False`）。

### 3.4 Scanning（`scanning.py`）

| 模型 | 字段 | 说明 |
|---|---|---|
| `ScanPolicy` | `version`, `max_archive_bytes`, `max_extracted_bytes`, `max_files`, `max_file_bytes`, `max_text_bytes`, `timeout_seconds`, `max_concurrent`, `max_queued`, `excluded_patterns` | 单次扫描的不可变限制快照；`max_extracted ≥ max_archive`，`max_text ≤ max_file` |
| `RuleConfig` | `ruleset_version`, `enabled_rules?`, `disabled_rules`, `parameters` | 只能来自服务端配置，禁止读取被扫描仓库的配置 |
| `ScanContext` | 见下 | **运行时 dataclass，不序列化、不落库** |
| `Diagnostic` | `level`, `code`, `message`, `path?` | 扫描器诊断 |
| `RuleResult` | `rule_id`, `category`, `status`, `severity?`, `confidence?`, `message`, `evidence_count`, `duration_ms?` | `FAIL ⇒ severity+confidence+evidence_count≥1`；非 FAIL 不得带 severity/confidence；`NOT_EVALUATED ⇒ evidence_count==0` |
| `CoverageContribution` | `files_considered`, `files_scanned`, `files_excluded`, `files_unscanned`, `skipped_reasons`, `limitations`, `engine_statuses` | `considered == scanned + unscanned` |
| `ScannerResult` | `scanner_id`, `scanner_version`, `category`, `status`, `findings`, `rule_results`, `coverage`, `diagnostics`, `duration_ms` | 所有 finding/rule_result 的 category 必须等于 `category`；`skipped/failed` 不得产出 findings（失败用 `partial` 上报部分结果） |

`ScanContext`（`@dataclass(frozen=True, slots=True)`）字段：
`task_id`, `repository`, `metadata`, `commit`, `snapshot`, `inventory`, `reader: FileReader`, `technology`, `policy`, `rule_config`, `scanner_config_hash`, `deadline_monotonic`, `cancellation: CancellationToken`；
方法：`remaining_seconds()`, `deadline_exceeded()`, `check_budget()`（超时抛 `ScanDeadlineExceededError`，取消抛 `ScanCancelledError`）。

`CancellationToken` 是线程安全的协作式信号（`threading.Event`）；**不可被 asyncio 强制中断**，无法协作的工作必须放在可 kill 的子进程边界。

`compute_scan_config_hash(policy, rule_config)` 产出 64 位 sha256，参与报告缓存键。

### 3.5 Risk（`risk.py`）

| 模型 | 字段 | 不变量 |
|---|---|---|
| `Evidence` | `file_path?`, `start_line?`, `end_line?`, `snippet?`, `redacted`, `source_url?`, `evidence_hash?` | `redacted` 必须为 `True`（否则拒绝构造）；无 `raw_secret`/`raw_token` 等字段（`extra="forbid"`）；`end_line>=start_line`；`snippet` 需要 `start_line`；缺失文件类 Finding 可无路径/行号/片段 |
| `Finding` | `id`, `rule_id`, `category`, `severity`, `confidence`, `title`, `description`, `evidence[]`, `remediation?`, `fingerprint`, `occurrence_count`, `sources[]` | `occurrence_count >= len(evidence)`；`sources` 不得重复；`fingerprint` 32 位小写 hex；行号从 1 开始（由 `start_line` 的 `ge=1` 保证） |
| `RiskSummary` | `total_findings`, `by_severity`, `by_category`, `highest_severity?`, `critical_high_confidence_count`, `deduplicated_count` | `by_severity/by_category` 必须包含全部枚举键且分别求和等于 `total_findings`；`highest_severity` 与分布一致；空 Summary 不得声明 highest |
| `SecretMatch` | `engine_id`, `rule_id`, `path`, `line`, `secret_hash`, `snippet`, `entropy?` | 只允许携带脱敏片段 + HMAC 摘要，禁止原文 |
| `SecretScanResult` | `engine_id`, `available`, `matches`, `error?`, `duration_ms` | `available=False ⇒ error 必填且 matches 为空` |

### 3.6 Scoring（`scoring.py`）

| 模型 | 字段 | 不变量 |
|---|---|---|
| `ScanCoverage` | `status`, `total_files`, `eligible_files`, `scanned_files`, `excluded_files`, `unscanned_files`, `coverage_ratio`, `skipped_reasons`, `limitations`, `engine_statuses` | `total = eligible + excluded`；`eligible = scanned + unscanned`；`coverage_ratio = scanned/eligible`（4 位）；`COMPLETE ⇒ unscanned==0 且所有 engine_statuses==OK 且 eligible>0` |
| `DeductionDetail` | `rule_id`, `rule_family`, `category`, `severity`, `confidence`, `occurrence_count`, `unit_deduction`, `raw_deduction`, `applied_deduction`, `capped`, `finding_ids` | `applied == min(raw, 2×unit)`；`capped ⇔ applied < raw` |
| `DimensionScore` | `category`, `applicable`, `weight`, `effective_weight`, `deduction`, `score?` | `weight` 必须等于冻结权重；`applicable ⇒ score == max(0, 100-deduction)` 且 `effective_weight>0`；`!applicable ⇒ score None、deduction 0、effective_weight 0` |
| `ReadinessScore` | `raw_score?`, `final_score?`, `readiness_level`, `dimensions[]`, `deductions[]`, `security_gate_triggered`, `security_gate_reason?`, `provisional` | 权重和为 1；有效权重和为 1；`provisional ⇒ raw/final 为 None 且 level=UNKNOWN`；`final == ROUND_HALF_UP(raw)（受封顶约束）`；`level` 必须与区间一致；`security_gate_triggered ⇒ reason 必填 且 final ≤ 59`；无适用维度 ⇒ 必须 provisional |

### 3.7 Task & Report（`task.py` / `report.py`）

| 模型 | 字段 |
|---|---|
| `ScanTask` | `id`, `repository_id`, `commit_sha?`, `status`, `progress`, `current_stage?`, `report_id?`, `cache_hit`, `error_code?`, `error_message?`, `created_at`, `started_at?`, `finished_at?` |
| `ScanProgressEvent` | `event`, `task_id`, `status`, `progress`, `sequence`, `message?`, `report_id?`, `error_code?`, `timestamp` |
| `Report` | `id`, `repository_id`, `task_id`, `provider`, `provider_repository_id`, `commit_sha`, `branch?`, `schema_version`, `engine_version`, `rule_version`, `scoring_version`, `scan_policy_version`, `scan_config_hash`, `technologies`, `projects`, `coverage`, `score`, `risk_summary`, `rule_results`, `findings`, `ai_status`, `created_at` |
| `ReportSummary` | `id`, `repository_id`, `commit_sha`, `branch?`, `final_score?`, `readiness_level`, `coverage_status`, `findings_total`, `critical_count`, `high_count`, `ai_status`, `cache_hit`, `created_at` |
| `ReportCacheKey` | `provider`, `provider_repository_id`, `commit_sha`, `engine_version`, `rule_version`, `scoring_version`, `scan_policy_version`, `scan_config_hash`（`to_string()` / `digest`） |

`ScanTask` 状态约束：

| 状态 | 约束 |
|---|---|
| `QUEUED` | `progress==0`，`started_at/finished_at/report_id/error_code` 均为空 |
| `FETCHING…GENERATING_REPORT` | `started_at` 必填，`finished_at/report_id/error_code` 为空 |
| `COMPLETED` / `PARTIAL` | `progress==100`，`report_id` 必填，`finished_at` 必填，`error_code` 为空 |
| `FAILED` | `finished_at` + `error_code` 必填，`report_id` 为空 |
| `CANCELLED` | `finished_at` 必填，`report_id` 为空 |

`Report` 不变量：fingerprint 唯一；`risk_summary.total_findings == len(findings)`；`rule_results` 按 rule_id 唯一；`coverage.status != COMPLETE ⇒ score.provisional`。`Report.is_cacheable` = `coverage COMPLETE ∧ !provisional ∧ final_score 非空`。

`ScanProgressEvent` 不变量：`scan.completed/partial` 必须带 `report_id` 且 status 对应；`scan.failed` 必须带 `error_code`；`scan.started` 不得是 `QUEUED`。

### 3.8 AI（`ai.py`）

| 模型 | 字段 |
|---|---|
| `RecommendedEnvironment` | `language_runtime?`, `package_manager?`, `system_dependencies`, `env_variables`（仅变量名）, `setup_commands`, `notes?` |
| `RemediationItem` | `priority: Severity`, `title`, `description`, `related_finding_ids[]`, `affected_files[]` |
| `AIAdvice` | `id`, `report_id`, `status`, `model`, `prompt_version`, `provider_mode`, `simulated`, `summary`, `recommended_environment?`, `remediation_plan[]`, `coding_prompt?`, `limitations[]`, `error_code?`, `created_at` |
| `LLMRequest` | `request_id`, `prompt_version`, `system_prompt`, `user_prompt`（已脱敏）, `response_schema_id?`, `max_tokens?`, `temperature?`, `metadata` |
| `LLMResponse` | `request_id`, `provider`, `model`, `provider_mode`, `simulated`, `text`, `finish_reason`, `prompt_tokens?`, `completion_tokens?`, `latency_ms`, `error_code?`, `error_message?` |

不变量：`provider_mode=mock ⇒ simulated=True`；`=real ⇒ simulated=False`；`=disabled ⇒ status=NOT_CONFIGURED`；`status=COMPLETED ⇒ summary 非空`；`status=FAILED ⇒ error_code 必填`；失败的 `LLMResponse` 不得带 text。

`AIAdvice.related_finding_ids` 必须引用该报告中真实存在的 Finding ID（由 BE-08 的 AIAdvisor 校验；模型只提供 `referenced_finding_ids` 聚合属性）。

### 3.9 Aggregation（`aggregation.py`）

| 模型 | 字段 | 说明 |
|---|---|---|
| `AggregationOutcome` | `findings`, `rule_results`, `risk_summary`, `coverage`, `finding_id_map`, `deduplicated_count`, `aggregator_version` | 全报告唯一权威风险结果；`finding_id_map` 是"合并前 ID → 保留 ID"的映射（AI/导出引用稳定性） |
| `ScoreInput` | `findings`, `rule_results`, `coverage`, `applicability` | `applicability` 必须包含四个 `RiskCategory`；`False` 仅表示**整个维度**不适用 |

---

## 4. 端口（19 个，`app/domain/ports/`）

所有端口均 `@runtime_checkable`。测试替身见 §14。

| 端口 | 签名 | 异常语义 | 实现方 |
|---|---|---|---|
| `RepositoryProvider` | `provider`; `validate_url(url) -> RepositoryRef`（同步）; `async get_metadata(ref)`; `async resolve_commit(ref, branch)`; `async fetch_snapshot(ref, sha)` | `INVALID_REPOSITORY_URL` / `UNSUPPORTED_PROVIDER` / `REPOSITORY_NOT_FOUND` / `GITHUB_RATE_LIMITED` / `REPOSITORY_TOO_LARGE` / `SNAPSHOT_DOWNLOAD_FAILED` / `UNSAFE_ARCHIVE` | BE-02 |
| `FileReader` | `read_text(path) -> str` | `FileNotFoundInSnapshotError` / `FileNotEligibleError` / `FileTooLargeError` / `FileDecodeError`（均为 `FileReadError` 子类，可逐文件降级） | BE-02 |
| `SnapshotAccess` | `reader_for(snapshot) -> FileReader`; `release(snapshot) -> None` | `release` 必须在所有扫描器与子进程结束后于 `finally` 调用 | BE-02 |
| `Scanner` | `scanner_id`, `category`, `version`; `scan(ctx) -> ScannerResult`（同步） | 不得抛裸异常给编排层；单规则失败用 `RuleStatus.NOT_EVALUATED`，整器降级用 `status=partial` | BE-03 / BE-04 |
| `TechnologyDetector` | `detector_id`, `version`; `detect(inventory, reader) -> TechnologyProfile` | 解析失败记录 `DependencyManifest.parse_error`，不抛 | BE-03 |
| `RiskAggregator` | `aggregator_id`, `version`; `aggregate(results, policy) -> AggregationOutcome` | 输入非法（category 不一致等）抛 `ValueError` | BE-05 |
| `ScoreEngine` | `engine_id`, `version`; `score(ScoreInput) -> ReadinessScore` | 不得依赖 DB/网络/AI | BE-05 |
| `RepositoryStore` | `upsert(metadata)`, `get(id)`, `get_by_provider_id(provider, id)` | 同步；单事务 | BE-06 |
| `ScanTaskStore` | `create`, `get`, `update`, `find_active(repo_id, sha?)`, `list_by_repository(page)`, `fail_stale_active(reason)` | 非法状态迁移抛 `ValueError`；`fail_stale_active` 返回变更条数 | BE-06 |
| `ReportStore` | `save`（原子：报告+findings+score）, `get`, `get_summary`, `get_score`, `list_by_repository`, `latest_for_commit` | 重复写同一 `report.id` 抛错（报告不可变） | BE-06 |
| `FindingStore` | `list_findings(report_id, FindingQuery)`, `get_finding`, `count_by_severity` | 排序：severity→confidence→path→rule_id | BE-06 |
| `AIAdviceStore` | `save`, `get_latest(report_id, mode?)`, `list_by_report` | 按 `(report_id, mode, prompt_version)` 唯一 | BE-06 |
| `ReportCache` | `lookup(key)`, `store(key, report_id)`, `invalidate(key)` | 只能存取 `Report.is_cacheable` 的报告 | BE-06 |
| `LLMProvider` | `provider`, `mode`; `async generate(LLMRequest) -> LLMResponse` | `LLMProviderNotConfiguredError` / `LLMProviderTimeoutError` / `LLMProviderError` | BE-08（mock）/ BE-11（real） |
| `SecretEngine` | `engine_id`; `is_available()`; `scan(inventory, reader) -> SecretScanResult` | **不得抛**；不可用返回 `available=False`；必须自行哈希密钥 | BE-04 |
| `Redactor` | `redact(text)`, `hash_secret(value)` | 证据构造前调用；HMAC 使用 `EVIDENCE_HMAC_KEY` | BE-04 |
| `ReportExporter` | `exporter_id`, `format`, `media_type`; `export(report) -> str` | 未知格式抛 `EXPORT_UNSUPPORTED` | BE-08 |
| `ScanPipeline` | `async run(task_id)`; `async cancel(task_id) -> bool` | `run` 内部捕获异常并落任务终态，不向外抛 | BE-07 |
| `Clock` | `now() -> datetime`（UTC）, `monotonic() -> float` | 测试注入确定性时间 | BE-01（`SystemClock`） |

资源生命周期（强制）：

1. `fetch_snapshot` 成功 → 快照工作目录由 `SnapshotAccess` 托管；
2. 编排层在 `finally` 中：取消/结束子进程 → `release(snapshot)` → 清理 SSE 订阅 → 写终态；
3. 任何线程/子进程存活期间不得删除其使用的临时文件。

---

## 5. 评分契约

### 5.1 常量（`app/domain/scoring/constants.py`，冻结）

| 项 | 值 |
|---|---|
| 维度权重 | COMPLETENESS 0.30 / PLATFORM 0.20 / PORTABILITY 0.20 / SECURITY 0.30（和 = 1.00） |
| 基础扣分 | CRITICAL 40 / HIGH 20 / MEDIUM 8 / LOW 3 / INFO 0 |
| 置信度系数 | HIGH 1.0 / MEDIUM 0.5 / LOW 0.0 |
| 同类累计上限 | 单规则最高单次有效扣分的 **2 倍** |
| 安全封顶 | 存在 HIGH 置信 CRITICAL 安全风险 → 总分 ≤ **59** |
| 维度初始分 | 100，下限 0 |
| 精度 | `Decimal`；扣分 2 位；最终 `ROUND_HALF_UP` 取整 |

### 5.2 计算流程（顺序无关）

```text
1. 去重：按 fingerprint 合并同一风险（见 §7），累计 occurrence_count
2. 单次有效扣分  d = base[severity] × coef[confidence]
3. 单规则累计    D(rule) = min(Σd_i , 2 × max(d_i))      # 必须先求 max
4. 维度扣分      Deduction(category) = Σ D(rule in category)
5. 维度得分      Score(category) = max(0, 100 − Deduction)
6. 有效权重      effective_weight = 适用维度权重按比例归一（保留 4 位，余差计入最大权重）
7. 原始总分      raw = Σ effective_weight × Score
8. 取整/封顶     final = ROUND_HALF_UP(raw)，若触发安全闸则 min(final, 59)
9. 等级          final ≥90 READY；75–89 MOSTLY_READY；60–74 NEEDS_REMEDIATION；0–59 NOT_READY
10. 覆盖率不足   final = null，raw = null，level = UNKNOWN，provisional = true
```

要点：

- 第 3 步必须基于完整集合算 `max` 后再封顶；边遍历边截断会产生顺序依赖（`deduction.cap_rule_deduction` 已固化）。
- 第 6 步：仅当**整个维度**不适用时排除并重新归一化；不得因"没有 Windows 脚本"判定 PLATFORM 不适用，也不得因"库项目没有启动入口"判定 COMPLETENESS 不适用。
- 第 10 步：覆盖率 `PARTIAL/FAILED` 时禁止输出正式分数；不存在适用维度时同样不得给出 100。

### 5.3 维度适用性判定（冻结）

| 维度 | 适用 | 不适用（唯一情形） |
|---|---|---|
| COMPLETENESS | 始终适用 | 从不 |
| PLATFORM | 存在可执行代码/脚本/依赖清单/构建配置 | 仓库仅含文档（`is_documentation_only`） |
| PORTABILITY | 存在代码或配置文件（可能含硬编码路径） | 仓库仅含文档 |
| SECURITY | 始终适用（文档也可能泄露密钥） | 从不 |

### 5.4 计算示例

两条 HIGH/HIGH 与一条 CRITICAL/HIGH 安全风险：

```text
COMPLETENESS: 100 − min(20, 40) = 80
SECURITY:     100 − min(40, 80) = 60
raw = 0.30×80 + 0.20×100 + 0.20×100 + 0.30×60 = 82
安全闸触发（CRITICAL+HIGH 置信，SECURITY） ⇒ final = min(82, 59) = 59 → NOT_READY
```

---

## 6. API 契约

前缀固定 `/api/v1`。

### 6.1 响应封套

成功与失败**同一结构**：

```json
{"code":"OK","message":"success","data":{},"request_id":"uuid"}
{"code":"REPOSITORY_NOT_FOUND","message":"Repository does not exist or is inaccessible","data":null,"request_id":"uuid"}
```

- `request_id`：优先复用合法 `X-Request-ID` 请求头，否则生成 UUIDv4，并回写响应头。
- 禁止把错误包装成 HTTP 200；`SSE` 与文件导出成功响应不使用封套。
- `RequestValidationError` → 422 `INVALID_REQUEST`；未知路由 → 404 `NOT_FOUND`；方法不允许 → 405 `METHOD_NOT_ALLOWED`；未捕获异常 → 500 `INTERNAL_ERROR`（消息不含堆栈）。

### 6.2 路由清单

| 方法 | 路径 | 状态 | 说明 |
|---|---|---|---|
| GET | `/health` | **IMPLEMENTED** | 真实依赖检查；DB 不可用返回 503 |
| POST | `/scans` | RESERVED | 202；`{repository_url, force_rescan}` → `{task_id,status,progress}` |
| GET | `/scans/{id}` | RESERVED | 任务状态（缓存命中时返回 `report_id` + `cache_hit=true`） |
| GET | `/scans/{id}/events` | RESERVED | SSE |
| POST | `/scans/{id}/cancel` | RESERVED | 仅 `QUEUED`/运行中可取消 |
| GET | `/reports/{id}` | RESERVED | 完整报告 |
| GET | `/reports/{id}/findings` | RESERVED | 分页 + 过滤 |
| GET | `/reports/{id}/findings/{finding_id}` | RESERVED | 单条风险 |
| GET | `/reports/{id}/score` | RESERVED | `ReadinessScore` |
| POST | `/reports/{id}/ai` | RESERVED | 触发 AI 建议（默认 mock） |
| GET | `/reports/{id}/ai` | RESERVED | 最近一次 AI 建议 |
| GET | `/reports/{id}/export` | RESERVED | `format=json|markdown`，非封套响应 |
| GET | `/repositories/{id}/reports` | RESERVED (P2) | 历史报告分页 |
| GET | `/reports/compare` | RESERVED (P2) | 报告对比 |

未实现路由**不得**出现在 OpenAPI 中（BE-01 不提供假成功路由）。

### 6.3 分页与过滤

`page` 默认 1；`page_size` 默认 20，最大 100；过滤器 `category`/`severity`/`confidence` 可选。
返回 `{items,total,page,page_size,total_pages}`；默认按 severity→confidence→稳定键排序。

### 6.4 错误码

| Code | HTTP | 场景 |
|---|---|---|
| `INVALID_REQUEST` | 422 | 参数校验失败 |
| `INVALID_REPOSITORY_URL` | 422 | URL 形态非法 |
| `UNSUPPORTED_PROVIDER` | 422 | 非 GitHub |
| `REPOSITORY_NOT_FOUND` | 404 | 不存在/私有/无权访问 |
| `REPOSITORY_EMPTY` | 422 | 无可扫描文件 |
| `REPOSITORY_TOO_LARGE` | 413 | 超出体积/文件数限制 |
| `UNSAFE_ARCHIVE` | 422 | 路径穿越/符号链接/压缩炸弹 |
| `GITHUB_RATE_LIMITED` | 429 | 限流 |
| `SNAPSHOT_DOWNLOAD_FAILED` | 502 | 下载失败或非 ZIP |
| `SCAN_NOT_FOUND` | 404 | 任务不存在 |
| `SCAN_QUEUE_FULL` | 429 | 队列满 |
| `SCAN_TIMEOUT` | 504 | 扫描超时 |
| `SCAN_INTERRUPTED` | 500 | 重启导致中断（任务级） |
| `SCAN_NOT_CANCELLABLE` | 409 | 终态任务无法取消 |
| `SCANNER_EXECUTION_FAILED` | 500 | 扫描器异常 |
| `REPORT_NOT_FOUND` | 404 | 报告不存在 |
| `FINDING_NOT_FOUND` | 404 | 风险不存在 |
| `EXPORT_UNSUPPORTED` | 422 | 导出格式不支持 |
| `AI_NOT_CONFIGURED` | 503 | real 模式未配置/未实现 |
| `AI_PROVIDER_FAILED` | 502 | Provider 失败 |
| `AI_RESPONSE_INVALID` | 502 | 输出 schema 校验失败 |
| `NOT_FOUND` / `METHOD_NOT_ALLOWED` / `FORBIDDEN` | 404/405/403 | 传输层 |
| `INTERNAL_ERROR` | 500 | 兜底 |

异步扫描启动后的失败只记录在任务上，**不追溯修改**已返回的 202。

### 6.5 SSE

```text
event: scan.progress
id: 12
data: {"event":"scan.progress","task_id":"…","status":"SCANNING","progress":45,"sequence":12,…}

: heartbeat 2026-01-01T12:00:15Z
```

- 事件名固定见 §2.2；`progress` 0–100，正常执行单调递增；
- `COMPLETED`/`PARTIAL` 终态必须带 `report_id`；
- 重新订阅：先发送当前任务状态快照（若已终态则立即发送终态并关闭），随后推送增量；**不实现 `Last-Event-ID` 历史回放**；
- 心跳 15 s；响应头含 `Cache-Control: no-cache`、`X-Accel-Buffering: no`；不得启用 GZip；
- 流式期间不得持有 DB Session。

---

## 7. 指纹与去重契约

### 7.1 三个身份

| 身份 | 含义 | 稳定性 |
|---|---|---|
| `Finding.id` (UUID) | 实体标识 | 每次生成可不同（同一语义可有多条实体，如重新评级） |
| `Finding.fingerprint` | 风险语义身份，用于去重与跨扫描比较 | 32 位 hex，稳定 |
| `Evidence.evidence_hash` | 脱敏证据关联标识（HMAC 前 16 hex） | 稳定，不可逆 |

### 7.2 公式（唯一实现：`app/domain/rules/canonical.py`）

```text
fingerprint = sha256(
    CATEGORY + "|" + canonical_rule_family(rule_family)
    + "|" + canonical_path(path)
    + "|" + evidence_identity
)[:32]

evidence_identity = "h:"+evidence_hash      # 首选（密钥类）
                  | "s:"+sha256(snippet)[:16]  # 次选（结构类）
                  | "p:"+sha256(path)[:16]     # 缺失文件类
                  | "n:none"
```

不含：行号、严重级、置信度、扫描顺序、引擎名。`canonical_rule_family` 会剥离 `gitleaks.` / `custom:` / `builtin.` 等前缀并把非字母数字折叠为 `-`。

### 7.3 去重责任边界（防止两处权威）

1. **引擎内合并（BE-04，`domain/scanners/security/`）**：同一密钥被 gitleaks 与自定义规则同时命中 → 合并为一条 Finding，`sources=[GITLEAKS, CUSTOM_RULE]`，保留语义更强的 rule_id；跨规则族的别名映射（如自定义 `SEC-AWS-KEY` → `aws-access-key`）由 BE-04 维护，必须保证两侧 `rule_family` 与 `evidence_identity` 相同。
2. **全局合并（BE-05，`domain/rules/aggregation/`）**：对全部 `ScannerResult.findings` 按 `fingerprint` 合并，产出**唯一权威** `AggregationOutcome`，并写 `finding_id_map`（合并前 → 保留）。
3. 扣分只针对 `AggregationOutcome.findings`，禁止对原始 findings 再算一遍。

### 7.4 敏感证据

- 指纹与 evidence_hash 中不得出现原始密钥；对敏感值使用 `HMAC-SHA256(EVIDENCE_HMAC_KEY, value)`。
- 开发环境允许内置默认 key 并在启动时告警；`APP_ENV=production` 必须显式配置（`Settings` 校验会拒绝启动）。
- 同一密钥出现多次：保留一条 Finding，`occurrence_count` 累加，`evidence` 保留去重后的位置列表（上限建议 20）。

---

## 8. 缓存与持久化语义

### 8.1 报告缓存键（8 项，全部参与）

```text
provider | provider_repository_id | commit_sha | engine_version
        | rule_version | scoring_version | scan_policy_version | scan_config_hash
```

`ReportCacheKey.digest = sha256(to_string())`。

### 8.2 复用规则

| 场景 | 行为 |
|---|---|
| 命中且 `Report.is_cacheable` | 允许复用：新任务 `cache_hit=true` 并引用既有 `report_id`；不重新执行扫描 |
| 命中但报告 `PARTIAL/FAILED` | **不复用**，必须重新扫描 |
| `force_rescan=true` | 跳过缓存；允许合并同 commit 的运行中任务；成功后生成**新**报告并更新缓存指向；旧报告保留 |
| 缓存键相同但强制重扫 | 合法：缓存键**不是**实体唯一约束 |

### 8.3 事务与不可变性

- 正式报告与其 findings、score 必须**原子提交**；`status=BUILDING` 的中间态不得被查询接口返回。
- 报告一经写入不可修改；重新扫描产生新行。
- SQLite：SQLAlchemy 2.0 同步 Session、每事务独立 Session、WAL、`busy_timeout`、`foreign_keys=ON`、短事务、写操作串行化；**禁止跨线程共享 Session**。
- 关联：`Report 1:N Finding`、`Report 1:1 Score`、`Report 1:N AIAdvice(mode, prompt_version)`；`ON DELETE CASCADE`。
- 启动时：`ScanTaskStore.fail_stale_active(reason=...)` 将遗留活动任务置 `FAILED` + `SCAN_INTERRUPTED`。

### 8.4 覆盖率字段语义（强制）

- `total_files = eligible_files + excluded_files`
- `eligible_files = scanned_files + unscanned_files`
- `coverage_ratio = scanned / eligible`（无 eligible 时为 0）
- `skipped_reasons` 键固定词表：`BINARY` `EXCLUDED_PATTERN` `TOO_LARGE` `SYMLINK` `UNSAFE_PATH` `UNSUPPORTED` `DUPLICATE` `DECODE_FAILED` `TRUNCATED` `ENGINE_UNAVAILABLE` `DEADLINE_EXCEEDED`
- `engine_statuses` 键：`gitleaks`、`builtin`（可扩展，但 BE-05 必须识别 `UNAVAILABLE/FAILED`）
- 正常二进制过滤**不算**扫描失败；应扫描文件因超限/解码失败/引擎异常未检测**必须**记为 limitation 并导致 `PARTIAL`

---

## 9. 配置契约（`app/core/config.py`）

| 变量 | 默认 | 说明 |
|---|---|---|
| `APP_ENV` | `development` | `production` 时强制 `EVIDENCE_HMAC_KEY` |
| `APP_PORT` | `8000` | |
| `LOG_LEVEL` | `INFO` | JSON 日志 |
| `DATABASE_URL` | `sqlite:///./data/repolens.db` | 仅 sqlite |
| `WORK_DIR` | `/app/work` | 快照/临时目录根 |
| `GITHUB_TOKEN` | 空 | 可选，仅提升限流；不得使私有仓库进入扫描 |
| `GITHUB_TIMEOUT_SECONDS` | `60` | |
| `SCAN_MAX_ARCHIVE_MB` | `100` | |
| `SCAN_MAX_EXTRACTED_MB` | `500` | 必须 ≥ archive |
| `SCAN_MAX_FILES` | `20000` | |
| `SCAN_MAX_FILE_MB` | `2` | |
| `SCAN_TIMEOUT_SECONDS` | `180` | |
| `SCAN_MAX_CONCURRENT` | `3` | ≤ 8 |
| `SCAN_MAX_QUEUED` | `20` | |
| `AI_MODE` | `mock` | 唯一 AI 开关（无 `AI_ENABLED`） |
| `AI_MOCK_SCENARIO` | `success` | mock 场景 |
| `AI_MOCK_DELAY_MS` | `0` | |
| `AI_TIMEOUT_SECONDS` | `60` | |
| `AI_MAX_RETRIES` | `2` | |
| `AI_BASE_URL` / `AI_API_KEY` / `AI_MODEL` | 空 | real 模式下三者齐备才视为已配置 |
| `EVIDENCE_HMAC_KEY` | 空（dev 用内置 key） | 生产必需 |
| `CORS_ORIGINS` | 空 | 逗号分隔，空则不加中间件 |

`Settings.public_dict()` 只输出安全字段；`SecretStr` 保证 token 不进日志/repr。

版本常量（`app/core/versions.py`，初始均为 `1.0.0`）：`SCHEMA_VERSION`、`ENGINE_VERSION`、`RULE_VERSION`、`SCORING_VERSION`、`SCAN_POLICY_VERSION`、`AI_PROMPT_VERSION`；`GITLEAKS_VERSION=8.30.1`（镜像内实测一致）。

---

## 10. 安全不变量（强制，BE-02+ 必须遵守）

1. 仅支持**公开** GitHub 仓库；`GITHUB_TOKEN` 不得扩大扫描范围到私有仓库（`RepositoryMetadata.is_private ⇒ 拒绝`）。
2. 仅允许 HTTPS 与受信任主机（`api.github.com`、`codeload.github.com`）；下载重定向逐跳校验目标主机，不向非授权目标转发认证头。
3. 禁止执行目标仓库代码、禁止安装其依赖、禁止跟随归档符号链接、禁止未校验的 `extractall`。
4. 归档需同时限制**声明大小**与**实际读取/解压大小**；禁止无限重试。
5. 日志、数据库、API、AI 输入统一脱敏；不持久化未脱敏的 gitleaks 原始报告。
6. 不加载目标仓库提供的扫描配置；仓库文本一律视为不可信输入。
7. 扫描器必须支持协作式取消与截止时间检查；无法协作终止的工作必须放在可 kill 的进程边界。
8. 线程/子进程结束后才能清理其使用的临时文件。
9. 不得仅因文件位于 `docs/`、`examples/`、`tests/` 就忽略真实密钥；可降置信度但不得静默丢弃。
10. 不得假设 `.gitignore` 命中或锁文件中的已提交文件不存在。
11. 报告范围仅限所取得 commit 的快照，不含未提交文件或 Git 历史（Commit ZIP 只含已提交内容，`.env` 若未提交则不可见，报告措辞必须一致）。

---

## 11. 模块输入输出矩阵

| 模块 | 输入 | 输出 | 依赖（仅契约） |
|---|---|---|---|
| 仓库接入 BE-02 | `str url` / `RepositoryRef` / `sha` | `RepositoryMetadata`, `CommitInfo`, `RepositorySnapshot`, `FileInventory`, `FileReader` | `RepositoryProvider`, `SnapshotAccess`, `ScanPolicy` |
| 技术栈 BE-03 | `FileInventory`, `FileReader` | `TechnologyProfile` | `TechnologyDetector` |
| 完整度/平台 BE-03 | `ScanContext` | `ScannerResult`（COMPLETENESS / PLATFORM） | `Scanner` |
| 路径/敏感 BE-04 | `ScanContext`, `SecretEngine` | `ScannerResult`（PORTABILITY / SECURITY） | `Scanner`, `SecretEngine`, `Redactor` |
| 聚合 BE-05 | `Sequence[ScannerResult]`, `ScanPolicy` | `AggregationOutcome` | `RiskAggregator` |
| 评分 BE-05 | `ScoreInput` | `ReadinessScore` | `ScoreEngine` |
| 持久化 BE-06 | 领域实体 | 领域实体 / `Page[T]` | `*Store`, `ReportCache` |
| 编排 BE-07 | `task_id` | `ScanTask`, `ScanProgressEvent`, `Report` | `ScanPipeline`, 全部 Store |
| AI BE-08 | `Report` | `AIAdvice` | `LLMProvider`, `Redactor` |
| 导出 BE-08 | `Report` | `str`（json/markdown） | `ReportExporter` |

---

## 12. GAP 解决状态（对 BE-00 报告）

| ID | 缺口 | 状态 | 落地位置 |
|---|---|---|---|
| GAP-001 | 类别枚举 + 权重常量 | RESOLVED | `enums.RiskCategory`、`scoring/constants.py` |
| GAP-002 | Scanner 输入输出、是否写库 | RESOLVED | `ports/scanner.py`、`ScannerResult`（不写库、不碰文件系统） |
| GAP-003 | 同步/异步边界 | RESOLVED | §1 D6：Scanner/评分同步，Provider async，Store 同步 |
| GAP-004 | FileInventory/FileEntry/路径规范 | RESOLVED | `models/snapshot.py`、`ports/files.py`、`common.PosixRelativePath` |
| GAP-005 | 扣分常量与唯一计算入口 | RESOLVED | `scoring/constants.py`、`scoring/deduction.single_deduction` |
| GAP-006 | 指纹与跨引擎去重 | RESOLVED | `rules/canonical.py` + §7 责任边界 |
| GAP-007 | 报告缓存键与复用条件 | RESOLVED | `ReportCacheKey`、`Report.is_cacheable`、§8 |
| GAP-008 | 统一异常与错误码 | RESOLVED | `core/errors.py`（25 个 code + HTTP 映射） |
| GAP-009 | 不适用维度权重处理 | RESOLVED | `deduction.effective_weights` + §5.3 适用性判定 |
| GAP-010 | 精度与舍入 | RESOLVED | Decimal + 2 位 + `ROUND_HALF_UP` + 整数最终分 |
| GAP-011 | ScanCoverage 字段集 | RESOLVED | `models/scoring.ScanCoverage` + §8.4 词表 |
| GAP-012 | 任务状态机与进度事件 | RESOLVED | `ScanStatus` 约束表 + `ScanProgressEvent` |
| GAP-013 | Evidence 脱敏时机与 HMAC | RESOLVED（契约） | `Evidence` 强制 `redacted`、`Redactor` 端口、`EVIDENCE_HMAC_KEY`；HMAC 实现待 BE-04 |
| GAP-014 | Gitleaks 降级语义 | RESOLVED | `EngineStatus` + `SecretScanResult.available` + `COMPLETE` 约束 |
| GAP-015 | AIAdvice / LLMProvider 结构 | RESOLVED | `models/ai.py`、`ports/llm.py` |
| GAP-016 | AI 缓存键含 mode | RESOLVED（契约） | `AIAdvice(provider_mode)` + 唯一键 `(report_id, mode, prompt_version)`；表由 BE-06 建 |
| GAP-017 | 报告关联与级联 | RESOLVED（契约） | §8.3；ORM 由 BE-06 实现 |
| GAP-018 | 仓库标识归一化 | RESOLVED | `RepositoryRef/RepositoryMetadata` 小写归一 + `provider_repository_id` |
| GAP-019 | 资源上限常量 | RESOLVED | `ScanPolicy`、`Settings`、`core/limits.py` |
| GAP-020 | SSE 回放 | RESOLVED（明确不做） | §6.5：重连读任务状态，不实现 Last-Event-ID |
| GAP-021 | ruleset/scoring 版本 | RESOLVED | `core/versions.py` + `Report` 字段 + 缓存键 |
| GAP-022 | AI 重试/降级 | RESOLVED（契约） | `AI_MAX_RETRIES`；具体重试由 BE-08 实现 |
| GAP-023 | 导出模型 | RESOLVED | `ReportExporter` + `ExportFormat` |
| GAP-024 | 结构化日志 | RESOLVED | `core/logging.py`（JSON + request_id + 脱敏） |
| GAP-025 | 总分等级映射 | RESOLVED | `ReadinessLevel` 阈值 90/75/60 |

无 `OPEN` 项；但 GAP-013/016/017 的**实现**分别由 BE-04/BE-06 完成（契约已闭合）。

---

## 13. 测试基础设施契约

### 13.1 Factory（`tests/factories/builders.py`）

`make_repository` `make_repository_ref` `make_metadata` `make_commit` `make_file_entry` `make_inventory` `make_snapshot` `make_technology` `make_manifest` `make_project` `make_technology_profile` `make_scan_policy` `make_rule_config` `make_scan_context` `make_evidence` `make_finding` `make_rule_result` `make_coverage_contribution` `make_scanner_result` `make_coverage` `make_dimension` `make_score` `make_deduction_detail` `make_report` `make_report_summary` `make_scan_task` `make_llm_request` `make_llm_response` `make_ai_advice` `make_page` `summarize`

约定：全部确定性（固定时间 `2026-01-01T12:00:00Z`、固定 sha、`uuid5` 派生），构造即合法。

### 13.2 Fake（`tests/fakes/fakes.py`）

`FakeRepositoryProvider` `InMemoryFileReader` `FakeTechnologyDetector` `FakeScanner` `FakeRiskAggregator` `FakeScoreEngine` `FakeRepositoryStore` `FakeScanTaskStore` `FakeReportStore`（同时实现 `FindingStore`）`FakeAIAdviceStore` `FakeReportCache` `FakeSecretEngine` `FakeRedactor` `FakeLLMProvider` `FakeScanPipeline` `FakeClock`

禁止：Fake 注册进生产容器、Fake 当作真实扫描实现、Fixture 中出现真实密钥。

### 13.3 测试规则

1. 默认套件零外网：GitHub 用 `respx` 或 `FakeRepositoryProvider`。
2. SQLite 一律 `tmp_path` 独立文件。
3. AI 全部 mock（`FakeLLMProvider` / `AI_MODE=mock`）。
4. 不得用空测试或无意义断言凑覆盖率。
5. 契约测试与业务测试分离：`tests/contracts/` 由 BE-01 维护，业务 Agent 不改。
