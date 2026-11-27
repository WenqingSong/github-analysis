# RepoLens 后端缺陷登记表（BE-10 独立审查）

- 生成者：BE-10（独立质量审查 Agent）
- 日期：2026-11-26
- 基线：`docs/development/CONTRACTS.md` V1.0（FROZEN）+ 当前源码（BE-00 … BE-09 交付）
- 复现测试：`backend/tests/audit/`（默认离线，不联网、不调用真实 AI）
- 状态说明：`OPEN` = 已确认、未修复（本次审查不修改业务代码）

> 说明：本表只登记**已确认**的问题。设计风险、已知限制、未验证事项单独列在文末，不与已确认缺陷混排。
> 证据中的凭据全部是人工构造的无效值，且只以截断形式出现。

---

## 1. 已确认缺陷

| ID | Severity | Owner | Title | Evidence | Contract Change | Status |
|---|---|---|---|---|---|---|
| BE-AUD-001 | **P1** | BE-07（编排/执行边界） | 扫描截止时间（`SCAN_TIMEOUT`）没有独立看门狗：不配合的扫描器会让任务永久停在 `SCANNING` 并占住工作槽位 | `tests/audit/test_a06_lifecycle.py::test_deadline_is_not_enforced_while_a_scanner_ignores_it` | 否（实现补齐） | OPEN |
| BE-AUD-002 | P2 | BE-06（持久化）× BE-09（版本治理） | `findings` 复合主键的结构性变更未提升 `SCHEMA_VERSION`，旧库被静默接受，强制重扫在运行期失败 | `test_a05_persistence.py::test_legacy_findings_schema_is_rejected_at_startup`、`::test_two_reports_may_share_a_finding_id_on_a_legacy_database` | 否 | OPEN |
| BE-AUD-003 | P2 | BE-04（路径脱敏）× BE-03（证据构造） | 路径级脱敏只在安全扫描器内生效；凭据形状的**文件名**经 PTH/PLT/CMP/技术栈证据泄漏到报告、API、数据库与导出 | `test_a08_redaction.py::test_credentials_in_a_file_name_are_redacted_in_every_output` | 否 | OPEN |
| BE-AUD-004 | P2 | BE-04（Gitleaks 适配） | Gitleaks 暂存目录（含解密后的仓库明文，包括 `.env`）在进程被强杀后残留，启动清理不覆盖，凭据长期留在工作卷 | `test_a08_redaction.py::test_stale_gitleaks_staging_directory_is_removed_at_startup` | 否 | OPEN |
| BE-AUD-005 | P2 | BE-07（编排入口） | 每次扫描重复请求 GitHub 元数据与 commit（受理阶段已取过），API 调用量翻倍，匿名限流容量减半 | `test_a10_resources.py::test_provider_metadata_is_resolved_once_per_scan` | 否 | OPEN |
| BE-AUD-006 | P2 | BE-09（API 装配） | 兜底 500 响应缺少 `X-Request-ID` 头，且响应体 `request_id` 与请求无关（契约要求响应头始终回写） | `test_a07_api_sse.py::test_internal_error_response_carries_the_request_id_header` | 否（实现补齐；契约本身明确） | OPEN |
| BE-AUD-007 | P3 | BE-01（DTO）× BE-02（Provider） | `UNSUPPORTED_PROVIDER` 在 HTTP 上不可达；非 GitHub 域名与多种 URL 形态错误一律返回 `INVALID_REQUEST`（BE-INT-008 复核确认） | `test_a01_contract.py::test_unsupported_provider_error_code_is_reachable` | 是（需契约负责人决定 DTO 是否只校验形态） | OPEN |
| BE-AUD-008 | P3 | BE-07（事件总线） | `ScanEventPublisher` 的序号表按任务累积且永不清理（`forget()` 从未被调用），进程生命周期内无界增长 | `test_a10_resources.py::test_event_publisher_forgets_finished_tasks` | 否 | OPEN |

严重级分布：P0 = 0，P1 = 1，P2 = 5，P3 = 2。

---

## 2. 缺陷详情

### BE-AUD-001 — 扫描超时没有看门狗（P1）

| 项 | 内容 |
|---|---|
| Classification | CONFIRMED_DEFECT（任务生命周期 / 并发） |
| Affected files | `app/application/orchestration/pipeline.py`（`DefaultScanPipeline.run` / `_execute` / `_scan_snapshot`）、`app/application/orchestration/execution.py`（`call_sync` 的 `abandon_on_cancel=False`）、`app/application/orchestration/task_executor.py`（工作槽位） |
| Preconditions | 某个 Scanner 在一次 `scan()` 调用内不轮询 `ScanContext.check_budget()`（例如单文件内的长耗时正则/大文件读取），且耗时超过 `SCAN_TIMEOUT_SECONDS` |
| Reproduction | `pytest tests/audit/test_a06_lifecycle.py::test_deadline_is_not_enforced_while_a_scanner_ignores_it`（脚本化扫描器阻塞 4 s，`ScanLimits.timeout_seconds=1`） |
| Expected | `timeout + 宽限` 内任务进入终态 `FAILED` + `error_code=SCAN_TIMEOUT`，工作槽位释放，后续任务可执行 |
| Actual | 超过截止时间 1.5 s 后任务仍为 `SCANNING`、`current_stage=scanning`，`report_id=null`；槽位被占用直到线程自行返回（实测 4 s 后才在 `SCORING` 阶段前的 `handle.check()` 抛错并结案）。若线程永不返回，任务永不终止 |
| Evidence | 失败断言输出：`assert 'SCANNING' == 'FAILED'`；同一用例日志：`snapshot release deferred until the scanner thread finished`、`scanner thread still running after the grace period; the worker slot is released while the thread owns its resources`、`scan workers did not stop` |
| Root cause | 截止时间只在两类位置检查：(a) `asyncio` 等待 Provider 时的 `_bounded()`；(b) 扫描器/引擎内部协作式 `check_budget()`。`DefaultScanPipeline` 没有独立定时器在 `timeout + grace` 后写终态并把线程「放弃」（`ThreadTracker`/`on_idle` 机制已存在但只用于资源释放） |
| Impact | `CONTRACTS §6.4` 的 `SCAN_TIMEOUT` 对任何阻塞在单次调用内的扫描器失效：前端会永久显示「扫描中」，`SCAN_MAX_CONCURRENT` 槽位可能被逐个耗尽，最终只能重启进程恢复 |
| Recommended fix | 在 `run()` 中启动一个 `asyncio` 看门狗：`await asyncio.wait_for(_execute(), timeout + abandon_grace)`；超时后 `handle.request_cancel()`，写 `FAILED/SCAN_TIMEOUT`，把快照释放交给 `ThreadTracker.on_idle`，并立即释放槽位。不要依赖扫描器自觉 |
| Regression test | 上述用例（当前失败，修复后应通过） |
| Contract change required | 否（契约已承诺 `SCAN_TIMEOUT`；实现补齐即可） |

### BE-AUD-002 — 旧数据库结构被静默接受（P2）

| 项 | 内容 |
|---|---|
| Classification | CONFIRMED_DEFECT（持久化完整性 / 启动校验） |
| Affected files | `app/infrastructure/persistence/database.py:181-212`（`create_all` + `schema_meta` 校验）、`app/core/versions.py`（`SCHEMA_VERSION` 未变）、`app/infrastructure/persistence/orm.py:195-234`（`findings` 复合主键） |
| Preconditions | 数据库由 BE-INT-001 修复**之前**的代码初始化（`findings.id` 为唯一主键，`schema_meta.schema_version=1.0.0`） |
| Reproduction | `pytest tests/audit/test_a05_persistence.py::test_legacy_findings_schema_is_rejected_at_startup`、`::test_two_reports_may_share_a_finding_id_on_a_legacy_database` |
| Expected | 启动时识别「1.0.0 但 `findings` 主键结构不符」并明确报错（提示重建数据库），不得带着不兼容结构继续服务；修复后同一 commit 的第二份报告可正常写入 |
| Actual | `Database.initialize()` 静默通过（`create_all` 对已存在表不做任何事，`schema_version` 相同）；第二份含相同 Finding ID 的报告在 `report.save` 抛 `PersistenceError: database operation failed: report.save`（驱动错误 `SQLITE_CONSTRAINT_PRIMARYKEY`） |
| Evidence | 失败 1：`DID NOT RAISE <class 'Exception'>`；失败 2：`PersistenceError` + 日志 `"error_type": "IntegrityError", "driver_error": "SQLITE_CONSTRAINT_PRIMARYKEY"` |
| Root cause | BE-INT-001 改变了 `findings` 的主键语义（全局主键 → `(report_id, id)`），但没有提升 `SCHEMA_VERSION`，也没有任何结构自检（例如 `PRAGMA table_info` / 主键列比对）。BE-09 §14.4 只记录了「无迁移，需重建」，但没有任何检测手段 |
| Impact | 升级到本版本的旧实例会出现：强制重扫/同 commit 二次扫描返回 500；历史报告仍在但无法再生成同 commit 新报告；错误在运行期才暴露且信息不含原因 |
| Recommended fix | 二选一：(a) 提升 `SCHEMA_VERSION` 到 `1.1.0`，启动时对旧库 fail-fast 并输出「recreate the database」；(b) 在 `initialize()` 增加结构断言（`findings` 主键必须包含 `report_id` 与 `id`），不匹配即 `SchemaVersionMismatchError`。两者都不需要迁移框架 |
| Regression test | 上述两个用例（当前失败） |
| Contract change required | 否（`SCHEMA_VERSION` 常量属于实现版本管理；若提升需同步 `CONTRACTS §9` 与报告字段） |

### BE-AUD-003 — 文件名中的凭据未被统一脱敏（P2）

| 项 | 内容 |
|---|---|
| Classification | CONFIRMED_DEFECT（敏感信息泄漏 / 跨模块一致性） |
| Affected files | `app/domain/scanners/portability/scanner.py`（`_Aggregate.add` / `_build_finding` 使用原始 `entry.path`）、`app/domain/scanners/platform/scanner.py`（`make_evidence(record.path)`）、`app/domain/scanners/completeness/scanner.py`（README/config 证据路径）、`app/domain/scanners/technology/detector.py:378-385`（`Technology.evidence_paths`）；对照实现：`app/domain/scanners/security/findings.py::sanitize_path` |
| Preconditions | 仓库中提交了以凭据形状命名的文件（例如 `sk-<24 字符>.py`），且该文件被非安全类规则引用（硬编码路径、Windows 脚本、技术栈证据等） |
| Reproduction | `pytest tests/audit/test_a08_redaction.py::test_credentials_in_a_file_name_are_redacted_in_every_output` |
| Expected | 报告、`/findings`、`/score`、导出、SQLite 中都不出现该原始文件名（与安全扫描器的 `sanitize_path` 行为一致） |
| Actual | 泄漏点（实测）：`findings[PTH-001].evidence[0].file_path = "sk-…py"`、`technologies[0].evidence_paths = ["sk-…py"]`、`projects[0].technologies[0].evidence_paths` 同样包含；`GET /reports/{id}`、JSON/Markdown 导出与 SQLite 均命中该值 |
| Evidence | 失败断言：`AssertionError: report JSON leaked sk-Aa1…`；对照输出：`findings rules: [('PTH-001', ['sk-…py'])]`、`technology evidence: [['sk-…py'], …]` |
| Root cause | 脱敏只在 BE-04 的安全扫描器内部完成（构造 Finding 前调用 `sanitize_path`）；其他扫描器与聚合层直接使用 inventory 原始路径，报告模型也不做二次校验。AGENT_OWNERSHIP 又禁止跨模块修改，导致同一语义在两处实现 |
| Impact | 凭据一旦进入文件名，会以明文形式出现在持久化与所有对外出口（报告/导出/DB），与 `CONTRACTS §10.5`「日志、数据库、API、AI 输入统一脱敏」不一致。触发条件较窄（需要凭据形状的文件名），但后果是不可撤回的落盘 |
| Recommended fix | 在唯一权威出口统一脱敏：`Report` 构造/持久化前，或 `DefaultRiskAggregator` 产出后，对 `Finding.evidence[].file_path`、`Technology.evidence_paths`、`DetectedProject.manifests[].path/entrypoints` 走同一个 `sanitize_path`（把该函数从 security 子域提升为共享工具）。不要逐扫描器打补丁 |
| Regression test | 上述用例（当前失败） |
| Contract change required | 否（`PosixRelativePath` 不禁止脱敏后的路径） |

### BE-AUD-004 — Gitleaks 暂存目录在崩溃后残留明文（P2）

| 项 | 内容 |
|---|---|
| Classification | CONFIRMED_DEFECT（凭据残留 / 资源生命周期） |
| Affected files | `app/infrastructure/security/gitleaks.py:208-218`（`_create_root` 在 `WORK_DIR` 下 `mkdtemp`，`finally: shutil.rmtree`）、`app/infrastructure/storage/snapshot.py:302-315`（`cleanup_orphans` 只清理 `snapshots/` 与 `tmp/`）、`app/composition.py:203-208`（启动只调用 `snapshots.cleanup_orphans`） |
| Preconditions | 扫描进行中进程被 `SIGKILL`/容器强杀/宿主机断电（`finally` 不会执行） |
| Reproduction | `pytest tests/audit/test_a08_redaction.py::test_stale_gitleaks_staging_directory_is_removed_at_startup`（在 `WORK_DIR` 预置 `repolens-gitleaks-<id>/repo/.env`，正常启动一次应用） |
| Expected | 启动时清除 `WORK_DIR` 下所有 `repolens-gitleaks-*` 残留（与快照孤儿清理同等对待） |
| Actual | 目录与其中的 `.env` 明文在启动后仍存在；`cleanup_orphans` 只遍历 `snapshots/`、`tmp/` |
| Evidence | 失败断言：`stale gitleaks staging directory survived startup`；代码证据：`work_root=settings.work_dir`（`composition.py:222`），清理逻辑仅覆盖两个子目录 |
| Root cause | 暂存目录的清理只依赖 `finally`；没有启动期回收，也没有把 staging 目录置于被 `SnapshotManager` 管理的路径下 |
| Impact | 被承诺「不落盘原始凭据」的仓库明文（含 `.env`）长期留在工作卷中；容器重启不会清理卷，凭据可被同主机/同卷的其他进程读取 |
| Recommended fix | 把 staging 目录建在 `SnapshotWorkspace` 管理的 `tmp/<id>/` 下，或让 `SnapshotManager.cleanup_orphans` 额外清扫 `WORK_DIR/repolens-gitleaks-*`；同时给 staging 目录加 0700（已是 `mkdtemp` 默认）并记录启动告警 |
| Regression test | 上述用例（当前失败） |
| Contract change required | 否 |

### BE-AUD-005 — 每次扫描重复调用 GitHub 元数据接口（P2）

| 项 | 内容 |
|---|---|
| Classification | CONFIRMED_DEFECT（性能 / 配额） |
| Affected files | `app/application/orchestration/orchestrator.py:170-178`（`submit` 调 `get_metadata` + `resolve_commit`）、`app/application/orchestration/pipeline.py:371-387`（`_execute` 再次调用两者，忽略 `ScanSubmission.metadata/commit`） |
| Preconditions | 任何一次 `POST /scans` |
| Reproduction | `pytest tests/audit/test_a10_resources.py::test_provider_metadata_is_resolved_once_per_scan` |
| Expected | 每次扫描 `get_metadata` / `resolve_commit` 各 1 次（受理阶段的结果可传给 pipeline） |
| Actual | `['validate_url', 'get_metadata', 'resolve_commit', 'get_metadata', 'resolve_commit', 'fetch_snapshot']` — 元数据与 commit 各 2 次 |
| Evidence | 失败断言：`assert 2 == 1`；完整调用序列同上 |
| Root cause | `ScanSubmission` 已携带 `metadata` 与 `commit`，但 `_execute` 重新走 Provider；两者没有共享已解析结果 |
| Impact | 匿名 GitHub API 限额 60 次/小时：每次扫描从 2 次 API 调用升至 4 次（含 archive 下载则更多），可用扫描容量减半，`GITHUB_RATE_LIMITED`（429）更早出现；同时增加 `FETCHING` 阶段延迟 |
| Recommended fix | `_execute` 优先使用 `submission.metadata` / `submission.commit`（仅在缺失时回退到 Provider）；`submit` 与 pipeline 之间保持单一事实来源 |
| Regression test | 上述用例（当前失败） |
| Contract change required | 否 |

### BE-AUD-006 — 500 响应缺少 `X-Request-ID`（P2）

| 项 | 内容 |
|---|---|
| Classification | CONTRACT_VIOLATION（HTTP 契约 / 可观测性） |
| Affected files | `app/main.py:225-238`（`request_context` 在 `call_next` 返回后写响应头）、`app/main.py:110-120`（兜底 `Exception` handler 由 `ServerErrorMiddleware` 执行，位于用户中间件之外）、`app/api/deps.py:36-44`（`current_request_id` 读取已被重置的 ContextVar） |
| Preconditions | 任何未捕获异常（示例：报告分数行缺失导致 `ReportCorruptionError`） |
| Reproduction | `pytest tests/audit/test_a07_api_sse.py::test_internal_error_response_carries_the_request_id_header` |
| Expected | `CONTRACTS §6.1`：响应头**始终**含 `X-Request-ID`，且与响应体 `request_id` 一致 |
| Actual | 500 响应无 `X-Request-ID` 头；响应体 `request_id` 是新生成的 UUIDv4（ContextVar 已在中间件 `finally` 中重置），无法与请求日志关联 |
| Evidence | 失败断言 `"X-Request-ID" in response.headers`；堆栈显示异常由 `starlette/middleware/errors.py`（ServerErrorMiddleware）处理，`/app/app/main.py:234 request_context` 的 `call_next` 直接抛出 |
| Root cause | 兜底处理器运行在最外层 `ServerErrorMiddleware`，位于写头的用户中间件之外；中间件也没有在异常路径上兜底设置响应头 |
| Impact | 恰在排障最需要时失去请求关联；前端按 `request_id` 上报问题时无法定位后端日志。功能不受影响 |
| Recommended fix | 在 `ServerErrorMiddleware` 层（`app.add_exception_handler` 之外）或自定义最外层中间件中生成 request-id 并写头；或把兜底处理器改为在用户中间件内捕获（例如 `BaseHTTPMiddleware` 内 `try/except Exception` 生成 500 封套）。注意保持「消息不含堆栈」 |
| Regression test | 上述用例（当前失败） |
| Contract change required | 否（契约已要求） |

### BE-AUD-007 — `UNSUPPORTED_PROVIDER` 不可达（P3）

| 项 | 内容 |
|---|---|
| Classification | CONTRACT_VIOLATION（错误码语义；BE-INT-008 复核确认） |
| Affected files | `app/api/schemas/scans.py:25-37`（DTO 预校验 `hostname in {github.com, www.github.com}`）、`app/infrastructure/providers/url.py:39-44`（`_unsupported()` 永远不会被 HTTP 路径触发） |
| Preconditions | `POST /api/v1/scans` 传入非 GitHub 域名（如 `https://gitlab.com/o/r`）或形态非法 URL（`http://`、路径段数不为 2） |
| Reproduction | `pytest tests/audit/test_a01_contract.py::test_unsupported_provider_error_code_is_reachable` |
| Expected | `CONTRACTS §6.4`：非 GitHub → 422 `UNSUPPORTED_PROVIDER`；形态非法 → 422 `INVALID_REPOSITORY_URL` |
| Actual | 422 `INVALID_REQUEST`（`Request validation failed (body.repository_url: value_error)`） |
| Evidence | 失败断言：`assert 'INVALID_REQUEST' == 'UNSUPPORTED_PROVIDER'`；A01 另有 7 种 URL 形态全部塌缩为 `INVALID_REQUEST`（`test_every_dangerous_url_form_is_rejected` 记录实际映射） |
| Root cause | 冻结的 DTO 已做 host/路径预校验，Provider 成为第二道防线；HTTP 层先返回 `INVALID_REQUEST` |
| Impact | 客户端无法用稳定错误码区分「平台不支持」与「参数格式错误」；两者同为 422，仅 code 不同，故影响有限。凭据/端口等少数形态仍会到达 Provider 并返回 `INVALID_REPOSITORY_URL` |
| Recommended fix | 由契约负责人决定：DTO 只校验 `https` 形态，host/段数交给 Provider（可让 `UNSUPPORTED_PROVIDER` 可达）；或修改 `CONTRACTS §6.4` 注明 DTO 预校验优先。不要在业务层绕过 DTO |
| Regression test | 上述用例（当前失败，属契约偏差证据） |
| Contract change required | 是（二选一，需要仲裁） |

### BE-AUD-008 — 事件序号表无界增长（P3）

| 项 | 内容 |
|---|---|
| Classification | CONFIRMED_DEFECT（资源管理） |
| Affected files | `app/application/orchestration/event_bus.py:154-172`（`ScanEventPublisher._sequences`、`forget()`）、`app/application/orchestration/pipeline.py:678-683`（终态只 `events.close()`） |
| Preconditions | 长时间运行的进程 + 持续提交扫描 |
| Reproduction | `pytest tests/audit/test_a10_resources.py::test_event_publisher_forgets_finished_tasks` |
| Expected | 任务进入终态后释放其序号记录（订阅表已正确清理） |
| Actual | 两个已完成任务仍各保留一条 `{task_id: 16}` 记录，且 `forget()` 在整个代码库中从未被调用 |
| Evidence | 失败断言：`2 finished task(s) still tracked` |
| Root cause | `forget()` 缺少调用点（编排层没有在终态后回收） |
| Impact | 每条记录约 100 B；百万次扫描约 100 MB。短期无感，但属于「按任务累积、无上限」的状态，与 `CONTRACTS §6.5`「重连不依赖历史」的意图不符 |
| Recommended fix | 在 `_write_terminal` 成功发布终态、`events.close()` 之后调用 `publisher.forget(task_id)`；或用有界 LRU |
| Regression test | 上述用例（当前失败） |
| Contract change required | 否 |

---

## 3. 设计风险（非缺陷，需产品/契约决策）

| ID | 风险 | 证据 | 建议 |
|---|---|---|---|
| DR-1 | **极简仓库 100 READY**：仅含 README 的仓库被判定 `DOCUMENTATION`，27 条规则中 16 条 `NOT_APPLICABLE`，PLATFORM/PORTABILITY 两个维度整维不适用（权重归一为 COMPLETENESS 0.5 / SECURITY 0.5），最终 100 READY | `test_a03_scanners.py::test_readme_only_repository_declares_its_scope_and_scores_100`（通过） | 实现符合冻结规则，**不要**改分数；应在报告/前端增加「适用性说明」与扫描范围声明（如 `applicability`/`scope_note` 字段或 UI 横幅） |
| DR-2 | **未知技术栈得 94 READY**：只有 1 个无法识别类型的文件时 `projects=[]`、`technologies=[]`，仅 CMP-001 扣 20 分；报告没有任何「技术栈未识别」的限制说明 | `test_a03_scanners.py::test_unknown_technology_repository_is_scored_without_scope_note`（通过） | 在 `coverage.limitations` 或报告层增加「无法识别技术栈，完整性/平台规则覆盖有限」的说明；`TechnologyProfile.has_known_technology=false` 应当被聚合层看到 |
| DR-3 | **单个不可解析清单导致无正式分数**：一个坏掉的 `pyproject.toml` 使 CMP-004 `NOT_EVALUATED` → coverage `PARTIAL` → `final_score=null` | `test_a03_scanners.py::test_unparsable_manifest_blocks_the_official_score`（通过） | 语义正确（契约要求），但产品上要明确：常见的小错误会让整份报告「未评分」。建议 UI 明确展示「哪些规则未评估」，而不是只显示 UNKNOWN |
| DR-4 | **README 缺失时 CMP-002/003 记为 `NOT_APPLICABLE`** 而非 `NOT_EVALUATED`，覆盖率仍为 COMPLETE | `test_a03_scanners.py::test_application_without_readme_is_not_given_documentation_rules`（通过） | CMP-001 已扣 20 分，分数未虚高；但两个「未真正检查」的规则以 N/A 呈现，与契约「N/A = 规则不适用于该仓库」的措辞有张力。建议契约负责人确认该语义 |
| DR-5 | **排除模式按任意目录名匹配**：`bin/`、`build/`、`dist/`、`target/`、`obj/`、`vendor/` 出现在任意层级即排除；Rust 惯用 `src/bin/*.rs`、Python `bin/` 脚本会被静默排除，且被排除文件不影响覆盖率 | `app/core/limits.py:32-51`、`app/infrastructure/storage/inventory.py:98-118` | 排除项属于服务端策略，但建议：至少对 `src/bin/`、根级 `bin/` 做白名单，或在报告中列出「被排除的路径」统计（当前只有计数） |
| DR-6 | **健康检查会创建空数据库文件**：`_check_database` 用独立 `sqlite3.connect(path)`，文件不存在时会创建一个空文件，随后只做 `SELECT 1` 与 `PRAGMA journal_mode`，可能误报 `ok` | `app/api/routes/health.py:26-43` | 只读打开（`mode=ro` URI）或先检查文件存在；失败时返回 `unavailable` |

---

## 4. 已知限制（BE-09 已声明，本次确认仍然存在，不计为缺陷）

1. 单 Uvicorn worker：队列、合并、AI/LRU 缓存、准入锁均为进程内语义，多 worker 会破坏全局一致性。
2. Python 线程不可强杀：扫描器只能协作式响应取消/截止（见 BE-AUD-001 的关联影响）。
3. 无迁移框架：`SCHEMA_VERSION` 只做相等校验（见 BE-AUD-002）。
4. 报告级 `total_files` 是下界：`RiskAggregator` 端口拿不到 inventory。
5. `AI_MODE=real` 显式不可用（BE-11 接缝）；AI 缓存为进程内 LRU（上限 128，已实测）。
6. 导出文件名两套风格并存（BE-INT-007）：HTTP 返回 `repolens-<sha7>-<report_id>.<ext>`。
7. P2 接口未实现：`GET /repositories/{id}/reports`、`GET /reports/compare` 未注册（OpenAPI 已核对）。
8. 重启无法续跑：内存中的 `SubmissionRegistry` 丢失后只能置 `FAILED/SCAN_INTERRUPTED`。
9. `Report.ai_status` 恒为 `NOT_REQUESTED`（报告不可变；AI 状态在 `AIAdviceStore`）。

---

## 5. 未验证事项（UNVERIFIED）

| ID | 事项 | 原因 |
|---|---|---|
| UV-1 | 真实 GitHub 限流/重定向在长时间运行下的行为 | 本次仅用 Mock Transport 与离线 fixture；真实 E2E 属 BE-09 历史证据，未重复执行 |
| UV-2 | 多客户端 + 慢网络下的 SSE 表现 | 只验证了有界订阅队列、单流与断开释放；未做真实网络抖动 |
| UV-3 | `WORK_DIR` 只读 / 磁盘写满时的降级 | 未做故障注入（避免影响开发容器） |
| UV-4 | 真实 LLM Provider 的超时/重试/限流组合 | 禁止调用真实 AI；仅用 Mock 场景与 stub real provider 验证接缝 |
| UV-5 | 生产部署中是否确实存在 BE-INT-001 之前的 1.0.0 数据库 | 本环境 `repolens-data` 卷为空，无法确认存量 |
| UV-6 | 大规模仓库（接近 `SCAN_MAX_*` 上限）的端到端耗时与内存 | 按任务要求不做大规模压力测试 |

---

## 6. 修复优先级建议（供 ChatGPT 统一分配）

1. **BE-AUD-001**（P1）：加看门狗，保证 `SCAN_TIMEOUT` 可达、槽位可释放。改动集中在 `pipeline.run`，不动扫描器。
2. **BE-AUD-002**（P2）：启动结构自检 + 版本治理（影响升级安全，改动小）。
3. **BE-AUD-003**（P2）：把路径脱敏提升为出口层共享能力（影响对外泄漏面）。
4. **BE-AUD-004**（P2）：启动清扫 staging 目录（一行清理 + 测试）。
5. **BE-AUD-005**（P2）：pipeline 复用受理阶段结果（减少一半 API 调用）。
6. **BE-AUD-006**（P2）：500 响应头与 request_id 关联。
7. **BE-AUD-008**（P3）：终态后 `publisher.forget()`。
8. **BE-AUD-007**（P3）：等待契约仲裁（DTO 是否只校验形态）。

修复后请保持 `backend/tests/audit/` 全部通过（当前 9 个失败用例即验收标准），并把结论回填到本表 `Status` 列。
