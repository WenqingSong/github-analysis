# BE-FIX-03 修复报告：敏感数据脱敏与临时存储安全

- 任务：BE-FIX-03（原责任模块 BE-02 × BE-03 × BE-04）
- 缺陷：BE-AUD-003（文件名中的凭据泄漏）、BE-AUD-004（Gitleaks 明文暂存目录残留）
- 基线：`docs/development/CONTRACTS.md` V1.0（FROZEN）
- 日期：2026-11-26
- 约束遵守：未修改 `database.py`、`core/versions.py`、`pipeline.py`、`orchestrator.py`、`app/main.py`、`app/composition.py`、公共 DTO/Port/冻结模型、`tests/audit/` 既有文件、Dockerfile/Compose/依赖文件；未改动评分公式与 Finding 指纹算法；未调用真实 AI。

---

## 1. 结论摘要

| 项 | 结果 |
|---|---|
| BE-AUD-003 文件名凭据泄漏 | 已修复：报告/证据/技术栈/DB/API/AI/双导出/日志全部验证无原始标记 |
| BE-AUD-004 Gitleaks 暂存目录残留 | 已修复：0700 目录 + 0600 文件 + 启动孤儿清理（含强杀、符号链接、范围保护） |
| BE-AUD-010 / DR-5 `src/bin/` 误排除 | 确认为真实缺陷并最小修复（Rust 二进制目标恢复为可扫描源文件） |
| 公共契约变更 | 无 |
| 真实 AI 调用 | 0（全部 `AI_MODE=mock`） |

---

## 2. 共享路径脱敏设计（BE-AUD-003）

### 2.1 为什么不是"逐扫描器打补丁"

缺陷根因是**脱敏只在 BE-04 安全扫描器内部完成**：`PTH/PLT/CMP` 与技术栈证据直接使用 inventory 原始路径，报告模型也不做二次校验（登记表 §BE-AUD-003 根因）。逐扫描器修改会产生 4 份互相漂移的规则，且未来新增扫描器仍会漏。

因此本次实现采用**单一规则 + 单一出口**：

```text
           ┌──────────────────────────────┐
原始路径   │ app/domain/security/paths.py │  脱敏路径
（内部）   │  PathSanitizer               │  （对外）
           │   └─ 复用 BE-04 sanitize_path│
           └──────────────────────────────┘
                    ▲                 │
                    │                 ▼
   Redactor(HmacRedactor)      持久化写入/读取、报告对象
```

新增文件：

| 文件 | 职责 |
|---|---|
| `app/domain/security/__init__.py` | 共享安全工具入口 |
| `app/domain/security/paths.py` | `PathSanitizer`（redactor 注入）+ `sanitize_path` 再导出 |
| `app/infrastructure/security/path_sanitizer.py` | `build_path_sanitizer()` / `default_path_sanitizer()`（唯一构造点） |

关键点：

1. **不重复造规则**：`app/domain/security/paths.py` 直接 `from app.domain.scanners.security.findings import sanitize_path`，路径段脱敏逻辑与凭据识别规则（`HmacRedactor` 的正则族）只有一份实现。
2. **无循环依赖**：`domain/security` → `domain/scanners/security/findings` → `domain/models` + `rules/canonical`；`infrastructure` → `domain`。`application` 层没有新增对 infrastructure 的依赖。
3. **不改冻结模型**：没有新增字段、没有改校验器；`PathSanitizer` 只产出同类型的合法值。
4. **幂等**：对已脱敏值再次脱敏是恒等操作（`REDACTED.py` 不会被二次改写），因此写入层与读取层可以安全叠加。
5. **可读性保留**：`src/服务名/sk-…py` → `src/REDACTED.py`，目录结构与扩展名保留，证据仍可定位。

`PathSanitizer` 覆盖的对象：

- `Evidence`：`file_path`、`snippet`（文本脱敏）；
- `Finding`：上述证据 + `title`/`description`/`remediation`（平台扫描器的描述会把脚本文本路径拼进字符串，必须一并处理）；
- `Technology`：`evidence_paths`、`name`/`version`；
- `DependencyManifest`：`path`、`parse_error`；
- `DetectedProject`：`root_path`、`manifests[].path`、`entrypoints[]`、`technologies[]`；
- `ScanCoverage`：`limitations`（自由文本兜底）；
- `Report`：以上全部。

### 2.2 路径保留与脱敏边界

| 层 | 是否保留原始路径 | 说明 |
|---|---|---|
| `FileInventory` / `FileEntry` | **保留** | 内部索引与 `FileReader` 的真实文件访问必须使用原始路径；否则无法读取文件、无法统计覆盖率 |
| 扫描执行（4 个 Scanner、技术栈检测） | **保留** | 扫描器需要真实路径访问快照；安全扫描器原有的段级脱敏行为不变 |
| `Finding.fingerprint` / `Evidence.evidence_hash` | **保留原始身份** | 指纹在脱敏前用原始路径计算，脱敏只改序列化副本，因此不会产生碰撞，也不会改变评分 |
| 报告持久化（SQLite 行） | **不保留** | 写入前脱敏 |
| 报告读取（REST/AI/导出） | **不保留** | 读取时再次脱敏（历史数据兜底） |
| 导出 | **不保留** | 导出器只消费已读取的 `Report`，从不回读快照路径 |

指纹不受影响的直接证据（单测）：

```text
两种不同的凭据文件名 → 都脱敏为 "REDACTED.py"
但 fingerprint 仍不同（因为指纹取自原始路径）
```

### 2.3 数据库脱敏证据

`SqlReportStore` 现在是"落盘前最后一站"：

- `save()`：先 `self._sanitizer.report(report)`，再写 `reports.technologies_json`、`reports.projects_json`、`findings.payload_json`、`findings.primary_path`、`findings.title`；
- `get()` / `latest_for_commit()`：`load_report_in_session(..., sanitizer)` 读取后再脱敏；
- `SqlFindingStore.list_findings()` / `get_finding()`：`finding_from_row(row, sanitizer)`，覆盖 `GET /reports/{id}/findings[/{fid}]`；
- 返回给调用方的 `Report` 即"下一次 `get` 会得到的内容"，内存对象与库内数据一致。

验证（`tests/integration/security/test_be_fix_03_redaction.py`）：

- `FindingRow.payload_json` / `primary_path`、`ReportRow.technologies_json` / `projects_json` 均无原始标记；
- SQLite 主库文件 + `-wal` + `-shm` 的原始字节中不含标记；
- 历史报告（用"不回显脱敏"的 `_NoRedaction` redactor 模拟修复前的写入器）在库内**确实**含明文（测试先断言这一点），再经默认 store 读取后完全脱敏，且 `fingerprint` 与写入时一致。

### 2.4 API / AI / 导出验证

所有对外出口都经由 `ReportService` → `ReportStore` / `FindingStore`，因此同一兜底覆盖：

| 出口 | 验证方式 | 结果 |
|---|---|---|
| `GET /api/v1/reports/{id}` | 报告 JSON 全文扫描 | PASS |
| `GET /reports/{id}/findings` | 分页 JSON | PASS |
| `GET /reports/{id}/findings/{fid}` | 单条 JSON | PASS |
| `GET /reports/{id}/score` | 分数 JSON | PASS |
| `GET /scans/{id}` / `/scans/{id}/events` | 任务 JSON + SSE 流 | PASS |
| JSON 导出 | `format=json` 全文 | PASS |
| Markdown 导出 | `format=markdown` 全文 | PASS |
| `AIContextBuilder` | `payload_json` + `constraints.allowed_files` | PASS |
| AI Mock 输出 | `POST /reports/{id}/ai` 返回的 `AIAdvice` | PASS |
| 应用日志 | `capfd` 捕获 stdout/stderr（含启动与关闭） | PASS |

补充说明：

- `AIContextBuilder` 本次未改动：它消费的是 `ReportStore.get()` 的返回值，报告已在读取层脱敏；`allowed_files` 由脱敏后的证据/技术栈路径派生，Mock Provider 的 `affected_files` 也被约束在该集合内，所以 AI 输出没有第二条泄漏路径。
- 导出器（`JsonReportExporter` / `MarkdownReportExporter`）本次未改动：它们只序列化传入的 `Report`，**从不回读快照**；导出安全性由读取层兜底保证（历史报告同样覆盖）。这是刻意的"一个出口"设计，避免在导出层再写一套规则。

---

## 3. Gitleaks 暂存目录管理（BE-AUD-004）

### 3.1 新增受控模块

`app/infrastructure/security/staging.py`：

| 能力 | 实现 |
|---|---|
| 应用专属目录 | `WORK_DIR/repolens-gitleaks-<8 位 [A-Za-z0-9_]>`（`tempfile.mkdtemp` 后缀） |
| 命名规则 | 正则 `^repolens-gitleaks-[A-Za-z0-9_]{6,32}$`，用于"识别孤儿"与"拒绝误删" |
| 目录权限 | 创建后强制 `0700`（`STAGING_DIR_MODE`） |
| 文件权限 | `os.open(..., 0o600)` 写入后再 `chmod`，仓库明文不落成 0644（`STAGING_FILE_MODE`） |
| 正常/异常清理 | `GitleaksStaging.close()` 幂等、不抛异常；`GitleaksSecretEngine` 在 `finally` 中调用 |
| 活跃保护 | 进程内注册表 + 锁；`cleanup_stale_staging` 跳过活跃目录 |
| 符号链接 | 见到链接只 `unlink` 链接本身，绝不跟随；`shutil.rmtree` 对树内链接也是删除链接而非递归目标 |
| 范围限制 | 只遍历 `WORK_DIR` 的**直接子项**，且必须同时满足"名字匹配 + 是真实目录 + realpath 在 `WORK_DIR` 内" |

`GitleaksSecretEngine` 的改动：

- `_create_root()` 被 `create_staging()` 取代（删除本地 `mkdtemp` 逻辑）；
- 暂存文件与 gitleaks 配置改为 `write_private_bytes` / `write_private_text`（0600）；
- `finally` 改为 `staging.close()`（注销 + 删除 + 幂等）。

### 3.2 启动孤儿清理

`SnapshotManager.cleanup_orphans()` 扩展：

```python
removed = <snapshots/ 与 tmp/ 的既有逻辑>
staging_removed = cleanup_stale_staging(self._work_dir)
return removed + staging_removed
```

启动入口不变（`app/composition.py` 在构造期已经调用 `snapshots.cleanup_orphans`，属禁止修改文件），因此无需改动装配代码即生效；`running_app` 端到端测试证明"应用启动即清理"。

清理范围保护（全部有测试）：

- `WORK_DIR` 下其他应用目录（`repolens-data/`、`another-app/`）不会被删除；
- 名称相似但不符合命名规则的目录（如 `repolens-gitleaks-backup-2024`，含连字符）不会被删除；
- 匹配名字的普通**文件**不会被删除；
- 指向外部的目录符号链接：只删除链接，目标目录与其内容完好；
- 暂存目录**内部**指向外部的符号链接：删除暂存树，目标目录完好；
- 清理失败（`PermissionError`）：只记录不含路径内容的告警，不抛异常、不影响启动。

### 3.3 强制终止测试

`tests/integration/security/test_be_fix_03_staging.py::test_a_killed_scan_leaves_an_orphan_that_startup_cleanup_removes`：

1. 独立子进程（`sys.executable -c`，独立临时目录，**不触碰常驻容器进程**）；
2. 子进程用生产代码 `create_staging()` 建暂存目录，写入含人工无效凭据的 `repo/.env`；
3. 子进程 `os._exit(137)` 模拟强杀，`finally` 不执行；
4. 断言目录与其 `.env` 残留（证明缺陷场景真实存在）；
5. 重新构造 `SnapshotManager(settings)` 并执行 `cleanup_orphans()`；
6. 断言孤儿目录被删除，且 `WORK_DIR` 内不再有任何含标记的文件。

辅助用例：正常引擎运行（真实 gitleaks）、引擎内部异常（monkeypatch 抛错）都断言暂存目录被清空；活跃目录在同进程清理中被保护。

---

## 4. `src/bin/` 排除行为（BE-AUD-010 / DR-5）

### 4.1 检查结果：确认为真实缺陷

- 位置：`app/infrastructure/storage/inventory.py::path_is_excluded`；
- 规则：`DEFAULT_EXCLUDED_PATTERNS` 含 `bin/`，匹配**任意层级**的目录分量；
- 后果：Rust 惯用的 `src/bin/*.rs`（普通源文件，二进制 target）被判为 `EXCLUDED_PATTERN`，既不参与扫描、也不计入覆盖率，属于静默漏检。

### 4.2 最小修复

只增加一条窄例外：当目录分量是 `bin` 且其**直接父目录**是 `src` 时不视为构建输出。

- 未改 `DEFAULT_EXCLUDED_PATTERNS`、未改评分权重/公式、未改 coverage 语义；
- 根级 `bin/`、`tools/bin/`、`build/`、`target/` 仍然排除；
- `src/bin_notes.rs` 不受影响。

### 4.3 回归测试

- 单测：`src/bin/worker.rs`、`crate/src/bin/worker.rs` 为 `eligible`；`bin/worker.rs`、`tools/bin/worker.rs` 仍被排除；
- 端到端：最小 Rust fixture（`Cargo.toml` + `src/main.rs` + `src/bin/worker.rs`，其中含硬编码 Windows 路径）扫描后，`PTH-001` 证据路径出现 `src/bin/worker.rs` —— 证明该文件真实进入扫描（修复前会整条漏掉）。

---

## 5. 变更清单

新增：

- `backend/app/domain/security/__init__.py`
- `backend/app/domain/security/paths.py`
- `backend/app/infrastructure/security/path_sanitizer.py`
- `backend/app/infrastructure/security/staging.py`
- `backend/tests/unit/security/__init__.py`
- `backend/tests/unit/security/test_path_sanitizer.py`（21 个用例）
- `backend/tests/integration/security/test_be_fix_03_redaction.py`（9 个用例）
- `backend/tests/integration/security/test_be_fix_03_staging.py`（11 个用例）
- `backend/tests/integration/security/test_be_fix_03_src_bin.py`（7 个用例）

修改（均在允许范围内）：

- `backend/app/infrastructure/security/gitleaks.py`（受控暂存 + 0600 文件）
- `backend/app/infrastructure/storage/snapshot.py`（`cleanup_orphans` 增加 staging 清理）
- `backend/app/infrastructure/storage/inventory.py`（`src/bin/` 窄例外）
- `backend/app/infrastructure/persistence/report_store.py`（写/读脱敏）
- `backend/app/infrastructure/persistence/finding_store.py`（读脱敏）
- `backend/app/infrastructure/persistence/mappers.py`（`finding_from_row` / `report_from_rows` 增加可选 sanitizer）
- `backend/app/infrastructure/persistence/__init__.py`（共享 sanitizer 装配）

未修改：`tests/audit/**`（BE-10 原始用例）、公共模型/端口/DTO、`pipeline.py`、`orchestrator.py`、`composition.py`、`main.py`、`database.py`、`core/versions.py`。

---

## 6. 实际测试结果

本次运行环境：`repolens-api:dev` 容器（Python 3.12，gitleaks 8.30.1），全离线。

| 套件 | 结果 |
|---|---|
| `tests/audit/test_a08_redaction.py::test_credentials_in_a_file_name_are_redacted_in_every_output` | **PASS** |
| `tests/audit/test_a08_redaction.py::test_stale_gitleaks_staging_directory_is_removed_at_startup` | **PASS** |
| `tests/audit/test_a08_redaction.py`（整文件 8 个用例） | PASS |
| 新增 FIX-03 用例（4 个文件） | 48/48 PASS |
| 全量 `pytest` | 1975 collected：**1969 passed**，3 failed，3 skipped |
| `ruff check app tests` | PASS |
| `ruff format --check`（本次涉及文件） | PASS |

全量套件剩余 3 个失败均为**其他修复项**的已登记基线失败，与本次改动无关：

- `tests/audit/test_a01_contract.py::test_unsupported_provider_error_code_is_reachable`（BE-AUD-007）
- `tests/audit/test_a05_persistence.py::test_two_reports_may_share_a_finding_id_on_a_legacy_database`（BE-AUD-002）
- `tests/audit/test_a07_api_sse.py::test_internal_error_response_carries_the_request_id_header`（BE-AUD-006）

---

## 7. 已知限制

1. **全局日志过滤器未覆盖 `AKID` / `Bearer` 形态**：`app/core/logging.py::redact_text` 只覆盖 `sk-`/`gh*_`/`AKIA`/`xox*`/私钥/赋值式。本模块不属于 BE-FIX-03 的可写范围。现状是**没有任何代码路径把仓库内路径写入日志**（扫描器诊断只在内存中，任务 `error_message` 使用固定文案并经 `redact_text`），端到端日志断言也验证了这一点；若未来新增"带路径的日志"，应把 `AKID`/`Bearer` 补进全局过滤器。
2. **异常文本**：`AppError` 的消息均为固定文案，单文件读取失败在扫描器内部降级为 coverage 原因码，不会回显路径；本次未新增任何携带原始路径的异常消息。仓库路径若出现在第三方异常中，仍依赖 `redact_text` 的覆盖范围（同上）。
3. **脱敏是段级整段替换**：同一目录下两个不同的凭据文件名都会变成 `REDACTED.<ext>`，报告读者无法区分文件名，但指纹仍区分（不合并、不碰撞）。
4. **历史 AI 建议未回填**：`ai_advice` 行中已存在的 `remediation_plan[].affected_files` 不做读取时脱敏。该字段只能来自 `constraints.allowed_files`（即报告路径），当前实现下不含原始凭据；如将来允许其他来源，需要在 `AIAdviceStore` 追加同类兜底。
5. **多进程/多实例**：活跃暂存目录注册表是进程内的；启动清理只在启动时运行。单 worker 部署（当前契约）下语义完整；多 worker 共享 `WORK_DIR` 时，后启动的实例可能删除先启动实例**正在使用**的暂存目录。生产建议：每个实例独立 `WORK_DIR`，或在命名中加入实例标识（不在本次范围）。
6. **`GitleaksSecretEngine(work_root=None)`**：不传 `WORK_DIR` 时暂存目录落在系统临时目录，启动清理无法覆盖（仅测试/嵌入场景会出现；生产装配始终传入 `settings.work_dir`）。
7. **`src/bin` 例外只针对 `bin` 目录**：Python 的根级 `bin/` 脚本仍按构建输出排除（DR-5 的另一半）；本次仅修复已证实会造成 Rust 源文件漏检的部分，避免扩大排除语义变更面。
8. **性能**：脱敏在 `Report` 写入与读取各执行一次；无敏感路径时是恒等返回（不复制对象），有敏感路径时才重建模型（`model_validate`，非 `model_copy` 绕过校验）。

---

## 8. 最终摘要

```text
agent: BE-FIX-03
status: COMPLETED
AUD_003: PASS
AUD_004: PASS
file_path_redaction: PASS
database_redaction: PASS
ai_context_redaction: PASS
export_redaction: PASS
gitleaks_orphan_cleanup: PASS
forced_termination_cleanup: PASS
src_bin_exclusion: PASS
tests_passed: 1969
tests_failed: 3
public_contract_modified: false
real_ai_calls: 0
```

说明：`tests_failed: 3` 为其他修复项（BE-AUD-002 / BE-AUD-006 / BE-AUD-007）的登记基线失败，不在 BE-FIX-03 的验收范围内；本任务要求的 2 个 A08 回归用例与 47 个新增用例全部通过。
