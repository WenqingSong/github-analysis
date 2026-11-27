# BE-09 实施报告：后端全局集成

- 日期：2026-11-26
- 角色：BE-09（后端全局集成统筹）
- 前置状态：BE-00 … BE-08 均已完成；公共契约 V1.0 冻结
- 公共契约：**未修改**（`app/domain/**`、`app/core/**`、`app/api/schemas/**` 零改动；`tests/contracts/**` 零改动）
- 真实 AI 调用：**0**（`AI_MODE=mock`，无 SDK、无外部 LLM 请求）
- 远程 Git 操作：无（未 commit / push / 切分支；未修改 `.cnb.yml`）

---

## 1. Executive Summary

| 项 | 结果 |
|---|---|
| 真实模块装配（七模块全部） | ✅ 单一 Composition Root：`app/composition.py` |
| FastAPI Router 注册 | ✅ 11 条路径 / 12 个操作，全部真实实现 |
| 全局依赖注入 | ✅ `app.state.components` 单实例；`app/api/deps.py` 提供只读访问器 |
| 数据库初始化 | ✅ 启动即建表 + 版本校验（WAL / busy_timeout / foreign_keys） |
| 扫描执行器启动与关闭 | ✅ `ScanStack.start()/stop()` 包住 lifespan |
| SSE 生命周期 | ✅ 终态帧、重连、关闭时 `close_all()` |
| AI Mock + 报告导出接入 | ✅ `AIAdvisorService`（mock）+ json/markdown exporter |
| 真实 GitHub 端到端 | ✅ 2 个公开仓库真实扫描通过（含固定 SHA、Gitleaks、评分、持久化） |
| Fixture 端到端（A–G） | ✅ 7 个场景全部验证业务结果（不只 HTTP 200） |
| 确定性评分 / 覆盖率 / 安全闸 | ✅ 与契约 §5 逐项对账 |
| 缓存复用 / 强制重扫 / 历史保留 | ✅ 修复 P1 缺陷后验证通过（BE-INT-001） |
| 重启持久化 | ✅ 同一 SQLite 文件重启，报告/评分/AI/缓存全部保留 |
| Docker | ✅ 复用既有镜像 `repolens-api:dev`，容器 healthy，非 root，单 worker |
| 全量回归 | ✅ **1693 passed / 0 failed / 3 skipped**（基线 1629 passed / 1 skipped） |
| Lint / Format / pip check | ✅ 全部通过 |
| 集成缺陷 | 发现 8，修复 6，遗留 0 个 P0/P1 |

**结论：后端是真实可运行的系统，而不是"通过单元测试的模块集合"。** 真实链路为：
`POST /api/v1/scans` → GitHub REST（固定 SHA）→ codeload ZIP → 安全解压 → 文件索引 →
技术栈识别 → 4 台 Scanner（27 条规则，含真实 Gitleaks 8.30.1）→ 指纹聚合 →
确定性评分 → SQLite 原子写入 → SSE 终态 → 报告 / 评分 / 风险 / AI Mock / 导出。

---

## 2. 七个业务模块装配清单

| Agent | 装配对象（真实实现） | 装配位置 |
|---|---|---|
| BE-02 | `GitHubProvider`、`SnapshotManager`（`SafeArchiveReader` + `InventoryBuilder` + `SnapshotFileReader` 均在其内部）、`scan_policy_from_settings`/`build_scan_policy` | `app/composition.py::build_components` |
| BE-03 | `DefaultTechnologyDetector`、`CompletenessScanner`、`PlatformScanner` | 同上（`scanners` 元组，注册进 `RuleRegistry`） |
| BE-04 | `PortabilityScanner(redactor)`、`SecurityScanner(GitleaksSecretEngine, redactor)`、`HmacRedactor`、`GitleaksSecretEngine` | 同上 |
| BE-05 | `DefaultRiskAggregator`、`DefaultScoreEngine` | 同上（注入 `build_scan_stack`） |
| BE-06 | `build_store_bundle_from_settings` → `Database` + 6 个 Store、`build_report_cache` → `SqlReportCache` | 同上 |
| BE-07 | `build_scan_stack` → `ScanOrchestrator`/`DefaultScanPipeline`/`TaskExecutor`/`ScannerEngine`/`RuleRegistry`/`EventBus`/`ScanEventPublisher`/`ReportService`/`TaskEventStreamer` | 同上（唯一编排入口，未另建平行系统） |
| BE-08 | `AIAdvisorService.from_settings`（`AIContextBuilder`/`PromptBuilder`/`ResponseValidator`/`AIAdviceCache` 内部）、`ProviderFactory`（`MockLLMProvider`）、`ReportExportRegistry` + `JsonReportExporter`/`MarkdownReportExporter` | 同上 |

实例复用（禁止"每个请求一套"）：

| 共享对象 | 复用点 |
|---|---|
| `SnapshotManager` | `GitHubProvider.snapshot_manager is snapshots`；`pipeline.snapshot_access is snapshots`；`inventory_loader is snapshots.inventory_for` |
| `Database` | 6 个 Store + `SqlReportCache` 全部基于同一句柄 |
| `ScanPolicy` / `RuleConfig` | pipeline 与 orchestrator 引用同一实例；参与 `scan_config_hash` |
| `RuleRegistry` | `ScannerEngine.registry is stack.registry`（4 台，顺序 completeness→platform→portability→security） |
| `EventBus` / `TaskExecutor` | 由 `build_scan_stack` 建一次，REST 与 SSE 共用 |

---

## 3. 实际应用架构

```text
uvicorn app.main:app --workers 1
  │
  ├─ create_app(settings)               创建 FastAPI、异常封套、中间件、路由
  │    ├─ /api/v1/health  (BE-01)
  │    ├─ /api/v1/scans*  (BE-07)  ──┐
  │    └─ /api/v1/reports* (BE-07) ──┤ 读 app.state.scan_stack（单实例）
  │
  └─ lifespan
       ├─ prepare_runtime_directories()             WORK_DIR / DB 父目录
       ├─ build_components(settings)                ← Composition Root（BE-09）
       │    ├─ build_store_bundle_from_settings()   SQLite + 6 Store（WAL/FK/busy_timeout）
       │    ├─ build_report_cache(db)               8 元缓存键索引
       │    ├─ HmacRedactor.from_settings()         EVIDENCE_HMAC_KEY
       │    ├─ SnapshotManager(+ cleanup_orphans)   上一进程遗留工作区清理
       │    ├─ GitHubProvider(共享 snapshots)       唯一 HTTPX 客户端所有者
       │    ├─ 4 × Scanner（含 Gitleaks 8.30.1）    27 条规则
       │    ├─ DefaultRiskAggregator / DefaultScoreEngine
       │    ├─ AIAdvisorService + ProviderFactory(mock)
       │    ├─ ReportExportRegistry → 2 个 exporter
       │    └─ build_scan_stack(...)                编排/队列/事件总线/ReportService
       ├─ components.start()                        fail_stale_active → 启动 worker
       ├─ app.state.{components,scan_stack,stores,database,report_cache,...}
       ├─ yield（对外服务）
       └─ components.stop()                         stop intake → cancel → drain →
                                                    close SSE → release snapshots →
                                                    aclose HTTPX → dispose DB
```

分层没有被破坏：`api → application → domain ← infrastructure`；编排层不计算分数，
评分只在 `domain/scoring/engine.py`，聚合只在 `domain/rules/aggregation/`，
Composition Root 只做"选择与注入"。

### 3.1 进程边界（ProcessBoundary）与真实依赖的兼容性

| 检查项 | 结论 |
|---|---|
| 对象序列化 | 生产装配**不启用** `process_factory`：`ScanContext` 内含 `SnapshotFileReader` 与 `CancellationToken(threading.Event)`，不可 pickle。4 台扫描器均为"线程 + 协作式取消"。 |
| 子进程启动方式 | `ScannerEngine` 仍构造 `ProcessBoundary(start_method="spawn")`，仅在显式注册 `process_factory="pkg.mod:factory"` 时使用（能力保留，BE-07 单元测试覆盖）；生产路径不 spawn。 |
| 进程间数据传递 | 仅 `multiprocessing.Pipe` 回传 `ScannerResult`；未启用时不存在跨进程数据。 |
| SQLite Session / 连接 | 从不出现在 `ScanContext` 或任何依赖容器中；DB 只在事件循环线程经 `call_sync` 访问，每个方法一个短事务。子进程拿不到连接，**不存在跨进程共享**。 |
| Gitleaks 子进程 | 由 `GitleaksSecretEngine` 自行管理（`Popen(shell=False, start_new_session=True)` + 进程组 `SIGTERM`→0.5s→`SIGKILL`→`wait()`→删 staging），不经过 `ProcessBoundary`。 |
| 子进程取消及回收 | `ProcessBoundary` 轮询取消令牌/截止时间 → `kill()` → `join(kill_timeout)` → `terminate()` 兜底 → 关闭管道。 |
| 任务超时后的资源释放 | 单一 deadline 贯穿 engine 与 scanner（`ctx.check_budget()`）；超时 → 任务 `FAILED`/`SCAN_TIMEOUT` → 线程 drain（≤5s）→ 快照释放（线程仍活则延迟到 `on_idle`）。 |

实测：扫描结束后 `/proc` 中不存在残留 `gitleaks` 进程（`test_no_gitleaks_process_survives_a_scan`），
且快照目录为空（`test_scan_releases_temporary_snapshot_resources`）。

---

## 4. 依赖注入关系

```text
ScanOrchestrator(provider, repositories, tasks, cache, events, publisher, executor,
                 pipeline, submissions, clock, limits, policy, rule_config)
DefaultScanPipeline(provider, snapshot_access, inventory_loader, technology_detector,
                    scanner_engine, aggregator, score_engine, repositories, tasks,
                    reports, cache, events, publisher, clock, limits, policy,
                    rule_config, submissions, mark_repository_scanned)
ScannerEngine(registry)                       registry: 4 × Scanner
ReportService(reports, findings, ai_advice, advisor, exporters)
AIAdvisorService(provider_resolver=ProviderFactory, advice_store, clock, config, redactor)
```

`app/api/deps.py` 新增只读访问器（不改变既有签名）：
`get_components` / `get_store_bundle` / `get_database` / `get_report_cache`，
未装配时抛 `500 INTERNAL_ERROR` 封套而不是 `AttributeError`。

**装配自检**（`_verify_assembly`）：缺少任一维度、扫描器顺序不符、exporter 不足 2 个
都会在启动时直接抛错——不会出现"少一个扫描器但报告看起来正常"。

---

## 5. 应用生命周期

| 阶段 | 动作 | 实现 |
|---|---|---|
| 启动 1 | 加载配置 / 初始化 JSON 日志（脱敏 + request_id） | `configure_logging` |
| 启动 2 | 创建 `WORK_DIR`、SQLite 父目录 | `prepare_runtime_directories` |
| 启动 3 | SQLite 建表 + `schema_meta` 版本校验（WAL、busy_timeout=5000、foreign_keys=ON） | `build_store_bundle_from_settings` |
| 启动 4 | 六 Store + 报告缓存 | `StoreBundle` / `SqlReportCache` |
| 启动 5 | 外部 HTTPX 客户端（由 `GitHubProvider` 独占，`aclose()` 关闭） | `GitHubProvider` |
| 启动 6 | 快照孤儿清理（上一进程遗留） | `SnapshotManager.cleanup_orphans()` |
| 启动 7 | 4 台 Scanner + 引擎 + 聚合 + 评分 + AI + 导出 + `ScanStack` | `build_components` |
| 启动 8 | 遗留非终态任务 → `FAILED` + `SCAN_INTERRUPTED` | `stack.start()` → `fail_stale_active` |
| 启动 9 | 启动 worker（`SCAN_MAX_CONCURRENT=3`） | `TaskExecutor.start` |
| 启动 10 | 注册 `app.state` | `_register_components` |
| 关闭 1 | 停止收单（`_accepting=False`，等准入锁） | `ScanOrchestrator.stop` |
| 关闭 2 | 取消运行中任务（协作式令牌 + 取消 asyncio 任务） | 同上 |
| 关闭 3 | 排空在途、丢弃队列、未启动任务置 `CANCELLED` | `executor.stop` + `drain_pending` |
| 关闭 4 | 关闭全部 SSE 订阅 | `EventBus.close_all()` |
| 关闭 5 | 释放快照（线程存活时延后到 `on_idle`） | `pipeline._release_snapshot` / `release_all` |
| 关闭 6 | 关闭 HTTPX、dispose SQLite | `provider.aclose()` / `database.dispose()` |

关键保证：**任务状态终止 ≠ 底层执行终止 ≠ 资源释放**。三者分别可观测：
状态立即终态、线程在 `abandon_grace_seconds`（5s）内 drain、快照只在线程真正结束后删除。
关闭时不会仅仅把状态改成 FAILED/CANCELLED 而让扫描继续跑。

---

## 6. 真实 API 路由清单

`GET /openapi.json` 实测（容器内，11 条路径 / 12 个操作）：

| 方法 | 路径 | 状态码 | 真实实现 |
|---|---|---|---|
| GET | `/api/v1/health` | 200 / 503 | 真实 DB + Gitleaks 探针 |
| POST | `/api/v1/scans` | 202 | 准入 → 固定 SHA → 入队（缓存命中/合并/队列满 429） |
| GET | `/api/v1/scans/{task_id}` | 200 / 404 | 持久化任务状态 |
| POST | `/api/v1/scans/{task_id}/cancel` | 202 / 404 / 409 | 协作式取消 |
| GET | `/api/v1/scans/{task_id}/events` | 200 `text/event-stream` / 404 | SSE 快照 + 增量 + 心跳 |
| GET | `/api/v1/reports/{report_id}` | 200 / 404 | 完整不可变报告 |
| GET | `/api/v1/reports/{report_id}/findings` | 200 / 404 / 422 | 分页 + category/severity/confidence 过滤 |
| GET | `/api/v1/reports/{report_id}/findings/{finding_id}` | 200 / 404 | 单条风险 |
| GET | `/api/v1/reports/{report_id}/score` | 200 / 404 | `ReadinessScore` |
| POST | `/api/v1/reports/{report_id}/ai` | 200 / 404 / 502 / 503 | AI Mock 建议 |
| GET | `/api/v1/reports/{report_id}/ai` | 200 / 404 | 最近一次建议 |
| GET | `/api/v1/reports/{report_id}/export` | 200 文件 / 404 / 422 | `format=json\|markdown` |

- 无重复前缀（路由内不带 `/api/v1`），OpenAPI 无重复 `operationId`（新增回归测试锁定）。
- P2（`/repositories/{id}/reports`、`/reports/compare`）未实现，**未出现在 OpenAPI**。
- 所有 JSON 响应统一 `{code, message, data, request_id}`；SSE 与导出为文件/流，不套封套。
- 错误响应均含 `request_id`（实测 404/409/422/429/502/503）。

---

## 7. 真实 GitHub 端到端测试

命令：

```bash
docker compose run --rm --no-deps -e REPOLENS_LIVE_GITHUB=1 api \
  pytest tests/integration/assembly/test_github_live_e2e.py -v
# 2 passed in 5.49s
```

全程真实 HTTP（无 FakeProvider、无 respx），不执行目标仓库代码：

| 仓库 | Commit SHA | 覆盖率 | 扫描文件 | 规则结果 | 风险 | 分数 |
|---|---|---|---|---|---|---|
| `octocat/Hello-World` | `7fd1a60b01f91b314f59955a4e4d4e80d8edf11d` | COMPLETE | 1 | 27 | 0 | **100 READY** |
| `pallets/itsdangerous` | `672971d66a2ef9f85151e53283113f33d642dabd` | COMPLETE | 50 | 27 | 4（1 MEDIUM / 3 LOW） | **97 READY**（raw 97.3） |

`itsdangerous` 的真实发现（节选）：`CMP-002` README 缺安装说明（MEDIUM/HIGH）、
`PTH-005` 环境绑定路径（LOW/MEDIUM）、`PLT-001` `.bat`（LOW/LOW）、
`PLT-005` Windows 命令（LOW/LOW）；技术栈识别 `Python / pip / uv / Make`，项目类型 `LIBRARY`。
扫描结束后 `work/snapshots`、`work/tmp` 均为空。

另在**运行中的容器**上通过真实 HTTP 复验（见 §11），结果一致。

---

## 8. Fixture 端到端测试

仅替换**网络层**（`provider_builder` 接缝），归档读取、索引、技术栈、四类 Scanner、
真实 Gitleaks、聚合、评分、SQLite、报告 API、AI Mock 全部使用生产实现。

| 场景 | 断言结果（实际值） |
|---|---|
| A 正常工程 | `COMPLETED`；coverage `COMPLETE`（1.0，`builtin=OK`、`gitleaks=OK`）；27 条 `rule_results` 齐全；技术栈 Python/FastAPI/pip/Docker；`CMP-006` 1 条 LOW → raw 99.55 → **final 100 READY**；快照已清理 |
| B 工程不完整 | `COMPLETED`；`CMP-001` + `CMP-004`（均 HIGH/HIGH），COMPLETENESS 扣 40 → **88 MOSTLY_READY** |
| C 四类 Windows 脚本 | `.bat/.cmd/.ps1/.vbs` 各产出 PLT-001…004，证据路径为真实文件；PLATFORM 扣 44 → **91** |
| D 硬编码路径 | WINDOWS/MACOS/LINUX/UNC 四条 PTH 规则命中（HIGH/HIGH），证据行号 + 脱敏片段；**83** |
| E 合成凭据 | `SEC-001/003/004/009` 命中，`critical_high_confidence_count=4`，安全闸触发，raw 70 → **final 59 NOT_READY** |
| F Monorepo | 4 个项目（根 + `packages/api` + `packages/web` + `services/report`），语言 JavaScript + Python；**100 READY** |
| G Gitleaks 不可用 | `PARTIAL`；coverage `PARTIAL`，`gitleaks=UNAVAILABLE`，`SEC-010=NOT_EVALUATED`，自定义 1–9 规则仍完整；`final_score=null`、`level=UNKNOWN`、`provisional=true` |
| SSE | 终态任务返回 1 帧 `event: scan.completed`，含 `report_id`；头 `text/event-stream` / `no-cache, no-transform` / `X-Accel-Buffering: no` |
| 未知资源 | 任务 404 `SCAN_NOT_FOUND`，报告 404 `REPORT_NOT_FOUND`，均含 `request_id` |

数据均为人工构造的无效测试值（如 `AKIA…` 合成键），不涉及真实凭据。

---

## 9. AI Mock 集成测试

| 项 | 实测 |
|---|---|
| 生成 | `POST /reports/{id}/ai` → 200，`status=COMPLETED`、`provider_mode=mock`、`simulated=true`、`model=repolens-mock-advice-1`、`prompt_version=1.0.0` |
| 证据 | `remediation_plan[].related_finding_ids` 全部来自该报告真实 Finding（实测 4/4 命中） |
| 持久化 | `GET /reports/{id}/ai` 返回同一条（同 `id`）；`AIAdviceStore` 仅 1 行 |
| 重复请求 | 返回同一 `advice.id`，不重复调用模型 |
| 失败 | `AI_MOCK_SCENARIO=provider_error` → 502 `AI_PROVIDER_FAILED`；报告 JSON 前后**逐字节相等**；失败建议入库但 `status=FAILED`、`summary=""` |
| disabled | `AI_MODE=disabled` → 503 `AI_NOT_CONFIGURED`；报告/评分接口不受影响 |
| real | `AI_MODE=real` → 503 `AI_NOT_CONFIGURED`；建议 `provider_mode=real`、`simulated=false`、`summary=""`，`limitations` 明确"未替换 mock 内容" |
| 部分扫描 | 建议 `limitations` 含覆盖率限制（partial/incomplete） |
| 零外网 | 测试内 socket `connect/connect_ex/create_connection` 全部禁网，AI 全链路仍通过 → **外部 LLM 调用 = 0** |

---

## 10. 缓存与持久化测试

同一固定 commit 的完整验证（真实扫描 + 真实 SQLite）：

| 步骤 | 结果 |
|---|---|
| 首次扫描 | 新报告 `R1`，`cache_hit=false`，`reports` 表 1 行 |
| 再次普通扫描 | 新任务、`cache_hit=true`、`report_id=R1`，**未新增报告行** |
| `force_rescan=true` | 新任务、`cache_hit=false`、新报告 `R2`；`reports` 表 2 行 |
| 旧报告 | `GET /reports/R1` 仍完整可查（不可变） |
| 缓存指针 | 之后普通扫描命中并返回 `R2` |
| 确定性 | `R1.score == R2.score`（raw 99.55 → 100），findings（含 id 与 fingerprint）完全一致 |

重启（同一数据库文件，不删库）：

| 检查 | 结果 |
|---|---|
| Repository | 可查，`last_scanned_at` 已写入 |
| ScanTask | 可查，状态/进度/`report_id` 不变 |
| Report / Finding / Score | 逐字段与重启前一致（含分页结果逐项相等） |
| AIAdvice | 可查，`provider_mode=mock`、`simulated=true` 不变 |
| 缓存 | 重启后普通扫描仍命中并返回同一报告 |
| 遗留非终态任务 | 通过生产 Store 人为插入 `SCANNING` 任务；重启后被置 `FAILED` + `SCAN_INTERRUPTED`，`report_id=null` |

原子性/隔离性（BE-06 回归保留 + 新增）：报告头/评分/风险单事务；子表失败整体回滚；
只有 `is_cacheable` 报告可入缓存；缓存写失败不改变已持久化报告（BE-07 用例保留）。

---

## 11. Docker 运行结果

- 镜像：`repolens-api:dev`（**复用**，依赖未变更，未重建）
- 容器：`repolens-api-1`，`Up (healthy)`
- 运行用户：`uid=1000(app) gid=1000(app)`（非 root）
- 进程：`uvicorn app.main:app --host 0.0.0.0 --port 8000 --workers 1`（单 worker）
- Gitleaks：`8.30.1`；Python `3.12.16`
- 环境：`APP_ENV=development`、`DATABASE_URL=sqlite:////app/data/repolens.db`、`WORK_DIR=/app/work`、`AI_MODE=mock`
- 健康检查：`/api/v1/health` → 200，`status=ok`，`database=ok`，`gitleaks=ok/8.30.1`
- 路由：`/openapi.json` → 11 条路径 / 12 个操作，全部可访问

容器内真实 HTTP 复验（`curl` → `127.0.0.1:8000`）：

```text
POST /api/v1/scans {"repository_url":"https://github.com/pallets/itsdangerous"}
→ 202；FETCHING → SCANNING → COMPLETED（约 1s）
→ task.commit_sha=672971d66a2ef9f85151e53283113f33d642dabd, report_id=bd3b4d69-…
GET  /reports/{id}      → COMPLETE / 50 文件 / 4 风险 / 97 READY
GET  /reports/{id}/score → 97 READY; deductions: COMPLETENESS 8.0, PORTABILITY 1.5
GET  /reports/{id}/findings?severity=MEDIUM&page_size=2 → total=1, total_pages=1
POST /scans（同仓库再提交） → cache_hit=true, report_id 与首次相同
POST /reports/{id}/ai   → mock / simulated=true / 4 条整改计划引用真实 finding
GET  /reports/{id}/export?format=json     → application/json + attachment
GET  /reports/{id}/export?format=markdown → text/markdown; charset=utf-8 + attachment（208 行）
GET  /scans/{id}/events → text/event-stream, no-cache, X-Accel-Buffering: no（终态帧）
GET  /scans/{未知}      → 404 SCAN_NOT_FOUND + request_id
GET  /reports/{未知}    → 404 REPORT_NOT_FOUND + request_id
docker compose restart api → healthy；报告/评分/查找/AI 建议全部保留
```

启动日志（节选，无敏感值）：

```json
{"message":"scan stack started","scanners":["completeness","platform","portability","security"],
 "scanner_count":4,"missing_categories":[],"ai_mode":"mock","gitleaks_available":true}
```

---

## 12. 全量回归测试

基线（BE-09 开始前，实测）：**1629 passed / 1 skipped**。
最终（装配完成后，实测）：

```bash
docker compose run --rm --no-deps api pytest -q
# 1693 passed, 3 skipped, 0 failed in 28.64s

docker compose run --rm --no-deps api ruff check app tests
# All checks passed!

docker compose run --rm --no-deps api ruff format --check app tests
# 288 files already formatted

docker compose run --rm --no-deps api pip check
# No broken requirements found.
```

- `skipped` = 3：BE-02 既有 live smoke 1 个 + BE-09 新增真实 GitHub E2E 2 个（默认关闭，已单独实跑通过，见 §7）。
- 新增用例 **64**：`tests/integration/assembly/` 61 个（wiring 12 / fixture-E2E 11 / scoring 9 / cache 2 / ai 7 / export 5 / restart 2 / security 11 / live 2）+ 持久化回归 1 + OpenAPI 检查 2（替换 1 条 BE-01 时代的否定式断言）。
- BE-01 契约测试、七个业务 Agent 的专项测试全部保留且通过。
- 默认离线套件不依赖 GitHub（无网络调用）、无真实 AI 调用、SQLite 一律 `tmp_path`。
- 真实 Gitleaks 集成测试（`tests/integration/security`）实际执行，未 skip。
- Makefile 命令可用：`make help/test/lint/fmt/build/up/down/check` 原样保留，新增 `fmt-check`/`test-integration`/`test-assembly`/`smoke-live`/`verify`。

---

## 13. 集成缺陷及修复记录

| 编号 | 优先级 | 责任 Agent | 实际表现 | 复现方式 | 根本原因 | 修复文件 | 回归测试 |
|---|---|---|---|---|---|---|---|
| BE-INT-001 | **P1** | BE-06（表结构）× BE-03（稳定 ID） | `force_rescan=true` 时任务 `FAILED` / `error_code=INTERNAL_ERROR`，错误 `PersistenceError: database operation failed: report.save` | 同一 commit 扫描两次后强制重扫 | `findings.id` 被建成**全局主键**，而 BE-03 用 `uuid5(fingerprint)` 生成跨扫描稳定的 Finding ID；第二份报告插入同一 ID → `UNIQUE constraint failed: findings.id`（整份报告回滚） | `app/infrastructure/persistence/orm.py`（复合主键 `(report_id, id)`）、`app/infrastructure/persistence/finding_store.py`（按映射键读取） | `tests/integration/assembly/test_cache_and_rescan.py`、`test_scoring_chain.py::test_repeated_scans_...`、`tests/integration/persistence/test_report_store.py::test_the_same_finding_identity_may_belong_to_several_reports`（+ 2 处既有用例改为仍可触发的冲突） |
| BE-INT-002 | P3 | BE-06（提供 API）× BE-07（未调用） | `Repository.last_scanned_at` 永远为 `null`（死字段） | 扫描完成后读取 repository | `mark_scanned()` 从未被编排层调用，且冻结端口 `RepositoryStore` 无该方法 | `pipeline.py`（可选 `mark_repository_scanned` 钩子，失败仅告警）、`assembly.py`（透传）、`composition.py`（注入 `repositories.mark_scanned`） | `test_restart_persistence.py::test_restart_keeps_every_persisted_entity` |
| BE-INT-003 | P3 | BE-03 / BE-04（并行开发遗留） | `ruff format --check app tests` 报 8 个文件需重排 | `make fmt-check` | 并行开发期间未执行格式化 | 18 个文件（含上述 8 个 + BE-09 新文件）仅格式化，无语义改动 | `ruff format --check`（全绿） |
| BE-INT-004 | P3 | BE-07（测试脚手架） | OpenAPI 出现重复 `operationId`（11 条路径被挂载两次） | 运行 `tests/integration/api` | `create_app()` 现在自己注册 `scans/reports` 路由，脚手架又 `include_router` 一次 | `tests/integration/api/conftest.py`（改为只注入 fake stack，不再二次挂载；加断言确认工厂已注册） | `tests/integration/api/test_scan_routes.py::test_openapi_exposes_only_implemented_routes`、新增 `test_openapi_has_no_duplicate_operation_ids` |
| BE-INT-005 | P3 | BE-07 | `ScanOrchestrator` 缺少只读自省属性（pipeline 有），装配自检与测试只能访问私有字段 | 读取 `orchestrator.dependencies` | 未暴露只读属性 | `app/application/orchestration/orchestrator.py`（新增 `dependencies` / `is_started` / `is_accepting`） | `test_assembly_wiring.py::test_one_scan_policy_...`、`::test_orchestrator_started_and_stopped...` |
| BE-INT-006 | P3 | BE-01（历史断言） | `test_no_speculative_business_routes` 断言 `/scans`、`/reports/{id}` **不**在 OpenAPI，装配后必然失败 | 运行 `tests/integration` | BE-01 时代为"禁止假路由"，现在路由是真实实现 | `tests/integration/test_openapi.py`（改为正向断言：11 条契约路由存在、文档化路径必有处理器、无重复 operationId） | 同上（3 个用例） |
| BE-INT-007 | P3（观察，未改） | BE-07 / BE-08 | 导出文件名两套风格：`ReportService` 生成 `repolens-<sha7>-<report_id>.<ext>`，`ReportExportRegistry` 生成 `repolens-report-<sha7>-<id8>.<ext>`；HTTP 实际返回前者 | 下载导出 | 两条独立实现，契约只要求 `Content-Disposition` 正确 | 未修改（不影响契约与功能） | `test_export_e2e.py` 断言文件名含 commit 前缀与正确扩展名 |
| BE-INT-008 | P3（观察，未改） | BE-01（DTO）/ BE-02 | 非 GitHub 域名在 `CreateScanRequest` 校验阶段即返回 `422 INVALID_REQUEST`，因此错误码表里的 `UNSUPPORTED_PROVIDER` 在 HTTP 上不可达（同为 422，仅 code 不同） | `POST /scans` 传 `https://gitlab.com/a/b` | 冻结 DTO 已做 host 预校验，provider 的 host 校验成为第二道防线 | 未修改（改 DTO 属契约变更，需仲裁） | `test_security_integration.py::test_bad_urls_never_reach_the_provider` |

无未解决的 P0/P1。BE-INT-008 若需闭合，应由契约负责人决定"是否让 DTO 只校验 URL 形态"。

---

## 14. 已知限制

1. **单进程语义**：单 Uvicorn worker。队列、合并、AI 内存缓存、准入锁都是进程内的；
   多 worker 会退化为各自限流且合并/缓存判断不再全局一致（BE-07 已声明，本阶段未改变）。
2. **Python 线程不可强杀**：不检查 `check_budget()` 的扫描器会占用线程直到返回；
   任务状态可能早于线程实际结束，快照删除被延后（`abandon_grace_seconds`，超时记 ERROR）。
3. **Gitleaks 子进程**：由引擎按截止时间/取消令牌 `SIGTERM → 0.5s → SIGKILL` 并 `wait()`；
   若线程在 drain 宽限后被放弃，子进程仍受引擎自身 timeout 约束。已用 `/proc` 扫描验证
   扫描结束后无残留 `gitleaks` 进程。
4. **Schema 只有版本校验、无迁移**：BE-INT-001 的主键修正属于**首次建库前**的结构修正
   （本环境 `data/` 卷此前为空，无历史库）；已有 1.0.0 库不会自动改造，需重建文件。
5. **报告级 `total_files` 是下界**：聚合端口拿不到 inventory，`coverage_ratio` 语义是
   "计划内工作完成度"（BE-05 已声明）。
6. **AI**：`real` 模式显式不可用（BE-11 接缝）；AI 缓存是进程内 LRU；`Report.ai_status`
   恒为 `NOT_REQUESTED`（报告不可变，建议状态在 `AIAdviceStore`）。
7. **导出文件名**：两套风格并存（BE-INT-007），HTTP 返回 BE-07 版本。
8. **`UNSUPPORTED_PROVIDER` 不可达**（BE-INT-008）：DTO 预校验先返回 `INVALID_REQUEST`。
9. **P2 接口未实现**：`GET /repositories/{id}/reports`、`GET /reports/compare` 未注册，
   前端不得依赖。
10. **重启恢复**：`SubmissionRegistry` 在内存中，进程重启后无法续跑，只能置
    `FAILED`/`SCAN_INTERRUPTED`（符合契约）。

---

## 15. 公共契约变更检查

| 检查项 | 结果 |
|---|---|
| `app/domain/enums.py` | 未修改 |
| `app/domain/models/**` | 未修改 |
| `app/domain/ports/**` | 未修改 |
| `app/domain/scoring/constants.py` / `deduction.py` | 未修改（权重、扣分、封顶、阈值全部原样） |
| `app/domain/rules/canonical.py` | 未修改 |
| `app/core/**`（config/errors/limits/versions/logging/clock） | 未修改（`SCHEMA_VERSION` 等版本常量未动） |
| `app/api/schemas/**` | 未修改 |
| `tests/conftest.py`、`tests/factories/**`、`tests/fakes/**`、`tests/contracts/**` | 未修改 |
| 评分权重 / 检测规则语义 | 未修改 |
| `docs/development/CONTRACTS.md` | 未修改 |
| 架构分层 | 未改变（新增 `app/composition.py` 属"应用装配模块"，归 BE-09 写权限内） |
| 真实 AI 调用 | 0 |
| `.cnb.yml` / 前端代码 / 其他项目容器 | 未触碰 |

结论：**public_contract_modified = false**，**architecture_changed = false**，无 `CONTRACT_CHANGE_REQUIRED` 级别的阻塞项。

---

## 16. 真实 AI Coding 错误与验证记录（供 AI_USAGE.md）

| # | 错误假设 | 发现的证据 | 纠正 |
|---|---|---|---|
| 1 | 认为 `force_rescan` 已通过 BE-07 测试即安全 | 手工 E2E 探测返回 `FAILED`；抓取 `SQLITE_CONSTRAINT_PRIMARYKEY` / `findings.id` | 定位为跨模块缺陷（BE-INT-001），修表结构而非改业务语义 |
| 2 | 认为复合主键下 `session.get(FindingRow, str(id))` 仍可用 | 5 个持久化用例失败（`row is None`） | 改用映射形式 `session.get(FindingRow, {"report_id": ..., "id": ...})`，与主键列序解耦 |
| 3 | 用"同报告内重复 fingerprint"构造回滚用例 | `Report` 模型本身就拒绝重复 fingerprint，用例在构造阶段失败 | 改为"同一 Finding 实体 ID 出现两次"（同样在 DB 层失败，但模型允许构造） |
| 4 | `Decimal(0.3) == Decimal("0.30")` 断言权重 | 失败：JSON 中的 0.3 是 float | 加 `dec()` 辅助，用 `Decimal(str(value))` |
| 5 | 在 BE-07 脚手架里继续 `include_router` | OpenAPI 出现重复 `operationId` 警告 | 改为只注入 fake stack（BE-INT-004），并加去重断言 |
| 6 | 认为"无风险的仓库也应有 findings" | `EXECUTION_MARKER` 场景报告 `findings=[]` 但 `COMPLETE/100` | 断言改为"报告完整且已评分"，不假设必然有风险 |
| 7 | 认为被拒 URL 完全不会调用 provider | `https://user:pass@github.com/...` 通过 DTO，到达 `validate_url` 后被拒 | 断言改为"无 metadata/commit/archive 网络调用"（`validate_url` 是纯函数） |
| 8 | 关闭时用 `delattr(app.state, ...)` 清理引用 | 代码评审发现 Starlette `State` 无 `__delattr__` | 改为赋 `None`，并顺带支持同一 app 的第二次 lifespan |
| 9 | 自定义 `dec`/`UUID` 时短暂引入占位导入与 `__import__` 写法 | `ruff F401`/自审 | 立即清理为正常导入 |

以上均有"失败 → 定位 → 修复 → 重跑"的实际证据，未通过放宽断言取得通过。

---

## 17. 修改文件清单

应用代码（9 个，含 1 个新增）：

```text
backend/app/composition.py                                     (新增，唯一 Composition Root)
backend/app/main.py                                            (lifespan + 装配 + 状态注册)
backend/app/api/router.py                                      (注册 scans/reports 路由)
backend/app/api/deps.py                                        (全局依赖访问器)
backend/app/application/orchestration/orchestrator.py          (只读自省属性 +13 行)
backend/app/application/orchestration/assembly.py              (mark_repository_scanned 透传)
backend/app/application/orchestration/pipeline.py              (持久化后记录 last_scanned_at)
backend/app/infrastructure/persistence/orm.py                  (findings 复合主键)
backend/app/infrastructure/persistence/finding_store.py        (复合键读取)
```

测试（新增 11 个文件 + 4 处适配）：

```text
backend/tests/integration/assembly/__init__.py
backend/tests/integration/assembly/support.py
backend/tests/integration/assembly/test_assembly_wiring.py
backend/tests/integration/assembly/test_e2e_fixture_scan.py
backend/tests/integration/assembly/test_scoring_chain.py
backend/tests/integration/assembly/test_cache_and_rescan.py
backend/tests/integration/assembly/test_ai_mock_e2e.py
backend/tests/integration/assembly/test_export_e2e.py
backend/tests/integration/assembly/test_restart_persistence.py
backend/tests/integration/assembly/test_security_integration.py
backend/tests/integration/assembly/test_github_live_e2e.py
backend/tests/integration/test_openapi.py                       (改为正向契约断言)
backend/tests/integration/api/conftest.py                       (不再重复挂载路由)
backend/tests/integration/persistence/test_report_store.py       (冲突注入方式 + 新回归)
backend/tests/integration/persistence/test_security_persistence.py (冲突注入方式)
```

工程与文档：

```text
Makefile                                            (新增 fmt-check/test-integration/test-assembly/smoke-live/verify)
docs/development/BE-09_REPORT.md                    (本文件)
docs/development/BACKEND_INTEGRATION_GUIDE.md       (前端联调指南)
```

未修改：`docker-compose.yml`、`backend/Dockerfile`、`requirements*.txt`、`pyproject.toml`、
`.env.example`、`.cnb.yml`、`.gitignore`、`.dockerignore`、`docs/development/CONTRACTS.md`、
`docs/development/AGENT_OWNERSHIP.md`、各 Agent 业务模块逻辑（除上表列出的 3 处最小修复）。

---

## 18. BE-10 独立审查建议

1. **优先复核 BE-INT-001 的修复**：`findings` 复合主键是否与契约 §3.7（`Report 1:N Finding`、
   `ON DELETE CASCADE`、报告不可变）一致；已有的顺序查询（severity→confidence→path→rule_id→id）
   是否仍在同报告内稳定。
2. **验证终态不可逆**在真实并发下的表现：并发 `cancel` + 阶段写入 + 重启（本阶段仅覆盖
   单进程协作式取消与关机排空）。
3. **资源释放的三个时刻**：用外部观测（`/proc`、目录残留、worker 槽位）验证"状态终止 ≠ 执行终止"，
   特别是放弃线程后快照延迟删除的路径。
4. **缓存键完整性**：尝试修改 `SCAN_MAX_*`、`LLM` 版本、`scan_config_hash` 任一维度，确认缓存
   必然失效；`force_rescan` 与运行中合并的交互。
5. **脱敏贯通**：用新的合成令牌形态（不同前后缀、跨行、Base64）验证 API/DB/日志/AI/导出五个出口。
6. **SSE 边界**：慢客户端丢帧、订阅后立即终态、客户端断开后订阅表是否清空、关机中断流的语义。
7. **装配自检的负向用例**：故意少注册一个扫描器，确认启动即失败（`_verify_assembly`）。
8. **`UNSUPPORTED_PROVIDER` 可达性（BE-INT-008）** 与**导出文件名统一（BE-INT-007）** 属于
   产品/契约层决策，建议由契约负责人裁定后再改。
9. 前端联调请以 `docs/development/BACKEND_INTEGRATION_GUIDE.md` 为准；本阶段未编写任何前端代码。
