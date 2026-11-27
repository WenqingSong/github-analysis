# BE-07 实施报告：扫描编排、REST API 与 SSE

- 日期：2026-11-26
- 角色：BE-07（应用服务 / 扫描编排 / API）
- 公共契约：**未修改**（`app/domain/**`、`app/core/**`、`app/api/schemas/**`、`app/api/deps.py`、`app/api/router.py`、`app/main.py`、`tests/conftest.py`、`tests/factories/**`、`tests/fakes/**` 零改动）
- 真实 AI 调用：**0**（全部使用测试替身，`AI_MODE=mock`）

---

## 1. 结论摘要

| 项 | 结果 |
|---|---|
| ScanOrchestrator / Pipeline / Executor / ScannerEngine / RuleRegistry | ✅ 实现 |
| 有界任务队列（`SCAN_MAX_CONCURRENT=3` / `SCAN_MAX_QUEUED=20`） | ✅ 实现并实测 |
| 冻结状态机（10 状态、终态不可逆、进度单调） | ✅ 实现并实测（含并发写入保护） |
| 并发合并 / 缓存命中 / force_rescan / 队列满 | ✅ 实现并实测 |
| 截止时间 + 协作式取消 + 资源归属 | ✅ 实现并实测（限制见 §9） |
| 应用重启遗留任务处理 | ✅ `start()` 内 `fail_stale_active` |
| REST API（10 条冻结路由 + cancel） | ✅ 实现并实测 |
| SSE（快照优先、心跳、慢客户端、终态关闭、重连） | ✅ 实现并实测 |
| BE-07 测试 | **187 passed / 0 failed**（145 单元 + 42 集成） |
| 全量测试（本次会话末尾快照） | **1382 passed / 0 failed / 1 skipped**（含 gitleaks 8.30.1；其他 Agent 仍在并行写文件，数字会随其提交变化） |
| Lint（BE-07 交付文件） | `ruff check` / `ruff format --check` 全部通过（检查命令覆盖 35 个文件，其中 2 个属 BE-01 且未改动） |

> 全仓 `ruff check app tests` 当前仅在 BE-04 的 `app/domain/scanners/portability/scanner.py` 有 1 条
> 告警（UP028，并行开发中的文件），不在 BE-07 写权限内，未修改。BE-07 目录单独检查为 0 问题。

---

## 2. 文件清单（写路径内，共 33 个文件）

```text
app/application/orchestration/
├── __init__.py          # 公开导出（assembly 采用惰性导出，见 §12.1）
├── runtime.py           # ScanLimits / build_scan_policy / build_rule_config
├── state_machine.py     # 状态迁移表、进度基数、apply_update（重新校验）
├── execution.py         # call_sync / ThreadTracker / ProcessBoundary
├── rule_registry.py     # RuleRegistry + ScannerRegistration
├── scanner_engine.py    # ScannerEngine + ScannerEngineOutcome
├── event_bus.py         # EventBus / EventSubscription / ScanEventPublisher
├── task_executor.py     # TaskExecutor（有界队列）+ ScanQueueFullError
├── pipeline.py          # DefaultScanPipeline + PipelineDependencies
├── orchestrator.py      # ScanOrchestrator（准入/合并/缓存/生命周期）
└── assembly.py          # ScanStack + build_scan_stack（BE-09 单点装配）

app/application/services/
├── __init__.py
├── report_service.py    # ReportService + AIAdvisor 协议（BE-08 seam）
└── scan_events.py       # TaskEventStreamer（SSE 帧序列）

app/api/routes/
├── scans.py             # POST /scans, GET /scans/{id}, GET .../events, POST .../cancel
└── reports.py           # GET /reports/{id}[, /findings, /findings/{id}, /score, /ai, /export]

tests/unit/orchestration/   # 9 个测试文件 + support.py + _proc_targets.py + __init__.py
tests/integration/api/      # conftest.py + test_scan_routes.py + test_report_routes.py + test_sse.py
```

---

## 3. 导入路径与构造参数

### 3.1 Orchestrator

```python
from app.application.orchestration.orchestrator import (
    ScanOrchestrator, OrchestratorDependencies, AcceptedScan, StartupReport,
)
```

```python
ScanOrchestrator(dependencies: OrchestratorDependencies)
```

`OrchestratorDependencies`（frozen dataclass，全部为构造参数）：

| 字段 | 端口 / 类型 |
|---|---|
| `provider` | `RepositoryProvider`（`validate_url` / `get_metadata` / `resolve_commit` / `fetch_snapshot`） |
| `repositories` | `RepositoryStore` |
| `tasks` | `ScanTaskStore` |
| `cache` | `ReportCache` |
| `events` | `EventBus`（BE-07 内部） |
| `publisher` | `ScanEventPublisher`（BE-07 内部） |
| `executor` | `TaskExecutor`（BE-07 内部） |
| `pipeline` | `DefaultScanPipeline`（BE-07 内部） |
| `submissions` | `SubmissionRegistry`（内存态，不持久化） |
| `clock` | `Clock` |
| `limits` | `ScanLimits` |
| `policy` | `ScanPolicy` |
| `rule_config` | `RuleConfig` |

方法：`start() -> StartupReport`、`stop()`、`submit(url, force_rescan=False) -> AcceptedScan`、
`get_task(id) -> ScanTask`、`cancel(id) -> ScanTask`、`recover_stale_tasks() -> int`、
`subscribe(id) -> EventSubscription`、`unsubscribe(subscription)`、`current_sequence(id)`、
`snapshot_event(task, sequence=...)`。

### 3.2 Pipeline

```python
from app.application.orchestration.pipeline import (
    DefaultScanPipeline, PipelineDependencies, ScanSubmission, SubmissionRegistry, InventoryLoader,
)
```

```python
DefaultScanPipeline(dependencies: PipelineDependencies)   # 实现 domain.ports.ScanPipeline
```

| `PipelineDependencies` 字段 | 端口 |
|---|---|
| `provider` | `RepositoryProvider` |
| `snapshot_access` | `SnapshotAccess`（`reader_for` / `release`） |
| `inventory_loader` | `Callable[[RepositorySnapshot], FileInventory]`（`InventoryLoader` 协议） |
| `technology_detector` | `TechnologyDetector` |
| `scanner_engine` | `ScannerEngine` |
| `aggregator` | `RiskAggregator` |
| `score_engine` | `ScoreEngine` |
| `repositories` / `tasks` / `reports` / `cache` | `RepositoryStore` / `ScanTaskStore` / `ReportStore` / `ReportCache` |
| `events` / `publisher` | `EventBus` / `ScanEventPublisher` |
| `clock` / `limits` / `policy` / `rule_config` | `Clock` / `ScanLimits` / `ScanPolicy` / `RuleConfig` |
| `submissions` | `SubmissionRegistry`（默认自建） |

> **`inventory_loader` 是唯一超出冻结端口的协作点。** `SnapshotAccess` 只有
> `reader_for` / `release`，没有「构建 FileInventory」的方法（CONTRACTS §11 把索引
> 归给 BE-02，但没有对应端口）。因此编排层显式注入一个一次性适配器，BE-09 只需传
> `inventory_loader=lambda snapshot: storage.inventory_for(snapshot)`，不必修改任何冻结 Port。

### 3.3 其它组件

```python
from app.application.orchestration.task_executor import TaskExecutor, ScanQueueFullError
TaskExecutor(*, pipeline: ScanPipeline, limits: ScanLimits)

from app.application.orchestration.scanner_engine import ScannerEngine, ScannerEngineOutcome
ScannerEngine(registry: RuleRegistry, *, process_boundary: ProcessBoundary | None = None)

from app.application.orchestration.event_bus import EventBus, ScanEventPublisher
EventBus(*, subscriber_queue_size: int = 64)
ScanEventPublisher(*, bus: EventBus, clock: Clock)

from app.application.services.report_service import ReportService, AIAdvisor
ReportService(*, reports: ReportStore, findings: FindingStore, ai_advice: AIAdviceStore,
              advisor: AIAdvisor | None = None, exporters: Sequence[ReportExporter] = ())

from app.application.orchestration.assembly import ScanStack, build_scan_stack
```

`app.application.orchestration` 包仍公开 `ScanStack` / `build_scan_stack`
（`from app.application.orchestration import build_scan_stack` 可用），但这两个名字由
模块级 `__getattr__` **惰性**加载，避免 `services` 先导入时的循环依赖（§12.1）。

---

## 4. Scanner 注册方式

```python
from app.application.orchestration.rule_registry import RuleRegistry

registry = RuleRegistry()
registry.register(completeness_scanner)                    # 线程边界（默认）
registry.register(security_scanner, process_factory="pkg.module:factory")  # 可 kill 子进程
# 或 build_scan_stack(..., scanners=[s1, s2, s3, s4]) 内部自动建 registry
```

- 身份唯一：`scanner_id` 重复注册抛 `ValueError`；构造时校验 `isinstance(obj, Scanner)` 与 `category`。
- 顺序即注册顺序（确定性）；`for_category()` / `categories()` / `missing_categories()` 供启动自检。
- 选规则：`select(rule_config)` 只处理命中已知 `scanner_id` 的 `enabled_rules` / `disabled_rules`，
  其余规则 id 交回各 Scanner 自己处理（避免编排层复制规则知识）。
- `process_factory="module:qualname"` 表示该 scanner 在**可 kill 的子进程**中执行
  （要求 `ScanContext` 可 pickle，见 §9.4）。

`ScannerEngine.run(context, *, on_progress=None, tracker=None)`：
逐台执行 → 校验返回类型与 category → 单台异常降级为 `ScannerResult(status=failed)`
（`skipped_reasons={"ENGINE_UNAVAILABLE": n}`、`engine_statuses={id: FAILED}`）→ 全部失败时
pipeline 以 `SCANNER_EXECUTION_FAILED` 结束任务。**引擎内没有任何检测或评分逻辑。**

---

## 5. Router 导入与注册

```python
from app.api.routes import reports as reports_routes
from app.api.routes import scans as scans_routes

api_router.include_router(scans_routes.router)     # /scans, /scans/{id}, /scans/{id}/events, /scans/{id}/cancel
api_router.include_router(reports_routes.router)   # /reports/{id}[…]
```

- 两个模块各自创建 `APIRouter(tags=[...])`，自身不含 `/api/v1` 前缀（`api_router` 已带 `API_PREFIX`），
  因此 BE-09 只需两行 `include_router`，**不需要改路由内部**。
- 依赖从 `request.app.state.scan_stack` 读取（单一装配点）；未装配时返回 `500 INTERNAL_ERROR`
  的统一封套，而不是 `AttributeError`。
- `POST /scans` 固定 202；`POST /scans/{id}/cancel` 也是 202（取消是协作式的，返回当前快照）。

| 方法 | 路径 | 成功 | 主要错误码 |
|---|---|---|---|
| POST | `/api/v1/scans` | 202 `ScanAcceptedData` | 422 `INVALID_REQUEST` / `INVALID_REPOSITORY_URL` / `UNSUPPORTED_PROVIDER`、404 `REPOSITORY_NOT_FOUND`、429 `SCAN_QUEUE_FULL` |
| GET | `/api/v1/scans/{id}` | 200 `ScanTask` | 422 `INVALID_REQUEST`、404 `SCAN_NOT_FOUND` |
| GET | `/api/v1/scans/{id}/events` | 200 `text/event-stream` | 404 `SCAN_NOT_FOUND` |
| POST | `/api/v1/scans/{id}/cancel` | 202 `ScanTask` | 404、409 `SCAN_NOT_CANCELLABLE` |
| GET | `/api/v1/reports/{id}` | 200 `Report` | 404 `REPORT_NOT_FOUND` |
| GET | `/api/v1/reports/{id}/findings` | 200 `Page[Finding]` | 404、422（过滤参数非法） |
| GET | `/api/v1/reports/{id}/findings/{finding_id}` | 200 `Finding` | 404 `REPORT_NOT_FOUND` / `FINDING_NOT_FOUND` |
| GET | `/api/v1/reports/{id}/score` | 200 `ReadinessScore` | 404 |
| POST | `/api/v1/reports/{id}/ai` | 200 `AIAdvice` | 404、503 `AI_NOT_CONFIGURED`、502 `AI_PROVIDER_FAILED` / `AI_RESPONSE_INVALID` |
| GET | `/api/v1/reports/{id}/ai` | 200 `AIAdvice` | 404 `NOT_FOUND`（尚未生成） |
| GET | `/api/v1/reports/{id}/export?format=json\|markdown` | 200 文件 | 404、422 `EXPORT_UNSUPPORTED`（支持的格式但无导出器）、422 `INVALID_REQUEST`（非法字面量） |

请求字段：`{"repository_url": "...", "force_rescan": false}`；分页：`page` / `page_size`(≤100) /
`category` / `severity` / `confidence`；AI：`{"force_regenerate": false}`（可省略 body）。

---

## 6. 生命周期（BE-09 接入 Lifespan）

```python
from contextlib import asynccontextmanager
from app.application.orchestration.assembly import build_scan_stack

stack = build_scan_stack(
    settings=settings,
    clock=SystemClock(),
    provider=github_provider,                 # BE-02
    snapshot_access=storage,                  # BE-02
    inventory_loader=lambda snapshot: storage.inventory_for(snapshot),
    technology_detector=technology_detector,  # BE-03
    scanners=[completeness, platform, portability, security],  # BE-03/BE-04
    aggregator=aggregator,                    # BE-05
    score_engine=score_engine,                # BE-05
    repository_store=repository_store, task_store=task_store,
    report_store=report_store, finding_store=finding_store, report_cache=report_cache,
    ai_advice_store=ai_advice_store,
    ai_advisor=ai_advisor,                    # BE-08 AIAdvisorService（结构匹配 generate()）
    exporters=[json_exporter, markdown_exporter],  # BE-08
)
app.state.scan_stack = stack

@asynccontextmanager
async def lifespan(app):
    await stack.start()      # 1) fail_stale_active -> FAILED/SCAN_INTERRUPTED  2) 启动 worker
    try:
        yield
    finally:
        await stack.stop()   # 停止收单 -> 排空在途准入 -> 取消在跑 -> 停工 -> 清理排队 -> 关闭订阅
```

`ScanStack` 暴露 `orchestrator` / `pipeline` / `executor` / `events` / `publisher` / `streamer` /
`reports` / `registry` / `limits`。启动顺序被强制固定：**先恢复遗留任务，再开始接受任务**。

`stop()` 语义：拒绝新请求（`submit` → `SCAN_INTERRUPTED`）→ 获取一次 `_admission_lock`
等待正在准入的请求完成（不让任务在关闭过程中被创建后又无人处理）→ 对在跑任务下发取消令牌 →
等待/取消 worker → 把仍在队列中的 task id 逐个置为 `CANCELLED` → 关闭全部 SSE 订阅。

---

## 7. 任务状态与缓存语义

### 7.1 状态机（`state_machine.py`）

```text
QUEUED → FETCHING → INDEXING → SCANNING → SCORING → GENERATING_REPORT → COMPLETED | PARTIAL
任意非终态 → FAILED | CANCELLED
终态 → 终态：非法（TransitionError）
```

- 进度基数 0/5/20/30/80/90/100，`resolve_progress` 保证**单调不减**。
- 每次写库都走 `apply_update(task, ...)`：`model_dump()` → 重新构造 `ScanTask`，
  **不绕过公共模型校验**（防止写出 `COMPLETED` 却无 `report_id` 之类的非法行）。
- **终态不可逆的并发保证**：`DefaultScanPipeline` 为每个 task 维护一把 `asyncio.Lock`，
  `_advance` 在锁内**重新读取数据库当前行**、校验非终态后才写；`_write_terminal` 也使用同一把锁。
  因此「取消/关机先写入 CANCELLED，随后一个持有旧 QUEUED 副本的阶段写入把状态改回 FETCHING」
  不可能发生（新增回归测试见 §10）。
- 写入线程的归属：`_commit` 通过 `ThreadTracker` 在取消时等待**正在写库的线程**结束
  （上限 `abandon_grace_seconds`）后才向上传播 `CancelledError`，避免线程晚到的写入覆盖终态。
- 唯一写入终态的位置是 `DefaultScanPipeline._write_terminal`（`CancelScope(shield=True)` 保护，
  重复调用幂等）；写终态失败只记录 ERROR 并关闭订阅，**不向外抛**（满足 `ScanPipeline.run` 不抛异常）。
- `COMPLETED` / `PARTIAL` 必带 `report_id`；`FAILED` 必带 `error_code`；`CANCELLED` 不带
  `report_id`/`error_code`；`FAILED` 永不伪造成功报告。

### 7.2 准入（`ScanOrchestrator.submit`）

```text
validate_url → get_metadata（私有仓库 ⇒ REPOSITORY_NOT_FOUND）→ upsert repository
→ resolve_commit（固定 sha）
→ [admission lock]
     ├─ 服务已停止接收 ⇒ SCAN_INTERRUPTED（不创建任务）
     ├─ !force_rescan 且 ReportCache.lookup 命中且 Report.is_cacheable
     │     ⇒ 新建 cache_hit=True / COMPLETED 任务（引用既有 report，不扫描）
     ├─ find_active(repo_id, sha) 命中 ⇒ 合并：返回同一 task_id（不建新行、不入队）
     ├─ executor 已停止 ⇒ SCAN_INTERRUPTED
     ├─ 队列已满（等待数 ≥ max_queued）⇒ 429 SCAN_QUEUE_FULL（**不创建任何 task 行**）
     └─ 否则 create(QUEUED) + submissions.add + executor.submit
           └─ submit 失败 ⇒ abandon 新任务为 CANCELLED，绝不留下 QUEUED 僵尸
```

- 合并键是 `(repository_id, commit_sha)`；不同 commit 各自独立扫描。
- `force_rescan=true` **跳过缓存查询**，但允许合并到同 commit 的在跑任务；
  成功后会写入新的缓存指针，旧报告保留（不可变）。
- 命中缓存但报告非 `is_cacheable`（PARTIAL/失败）视为未命中。
- 缓存键 = `ReportCacheKey(provider, provider_repository_id, commit_sha, engine/rule/scoring/policy
  版本, compute_scan_config_hash(policy, rule_config))`。
- 合并/缓存命中时 202 返回的 `task_id` 是既有任务；`cache_hit` 只在任务上体现
  （合并请求 `cache_hit` 取既有任务的值），`report_id` 通过 `GET /scans/{id}` 获得。
- 缓存不会在「未命中的同一时刻」被两个请求同时穿透：`lookup → find_active → create → submit`
  全部在同一把 `_admission_lock` 内完成。

### 7.3 队列

`TaskExecutor`：`asyncio.Queue(maxsize=max_queued)` + `max_concurrent` 个 worker；
每个 task 在自己的 `asyncio.Task` 中执行（取消单个扫描不会打断 worker 循环）。
`can_accept()` 与 `submit()` 在同一个准入锁内调用，因此不会出现「先检查后入队」的竞态。
关机时被 worker 取出但未执行的 id 会进入 `_discarded`，由 `drain_pending()` 交回编排层置终态——
不会出现永远 `QUEUED` 的僵尸任务。

---

## 8. SSE

事件：`scan.started` / `scan.progress` / `scan.completed` / `scan.partial` / `scan.failed` /
`scan.cancelled` / `heartbeat`（`ScanEventType`，帧由 `app.api.schemas.sse` 渲染）。

连接行为（`TaskEventStreamer`）：

1. 路由先用 `GET` 同样的 `orchestrator.get_task()` 校验，未知任务直接 404 封套（不是空 200 流）。
2. **先取序列号 mark → 再订阅 → 再读 task**：任何在订阅之后发布的事件都在队列里，任何在此之前的都被快照覆盖；
   `sequence <= mark` 的重复帧被丢弃 —— 终态事件不存在丢失窗口。
3. 第一帧永远是当前状态快照（`ScanProgressEvent`，`id: <sequence>`）。
4. 已是终态 ⇒ 发一帧终态并立即结束（重连语义；不做 `Last-Event-ID` 回放）。
5. 活跃任务 ⇒ 增量推送；`heartbeat` 每 15 s（`ScanLimits.heartbeat_seconds`，测试注入 0.05 s）。
6. 在「订阅后、读快照前」发布的帧既在队列里又已被快照反映，若其 `progress` 落后于快照则丢弃
   （否则客户端会看到 80 → 30 的回退）；**终态帧永不丢弃**。
7. 终态帧发出后 `EventBus.close(task_id)` 关闭订阅，生成器退出，连接关闭。
8. 客户端断开 ⇒ 生成器 `finally` 调用 `unsubscribe`，订阅表不残留（已测）。
9. 慢客户端：单订阅队列上限 64；满时**丢最旧的 progress**（`dropped` 计数），终态帧必定入队。
10. 流式期间不持有任何 DB Session（路由只调一次 `get_task`，之后只读事件总线）。

响应头：`text/event-stream`、`Cache-Control: no-cache, no-transform`、`X-Accel-Buffering: no`、
`Connection: keep-alive`（不启用 GZip）。

---

## 9. 超时、取消与资源归属（**真实限制**）

### 9.1 Python 线程不可强杀（实测行为）

`anyio.to_thread.run_sync(..., abandon_on_cancel=False)` 的文档说「取消会等到线程结束」，
但在本环境的 anyio 版本中**取消会立即在 host task 抛出 `CancelledError`，线程继续运行**。
因此本模块不依赖该行为：

- `ThreadTracker` 在**线程内部** `leave()`（`call_sync(..., tracker=...)` 的 wrapper `finally`），
  取消只影响 await，不会减少计数；`_commit` 在取消时主动等待该线程（≤ `abandon_grace_seconds`）。
- 快照释放：`_release_snapshot` 若发现 `tracker.busy`，不删目录，而是 `tracker.on_idle(release)`
  —— 由**最后结束的那个线程**执行释放。
- worker 槽位：`run()` 在终态写入后 `_drain_threads()`，最多等
  `ScanLimits.abandon_grace_seconds`（默认 5 s）让线程退出；超时才记 `ERROR` 并释放槽位
  （这一条是**有意为之的兜底**，不是静默忽略）。

于是三个时刻被明确区分：

| 时刻 | 触发点 | 可观测 |
|---|---|---|
| 对外任务状态终止 | `_write_terminal`（`GET /scans` 立即可见 `CANCELLED`/`FAILED`） | ✅ 立即 |
| 底层执行实际终止 | 线程从 `scan()` 返回（协作式轮询 `ctx.check_budget()`） | 依赖 scanner 实现 |
| 扫描资源真正释放 | `SnapshotAccess.release`（被 defer 到线程结束） | ✅ 测试断言 |

### 9.2 截止时间

- 单一 deadline：`time.monotonic() + limits.timeout_seconds`（默认 180 s），**从任务真正开始执行
  时计时**，排队等待不消耗预算；同一个 `deadline_monotonic` 写进 `ScanContext`，scanner 侧
  `ctx.remaining_seconds()` 与编排层完全一致。
- 异步阶段（metadata / commit / snapshot）用 `asyncio.timeout(remaining)` 包裹，超时会真正取消
  httpx 请求；同步阶段在每个调用前后 `handle.check()`。
- 超时 ⇒ `FAILED` + `SCAN_TIMEOUT`；**不会**生成报告。

### 9.3 取消

- `Pipeline.cancel(task_id)`：置 `CancellationToken` + `cancel()` 该任务的 `asyncio.Task`。
- `ScanOrchestrator.cancel(id)`：终态 ⇒ 409；未启动（QUEUED 且无 handle）⇒ 立即置 `CANCELLED`；
  运行中 ⇒ 协作式取消，接口返回 202 快照。
- `asyncio.CancelledError` 不会静默丢失：pipeline 把它映射为 `CANCELLED` 并写库（`shield` 保护）。

### 9.4 可 kill 的进程边界（可选）

`ProcessBoundary`（`multiprocessing` + `spawn`，daemon 子进程 + `Pipe`）用于「不能协作停止」的工作：
父进程在 worker 线程里轮询 deadline/token，命中即 `kill()` + `join()`，**之后**才返回。
由于子进程需要 pickle：

- `ScanContext` 内的 `CancellationToken`（`threading.Event`）换成新 token（取消通过 kill 表达）；
- `deadline_monotonic` 重算为子进程的 `time.monotonic()` 基准；
- 只有 `scan_context` 可 pickle（`FileReader` 可 pickle）的 scanner 才能启用；否则执行时
  返回 `ScannerInvocationError` 并降级为 `failed` 结果。

### 9.5 无法消除的限制（写入交付）

1. 纯 Python 线程无法被强制终止；忽略 `check_budget()` 的 scanner 会一直占用一个线程，
   直到它自己返回（进程退出为止）。`abandon_grace_seconds` 之后槽位会被释放并记录 ERROR。
2. `SCAN_TIMEOUT` 的**任务状态**可能早于**线程实际结束**；快照会在之后才真正删除。
3. 写入数据库的线程同样不可强杀；`_commit` 只在取消时等待 `abandon_grace_seconds`，
   超出后仍可能出现「终态写完后，晚到的阶段写入线程才提交」的极端窗口。
   生产存储（BE-06）对非法状态迁移抛 `ValueError` 的约束是最后一道防线。
4. 进程隔离子进程启动成本约 0.3–1 s，不适合每台 scanner 都开子进程；默认仍用线程 + 协作式取消。
5. 合并只在单进程内有效（设计前提：单 Uvicorn worker，不引入分布式队列）。
6. 准入阶段串行化（一把 `asyncio.Lock`），三个同时到达的请求会依次执行缓存/合并/建任务；
   metadata 与 commit 解析在锁外并行。
7. 每次扫描会调用两次 `get_metadata` + 两次 `resolve_commit`（准入一次用于合并/缓存键，
   pipeline 内一次用于构建 `ScanContext`）。这是为保持「Pipeline 自包含」而保留的重复调用，
   若分支在两次调用之间移动，任务锚定的 commit 以 pipeline 解析结果为准；优化需要 provider 侧缓存。

---

## 10. 实际测试结果

```bash
docker exec be07-run pytest tests/unit/orchestration tests/integration/api
# 187 passed in 6.32s（145 单元 + 42 集成）

docker exec be07-run pytest            # 含 gitleaks 8.30.1
# 1382 passed, 1 skipped in 11.40s

docker exec be07-run ruff check app/application/orchestration app/application/services \
    app/api/routes tests/unit/orchestration tests/integration/api
# All checks passed!

docker exec be07-run ruff format --check <同上路径>
# 35 files already formatted（含 BE-01 的 routes/__init__.py 与 health.py）
```

BE-07 用例与需求编号（§9 的 25 项）映射：

| # | 需求 | 用例 |
|---|---|---|
| 1 | POST 创建任务 | `integration/api/test_scan_routes.py::test_create_scan_returns_202_and_completes` |
| 2 | 无效 URL | `::test_invalid_url_is_rejected_with_422`（4 参数）、`::test_provider_validation_error_keeps_its_own_code` |
| 3 | 完整扫描 Pipeline | `unit/test_pipeline.py::test_full_pipeline_completes_and_persists_report` |
| 4 | 状态机全部阶段 | `unit/test_state_machine.py`（8 个）+ `test_status_history_is_monotonic_and_ordered` |
| 5 | 部分扫描 | `test_partial_scan_when_a_scanner_degrades` |
| 6 | 各阶段异常 | `test_provider_failures_fail_the_task`（metadata/commit/snapshot）、`test_all_scanners_failing_is_a_task_failure`、`test_scanner_exception_degrades_…`、`test_empty_repository_…`、`test_private_repository_is_rejected` |
| 7 | 缓存命中 | `test_cache_hit_reuses_the_report_without_scanning`、`test_cache_hit_is_exposed_on_the_task` |
| 8 | 强制重扫 | `test_force_rescan_bypasses_the_cache_and_stores_a_new_pointer` |
| 9 | 并发任务合并 | `test_concurrent_submissions_of_the_same_commit_are_merged`、`test_different_commits_scan_independently` |
| 10 | 最大并发 | `test_executor_respects_max_concurrency` |
| 11 | 队列满 | `test_submit_rejects_when_queue_is_full`、`test_queue_full_rejects_without_creating_a_task`、`test_queue_full_returns_429` |
| 12 | 任务超时 | `test_deadline_exceeded_fails_the_task_with_scan_timeout` |
| 13 | 协作式取消 | `test_cancellation_terminates_state_but_keeps_resources_until_thread_ends`、`test_cancel_running_task_is_cooperative`、`test_cancel_queued_task_is_immediate`、`test_cancel_terminal_task_is_rejected` |
| 14 | 临时资源释放顺序 | `test_release_happens_after_scanners_and_before_terminal_state`、`test_worker_slot_stays_held_while_a_cancelled_thread_runs` |
| 15 | 重启遗留任务 | `test_startup_marks_leftover_tasks_as_interrupted` |
| 16 | 报告查询 | `test_report_round_trip`、`test_unknown_report_returns_404_for_every_sub_resource` |
| 17 | Finding 分页/详情 | `test_findings_pagination_and_ordering`、`test_findings_filters`（4 参数）、`test_finding_detail_and_missing_finding` |
| 18 | 评分查询 | `test_score_endpoint` |
| 19 | SSE 正常序列 | `unit/test_scan_events.py::test_stream_emits_snapshot_progress_heartbeat_then_terminal`、`test_terminal_task_replays_one_terminal_frame` |
| 20 | 断开重连 | `test_reconnect_after_terminal_is_consistent`、`test_client_disconnect_unsubscribes` |
| 21 | 终态订阅 | `test_terminal_task_yields_exactly_one_frame`、`test_terminal_task_stream_replays_one_terminal_frame`、`test_failed_task_stream_reports_failure` |
| 22 | 慢客户端 | `test_slow_client_drops_oldest_progress_but_keeps_terminal` |
| 23 | AI 失败不影响核心报告 | `test_ai_failure_does_not_break_the_report`、`test_ai_advisor_is_never_part_of_the_pipeline` |
| 24 | 导出 | `test_export_json_is_a_file_not_an_envelope`、`test_export_markdown`、`test_unsupported_export_format`、`test_unknown_export_format_is_a_validation_error` |
| 25 | 统一错误响应 | `test_get_unknown_task_returns_404_envelope`、`test_malformed_task_id_returns_422`、`test_queue_full_returns_429`、`test_cancel_terminal_task_returns_409`、`test_ai_not_configured_maps_to_503`、`test_stream_for_unknown_task_is_a_404_envelope` |

本轮新增的并发/韧性回归用例：

| 用例 | 保证 |
|---|---|
| `test_late_stage_write_cannot_resurrect_a_terminal_task` | 终态不可被旧副本的阶段写入覆盖 |
| `test_shutdown_race_never_leaves_a_queued_zombie` | 关闭与准入竞争时不留下 QUEUED 僵尸 |
| `test_stale_frames_between_subscribe_and_snapshot_are_skipped` | SSE 快照后不回放更旧的进度帧 |
| `test_cache_write_failure_does_not_fail_a_persisted_report` | 缓存写失败不破坏已持久化报告 |
| `test_snapshot_release_failure_does_not_rewrite_the_outcome` | 清理失败不改变已完成结论 |
| `test_default_pipeline_implements_the_frozen_port` | `DefaultScanPipeline` 满足 `ScanPipeline` 端口 |

测试策略说明：不使用固定 `sleep` 做同步——异步用例使用「条件轮询 + 上限」（`wait_until`）、
`threading.Event` 门闸、`asyncio.Event` 与终态帧作为信号；HTTP 用例在 `TestClient` 内做有界轮询。
唯一的时间断言是心跳间隔（`>= 15 ms`）与超时用例（真实 1.2 s 扫描 > 1 s 预算）。

---

## 11. BE-09 装配步骤

1. **依赖**：无新增第三方依赖（使用 stdlib `asyncio`/`threading`/`multiprocessing` + 已有的
   `anyio`，随 starlette 提供）。
2. **注册路由**（`app/api/router.py`，两行）：
   ```python
   from app.api.routes import reports as reports_routes, scans as scans_routes
   api_router.include_router(scans_routes.router)
   api_router.include_router(reports_routes.router)
   ```
3. **装配**（`app/main.py` 的 lifespan 或 deps）：调用一次 `build_scan_stack(...)`，把结果放进
   `app.state.scan_stack`；`await stack.start()` / `await stack.stop()` 包住 `yield`。
4. **提供 `inventory_loader`**：把 BE-02 存储的「快照 → FileInventory」能力包装成
   `Callable[[RepositorySnapshot], FileInventory]`（`SnapshotAccess` 端口没有该方法）。
5. **提供 `ai_advisor`**：直接传 BE-08 的 `AIAdvisorService`（其 `generate(report, *,
   force_regenerate=False)` 与 `AIAdvisor` 协议结构一致）；未传时 `GET /ai` 返回 404、
   `POST /ai` 返回 503 `AI_NOT_CONFIGURED`，核心扫描完全不受影响。
6. **提供 `exporters`**：BE-08 的 `ReportExporter` 实例列表；按 `ExportFormat` 建索引，
   缺哪个格式就返回 422 `EXPORT_UNSUPPORTED`。
7. **确认 `ScanTaskStore.fail_stale_active`** 会把遗留任务写成 `FAILED` + `error_code=SCAN_INTERRUPTED`
   （端口契约要求；编排层只传 `reason` 文案）。
8. **确认 `ReportStore`/`FindingStore` 同步且短事务**：编排层通过 `anyio.to_thread` 调用，单进程内
   并发上限 = `SCAN_MAX_CONCURRENT`（默认 3）。
9. **导入顺序无需特殊处理**：`app.application.orchestration` 的 `ScanStack` / `build_scan_stack`
   为惰性导出，`app.application.services` 与 `app.application.ai` 谁先导入都不会循环。

---

## 12. 已知问题与真实的 AI Coding 错误

### 12.1 本轮实现中发现并修复的问题

| # | 错误 | 现象 | 修复 |
|---|---|---|---|
| 1 | 误信 `anyio.to_thread(abandon_on_cancel=False)` 会等待线程 | 取消后立刻 `CANCELLED`，快照被提前释放，取消用例时而过、时而挂 | 探针实测 → 自建 `ThreadTracker`（线程内 `leave`）+ 延迟释放 + `_drain_threads` |
| 2 | `EventSubscription` 是普通 dataclass（不可哈希）却放进 `set` | `TypeError: unhashable type` | `@dataclass(slots=True, eq=False)` |
| 3 | `_advance()` 先发 PROGRESS 再单独发 STARTED | SSE 第一帧是 `scan.progress` 而非 `scan.started` | 离开 `QUEUED` 的那次迁移直接发 STARTED |
| 4 | worker 在 `_stopping` 时直接 `continue` | 已被取出的排队任务永远停在 `QUEUED` | `_discarded` 收集，`drain_pending()` 交回编排层置 `CANCELLED` |
| 5 | orchestrator 抛 `AppError(SCAN_QUEUE_FULL)` 而非 `ScanQueueFullError` | `pytest.raises(ScanQueueFullError)` 不匹配 | 统一抛子类（错误码仍是 `SCAN_QUEUE_FULL`/429） |
| 6 | 截止时间用 `Clock.monotonic()`，而 `ScanContext` 用 `time.monotonic()` | FakeClock 下所有扫描瞬间超时 | 统一用 `time.monotonic()` |
| 7 | `call_sync` 不支持关键字参数 | `fail_stale_active(reason=...)` 直接 TypeError | 增加 `**kwargs` |
| 8 | 恒等 commit 的两个请求在「队列满」用例中被合并 | 用例测不到 429 | 引入 `IncrementingProvider` |
| 9 | 用 `TestClient` 测「实时流 + 心跳」 | ASGI test client 缓冲整个响应，用例卡到超时 | 改为在生成器层测流式 |
| 10 | `make_scan_task(task_id=None)` 两次返回同一稳定 UUID | 重启用例 `create` 重复主键 | 用例显式传两个 `uuid4()` |
| 11 | **`services` 先导入时循环依赖** | `import app.application.services` → `report_service` → `orchestration.execution` → 包 `__init__` → `assembly` → 半初始化的 `report_service` → `ImportError: AIAdvisor`。BE-08 的结构兼容测试与 31 个测试模块因此报错 | `orchestration/__init__.py` 对 `ScanStack` / `build_scan_stack` 使用模块级 `__getattr__` 惰性导出；两种导入顺序均可 |
| 12 | **取消/关机写入终态后可能被旧副本的阶段写入覆盖** | 持有 QUEUED 快照的 `_advance` 在 `abandon` 写入 CANCELLED 之后提交 FETCHING，终态被复活 | 每 task 一把 `asyncio.Lock`；`_advance` 锁内重读当前行并拒绝终态；`_write_terminal` 使用同一把锁；新增回归测试 |
| 13 | **关机与准入竞争会留下永久 QUEUED 行** | `stop()` 发生在 `tasks.create` 的 await 之间时，任务行已创建但 executor 已不接受，提交失败后无人置终态 | 准入锁内二次检查 `_accepting`；区分「关机」与「队列满」；create 后 submit 失败时 `abandon` 该任务；`stop()` 先等准入锁 |
| 14 | **SSE 在订阅与读快照之间会回放更旧的帧** | 客户端先收到 SCORING 80，再收到队列里的 SCANNING 30，进度回退 | 快照后丢弃 `progress < last_progress` 的非终态帧；终态帧永不丢弃；新增用例 |
| 15 | **缓存写失败会把已持久化的报告变成 FAILED 任务** | 报告已 `reports.save`，`cache.store` 抛错被当成扫描失败 | 缓存写失败仅 WARNING，任务仍 `COMPLETED`/`PARTIAL`；新增用例 |
| 16 | **快照释放失败会把成功扫描改写成 FAILED** | `release()` 抛错从 `finally` 冒泡，覆盖已持久化的结果 | 释放失败记录 ERROR 并通过 idle hook 重试，不改变任务结论；新增用例 |
| 17 | `_write_terminal` 抛异常会让 SSE 客户端永久等待 | 终态写库失败后订阅未关闭，客户端只收心跳 | 失败分支仍调用 `EventBus.close(task_id)` 结束流 |

### 12.2 仍在的限制（不做隐藏）

1. 单进程内队列；多 worker 部署会退化为「每个 worker 各自限流」，且合并/缓存命中判断不再全局一致。
2. `SubmissionRegistry` 在内存里：进程重启后无法续跑，只能置 `FAILED/SCAN_INTERRUPTED`（符合设计）。
3. `POST /scans` 在准入时发起 2 次 GitHub 调用（metadata + commit），pipeline 内再发起同样 2 次；
   合并没有省掉这部分。若要优化，需要 provider 侧的短期缓存（BE-02）或把 `ScanSubmission`
   携带的 commit 作为唯一锚点（会改变「Pipeline 自包含」的现状）。
4. `Report.ai_status` 恒为 `NOT_REQUESTED`：报告不可变，AI 状态保存在 `AIAdviceStore`；
   `GET /reports/{id}` 不反映「已生成建议」（契约未要求，但值得 BE-09 确认）。
5. `GET /reports/{id}/ai` 在无建议时返回 404 `NOT_FOUND`（错误码表无专用码，选用传输层 404）。
6. `POST /ai` 会把 advisor 返回的 `FAILED`/`NOT_CONFIGURED` 建议映射成 502/503 封套
   （错误码表要求 AI 失败是 5xx），因此该次建议正文不会出现在响应里，但已按 BE-08 语义持久化。
7. `format=pdf` 这类非法字面量走 FastAPI 校验 → `422 INVALID_REQUEST`，而「合法格式但无导出器」
   才是 `422 EXPORT_UNSUPPORTED`；两者都是 422，但码不同（已写入 §5）。
8. `tests/integration` 目录下的 BE-09 系统测试目前只覆盖健康检查与错误封套；本报告的路由测试
   建在 `tests/integration/api` 的局部 app 上，BE-09 装配后需要一份端到端回归（真实 provider/DB）。
9. 全量测试数字随并行 Agent 的编辑而变化；本报告记录的是本次会话末尾的快照
   （1382 passed / 1 skipped / 0 failed）。BE-07 自有测试 187 passed 是稳定值。

---

## 13. 最终摘要

```text
agent: BE-07
status: COMPLETED
scan_pipeline: PASS
task_queue: PASS
state_machine: PASS
concurrency_control: PASS
timeout_cleanup: PASS
rest_api: PASS
sse: PASS
tests_passed: 187
tests_failed: 0
public_contract_modified: false
real_ai_calls: 0
integration_ready: true
```

补充说明：

- `tests_passed=187` 指 BE-07 自有测试（145 单元 + 42 集成，全部通过）。
- 本次会话末尾全仓为 `1382 passed / 1 skipped / 0 failed`（已安装 gitleaks 8.30.1）；
  其他 Agent 仍在并行提交，数量会变化，但 BE-07 的 187 个用例可独立重复通过（连续 3 次无抖动）。
- 全仓 `ruff check` 当前仅在 BE-04 的 `app/domain/scanners/portability/scanner.py` 有 1 条告警（UP028）；
  BE-07 的 33 个交付文件单独检查为 0 问题、格式统一。
- `integration_ready=true` 的前提是 BE-09 按 §11 完成：注册两行路由、`build_scan_stack`、
  注入 `inventory_loader`、注入 BE-08 的 `AIAdvisorService` 与 exporter、lifespan 调用
  `stack.start()/stop()`。
