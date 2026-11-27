# BE-06 实施报告：持久化与版本化报告缓存

- 日期：2026-11-26
- 角色：BE-06（基础设施层存储；不承担调度、扫描、评分、API）
- 架构基线：V1.0，`architecture_changed: false`
- 公共契约：**未修改**（`domain/**`、`core/**`、`api/schemas/**`、依赖与容器文件全部只读）
- 依赖：沿用镜像内既有的 SQLAlchemy 2.1.9 + SQLite；未新增依赖、未引入 Alembic / 异步 ORM / 其他数据库

---

## 1. 结论摘要

| 项 | 结果 |
|---|---|
| 存储端口实现 | ✅ 6/6（`RepositoryStore`、`ScanTaskStore`、`ReportStore`、`FindingStore`、`AIAdviceStore`、`ReportCache`） |
| ORM 与 schema 初始化 | ✅ 8 张表 + `schema_meta` 版本校验；`create_all` 幂等、并发安全 |
| 报告事务原子性 | ✅ 报告 + score + findings 单事务；子表写入失败整体回滚 |
| 版本化报告缓存 | ✅ 8 元缓存键；仅 `is_cacheable` 报告可入缓存；force_rescan 保留历史 |
| 并发写入 | ✅ 8 线程 × 多组场景；无 `database is locked`、无跨线程 Session |
| AI 缓存隔离 | ✅ `(report_id, mode, model, prompt_version, sanitized_context_hash)` 完整命中条件 |
| BE-06 测试 | ✅ **110 passed / 0 failed**（`tests/integration/persistence`） |
| 全仓测试快照 | ✅ 1382 passed / 1 skipped / 0 failed（写入本报告时，含其他 Agent 的用例） |
| Lint / 格式（BE-06 范围） | ✅ `ruff check` 0 问题；`ruff format --check` 25 文件全部已格式化 |
| 真实 AI 调用 | 0 |

> 说明（诚实记录）：本会话开始时，`app/infrastructure/persistence/`、`app/infrastructure/cache/` 与
> `tests/integration/persistence/` 已存在一份未经验证的实现。本次工作是逐行核对冻结端口后**复核、加固与补测**，
> 而非从空目录重写；所有改动与新增项见 §16。

---

## 2. 交付文件

### 2.1 应用代码

```text
app/infrastructure/persistence/
├── __init__.py            # StoreBundle / build_store_bundle(_from_settings) / 公共导出
├── database.py            # Database：engine、PRAGMA、Session 生命周期、schema 初始化
├── orm.py                 # 8 张表的 Declarative 模型、UtcDateTime、TABLE_NAMES
├── errors.py              # 存储异常 + 脱敏日志 / SQLAlchemy 异常翻译
├── mappers.py             # Row ↔ domain 映射、JSON 编解码、排序秩、AI 上下文哈希
├── repository_store.py    # SqlRepositoryStore
├── task_store.py          # SqlScanTaskStore
├── report_store.py       # SqlReportStore
├── finding_store.py       # SqlFindingStore
└── ai_advice_store.py     # SqlAIAdviceStore

app/infrastructure/cache/
├── __init__.py            # build_report_cache(_from_settings)
└── report_cache.py        # SqlReportCache
```

### 2.2 测试（`tests/integration/persistence/`，110 用例）

| 文件 | 用例数 | 覆盖验收项 |
|---|---:|---|
| `conftest.py` / `helpers.py` | — | 每用例独立 `tmp_path` SQLite 文件、确定性工厂 |
| `test_database.py` | 11 | 1、15（PRAGMA/初始化/版本校验） |
| `test_repository_store.py` | 8 | 2、3（外部身份唯一、改名、`last_scanned_at`） |
| `test_task_store.py` | 19 | 2、16（状态机、进度、终态、遗留任务） |
| `test_report_store.py` | 16 | 2、4、5、8、9（原子写、不可变、历史、复用、损坏检测） |
| `test_finding_store.py` | 10 | 6、7（筛选、排序、分页、详情） |
| `test_report_cache.py` | 16 | 10、11、12（缓存命中、force_rescan、版本失效） |
| `test_ai_advice_store.py` | 11 | 13（mock/real 隔离、失败不污染、完整 AI 键） |
| `test_concurrency.py` | 6 | 14（线程并发写 + 并发初始化） |
| `test_foreign_keys.py` | 5 | 15（FK 约束与级联） |
| `test_security_persistence.py` | 8 | 17（无敏感列、无敏感内容、日志不泄漏） |

---

## 3. ORM 模型与表关系

`orm.py` 使用 SQLAlchemy 2.0 `DeclarativeBase` + `Mapped[...]`，与领域模型完全分离。

| 表 | ORM 类 | 主键 | 关键约束 / 索引 | 说明 |
|---|---|---|---|---|
| `schema_meta` | `SchemaMetaRow` | `id=1` 单行 | — | `schema_version`、`engine_version`、初始化/更新时间 |
| `repositories` | `RepositoryRow` | `id` (UUID str) | **UNIQUE(provider, provider_repository_id)**；`(provider, owner, name)` 索引 | 内部 UUID 与 GitHub 外部 ID 分离；改名不新增行 |
| `scan_tasks` | `ScanTaskRow` | `id` | `(repository_id, created_at)`、`status` 索引；FK→`repositories` CASCADE | `report_id` 故意**不建 FK**（避免反向循环依赖），由 Store 校验存在性 |
| `reports` | `ReportRow` | `id` | `(repository_id, created_at)`、`(repository_id, commit_sha)`、`inserted_at` 索引；FK→`repositories`/`scan_tasks` CASCADE | **缓存键上没有唯一约束**；冗余 summary 投影列 |
| `report_scores` | `ReportScoreRow` | `report_id` (1:1) | FK→`reports` CASCADE | `ReadinessScore` 完整 JSON + 投影列 |
| `findings` | `FindingRow` | `id` | **UNIQUE(report_id, fingerprint)**；排序复合索引；FK→`reports` CASCADE | `id` 与 `fingerprint` 分列；`severity_rank`/`confidence_rank` 支撑稳定排序 |
| `ai_advices` | `AIAdviceRow` | `id` | **UNIQUE(report_id, provider_mode, prompt_version)**；`(report_id, created_at)` 索引；FK→`reports` CASCADE | `sanitized_context_hash` 为派生索引列（不含片段/正文） |
| `report_cache_entries` | `ReportCacheEntryRow` | `key_digest` | FK→`reports` CASCADE；`report_id` 索引 | 缓存索引与报告实体分离；一个键只指向最新报告 |

关系：

```text
repositories 1 ── N scan_tasks 1 ── N reports 1 ── 1 report_scores
                                        │
                                        ├── N findings        (UNIQUE report_id+fingerprint)
                                        ├── N ai_advices      (UNIQUE report_id+mode+prompt_version)
                                        └── N report_cache_entries (PK = cache key digest)
```

所有时间列经 `UtcDateTime`（`TypeDecorator`）以 **naive UTC** 落库、读回补 `tzinfo=UTC`；SQLite 无时区类型，这样字典序与时间序一致。

---

## 4. 领域模型与 ORM 分离

| 层 | 职责 |
|---|---|
| `app/domain/models/**` | 唯一 schema 与不变量来源（frozen、`extra="forbid"`） |
| `orm.py` | 仅负责存储形态；不 import 领域模型 |
| `mappers.py` | 列 ↔ 领域模型；`Report.model_validate` 一次性重建聚合 |

读回策略：

- **必须查询/排序/投影的字段**（id、repository_id、status、severity、confidence、category、rule_id、fingerprint、`primary_path`、score 投影等）→ 独立列 + 索引；
- **仅随聚合读取的值对象**（technologies、projects、coverage、risk_summary、rule_results、完整 finding、完整 score、完整 advice）→ `TEXT` JSON；
- JSON 统一 `model_dump(mode="python")` + `sort_keys=True`；`Decimal` 序列化为十进制字符串（避免 float 精度丢失），`UUID`/`datetime`/`Enum` 规范化；
- **所有读路径 `model_validate`**：任何列被篡改、缺字段或子表缺失都会 fail-closed（`ValidationError` / `ReportCorruptionError`），不会把半成品当完整报告返回。

---

## 5. Store 实现与导入路径

| 端口 | 实现类 | 导入路径 | 行为要点 |
|---|---|---|---|
| `RepositoryStore` | `SqlRepositoryStore` | `app.infrastructure.persistence` | `upsert` 以 `(provider, provider_repository_id)` 定位，保留内部 UUID/`created_at`；`updated_at` 单调不减 |
| `ScanTaskStore` | `SqlScanTaskStore` | 同上 | 创建/查询/状态/进度/终态；非法迁移抛 `IllegalTaskTransitionError`；终态不可变 |
| `ReportStore` | `SqlReportStore` | 同上 | `save` 原子写回；`get`/`get_summary`/`get_score`/`list_by_repository`/`latest_for_commit` |
| `FindingStore` | `SqlFindingStore` | 同上 | severity→confidence→path→rule_id→id 稳定排序；筛选 + 分页 + 详情 |
| `AIAdviceStore` | `SqlAIAdviceStore` | 同上 | 按 `(report_id, mode, prompt_version)` 唯一；失败不得覆盖成功 |
| `ReportCache` | `SqlReportCache` | `app.infrastructure.cache` | `lookup`/`store`/`invalidate`；只存取 `is_cacheable` 报告 |

兼容性已实测：每个实现均通过 `isinstance(store, Protocol)`（6 条 protocol 测试）。

冻结端口之外的**附加具体方法**（不修改 Protocol，供 BE-07/09 使用）：

| 类 | 方法 | 用途 |
|---|---|---|
| `SqlScanTaskStore` | `list_active()` | 启动时枚举遗留非终态任务（验收 16） |
| `SqlRepositoryStore` | `mark_scanned(repository_id)` | 扫描成功后写 `last_scanned_at`（单调） |
| `SqlReportStore` | `count_by_repository(repository_id)` | 历史报告数量（诊断/测试） |
| `SqlFindingStore` | `categories_present()` / `confidence_counts()` | 诊断聚合（不参与排序） |
| `SqlAIAdviceStore` | `find_reusable(...)` / `context_hash(report_id)` | 完整 AI 缓存键查询（见 §8.3） |

装配辅助：`StoreBundle`、`build_store_bundle(database)`、`build_store_bundle_from_settings(settings)`、`build_report_cache(database)`。

---

## 6. Session 生命周期与写事务控制

```text
每次 Store 调用（同步）
  ├─ 读：Database.session()  → 新建 Session → 查询 → rollback() → close()
  └─ 写：Database.write_session()
          ├─ 获取该数据库文件的进程级 threading.RLock（可重入）
          ├─ 新建 Session（autoflush=False, expire_on_commit=False）
          ├─ 业务写入 + flush
          ├─ 正常：commit()；异常：rollback() 后原样抛出
          └─ close()（无论如何）
```

强制规则与实现：

| 规则 | 实现 |
|---|---|
| 每次操作独立 Session | `sessionmaker` 每调用新建，无全局/线程本地缓存 |
| 禁止跨线程共享 Session | Session 生命周期不超出单次方法调用；`Database` 只持有 engine/factory |
| 短事务 | 单次方法 = 单事务；读路径立即 `rollback()` 释放快照 |
| 线程安全写控制 | `write_lock_for(url)` 返回 **按数据库绝对路径共享** 的 `threading.RLock`；同一进程内多个 `Database` 句柄也串行 |
| 不使用 asyncio.Lock | 同步层只使用 `threading.RLock` + SQLite `busy_timeout` |
| 初始化并发安全 | `Base.metadata.create_all()` 也置于同一把写锁内（避免并发 `CREATE TABLE` 竞争） |
| SQLite 配置 | 每个新连接 `PRAGMA journal_mode=WAL`、`synchronous=NORMAL`、`busy_timeout=5000`、`foreign_keys=ON`；连接 `timeout=5s` |

---

## 7. 数据库初始化入口

```python
from app.infrastructure.persistence import initialize_database, create_database

database = initialize_database(settings)   # create + initialize
# 或
database = create_database(settings)       # 仅构造；首次 Store 调用会懒初始化
database.initialize()                      # 显式初始化（幂等）
```

`Database.initialize()` 步骤：

1. 创建数据库文件父目录（文件型 URL）；
2. `create_all(checkfirst)` 建缺失表（在共享写锁内）；
3. 读取 `schema_meta(id=1)`：
   - 不存在 → 写入 `SCHEMA_VERSION=1.0.0` 与 `ENGINE_VERSION`；
   - 存在且 `schema_version` 不同 → 抛 `SchemaVersionMismatchError`，**不做破坏性“升级”**、不清库；
   - 相同 → 刷新 `engine_version` / `updated_at`。
4. `is_initialized=True`；失败时保持 `False`，下次调用重新尝试。

无 Alembic：V1.0 的版本机制就是这张单行表 + 启动即校验；不匹配时要求运维重建数据库文件。

健康探针：`Database.healthcheck()`（`SELECT 1`）与 `stored_schema_version()` 可在不建表的前提下读取版本。

---

## 8. 缓存键与唯一约束

### 8.1 报告缓存键（8 项，全部参与摘要）

```text
provider | provider_repository_id | commit_sha | engine_version
        | rule_version | scoring_version | scan_policy_version | scan_config_hash
digest = sha256(to_string())            # ReportCacheKey.digest
```

| 约束位置 | 内容 | 原因 |
|---|---|---|
| `report_cache_entries.key_digest` | **PK** | 一个缓存键只指向最新报告 |
| `reports` | **无**缓存键唯一约束 | `force_rescan=true` 合法产生同键多报告 |
| `reports.id` | PK | 报告不可变；重扫插新行 |

`store(key, report_id)` 的三重校验：报告存在 → `Report.is_cacheable` → `report.cache_key().digest == key.digest`。任一失败抛 `NonCacheableReportError`，不写索引。

`lookup(key)`：先取指针，再完整读取报告；报告缺失、`!is_cacheable`、或键与报告不匹配时返回 `None`（脏指针不会造成错误复用，可显式 `invalidate`）。

### 8.2 force_rescan 语义

- 同 commit + 同版本/配置 = 同 key；
- 强制重扫写入**新** `reports` 行（新 `id`、新 `task_id`），`report_cache_entries` 仅把 `report_id` 指针指向新报告；
- 旧报告与其 findings/score 完整保留（`test_force_rescan_creates_history_and_moves_the_pointer`）；
- 缓存命中时 `lookup` 返回**原报告**（原 `report.id`），BE-07 把它写进新任务的 `report_id` 并置 `cache_hit=true`，不产生新报告行。

### 8.3 AI 缓存键

AIAdvice 的物理唯一键是 `(report_id, provider_mode, prompt_version)`；可复用查询 `find_reusable` 额外要求：

```text
report_id + provider_mode + model + prompt_version + sanitized_context_hash
且 status == COMPLETED
```

`sanitized_context_hash = sha256(report_id, commit_sha, engine/rule/scoring 版本, scan_config_hash,
按 fingerprint 排序的 findings 的 {fingerprint, rule_id, category, severity, confidence, path})`

只含标识与分类值，**不含 snippet/description/文件内容**；失败建议不得覆盖已完成建议（`SuccessfulAdviceOverwriteError`），`save` 永不写 `reports` 表。

---

## 9. 报告事务边界

`SqlReportStore.save(report)` 的单一事务：

```text
BEGIN
  ├─ 校验 report.id 不存在（不可变；重复写 → ReportAlreadyExistsError）
  ├─ 校验 repository / task 存在（→ PersistenceIntegrityError）
  ├─ INSERT reports（header + summary 投影）
  ├─ INSERT report_scores（1:1，完整 ReadinessScore JSON）
  ├─ flush（让 findings 的 FK 可解析）
  ├─ INSERT findings × N（id 与 fingerprint 分列）
  └─ flush
COMMIT   # 任一步失败：ROLLBACK，header/score/findings 全部消失
```

| 场景 | 行为 | 测试 |
|---|---|---|
| findings 主键冲突 | 整体回滚，报告不可见 | `test_duplicate_finding_id_rolls_back_the_whole_report` |
| 报告缺 score 行 | 完整读取抛 `ReportCorruptionError`（不返回 header-only） | `test_report_without_score_is_never_exposed` |
| 报告缺 findings | 读取抛 `ReportCorruptionError` | `test_report_without_all_findings_is_never_exposed` |
| JSON 被篡改 | `model_validate` 抛 `ValidationError` | `test_tampered_payload_fails_model_validation` |
| 重复报告 id | `ReportAlreadyExistsError`，原报告不变 | `test_reports_are_immutable` |

`get_summary` 是 header 投影（不解析 JSON），用于列表页；它不构成“完整报告”。任何完整报告读取都必须 score 与 findings 齐全。

---

## 10. 安全实现

| 要求 | 实现 / 证据 |
|---|---|
| 不存原始密钥、未脱敏报告、归档、临时快照路径 | 表结构无任何 `token/secret/password/api_key/archive/snapshot` 列；`test_schema_contains_no_sensitive_columns` |
| 只存领域模型字段 | finding/score/report JSON 的键集合 == 模型字段集合；`test_*_payload_*` |
| 数据库文件无凭证特征 | 扫描 DB 字节无 `ghp_`/`AKIA`/`BEGIN PRIVATE KEY`/`xoxb-` |
| 日志不泄漏业务内容 | `log_persistence_error` 只记录 operation、异常类名、sqlite errorname；对外消息固定 `database operation failed: <operation>`；`test_failed_write_logs_do_not_contain_business_payload` 用哨兵串断言 |
| 所有查询参数化 | 全部走 SQLAlchemy Core/ORM 表达式；仅测试中用 `text()` 做 FK 反例 |
| 不持久化 LLM 请求原文 | `AIAdvice` 只存模型字段；`user_prompt/system_prompt` 不入库 |

---

## 11. 并发写入测试

`test_concurrency.py`（8 workers，线程真实并发，非单线程模拟）：

| 用例 | 并发形态 | 断言 |
|---|---|---|
| `test_concurrent_first_use_of_the_same_file` | 8 个独立 `Database` 句柄同时首次 `initialize()` | 无异常、全部 initialized、schema 版本一致（验证 `create_all` 写锁） |
| `test_concurrent_task_creation` | 8 线程 × 8 次 create+update | 64 行、状态一致、无 locked |
| `test_concurrent_updates_to_the_same_task` | `Barrier` 同步 8 线程写同一任务 | 全部成功、只有 1 行、终态等于目标 |
| `test_concurrent_report_writes_with_findings` | 8 线程 × 2 报告 × 6 findings | 16 报告 / 96 findings，summary 计数正确 |
| `test_concurrent_ai_advice_writes` | 8 线程写 mock/real 建议 | 8 行，无覆盖丢失 |
| `test_readers_do_not_fail_while_writes_are_in_flight` | 1 写线程 + 3 读线程 | 读写互不阻塞失败，40 任务齐全 |

机制：进程级 per-file `RLock` 串行写事务 + WAL（读写不互斥）+ `busy_timeout`（跨进程兜底）。测试外无任何共享 Session。

---

## 12. 验收对照（17 项）

| # | 要求 | 证据 | 结果 |
|---:|---|---|---|
| 1 | 数据库初始化 | `test_database.py`（建表、版本、幂等、懒初始化、目录创建、非 sqlite 拒绝） | PASS |
| 2 | 实体写入与读取 | `test_save_and_load_full_report` 等全 Store round-trip | PASS |
| 3 | Repository 唯一性 | `test_upsert_is_unique_per_provider_repository_id`、`test_upsert_updates_rename_without_creating_a_row` | PASS |
| 4 | 完整报告持久化 | `test_save_and_load_full_report`（含 findings/score/technologies/projects/coverage） | PASS |
| 5 | 事务失败回滚 | `test_duplicate_finding_id_rolls_back_the_whole_report`、`test_failed_write_logs_do_not_contain_business_payload` | PASS |
| 6 | Finding 筛选 | severity / category / confidence / 组合筛选 4 例 | PASS |
| 7 | Finding 分页 | 3 页遍历无重复无遗漏、越界页、空报告 | PASS |
| 8 | 历史报告查询 | `test_history_is_paginated_newest_first`、`test_latest_for_commit_prefers_newest_report` | PASS |
| 9 | 同 Commit 报告复用 | `test_cache_hit_task_may_reuse_an_existing_report`（原报告 id/task_id 不变） | PASS |
| 10 | force_rescan 多报告 | `test_force_rescan_creates_history_and_moves_the_pointer`（2 报告、1 缓存行） | PASS |
| 11 | 不完整报告缓存拒绝 | `test_partial_reports_are_rejected_by_store`、`test_lookup_ignores_pointer_to_non_cacheable_report` | PASS |
| 12 | 规则/配置版本失效 | 5 参数化（engine/rule/scoring/policy/config_hash）全部 miss | PASS |
| 13 | AI Mock/Real 隔离 | `test_mock_and_real_advice_are_isolated`、`test_find_reusable_requires_the_full_ai_cache_key` | PASS |
| 14 | 并发写入 | `test_concurrency.py` 6 例（含并发初始化） | PASS |
| 15 | SQLite 外键 | `test_foreign_keys.py`（PRAGMA、非法 FK 拒绝、report/repository 级联） | PASS |
| 16 | 遗留任务查询 | `test_list_active_returns_leftovers_for_restart_recovery`、`test_fail_stale_active_marks_only_active_tasks` | PASS |
| 17 | 无敏感原始字段持久化 | `test_security_persistence.py` 8 例（列名、payload、DB 字节、日志） | PASS |

---

## 13. 实际执行的命令与结果

```bash
docker compose build api
docker compose run --rm --no-deps api pytest tests/integration/persistence -v
# ======================== 110 passed, 1 warning in 3.74s ========================

docker compose run --rm --no-deps --entrypoint sh api -c 'pytest -v'
# ================= 1382 passed, 1 skipped, 2 warnings in 12.45s ==================  (全仓快照)

docker compose run --rm --no-deps api ruff check app/infrastructure/persistence \
    app/infrastructure/cache tests/integration/persistence
# All checks passed!

docker compose run --rm --no-deps api ruff format --check app/infrastructure/persistence \
    app/infrastructure/cache tests/integration/persistence
# 25 files already formatted
```

补充说明：本镜像里 `pytest -q` 在非 TTY 管道下不输出最后一行计数（退出码仍为 0），因此计数统一用 `-v` 读取；这不是测试失败。
全仓快照中的 1382 个用例包含其他 Agent 的测试，且其它 Agent 仍在并行写入，数字会随时间变化；BE-06 范围的 110/110 稳定复跑 3 次通过。

烟雾测试（真实装配路径）：

```text
tables: ['ai_advices','findings','report_cache_entries','report_scores',
         'reports','repositories','scan_tasks','schema_meta']
stale: 0
cache: SqlReportCache active: ()
```

---

## 14. BE-09 装配方式

```python
# app/main.py（BE-09 独占）lifespan 启动阶段
import anyio
from app.infrastructure.persistence import build_store_bundle_from_settings
from app.infrastructure.cache import build_report_cache

async def lifespan(app: FastAPI):
    # 同步 Store：在受控线程中调用，绝不占用事件循环
    bundle = await anyio.to_thread.run_sync(
        build_store_bundle_from_settings, settings
    )
    # 重启恢复：遗留非终态任务置 FAILED + SCAN_INTERRUPTED
    await anyio.to_thread.run_sync(
        lambda: bundle.scan_tasks.fail_stale_active(reason="application restarted")
    )
    report_cache = build_report_cache(bundle.database)

    app.state.stores = bundle                    # repositories/tasks/reports/findings/ai_advice
    app.state.report_cache = report_cache
    app.state.database = bundle.database
    try:
        yield
    finally:
        bundle.database.dispose()                # 关闭连接池；不删数据
```

要点：

1. `SqlReportCache(database)` 复用同一个 `Database` 句柄，不要另建连接；
2. 所有 Store 方法都是同步的：API/编排层通过 `anyio.to_thread.run_sync`（或 `run_in_threadpool`）调用；
3. `fail_stale_active` 必须在任务队列开始接受工作之前完成；
4. 若使用多 worker，必须保证只有一个进程执行 stale 恢复，或接受幂等（该方法只会改非终态行，重复执行返回 0）；
5. 需要在“扫描成功”后更新 `Repository.last_scanned_at` 时，调用 `bundle.repositories.mark_scanned(repository_id)`（附加方法，不属于冻结端口）。

---

## 15. 已知限制

1. **无迁移框架**：`schema_version` 不匹配直接拒绝启动；V1.0 要求重建数据库文件。这是契约明确选择，不是缺口。
2. **跨进程写并发**：进程内写串行化只覆盖单进程；多 worker/多容器共享同一 SQLite 文件时仍依赖 `busy_timeout=5s`，极端写压力下可能 `database is locked`。当前 compose 固定单 worker。
3. **任务→报告级联**：`reports.task_id` 为 `ON DELETE CASCADE`，删除任务/仓库会连带删除历史报告；当前无删除 API，仅作为一致性清理路径。若未来要求“报告永存”，需改为 `SET NULL` 并允许 `task_id` 为空（契约变更）。
4. **摘要弱一致**：`get_summary` 是 header 投影，子表被人工删除时仍可返回摘要；完整报告读取 fail-closed。列表页可能显示与完整报告不一致的计数（仅在外部破坏数据时）。
5. **JSON 列不可 SQL 过滤**：`technologies/projects/rule_results/coverage` 只能整段读取；需要筛选的字段已冗余为列。若未来要按技术栈过滤，需新增投影列。
6. **附加方法不在端口内**：`list_active`、`mark_scanned`、`find_reusable`、`context_hash` 等是具体类方法，公共 Fake 不具备；BE-07/09 若依赖它们需自行判断实现类型（不改变契约）。
7. **排序秩随枚举固定**：`severity_rank`/`confidence_rank` 在写入时固化；若 `Severity`/`Confidence` 顺序变化，必须提升 `SCHEMA_VERSION` 并重扫，否则旧行排序不符合新语义。
8. **同微秒排序兜底**：`inserted_at` 相同（同一微秒）时按 UUID 兜底；生产 `created_at` 不同，实际影响可忽略。
9. **缓存无过期/清理策略**：`report_cache_entries` 仅随报告级联删除；V1.0 不实现 TTL 或容量上限。
10. **WAL 伴随文件**：数据库目录会出现 `-wal`/`-shm`；备份/拷贝需一并处理，不能只复制主文件。
11. **内存 URL 仅测试**：`sqlite://`/`:memory:` 使用 `StaticPool`；生产只允许 `sqlite:///` 文件 URL（非 sqlite URL 构造即 `ValueError`）。
12. **数据库日志粒度**：为防泄漏，异常日志不包含 SQL 与参数，排障需要依赖异常类型 + `__cause__`（进程内）。

---

## 16. 真实 AI Coding 错误与修正记录

| # | 错误 / 缺陷 | 修正 | 证据 |
|---:|---|---|---|
| 1 | 误判 `pytest -q` 末行缺失为“测试进程崩溃” | 改用 `-v` 读取计数，确认 110/110；未修改任何测试来“修”该现象 | §13 命令与输出 |
| 2 | 依据格式化 diff 假设 `test_lookup_unknown_key_returns_none` 已换行，实际仍是单行 102 字符，替换失败 | 重新读取文件后按真实内容修改 | 该测试现为多行签名 |
| 3 | 尝试批量 `ruff check --fix` 自动改文件被拒绝 | 改为逐条手工修复 15 处 lint（I001、RUF022、RUF100、B007、SIM117），再人工套用 10 个文件的格式 diff | `ruff check` / `format --check` 全绿 |
| 4 | `fail_stale_active` 原实现 `finished_at=max(now, created_at)`，若 `started_at > now`（时钟偏移）会写出 `finished_at < started_at`，读取时被 `ScanTask` 校验拒绝 | 改为 `max(now, created_at, started_at)` | `test_fail_stale_active_marks_only_active_tasks` |
| 5 | 并发首次初始化未串行：`Base.metadata.create_all()` 在写锁之外，两个 `Database` 句柄可能竞争 `CREATE TABLE` | 将 DDL 纳入 per-file 写锁；新增 8 线程并发初始化用例 | `test_concurrent_first_use_of_the_same_file` |
| 6 | `ScanTaskStore.create` 未校验 `report_id` 指向存在的报告（`update` 有校验），可直接写入悬空引用 | `create` 增加报告存在性校验；新增用例 | `test_create_rejects_unknown_report_reference` |
| 7 | `Repository.last_scanned_at` 无任何写入路径（永远为 `None`，字段形同死数据） | 新增 `mark_scanned()`（非端口扩展，单调更新）；新增用例 | `test_mark_scanned_records_the_timestamp` |
| 8 | 初始实现缺少“查询遗留非终态任务”的能力（只有 `fail_stale_active` 批量改写） | 新增 `list_active()`（按创建时间升序）；新增用例 | `test_list_active_returns_leftovers_for_restart_recovery` |

未做的“假修复”：没有为了过测试而放宽断言、没有删除失败用例、没有把 `IntegrityError` 吞掉后返回成功。

---

## 17. 最终摘要

```text
agent: BE-06
status: COMPLETED
database_initialization: PASS
persistence_ports: 6
transaction_atomicity: PASS
report_cache: PASS
concurrent_writes: PASS
ai_cache_isolation: PASS
tests_passed: 110
tests_failed: 0
public_contract_modified: false
real_ai_calls: 0
integration_ready: true
```
