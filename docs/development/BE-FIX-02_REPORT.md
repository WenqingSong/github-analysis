# BE-FIX-02 报告：数据库结构完整性与版本校验

- 日期：2026-11-26
- 角色：BE-FIX-02（数据持久化与数据库结构修复）
- 原责任模块：BE-06（持久化）× BE-09（版本治理）
- 修复缺陷：**BE-AUD-002**（旧 `findings` 主键结构被静默接受）
- 公共契约：**未修改**（`app/domain/**`、`app/api/**`、Port、DTO 零改动）
- 真实 AI 调用：**0**
- 破坏性迁移：**无**（未执行任何 `DROP TABLE`、未删除/重建数据库、未执行自动迁移 DDL）
- 开发数据库：**未触碰**（全部验证使用 `tmp_path` 独立 SQLite 文件）

---

## 1. Executive Summary

| 项 | 结果 |
|---|---|
| `SCHEMA_VERSION` | `1.0.0` → **`1.1.0`**（沿用既有版本机制，未新建第二套） |
| 启动期结构自检 | 新增 `persistence/schema.py`，用 SQLite PRAGMA 读取**物理结构**并与 ORM 声明的期望结构逐项比对 |
| `findings` 主键校验 | 直接读 `PRAGMA table_info` 的 pk 序号；主键必须同时包含 `id` 与 `report_id`，旧库（仅 `id`）明确拒绝 |
| 旧版本元数据 + 结构一致 | 完整结构校验通过后，**仅**以带前置条件的单条 UPDATE 升级元数据（原子、可审计、无 DDL） |
| 旧版本元数据 + 结构不一致 | 启动明确失败，`SchemaStructureMismatchError`，列出实际发现的结构问题 |
| 版本高于当前程序 | 明确拒绝（`SchemaVersionMismatchError`） |
| 缺失版本元数据 | 仅在完整结构签名与当前版本完全一致时登记；否则拒绝 |
| 旧库数据保护 | 拒绝后表/行/索引/完整性检查与拒绝前**逐项相等**（测试断言） |
| 验收范围测试（FIX-02 + A05） | **29 passed / 1 failed**（失败项为一条与本需求逻辑互斥的 BE-10 用例，见 §8） |
| `AUD_002` | **PASS**（缺陷已修复并有可复现证据） |

**结论：`findings` 主键的结构性变更不再可能被静默接受。** 旧库在应用启动阶段即被识别并拒绝，错误信息包含实际主键与期望主键；数据库文件、既有报告与缓存指针全部保留，操作者可在备份后自行决定重建。

---

## 2. 缺陷回顾与修复边界

BE-INT-001 把 `findings` 的主键从「`id` 全局唯一」改为「`(report_id, id)` 复合键」，但：

1. 没有提升 `SCHEMA_VERSION`（仍为 `1.0.0`）；
2. `Database.initialize()` 只有「`create_all` + 版本字符串相等」两个动作。`create_all` 对已存在表**不做任何事**，因此旧库可以正常启动；
3. 问题被推迟到运行期：同一 commit 的第二份报告插入相同 Finding ID 时抛
   `SQLITE_CONSTRAINT_PRIMARYKEY` → `PersistenceError: database operation failed: report.save`，错误信息不含原因。

本次修复只解决「启动阶段识别与拒绝」，**不引入迁移框架**：

- 不执行 `DROP TABLE`；
- 不删除、不重建、不自动改造已有数据库；
- 不静默忽略不兼容；
- 不做未经验证的破坏性自动迁移。

---

## 3. 新 Schema Version 与版本策略

```python
# backend/app/core/versions.py
SCHEMA_VERSION = "1.1.0"
COMPATIBLE_SCHEMA_VERSIONS = ("1.0.0",)   # 仅表示「版本标签可被识别」
```

- `COMPATIBLE_SCHEMA_VERSIONS` **不等于**「结构兼容」。它只表示该版本标签是本程序认识的上一代版本；
  是否可以在原文件上继续使用，必须由完整结构校验决定。
- `1.0.0` 之所以出现在该列表中，是因为历史上 `1.0.0` 存在**两种物理形态**：
  1. BE-INT-001 之前的旧库：`findings` 主键 = `(id)` → **必须拒绝**；
  2. BE-INT-001 之后、版本号未提升的库：`findings` 主键 = `(id, report_id)` 复合键 → 结构与当前版本完全一致 → 允许**仅升级元数据**。
- 版本比较使用点分数字元组（`version_key()`）；无法解析的版本一律视为「不支持」。

### 决策表（`Database.initialize()`）

| 数据库状态 | 版本记录 | 结构校验 | 结果 |
|---|---|---|---|
| 无任何用户表（空文件/新文件） | — | — | 创建完整结构 + 写入 `1.1.0` |
| 有表 | `1.1.0` | 通过 | 刷新 `engine_version` / `updated_at`，正常启动 |
| 有表 | `1.1.0` | 失败 | `SchemaStructureMismatchError`，文件不改动 |
| 有表 | `1.0.0` | 通过 | **仅**原子升级元数据 → `1.1.0`，无 DDL |
| 有表 | `1.0.0` | 失败 | `SchemaStructureMismatchError`（旧库路径） |
| 有表 | 缺失（表缺失 / 行缺失 / 列缺失） | 通过 | 补齐 `schema_meta` 表（如需）+ 登记当前版本 |
| 有表 | 缺失 | 失败 | `SchemaStructureMismatchError` |
| 有表 | `> 1.1.0` | 任意 | `SchemaVersionMismatchError`（"newer than application schema"） |
| 有表 | 其它（如 `0.9.0`） | 任意 | `SchemaVersionMismatchError`（"not supported"） |

`create_all` 只在第一行（无任何用户表）执行；已有数据库永远不会经过可能改变结构的 DDL。

---

## 4. 旧结构与新结构区别

### 4.1 新结构（当前 ORM 实际生成的 DDL）

```sql
CREATE TABLE findings (
    id VARCHAR(36) NOT NULL,
    report_id VARCHAR(36) NOT NULL,
    rule_id VARCHAR(120) NOT NULL,
    category VARCHAR(20) NOT NULL,
    severity VARCHAR(10) NOT NULL,
    confidence VARCHAR(10) NOT NULL,
    severity_rank INTEGER NOT NULL,
    confidence_rank INTEGER NOT NULL,
    fingerprint VARCHAR(32) NOT NULL,
    title VARCHAR(200) NOT NULL,
    primary_path VARCHAR(1024) NOT NULL,
    occurrence_count INTEGER NOT NULL,
    payload_json TEXT NOT NULL,
    PRIMARY KEY (id, report_id),
    CONSTRAINT uq_findings_report_fingerprint UNIQUE (report_id, fingerprint),
    FOREIGN KEY(report_id) REFERENCES reports (id) ON DELETE CASCADE
)
```

`PRAGMA table_info(findings)`（实测，新库）：

```text
[(0, 'id', 'VARCHAR(36)', 1, None, 1),
 (1, 'report_id', 'VARCHAR(36)', 1, None, 2),
 (2, 'rule_id', 'VARCHAR(120)', 1, None, 0),
 ...]
```

即：`id` 的 pk 序号 = 1，`report_id` 的 pk 序号 = 2，**两列都属于主键**。

`PRAGMA index_list(findings)`（实测，新库）：

```text
ix_findings_report_sort  (report_id, severity_rank, confidence_rank, primary_path, rule_id)
ix_findings_report_rule  (report_id, rule_id)
sqlite_autoindex_findings_2  (report_id, fingerprint)   -- UNIQUE 约束
sqlite_autoindex_findings_1  (id, report_id)            -- 主键隐式索引
```

### 4.2 旧结构（BE-INT-001 之前）

```sql
CREATE TABLE findings (
    ...
    PRIMARY KEY (id),                       -- 全局主键
    FOREIGN KEY(report_id) REFERENCES reports (id) ON DELETE CASCADE,
    UNIQUE (report_id, fingerprint)
);
-- 无 ix_findings_report_sort / ix_findings_report_rule
```

`PRAGMA table_info(findings)`（实测，旧库）：

```text
[('id', 1), ('report_id', 0), ('rule_id', 0), ...]
```

差别汇总：

| 项 | 旧结构 | 新结构 |
|---|---|---|
| 主键 | `(id)` | 复合键，包含 `id` + `report_id` |
| `report_id` 的 pk 序号 | `0` | `2` |
| 同 commit 第二份报告 | 主键冲突（运行期失败） | 允许（同一 Finding ID 属于不同报告） |
| 排序索引 | 缺失 | `ix_findings_report_sort`、`ix_findings_report_rule` |
| `schema_meta.schema_version` | `1.0.0` | `1.1.0` |

### 4.3 关于主键列序的说明（重要）

SQLAlchemy 按**列声明顺序**生成 `PRIMARY KEY (...)`，因此当前 ORM 生成的物理主键写作
`PRIMARY KEY (id, report_id)`（pk 序号 `id=1, report_id=2`），而不是字面上的 `(report_id, id)`。

FIX-02 的处理方式与理由：

1. **校验以列集合为准**：`findings` 主键必须恰好是两个列且集合等于 `{id, report_id}`；
   单列 `(id)`、三列、或包含其它列一律拒绝。
2. **实际序号被读取并输出**：`PRAGMA table_info` 的 pk 序号同时用于诊断日志
   （`findings(pk=(id, report_id))`）与错误信息（`primary key is (id)`）。
3. 未把物理列序改成 `(report_id, id)`，因为：
   - SQLite 的唯一性语义由**列集合**决定，列序只影响主键隐式索引的列顺序；
   - `orm.py` 不在 BE-FIX-02 的写权限内；
   - 改动会改变新库的 DDL，使不同时间创建的库出现两种物理形态，反而削弱「结构签名」的一致性；
   - 现有库全部是 `(id, report_id)`，强制列序会造成大规模误拒绝，与「不删除、不重建」的数据保护要求冲突。

---

## 5. PRAGMA 检查逻辑

新增模块 `backend/app/infrastructure/persistence/schema.py`（只读，不做任何写操作）。

### 5.1 期望结构（来自 ORM，仅作为「期望值」）

`expected_schema()` 遍历 `TABLE_NAMES`，从 `Base.metadata.tables[name]` 提取：

- 列：名称、编译后的类型（SQLite dialect，如 `VARCHAR(36)` / `DATETIME` / `BOOLEAN`）、可空性、主键序号；
- 主键列序列；
- 外键：本地列序列 → 目标表/列 + `ON DELETE`；
- `UniqueConstraint`：列序列（SQLite 把表内 `UNIQUE (...)` 实现为 `sqlite_autoindex_*`，名字不稳定，因此按列集合比对）；
- `Index`：名称 + 列序列 + 唯一标志。

**ORM 只用于生成期望值，绝不用于判断实际结构。**

### 5.2 实际结构（PRAGMA）

| PRAGMA | 用途 |
|---|---|
| `SELECT name FROM sqlite_master WHERE type='table'` | 数据库是否为空；表是否存在（含 `schema_meta` / `findings`） |
| `PRAGMA table_info(t)` | 列名、类型、NOT NULL、`pk` 序号（主键列及顺序的唯一可信来源） |
| `PRAGMA foreign_key_list(t)` | 外键本地列、目标表/列、`ON DELETE` 动作 |
| `PRAGMA index_list(t)` | 索引名、唯一标志、来源（`pk` / `u` / `c`） |
| `PRAGMA index_info(idx)` | 索引列序列 |

### 5.3 比对规则（fail-closed）

产生 **error（拒绝启动）**：

- 缺失表（含 `findings`、`schema_meta`）；
- 缺失列；
- 列类型不一致（大写、去空格后逐字比较）；
- 非主键列的 NOT NULL 不一致（SQLite 对主键列会规范化 NOT NULL，故主键列跳过该项）；
- 主键不一致：`findings` 必须是 `{id, report_id}` 两列复合键；其它表按列序列精确比对；
- 缺失或多余的外键；
- 缺失或多余的 `UNIQUE` 约束；
- 缺失或列不一致的显式索引（按名称比对）。

产生 **warning（仅记录）**：

- 数据库中多出本版本不使用的列 / 索引 / 表；
- 表内多余列不影响既有读写，但仍会写入启动日志，便于运维发现漂移。

---

## 6. 启动顺序

`Database.initialize()` 的实际执行顺序：

1. `_ensure_parent_directory()`（仅创建父目录）；
2. 进程内初始化锁 + 按数据库路径共享的写锁（多线程/多句柄串行）；
3. 单个 `engine.begin()` 事务内：
   1. `inspect_database()` —— 判定是否为空库；
   2. 空库 → `create_all` + 写入 `schema_meta(1.1.0)`；
   3. 非空库 → 读 `schema_meta.schema_version` → PRAGMA 结构比对 → 版本策略决策；
   4. 仅在「当前版本」或「已登记上一版本且结构完全一致」时写入元数据；
4. 成功后才置 `_initialized = True`。

失败时事务回滚，`_initialized` 保持 `False`，任何后续 Store 调用都会再次触发校验并再次失败——**不接受业务写入**。

---

## 7. 安全元数据升级条件

只有同时满足以下条件的数据库才会被原地「升级」（`_upgrade_schema_meta`）：

1. `schema_meta.schema_version` 属于 `COMPATIBLE_SCHEMA_VERSIONS`（当前即 `1.0.0`）；
2. 全部 8 张表存在，`findings` 为 `(id, report_id)` 复合主键；
3. 列、类型、可空性、外键、`UNIQUE`、显式索引与当前版本**逐项一致**（`diff.errors` 为空）；
4. 执行的 SQL **只有一条**带前置条件的 UPDATE：

```sql
UPDATE schema_meta
   SET schema_version = '1.1.0', engine_version = '1.0.0', updated_at = :now
 WHERE id = 1 AND schema_version = '1.0.0';
```

5. `rowcount` 必须为 1，否则抛错（防止并发写入被覆盖）；
6. 升级前后写一条 WARNING 日志（`from_version` → `to_version`），可审计；
7. **不执行任何 DDL**；`reports.schema_version`（每份报告创建时的版本指纹）**不修改**。

---

## 8. 验收冲突说明（需上级裁决，不影响缺陷结论）

§5 要求以下两条 BE-10 用例**必须通过**且**不得修改**：

1. `test_legacy_findings_schema_is_rejected_at_startup` —— 要求旧库在 `initialize()` 时抛错；
2. `test_two_reports_may_share_a_finding_id_on_a_legacy_database` —— 要求在同一份旧库上
   `stores.reports.save(first)` 与 `stores.reports.save(second)` **都不抛错**，并断言 `get(second.id)` 非空。

两条用例使用**同一个** `_make_legacy_database()` 构造的夹具（`findings` 主键 = `(id)`，且 `schema_meta` 被新代码写成当前版本）。因此：

- 用例 1 成立 ⇔ 该库被拒绝 ⇒ `build_store_bundle_from_settings()` 在构造阶段抛错 ⇒ 用例 2 必然失败；
- 用例 2 成立 ⇔ 该库被接受 ⇒ 第二份报告写入旧主键必然触发 `SQLITE_CONSTRAINT_PRIMARYKEY` ⇒ 用例 1 必然失败。

**两者逻辑互斥**，除非对旧库执行破坏性自动迁移（本任务明令禁止），或修改该用例。按「禁止修改 `tests/audit/`」的硬约束，FIX-02 **未修改**该文件，其实际结果：

```text
FAILED tests/audit/test_a05_persistence.py::test_two_reports_may_share_a_finding_id_on_a_legacy_database
1 failed, 14 passed
```

需求中「第二项应根据当前实际测试语义，验证旧结构被拒绝，而不是允许写入旧主键」的语义，已由 FIX-02 新增用例等价覆盖（不修改原文件）：

```text
tests/integration/persistence/test_schema_validation.py::
    test_two_reports_share_a_finding_id_only_on_the_current_schema
```

该用例断言：同一个 `_legacy_database` 形态 → `build_store_bundle_from_settings` 抛
`SchemaStructureMismatchError`；同一 Finding ID 在**当前结构**下可以写入两份报告并在重启后仍可读。

> 建议由任务负责人在后续单独授权：「把该用例改为 `pytest.raises(SchemaStructureMismatchError)`」，
> 即可在不改变任何实现的前提下闭合该验收项。

---

## 9. 证据：旧库拒绝启动（实测）

构造：当前代码创建库 → 写入 1 条报告 → 把 `findings` 换成旧 DDL（保留行）→ 把 `schema_meta` 改回 `1.0.0` → 启动。

```text
PRAGMA table_info(findings) pk ordinals:
[('id', 1), ('report_id', 0), ('rule_id', 0), ('category', 0), ...]

TYPE: SchemaStructureMismatchError
MSG : database is stamped schema version 1.0.0, but its physical structure does not match
      application schema 1.1.0: table 'findings': primary key is (id), expected the composite
      key (report_id, id) so that one finding id may belong to several reports (legacy global
      primary key detected); table 'findings': missing index 'ix_findings_report_rule' on
      (report_id, rule_id); table 'findings': missing index 'ix_findings_report_sort' on
      (report_id, severity_rank, confidence_rank, primary_path, rule_id).
      The file was not modified; back it up and recreate it deliberately
      (no automatic migration is performed).

is_initialized : False
stored version : 1.0.0        # 未被改写
```

真实应用启动路径（`create_app` + lifespan → `build_components` → `build_store_bundle_from_settings`）同样失败：

```text
tests/integration/persistence/test_schema_validation.py::test_application_startup_fails_on_a_legacy_database
-> PASS（TestClient 进入 lifespan 时抛 SchemaStructureMismatchError）
```

---

## 10. 数据保护验证

所有断言均基于同一份 `tmp_path` 数据库的「逻辑快照」：表清单、`sqlite_master` DDL、
逐表行数、`PRAGMA integrity_check`、`findings` 主键集合。

| 验证点 | 用例 | 结果 |
|---|---|---|
| 不兼容旧库不被删除 | `test_legacy_findings_primary_key_is_rejected_at_startup` | `path.exists()`，快照前后相等 |
| 原始数据仍然存在 | 同上 + `test_failed_validation_never_rewrites_the_file` | `reports`/`findings` 行数不变，`integrity_check=ok` |
| 旧主键不被静默接受 | 同上 | `SchemaStructureMismatchError`（含实际主键） |
| 旧库拒绝业务写入 | `test_legacy_database_refuses_business_writes` | `SqlReportStore.get()` 也抛错，快照不变 |
| 连续 3 次失败校验无副作用 | `test_failed_validation_never_rewrites_the_file` | 快照与首次失败前完全一致 |
| 当前结构可正常使用 | `test_a_new_database_is_created_with_the_current_schema_version` | 8 表齐全、`findings_pk={id,report_id}` |
| 版本升级不清空报告 | `test_previous_version_metadata_is_upgraded_only_after_full_structure_check` | 行数/DDL 前后相等，报告仍可读 |
| 重启不清空报告 | `test_restarting_a_current_database_keeps_every_row_and_the_structure` | 快照完全相等 |

---

## 11. 测试结果

### 11.1 FIX-02 专属套件（新增）

`backend/tests/integration/persistence/test_schema_validation.py` —— **15 个用例，全部通过**：

| 用例 | 覆盖点 |
|---|---|
| `test_a_new_database_is_created_with_the_current_schema_version` | 新库初始化（版本、8 表、复合主键、integrity） |
| `test_restarting_a_current_database_keeps_every_row_and_the_structure` | 当前 Schema 重启 |
| `test_previous_version_metadata_is_upgraded_only_after_full_structure_check` | 旧版本兼容但结构正确 → 仅元数据升级 |
| `test_legacy_findings_primary_key_is_rejected_at_startup` | 旧 findings 主键拒绝启动 |
| `test_legacy_database_refuses_business_writes` | 旧库不接受业务写入 |
| `test_two_reports_share_a_finding_id_only_on_the_current_schema` | 旧库拒绝 + 当前复合主键支持跨报告相同 Finding ID |
| `test_application_startup_fails_on_a_legacy_database` | 真实应用 lifespan 启动失败 |
| `test_failed_validation_never_rewrites_the_file` | 结构校验失败不修改原始数据（重复 3 次） |
| `test_database_newer_than_the_application_is_rejected` | 高版本数据库拒绝 |
| `test_unknown_schema_version_is_rejected_without_writing` | 未知版本拒绝且不写 |
| `test_previous_versions_are_explicitly_listed` | 版本策略常量自检 |
| `test_missing_metadata_row_is_registered_when_the_structure_matches` | 缺失元数据行（结构正确） |
| `test_missing_metadata_table_is_recreated_when_the_structure_matches` | 缺失 `schema_meta` 表（结构正确） |
| `test_missing_metadata_cannot_whitelist_an_incompatible_structure` | 缺失元数据 + 结构不兼容 → 拒绝 |
| `test_concurrent_first_initialisation_creates_exactly_one_schema` | 8 线程首次初始化，`schema_meta` 仅 1 行 |

### 11.2 实际执行

```text
# 验收范围（FIX-02 专属 + A05）
pytest tests/integration/persistence/test_schema_validation.py tests/audit/test_a05_persistence.py
-> 29 passed, 1 failed        # 失败项 = §8 的互斥用例

# tests/audit 全量（回归对照）
pytest tests/audit
-> 179 passed, 3 failed       # A01 / A07 属其他未修缺陷；A05 见 §8

# 全量
pytest
-> 1934 passed, 9 failed, 3 skipped in 105.35s
```

全量 9 个失败项的归属：

| 失败项 | 归属 |
|---|---|
| `tests/audit/test_a05_persistence.py::test_two_reports_may_share_a_finding_id_on_a_legacy_database` | 本任务（逻辑互斥，§8） |
| `tests/audit/test_a01_contract.py::test_unsupported_provider_error_code_is_reachable` | BE-AUD-007（未修，P3） |
| `tests/audit/test_a07_api_sse.py::test_internal_error_response_carries_the_request_id_header` | BE-AUD-006（未修，P2） |
| `tests/fix01/test_aud001_deadline.py::test_shutdown_while_a_timed_out_thread_runs_leaves_no_zombie` | 其他 Agent 在途改动（非 FIX-02 文件） |
| `tests/unit/security/test_path_sanitizer.py`（5 个） | 其他 Agent 在途改动（非 FIX-02 文件） |

> 说明：本次执行期间工作区同时存在其他 BE-FIX Agent 的在途修改；FIX-02 未编辑这些文件，
> 上述 6 个失败与本次改动无因果关系。`tests/integration/persistence/**` 与
> `tests/integration/assembly/test_e2e_fixture_scan.py` 全部通过。

### 11.3 Lint / Format

```text
ruff check app/infrastructure/persistence app/core/versions.py tests/integration/persistence/test_schema_validation.py
-> All checks passed!

ruff format app/infrastructure/persistence/{schema,database,errors,__init__}.py \
             app/core/versions.py tests/integration/persistence/test_schema_validation.py
-> unchanged
```

（仓库其余位置存在其他 Agent 在途文件引发的 `I001`，不属于 FIX-02 写权限范围，未改动。）

---

## 12. 修改文件清单

应用代码：

```text
backend/app/infrastructure/persistence/schema.py        (新增，PRAGMA 结构检查与比对)
backend/app/infrastructure/persistence/database.py      (启动顺序、版本策略、安全元数据升级)
backend/app/infrastructure/persistence/errors.py        (新增 SchemaStructureMismatchError)
backend/app/infrastructure/persistence/__init__.py      (导出新错误类型)
backend/app/core/versions.py                            (SCHEMA_VERSION 1.1.0 + COMPATIBLE_SCHEMA_VERSIONS)
```

测试：

```text
backend/tests/integration/persistence/test_schema_validation.py   (新增，FIX-02 专属 15 个用例)
backend/tests/integration/assembly/test_e2e_fixture_scan.py       (2 行，见下方说明)
```

文档：

```text
docs/development/BE-FIX-02_REPORT.md
```

**唯一越界改动（已披露）**：`test_e2e_fixture_scan.py` 中
`assert report["schema_version"] == "1.0.0"` 改为 `== SCHEMA_VERSION`（并新增 import）。
原因：本任务强制要求提升 `SCHEMA_VERSION`，而 `Report.schema_version` 使用同一常量，
硬编码字面量必然失效。该断言语义未放宽（仍是「报告携带当前 schema 版本」），
且不属于 `tests/audit/`。**未修改**：`orm.py`、`finding_store.py`、`mappers.py`、
`report_store.py`、`application/orchestration/**`、`app/main.py`、`app/composition.py`、
API Router、公共模型与 Port、Gitleaks、SnapshotManager、`tests/audit/**`、Docker/Compose/依赖文件。

---

## 13. 已知限制

1. **无迁移框架**：结构不兼容的旧库只能由操作者备份后人工重建；本次不提供、也不建议自动迁移。
2. **`findings` 物理主键列序为 `(id, report_id)`**：校验以列集合为准（见 §4.3）。若要字面上的
   `(report_id, id)`，需要修改 `orm.py` 并接受新旧库 DDL 形态差异，不在本任务写权限内。
3. **多进程并发初始化**：进程内通过按路径共享的写锁串行；跨进程依赖 SQLite 自身锁与
   `busy_timeout`。单 worker 部署下不构成问题（与 BE-09 已知限制一致）。
4. **`reports.schema_version` 不随数据库元数据升级而改写**：报告是不可变历史，其
   `schema_version=1.0.0` 表示「该报告由 1.0.0 版本生成」，属正确语义。
5. **`SCHEMA_VERSION` 不参与缓存键**（缓存键为 8 项 engine/rule/scoring/policy/config 维度）。
   本次结构变更不改变报告内容，因此不使既有缓存失效；若未来 schema 变更影响报告内容，
   需要把 `schema_version` 纳入缓存键。
6. **多余列/索引只告警不拒绝**：避免把「前向兼容的加列」误判为不兼容；但会写入启动日志。
7. **未执行真实 GitHub E2E**（默认关闭，与 BE-10 一致）；未触碰常驻开发数据库与 Docker 卷。
8. **§8 的验收冲突未自行闭合**：修改 `tests/audit/` 被明令禁止，需上级授权。

---

## 14. 最终摘要

```yaml
agent: BE-FIX-02
status: COMPLETED
AUD_002: PASS
schema_version_bumped: true          # 1.0.0 -> 1.1.0
legacy_schema_detected: true         # PRAGMA 主键序号检查
legacy_database_rejected: true       # SchemaStructureMismatchError（启动即失败）
data_preserved: true                 # 表/行/DDL/integrity 前后逐项相等
destructive_migration: false
public_contract_modified: false
real_ai_calls: 0

schema:
  previous: "1.0.0"
  current: "1.1.0"
  compatible_labels: ["1.0.0"]       # 仅标签；仍需完整结构校验
  findings_primary_key: "{id, report_id}"

tests:
  fix02_suite_passed: 15
  fix02_suite_failed: 0
  acceptance_scope_passed: 29        # FIX-02 专属 + tests/audit/test_a05_persistence.py
  acceptance_scope_failed: 1         # 互斥用例，见 §8
  audit_total_passed: 179
  audit_total_failed: 3              # A01 / A07（其他缺陷）+ A05（§8）
  full_suite_passed: 1934
  full_suite_failed: 9               # 其中 8 项属其他缺陷/其他 Agent 在途改动
  full_suite_skipped: 3
  lint: PASS
  format: PASS

known_acceptance_conflict: true      # §8：两条 A05 用例互相排斥，且 tests/audit 禁止修改
```
