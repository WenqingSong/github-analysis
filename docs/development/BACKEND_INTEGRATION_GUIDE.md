# RepoLens 后端联调指南（前端 / 主 Chat 使用）

> 来源：`docs/development/CONTRACTS.md`（V1.0 冻结）+ BE-09 装配后**真实运行**的接口实测。
> 本文所有示例均取自实际响应（已截断/脱敏），不是设计稿。
> 适用版本：`engine_version=1.0.0`、`schema_version=1.0.0`、`rule_version=1.0.0`、`scoring_version=1.0.0`、`scan_policy_version=1.0.0`。

---

## 1. 服务运行

| 项 | 值 |
|---|---|
| 启动（推荐） | `docker compose up -d api`（容器 `repolens-api-1`，非 root，单 Uvicorn worker） |
| 本机直跑 | `uvicorn app.main:app --host 0.0.0.0 --port 8000 --workers 1`（工作目录 `backend/`） |
| 端口 | `8000` |
| Base URL | `http://127.0.0.1:8000` |
| API 前缀 | `/api/v1`（所有业务接口） |
| 健康检查 | `GET /api/v1/health`（DB 不可用返回 503） |
| OpenAPI | `GET /openapi.json` |
| Swagger UI | `GET /docs` |
| ReDoc | `GET /redoc` |
| 运行模式 | `AI_MODE=mock`、`APP_ENV=development`、公开 GitHub 仓库 |

健康检查实测：

```json
{
  "code": "OK",
  "message": "success",
  "data": {
    "status": "ok",
    "app_name": "RepoLens",
    "app_env": "development",
    "engine_version": "1.0.0",
    "schema_version": "1.0.0",
    "scan_policy_version": "1.0.0",
    "ai_mode": "mock",
    "uptime_seconds": 17.873,
    "checks": {
      "database": {"status": "ok", "detail": null},
      "gitleaks": {"status": "ok", "detail": null, "version": "8.30.1"}
    }
  },
  "request_id": "e1c824ef-d75f-4548-99eb-745646a4d5ab"
}
```

`data.status` 取值：`ok` | `degraded`；`checks.*.status`：`ok` | `degraded` | `unavailable`。
前端启动探活建议以 HTTP 200 + `data.checks.database.status == "ok"` 为准。

---

## 2. API 契约

### 2.1 响应封套与请求头

成功与失败**同一结构**（SSE 与文件导出除外）：

```json
{"code": "OK", "message": "success", "data": {}, "request_id": "uuid"}
{"code": "REPORT_NOT_FOUND", "message": "Report does not exist", "data": null, "request_id": "uuid"}
```

- `code == "OK"` 表示成功；失败时 `code` 为 §2.6 的错误码，`data` 恒为 `null`。
- `request_id` 为 UUIDv4；若请求头带合法 `X-Request-ID` 则回写同一个值。**请在前端日志中记录它**，后端日志可按它检索。
- 响应头始终含 `X-Request-ID`。
- 所有时间字段为 UTC，序列化为 `YYYY-MM-DDTHH:MM:SSZ`。
- 金额/分数类字段为 JSON number（展示保留 2 位小数；比率 4 位）。

### 2.2 接口清单（`GET /openapi.json` 实测 11 条路径 / 12 个操作）

| # | 方法 | 路径 | 成功 | 说明 |
|---|---|---|---|---|
| 1 | GET | `/api/v1/health` | 200 / 503 | 真实依赖检查 |
| 2 | POST | `/api/v1/scans` | **202** | 提交扫描（`{repository_url, force_rescan}`） |
| 3 | GET | `/api/v1/scans/{task_id}` | 200 | 任务状态（进度、`report_id`、`cache_hit`） |
| 4 | POST | `/api/v1/scans/{task_id}/cancel` | **202** | 协作式取消（终态任务 409） |
| 5 | GET | `/api/v1/scans/{task_id}/events` | 200 `text/event-stream` | SSE |
| 6 | GET | `/api/v1/reports/{report_id}` | 200 | 完整报告 |
| 7 | GET | `/api/v1/reports/{report_id}/findings` | 200 | 风险分页 + 过滤 |
| 8 | GET | `/api/v1/reports/{report_id}/findings/{finding_id}` | 200 | 单条风险 |
| 9 | GET | `/api/v1/reports/{report_id}/score` | 200 | 评分与扣分明细 |
| 10 | POST | `/api/v1/reports/{report_id}/ai` | 200 | 生成/复用 AI 建议（默认 mock） |
| 11 | GET | `/api/v1/reports/{report_id}/ai` | 200 | 最近一次 AI 建议 |
| 12 | GET | `/api/v1/reports/{report_id}/export` | 200 文件 | `format=json\|markdown` |

**不存在**（P2，未实现，勿调用）：`GET /api/v1/repositories/{id}/reports`、`GET /api/v1/reports/compare`。

### 2.3 POST /api/v1/scans

请求：

```json
{"repository_url": "https://github.com/pallets/itsdangerous", "force_rescan": false}
```

- `repository_url`：必填，必须是 `https://github.com/{owner}/{repo}`（1–2048 字符）。
  非 https、非 github.com、路径段数不为 2 → `422 INVALID_REQUEST`。
  带用户名/密码、非两段路径、非 GitHub 域名一律拒绝。
- `force_rescan`：可选，默认 `false`。`true` 表示跳过缓存、生成**新**报告；仍会与同 commit 的在跑任务合并。

响应（202）：

```json
{"code": "OK", "message": "success",
 "data": {"task_id": "3ed2e60f-c085-41b4-82b2-91e4af3be6fa", "status": "QUEUED", "progress": 0},
 "request_id": "e7e4e07e-cc62-4c30-85da-b500a41ba353"}
```

> 202 只代表"已受理"。之后的失败只记录在任务上（`GET /scans/{id}` 的 `error_code` / `error_message`），**不会**追溯修改这次 HTTP 响应。

### 2.4 GET /api/v1/scans/{task_id}

实测（真实扫描完成）：

```json
{
  "code": "OK", "message": "success",
  "data": {
    "id": "3ed2e60f-c085-41b4-82b2-91e4af3be6fa",
    "repository_id": "ad6c93c1-7229-42d1-b429-b9b285db9d51",
    "commit_sha": "672971d66a2ef9f85151e53283113f33d642dabd",
    "status": "COMPLETED",
    "progress": 100,
    "current_stage": "COMPLETED",
    "report_id": "bd3b4d69-eb7e-46b4-8537-13c0280cf3ed",
    "cache_hit": false,
    "error_code": null,
    "error_message": "report generated",
    "created_at": "2026-11-26T11:55:32Z",
    "started_at": "2026-11-26T11:55:32Z",
    "finished_at": "2026-11-26T11:55:33Z"
  },
  "request_id": "e7e4e07e-cc62-4c30-85da-b500a41ba353"
}
```

- `status`：`QUEUED` → `FETCHING` → `INDEXING` → `SCANNING` → `SCORING` → `GENERATING_REPORT`
  → `COMPLETED` / `PARTIAL`；或 `FAILED` / `CANCELLED`。
- 终态集合：`COMPLETED`、`PARTIAL`、`FAILED`、`CANCELLED`。
- `progress`：0–100，正常执行单调不减；阶段基数 0/5/10/20/25/30/80/90/100。
- `COMPLETED` / `PARTIAL`：`report_id` 必填，`progress=100`。
- `FAILED`：`error_code` 必填，`report_id=null`（**不要**尝试用 `report_id` 取报告）。
- `CANCELLED`：`report_id=null`、`error_code=null`。
- `cache_hit=true` 表示复用了已存在的完整报告（此时 `status=COMPLETED` 且立即有 `report_id`）。

### 2.5 报告 / 风险 / 评分 / 导出

`GET /reports/{id}` 关键字段（真实响应，已截断）：

```json
{
  "id": "bd3b4d69-…", "repository_id": "ad6c93c1-…", "task_id": "3ed2e60f-…",
  "provider": "github", "provider_repository_id": 1945034,
  "commit_sha": "672971d66a2ef9f85151e53283113f33d642dabd", "branch": "main",
  "schema_version": "1.0.0", "engine_version": "1.0.0", "rule_version": "1.0.0",
  "scoring_version": "1.0.0", "scan_policy_version": "1.0.0",
  "scan_config_hash": "a3cd9865…61a5",
  "technologies": [{"name": "Python", "kind": "LANGUAGE", "version": null,
                    "evidence_paths": ["src/itsdangerous/__init__.py"], "confidence": "HIGH"}],
  "projects": [{"name": "itsdangerous", "root_path": "", "kind": "LIBRARY",
                "languages": ["Python"], "technologies": [], "manifests": [], "entrypoints": [],
                "is_monorepo_member": false}],
  "coverage": {"status": "COMPLETE", "total_files": 50, "eligible_files": 50,
               "scanned_files": 50, "excluded_files": 0, "unscanned_files": 0,
               "coverage_ratio": 1.0, "skipped_reasons": {}, "limitations": [],
               "engine_statuses": {"builtin": "OK", "gitleaks": "OK"}},
  "score": {"raw_score": 97.3, "final_score": 97, "readiness_level": "READY",
            "dimensions": [{"category": "COMPLETENESS", "applicable": true,
                            "weight": 0.3, "effective_weight": 0.3,
                            "deduction": 8.0, "score": 92.0}],
            "deductions": [{"rule_id": "CMP-002", "rule_family": "cmp-002",
                            "category": "COMPLETENESS", "severity": "MEDIUM",
                            "confidence": "HIGH", "occurrence_count": 1,
                            "unit_deduction": 8.0, "raw_deduction": 8.0,
                            "applied_deduction": 8.0, "capped": false,
                            "finding_ids": ["ac834ee2-…"]}],
            "security_gate_triggered": false, "security_gate_reason": null,
            "provisional": false},
  "risk_summary": {"total_findings": 4,
                   "by_severity": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 1, "LOW": 3, "INFO": 0},
                   "by_category": {"COMPLETENESS": 1, "PLATFORM": 2, "PORTABILITY": 1, "SECURITY": 0},
                   "highest_severity": "MEDIUM", "critical_high_confidence_count": 0,
                   "deduplicated_count": 0},
  "rule_results": [{"rule_id": "CMP-001", "category": "COMPLETENESS", "status": "PASS",
                    "severity": null, "confidence": null, "message": "…",
                    "evidence_count": 0, "duration_ms": 0.4}],
  "findings": [],
  "ai_status": "NOT_REQUESTED",
  "created_at": "2026-11-26T11:55:33Z"
}
```

> `ai_status` 恒为 `NOT_REQUESTED`：报告不可变，AI 状态请查 `GET /reports/{id}/ai`。

`GET /reports/{id}/findings` 查询参数与实测：

| 参数 | 默认 | 取值 |
|---|---|---|
| `page` | 1 | ≥1 |
| `page_size` | 20 | 1–100 |
| `category` | 全部 | `COMPLETENESS` `PLATFORM` `PORTABILITY` `SECURITY` |
| `severity` | 全部 | `CRITICAL` `HIGH` `MEDIUM` `LOW` `INFO` |
| `confidence` | 全部 | `HIGH` `MEDIUM` `LOW` |

非法枚举 → `422 INVALID_REQUEST`。排序固定：severity → confidence → 文件路径 → rule_id。

实测单条风险（`?severity=MEDIUM&page_size=1`）：

```json
{
  "items": [{
    "id": "ac834ee2-65ed-5a27-9ebe-101903e287ca",
    "rule_id": "CMP-002",
    "category": "COMPLETENESS",
    "severity": "MEDIUM",
    "confidence": "HIGH",
    "title": "README does not explain installation or dependencies",
    "description": "The README does not document how to install dependencies …",
    "evidence": [{"file_path": "README.md", "start_line": 1, "end_line": 1,
                  "snippet": "<div align=\"center\">…", "redacted": true,
                  "source_url": null, "evidence_hash": null}],
    "remediation": "Document dependency installation … in an Installation section of the README.",
    "fingerprint": "f1f28814310816c1b40319e707933f1f",
    "occurrence_count": 1,
    "sources": ["BUILTIN_RULE"]
  }],
  "total": 1, "page": 1, "page_size": 1, "total_pages": 1
}
```

- `evidence[].redacted` 恒为 `true`，**不存在** `raw_secret` 之类字段；`snippet` 已脱敏。
- 缺失文件类风险可以没有 `evidence`（空数组）。
- `fingerprint`（32 hex）是风险语义身份，可用于跨扫描对比；`id` 是本次报告内的实体 ID。

`GET /reports/{id}/score` 返回同一个 `ReadinessScore` 对象（与报告里的 `score` 完全一致）。

`GET /reports/{id}/export?format=json|markdown`：

```text
content-type: application/json                      （format=json）
content-disposition: attachment; filename="repolens-672971d-<report-id>.json"
content-type: text/markdown; charset=utf-8          （format=markdown）
content-disposition: attachment; filename="repolens-672971d-<report-id>.md"
```

- **不是封套**，直接是文件内容；JSON 顶层为 `{report, ai_advice?, ai_advice_source?}`。
- `format=pdf` → `422 INVALID_REQUEST`；未知报告 → `404 REPORT_NOT_FOUND`。
- 前端用 `fetch` + `response.blob()` + `URL.createObjectURL` 下载；不要 `JSON.parse` markdown。

### 2.6 错误码（HTTP ↔ code）

| code | HTTP | 场景 |
|---|---|---|
| `INVALID_REQUEST` | 422 | 参数/查询串/JSON 校验失败、非法导出格式 |
| `INVALID_REPOSITORY_URL` | 422 | URL 形态/协议/凭据非法 |
| `UNSUPPORTED_PROVIDER` | 422 | 非 GitHub（注意：DTO 已先拦截为 `INVALID_REQUEST`） |
| `REPOSITORY_NOT_FOUND` | 404 | 不存在 / 私有 / 无权访问（**即使配置了 Token**） |
| `REPOSITORY_EMPTY` | 422 | 无可扫描文件 |
| `REPOSITORY_TOO_LARGE` | 413 | 超出体积/文件数限制 |
| `UNSAFE_ARCHIVE` | 422 | 路径穿越 / 符号链接 / 压缩炸弹 |
| `GITHUB_RATE_LIMITED` | 429 | GitHub 限流 |
| `SNAPSHOT_DOWNLOAD_FAILED` | 502 | 下载失败 / 非 ZIP / 网络错误 |
| `SCAN_NOT_FOUND` | 404 | 任务不存在 |
| `SCAN_QUEUE_FULL` | 429 | 队列满（**不会创建任务**，可稍后重试） |
| `SCAN_TIMEOUT` | 504 | 扫描超时（任务级） |
| `SCAN_INTERRUPTED` | 500 | 服务重启导致中断（任务级） |
| `SCAN_NOT_CANCELLABLE` | 409 | 终态任务无法取消 |
| `SCANNER_EXECUTION_FAILED` | 500 | 全部扫描器失败 |
| `REPORT_NOT_FOUND` | 404 | 报告不存在 |
| `FINDING_NOT_FOUND` | 404 | 风险不在该报告内 |
| `EXPORT_UNSUPPORTED` | 422 | 合法格式但无导出器 |
| `AI_NOT_CONFIGURED` | 503 | `AI_MODE=real` 未配置 / `disabled` |
| `AI_PROVIDER_FAILED` | 502 | Provider 失败（含 mock 故障场景） |
| `AI_RESPONSE_INVALID` | 502 | 输出 schema/引用校验失败 |
| `NOT_FOUND` / `METHOD_NOT_ALLOWED` / `FORBIDDEN` | 404 / 405 / 403 | 传输层 |
| `INTERNAL_ERROR` | 500 | 兜底（消息不含堆栈） |

前端建议：`4xx` 展示 `message`；`429`（`SCAN_QUEUE_FULL`/`GITHUB_RATE_LIMITED`）做退避重试；
`5xx` 展示"服务暂时不可用"并附 `request_id`。

---

## 3. 前端核心流程

```text
① POST /api/v1/scans                       → 202, 保存 task_id
② GET  /api/v1/scans/{task_id}  轮询        （或 ③）
③ GET  /api/v1/scans/{task_id}/events SSE  实时进度
④ 终态（COMPLETED/PARTIAL）→ 读取 task.report_id
⑤ GET  /api/v1/reports/{report_id}         报告概览（技术栈/覆盖率/评分/风险分布）
⑥ GET  /api/v1/reports/{report_id}/findings?page=1&page_size=20&severity=HIGH
⑦ GET  /api/v1/reports/{report_id}/score   评分与扣分明细
⑧ POST /api/v1/reports/{report_id}/ai      生成 AI 建议（可选，失败不影响报告）
⑨ GET  /api/v1/reports/{report_id}/ai      查询 AI 状态/建议
⑩ GET  /api/v1/reports/{report_id}/export?format=json|markdown  下载
```

最小可用前端状态机：

```text
idle → submitting(202) → polling|streaming → completed(report_id) → report-loaded
                                          ↘ failed(error_code) / cancelled
```

`PARTIAL` 也是"完成"：有 `report_id`，但 `score.final_score === null`，
UI 必须显示"扫描不完整，未给出正式评分"，不能显示 0 分或 100 分。

---

## 4. SSE

### 4.1 连接

```js
const es = new EventSource(`/api/v1/scans/${taskId}/events`);
```

- 响应头：`content-type: text/event-stream; charset=utf-8`、`Cache-Control: no-cache, no-transform`、
  `X-Accel-Buffering: no`、`Connection: keep-alive`。
- 未知任务：先返回 `404` JSON 封套（`SCAN_NOT_FOUND`），**不会**是空的 200 流。
- 第一帧永远是当前状态快照；随后推送增量；心跳为注释帧（每 15s）：
  `: heartbeat 2026-11-26T11:55:56Z`。
- 终态帧发出后服务端关闭连接（`EventSource` 会尝试重连，请调用 `es.close()`）。

### 4.2 事件名（`event:` 字段）

`scan.started`、`scan.progress`、`scan.completed`、`scan.partial`、`scan.failed`、
`scan.cancelled`、`heartbeat`（心跳以 `:` 注释形式，不产生 `event:` 行）。

### 4.3 帧格式（真实抓取）

```text
id: 16
event: scan.completed
data: {"event":"scan.completed","task_id":"3ed2e60f-c085-41b4-82b2-91e4af3be6fa",
       "status":"COMPLETED","progress":100,"sequence":16,"message":null,
       "report_id":"bd3b4d69-eb7e-46b4-8537-13c0280cf3ed","error_code":null,
       "timestamp":"2026-11-26T11:55:56Z"}
```

（真实响应中 `data:` 是一行 JSON，此处折行仅为排版。）

payload 字段：`event`、`task_id`、`status`、`progress`(0–100)、`sequence`（单调递增）、
`message`、`report_id`、`error_code`、`timestamp`。

- `scan.completed` / `scan.partial`：必带 `report_id`；`status` 与事件名一致。
- `scan.failed`：必带 `error_code`（如 `SCAN_TIMEOUT`、`UNSAFE_ARCHIVE`）。
- `scan.started`：必定不是 `QUEUED`。
- `id:` 是 `sequence`，但**后端不实现 `Last-Event-ID` 历史回放**。

### 4.4 断线恢复与降级

- 重连后服务端**先发当前状态快照**：若已终态，立即发一帧终态并关闭 → 不会丢终态。
- 不接受 `Last-Event-ID` 回放；前端重连只需重新订阅，用首帧覆盖本地状态。
- 进度可能因快照/增量交错而"跳变"，前端展示时取 `max(已显示, 新值)`。
- 轮询降级：若 3 次重连失败或环境不支持 SSE，改为每 1s `GET /scans/{id}`，
  终态判断同 §2.4（`COMPLETED/PARTIAL/FAILED/CANCELLED`）。

---

## 5. AI

- **当前是 Mock 模式**（`AI_MODE=mock`）。真实模型接入属于 BE-11，本版本**不会**调用外部 LLM。
- 响应里必须展示的来源标识：
  - `provider_mode == "mock"`
  - `simulated == true`
  - `model == "repolens-mock-advice-1"`
- UI 要求：**禁止**把 mock 结果呈现为"真实模型分析"。建议固定横幅：
  "模拟（Mock）建议：由 RepoLens 本地模拟器生成，非真实模型输出"。
  导出文档（Markdown）中也已有 `Simulated output` 标记，请勿在前端二次改写。
- AI 状态（`status`）：`NOT_CONFIGURED` | `NOT_REQUESTED` | `GENERATING` | `COMPLETED` | `FAILED`。
  HTTP 接口不返回 `GENERATING`（请求本身是同步的）。`GET /ai` 的 404 有两种：
  报告不存在 → `REPORT_NOT_FOUND`；报告存在但从未生成建议 → `NOT_FOUND`。请按 `code` 区分。
- 生成：`POST /reports/{id}/ai`，body 可省略或 `{"force_regenerate": false}`。
  重复请求返回同一条建议（同一 `id`）；`force_regenerate=true` 才会重新生成。
- 不可用/失败的处理：
  - `503 AI_NOT_CONFIGURED`（`AI_MODE=disabled` 或 `real` 未配置）→ 隐藏 AI 模块，展示"AI 建议未启用"。
  - `502 AI_PROVIDER_FAILED` / `502 AI_RESPONSE_INVALID` → 展示失败原因与"重试"按钮。
  - **任何 AI 失败都不影响报告、风险与评分**；不要因此把页面上锁。
- AI 建议只能引用该报告内真实的 `finding_id`；`related_finding_ids` 可直接用于跳转风险详情。
- 不完整报告的建议会在 `limitations` 中声明覆盖率限制，UI 需原样展示。

真实响应（Mock，已截断）：

```json
{
  "id": "9b8223ee-…", "report_id": "bd3b4d69-…",
  "status": "COMPLETED", "model": "repolens-mock-advice-1", "prompt_version": "1.0.0",
  "provider_mode": "mock", "simulated": true,
  "summary": "Deterministic scan of github:1945034 at commit 672971d66a2e: the deterministic readiness score is 97/100 (READY); 4 find…",
  "recommended_environment": {"language_runtime": "python", "package_manager": "uv",
                              "system_dependencies": [], "env_variables": [],
                              "setup_commands": ["uv sync"], "notes": "…"},
  "remediation_plan": [{"priority": "MEDIUM",
                        "title": "…",
                        "description": "…",
                        "related_finding_ids": ["ac834ee2-65ed-5a27-9ebe-101903e287ca"],
                        "affected_files": ["README.md"]}],
  "coding_prompt": "…",
  "limitations": ["…", "…"],
  "error_code": null,
  "created_at": "2026-11-26T11:56:02Z"
}
```

`GET /reports/{id}/ai?mode=mock|real` 可按模式查询；默认返回最近一条。

---

## 6. 扫描报告语义

| 概念 | 语义（前端展示要点） |
|---|---|
| 固定 Commit SHA | 扫描锚定一个 40 位 SHA（`report.commit_sha`）。报告只覆盖该 commit 的快照，**不含**未提交文件与 Git 历史。 |
| 规则版本 | `rule_version` / `engine_version` / `scoring_version` / `scan_policy_version` + `scan_config_hash`。版本变化会使缓存失效；跨版本比较分数需谨慎。 |
| 风险等级 `severity` | `CRITICAL` `HIGH` `MEDIUM` `LOW` `INFO`（扣分基数 40/20/8/3/0） |
| 置信度 `confidence` | `HIGH` `MEDIUM` `LOW`（系数 1.0/0.5/0.0） |
| 规则状态 `rule_results[].status` | `PASS` `FAIL` `NOT_APPLICABLE` `NOT_EVALUATED`。`NOT_APPLICABLE`=规则不适用；`NOT_EVALUATED`=未能完成检测（必然导致覆盖率不完整）。两者**不可**互换展示。 |
| 评分等级 `readiness_level` | `READY` ≥90；`MOSTLY_READY` 75–89；`NEEDS_REMEDIATION` 60–74；`NOT_READY` 0–59；`UNKNOWN`（无正式分数） |
| 维度 | `COMPLETENESS` 0.30 / `PLATFORM` 0.20 / `PORTABILITY` 0.20 / `SECURITY` 0.30；`applicable=false` 时 `score=null`、`effective_weight=0`（不能显示为 0 分） |
| 扣分明细 | `score.deductions[]`：`unit_deduction`（单次）、`raw_deduction`（累计）、`applied_deduction`（封顶后 `min(raw, 2×unit)`）、`capped`、`finding_ids`（可点进风险详情） |
| `UNKNOWN` 状态 | `score.provisional=true` 且 `raw_score`/`final_score` 均为 `null`。UI 显示"未评分"，并解释原因（覆盖率不足 / 引擎不可用 / 无适用维度）。 |
| 部分扫描 | `coverage.status=PARTIAL`、`unscanned_files>0`、`engine_statuses` 含 `DEGRADED`/`UNAVAILABLE`/`FAILED`、`limitations` 有说明；任务状态为 `PARTIAL`；**没有正式分数**。 |
| 安全闸 | `security_gate_triggered=true` 时总分被封顶 ≤59（`security_gate_reason` 说明原因），`raw_score` 仍保留原始值以便解释。常见于 `.env` 或源码中的 CRITICAL/HIGH 高置信凭据。 |
| 缓存命中 | 任务 `cache_hit=true` 且直接带 `report_id`。表示该 commit 已有可复用完整报告，未重新扫描；`created_at` 是**原报告**时间。 |
| 覆盖率 | `total_files = eligible + excluded`；`eligible = scanned + unscanned`；`coverage_ratio = scanned/eligible`。`skipped_reasons`/`engine_statuses`/`limitations` 用于解释"哪些工作没做"。 |

推荐的信息层级：等级与总分 → 安全闸/部分扫描横幅 → 四维扣分 → 风险列表（严重级排序）
→ 单条风险的证据位置与整改建议 → AI 建议（带 Mock 横幅）→ 版本与 commit 溯源。

---

## 7. 前端不应做的事

1. 不要调用未实现的 P2 接口（`/repositories/{id}/reports`、`/reports/compare`）。
2. 不要把 `PARTIAL` 或 `provisional` 报告渲染成 0/100 分。
3. 不要把 `NOT_APPLICABLE` 显示成 `NOT_EVALUATED`（或反之）。
4. 不要缓存 `report_id` 之外的敏感信息；证据本身已脱敏，也无需二次展示原始值。
5. 不要把 Mock 建议标注为真实模型分析，也不要隐藏 `simulated`。
6. 不要依赖 SSE 的 `Last-Event-ID` 回放；重连后用首帧覆盖本地状态。
7. 不要在导出接口上假设 JSON 封套（它是文件流）。
