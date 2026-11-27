# BE-10 报告：RepoLens 后端独立审查与系统测试

- 日期：2026-11-26
- 角色：BE-10（独立质量审查 Agent；未参与 BE-01 … BE-09 的开发与集成）
- 审查基线：`docs/development/CONTRACTS.md` V1.0（FROZEN）+ 当前 `backend/app` 源码
- 业务代码改动：**无**（仅新增 `backend/tests/audit/` 与本文件、缺陷登记表）
- 公共契约改动：**无**
- 既有测试改动：**无**（未修改任何断言、未删除用例、未跳过用例）
- 远程 Git 操作：**无**
- 真实 AI 调用：**0**（`AI_MODE=mock`；另有 stub real provider 仅用于验证 BE-11 接缝，不联网）
- 真实 GitHub 调用：**0**（全部使用离线 fixture provider / Mock Transport；BE-09 的真实 E2E 未重复执行）

> 本报告中的每个数字都来自本次实际执行；未实测的内容一律标注为 UNVERIFIED。

---

## 1. Executive Summary

| 项 | 结果 |
|---|---|
| 既有全量回归（`pytest --ignore=tests/audit`） | **1693 passed / 3 skipped / 0 failed**（29.79 s） |
| 新增独立审查测试（`tests/audit/`） | **182 个：173 passed / 9 failed**（失败=已确认缺陷证据，59.72 s） |
| Ruff / Format / pip check | 全部通过（301 files formatted） |
| 契约一致性 | **FAIL**：`UNSUPPORTED_PROVIDER` 不可达；500 响应缺 `X-Request-ID` |
| 仓库接入 / 归档安全 | **PASS**（URL、重定向、Token 边界、Zip Slip、符号链接、重复/冲突、压缩炸弹、损坏 ZIP 全部按预期拒绝） |
| 静态分析准确性 | **PASS**（四类扫描器边界样本行为与文档一致；无新增误报/漏报结论） |
| 评分正确性 | **PASS**（5 组独立手算样本 + 边界表 + 顺序无关性共 29 个用例全部吻合） |
| 持久化 / 缓存 | 复合主键与缓存语义 **PASS**；旧库结构兼容 **FAIL**（静默接受不兼容结构） |
| 任务生命周期 / 并发 | 合并、队列上限、取消、槽位释放 **PASS**；超时看门狗 **FAIL（P1）** |
| REST / SSE | **PASS**（12 个操作、封套、错误码、分页、导出、SSE 序列/心跳/重连/多订阅/慢客户端/资源释放） |
| 敏感信息脱敏 | **FAIL**（文件名中的凭据经非安全扫描器泄漏；Gitleaks 暂存目录崩溃残留） |
| AI Mock | **PASS**（17 个用例：来源标识、失败映射、并发、缓存隔离、输出脱敏、零网络） |
| 性能 / 资源 | 无异常放大（单次扫描 0.38 s、命中缓存 0.005 s、每文件 4–5 次读取、对抗性正则 0.058 s）；序号表无界增长（P3） |
| 已确认缺陷 | **8 个**：P0 = 0，P1 = 1，P2 = 5，P3 = 2 |
| 设计风险 | 6 个（极简仓库 100 分、未知技术栈 94 分、坏清单导致无分数、README 缺失语义、排除模式、健康检查建库） |
| 未验证事项 | 6 个（真实限流、真实慢网络 SSE、磁盘故障、真实 LLM 组合、存量旧库、大规模仓库） |

**结论：`REMEDIATION_REQUIRED`。** 系统在功能与契约主体上是真实可运行的：12 个 API、27 条规则、确定性评分、复合主键、缓存与 SSE 全部按冻结契约工作，四类扫描器在人工边界样本上没有发现新的误报/漏报。但存在 1 个 P1（扫描超时没有独立看门狗，任务可能永久停在 `SCANNING` 并占住并发槽位）以及 5 个 P2（旧库结构静默不兼容、文件名凭据泄漏、Gitleaks 明文暂存残留、重复 GitHub API 调用、500 响应缺少请求关联）。这些问题不改变「核心链路可运行」的判断，但按 §18 的优先级定义属于必须修复的范畴。

---

## 2. 实际审查范围

### 2.1 环境

| 项 | 值 |
|---|---|
| 宿主机 | Linux（CNB Docker DinD） |
| 镜像 | `repolens-api:dev`（审查开始时本地不存在，按**既有** `backend/Dockerfile` 构建一次，未修改任何构建配置） |
| 容器运行方式 | `docker compose run --rm --no-deps api …`（每个用例独立临时容器；未启动/重启常驻开发容器，审查开始时也不存在常驻容器） |
| Python / Gitleaks | 3.12.16 / 8.30.1（镜像内实测） |
| 数据库 | 每个用例独立 `tmp_path` SQLite（WAL），未触碰任何开发数据库 |
| AI | `AI_MODE=mock`；零真实调用 |
| 网络 | 默认零外网；GitHub 由离线 fixture provider 替换（仅替换网络层，归档校验/索引/扫描/评分/持久化全部走生产实现） |

### 2.2 阅读的源码与文档

- `docs/development/CONTRACTS.md`、`AGENT_OWNERSHIP.md`、`BACKEND_INTEGRATION_GUIDE.md`、`BE-09_REPORT.md`（重点：BE-INT-001/004/007/008、已知限制、测试结果）。
- `backend/app` 全部模块（约 27 k 行）：domain 模型/端口/规则/评分，infrastructure（provider、storage、security、persistence、cache、llm），application（orchestration、services、ai、export），api（routes/schemas/deps），composition 与 main。
- 未重复 BE-00 的基础设施调研。

### 2.3 新增审查资产

| 文件 | 内容 |
|---|---|
| `backend/tests/audit/support.py` | 隔离配置、可替换扫描器/运行时限制的组件工厂、多仓库离线 Provider、字节级 ZIP 构造器 |
| `test_a01_contract.py` | 路由清单、封套、状态码/错误码矩阵、DTO 字段、URL 形态、分页、导出、request-id |
| `test_a02_archive_security.py` | URL 安全、Zip Slip、符号链接/特殊文件、重复/冲突、声明大小撒谎、压缩炸弹、损坏 ZIP、Unicode/大小写冲突、inventory 分类、MockTransport 重定向与 Token 边界 |
| `test_a03_scanners.py` | 极简/纯文档/无 README/坏清单/库与应用的区分/Monorepo/未知技术栈、Windows 兼容、硬编码路径、敏感信息与跨引擎去重 |
| `test_a04_scoring.py` | 5 组独立样本、封顶、去重、顺序无关、权重归一、安全闸、分档边界、provisional |
| `test_a05_persistence.py` | 复合主键跨报告隔离、扣分引用、导出隔离、级联删除、原子回滚、缓存指针、并发写入、PRAGMA、旧库兼容 |
| `test_a06_lifecycle.py` | 合并、队列上限、排队/运行取消、协作式超时、非协作超时、关机终态、重启恢复、终态不可逆 |
| `test_a07_api_sse.py` | REST 往返、SSE 序列/心跳/重连/多订阅/慢客户端/断开释放、500 请求头 |
| `test_a08_redaction.py` | 全链路凭据标记检查（报告/API/SSE/导出/DB/WAL/日志/工作目录/AI 上下文）、文件名凭据、staging 残留、Prompt Injection、Markdown 注入、Settings repr |
| `test_a09_ai_mock.py` | Mock 来源标识、失败映射、并发、缓存隔离、输出脱敏、BE-11 接缝、零网络 |
| `test_a10_resources.py` | 扫描耗时/缓存收益、每文件读取次数、对抗性正则、AI 缓存上限、序号表、Provider 调用次数 |
| `test_a11_engineering.py` | 分层依赖、测试替身、未完成代码、唯一指纹/评分实现、27 条规则、无真实 SDK |

---

## 3. 原有回归测试结果

命令（排除新增审查目录，用于与 BE-09 基线对比）：

```bash
docker compose run --rm --no-deps api pytest --ignore=tests/audit
# 1693 passed, 3 skipped, 2 warnings in 29.79s

docker compose run --rm --no-deps api ruff check app tests
# All checks passed!

docker compose run --rm --no-deps api ruff format --check app tests
# 301 files already formatted

docker compose run --rm --no-deps api pip check
# No broken requirements found.
```

- 与 BE-09 报告的 1693/3/0 一致，**未发现回归**。
- `3 skipped` 仍为：BE-02 live smoke 1 个 + BE-09 真实 GitHub E2E 2 个（默认关闭）。本次审查按约束**未执行**真实 GitHub E2E。
- 说明：`pytest -q` 会与 `pyproject.toml` 中的 `addopts = "-q"` 叠加成 `-qq`，从而**吞掉最后的汇总行**；审查时改用单 `-q`（即默认 addopts）获取汇总数字。

---

## 4. 独立审查测试结果

```bash
docker compose run --rm --no-deps api pytest tests/audit
# 9 failed, 173 passed, 1 warning in 59.72s
```

| 模块 | 用例 | 通过 | 失败 |
|---|---|---|---|
| A01 契约 | 13 | 12 | 1（UNSUPPORTED_PROVIDER） |
| A02 归档安全 | 45 | 45 | 0 |
| A03 静态分析 | 18 | 18 | 0 |
| A04 评分 | 29 | 29 | 0 |
| A05 持久化 | 15 | 13 | 2（旧库结构） |
| A06 生命周期 | 10 | 9 | 1（看门狗） |
| A07 API/SSE | 11 | 10 | 1（500 请求头） |
| A08 脱敏 | 8 | 6 | 2（文件名凭据、staging 残留） |
| A09 AI Mock | 17 | 17 | 0 |
| A10 性能/资源 | 6 | 4 | 2（序号表、重复 API 调用） |
| A11 工程质量 | 10 | 10 | 0 |
| **合计** | **182** | **173** | **9** |

失败的 9 个用例全部是**按设计保留的缺陷证据**（断言的是契约/期望行为，不是当前行为），未使用 `xfail`/`skip`，未放宽断言。修复后这些用例应转绿，可作为验收标准。

---

## 5. 契约一致性审查（A01）

| 检查项 | 结论 | 证据 |
|---|---|---|
| 21 个公共枚举 / 序列化值 | PASS | `test_report_payload_matches_the_frozen_schema`、任务/事件字段 |
| 公共 DTO 字段与可空约束 | PASS | `Report`/`ScanTask`/`Finding`/`ReadinessScore` 字段齐全，`ai_status=NOT_REQUESTED` |
| REST 路由（11 路径 / 12 操作） | PASS | `test_openapi_exposes_exactly_the_frozen_routes`；P2 路由未出现在 OpenAPI |
| `ApiEnvelope` | PASS | 成功/失败同一结构 `{code,message,data,request_id}`；错误 `data=null` |
| HTTP 状态码 / 错误码 | **部分 FAIL** | 404/405/409/422/429/502/503 均正确；`UNSUPPORTED_PROVIDER` 不可达（P3），500 缺 `X-Request-ID`（P2） |
| 分页与筛选 | PASS | `page/page_size` 边界（0/101 → 422）、`total_pages=ceil`、空页语义 |
| SSE 事件与帧 | PASS | 见 §12 |
| 任务状态机 | PASS | 状态约束、终态不可逆、重启置 `FAILED/SCAN_INTERRUPTED` |
| 报告版本信息 | PASS | 5 个版本字段 + `scan_config_hash`（64 hex），缓存键 8 项全参与 |
| 评分规则 / 权重 / 精度 | PASS | 见 §8 |
| 覆盖率语义 | PASS | `total=eligible+excluded`、`eligible=scanned+unscanned`、`COMPLETE` 需引擎全 OK |
| AI Mock 来源标识 | PASS | `provider_mode=mock` / `simulated=true` / `model=repolens-mock-advice-1` |
| 缓存与强制重扫 | PASS | 见 §10 |

**关键偏差**

1. **`UNSUPPORTED_PROVIDER` 不可达（BE-AUD-007，P3）**。实际请求 `https://gitlab.com/owner/repo`：HTTP 422，`code=INVALID_REQUEST`，`message="Request validation failed (body.repository_url: value_error)"`，`data=null`，`request_id` 正常回写。冻结契约 §6.4 把该 code 定义为「非 GitHub」场景；由于同为 422，客户端仅凭 code 无法区分。另有 7 种 URL 形态（`http://`、路径段不为 2、lookalike 域名等）同样塌缩为 `INVALID_REQUEST`。
2. **500 响应缺 `X-Request-ID`（BE-AUD-006，P2）**。契约 §6.1 要求「响应头始终含 `X-Request-ID`」；兜底 500 由 Starlette `ServerErrorMiddleware` 在用户中间件之外生成，因此既无响应头，响应体里的 `request_id` 也是新生成的 UUID（与请求无关）。
3. **BE-INT-007（导出文件名两套风格）**：HTTP 实际返回 `repolens-<sha7>-<report-id>.json/.md`，`Content-Disposition`/扩展名均正确。仅命名风格不统一，按任务要求维持 **P3 观察**，未列入缺陷表，不扩大为核心缺陷。

---

## 6. 仓库接入与归档安全（A02）

### 6.1 URL 安全（`parse_github_url` + Provider）

| 场景 | 结果 |
|---|---|
| 非 GitHub 域名 / 伪装域名（`github.com.evil.example`、`github.com@evil.example`） | 拒绝（422，UNSUPPORTED/INVALID） |
| 用户名密码混淆（`user:pass@github.com`） | 拒绝，`INVALID_REPOSITORY_URL` |
| 非标准端口（`:8443`） | 拒绝 |
| URL 编码绕过（`%2e%2e`） | 拒绝（`url_percent_encoded`） |
| 路径穿越（`/owner/../repo`、`/owner/./repo`） | 拒绝 |
| 查询串 / 片段 / 空白 / 控制字符 / 超长 | 拒绝 |
| 协议降级（`http://`、`ftp://`） | 拒绝 |
| IPv6 字面量 | 拒绝 |
| 大小写归一、`www.` 归一、`.git` 后缀（含尾斜杠） | 归一为 `https://github.com/<lower>/<lower>`（正确行为，非缺陷） |
| 恶意重定向 | **实测拒绝**：302 指向 `evil.example` → `SNAPSHOT_DOWNLOAD_FAILED`（reason=`untrusted_redirect`），且**不会向该主机发起连接**；`http://`、带凭据、`:8443`、lookalike 域名、`//host` 六种目标全部拒绝；合法 `codeload` 目标放行 |
| 归档下载携带 Token | **不携带（实测）**：配置 `GITHUB_TOKEN` 时 API 请求带 `authorization`，归档/重定向请求均**不带**；拒绝的主机收不到任何请求 |
| 配置 Token 后私有仓库 | 仍然拒绝：`_parse_metadata` 见 `private=true` 直接 `REPOSITORY_NOT_FOUND` |

### 6.2 归档安全（`SafeArchiveReader`）

| 场景 | 结果 |
|---|---|
| Zip Slip（`../`、`/etc/passwd`、`root/./x`、`root//x`） | `UNSAFE_ARCHIVE`（reason 分别正确） |
| 反斜杠 / Windows 盘符 | 拒绝 |
| 大小写与 Unicode 变体（`README.md`/`readme.md`、NFC/NFD `café.md`） | **5 个文件全部独立保存，无覆盖**（实测） |
| 符号链接 / FIFO / 字符设备 | 拒绝（`_check_member_type`） |
| 重复条目 | 拒绝（`duplicate_path`） |
| 文件与目录冲突（`a` 与 `a/b`） | 拒绝（`path_conflict`） |
| 多顶层目录 | 拒绝（`multiple_archive_roots`） |
| 超长路径（>1024） | 拒绝（`path_too_long`） |
| 声明大小与实际不一致 | 拒绝（`declared_size_mismatch` 或 CRC → `SNAPSHOT_DOWNLOAD_FAILED`），工作区被丢弃 |
| 压缩炸弹（9 MB 零字节，ratio ≈ 1000） | 拒绝（`suspicious_compression_ratio`），资源受控 |
| 损坏 ZIP | `SNAPSHOT_DOWNLOAD_FAILED`，无残留目录 |
| 解压后总量超限 | `REPOSITORY_TOO_LARGE`（流式累计 + 声明总量双重限制） |
| 未校验的 `extractall` | 不存在（逐成员校验 + `O_EXCL` 写入） |

### 6.3 覆盖率输入（inventory 分类）

人工构造 10 个边界文件（`.env`、`.env.example`、`.gitignore`、`.hidden_config`、无扩展名、UTF-16 BOM、`poetry.lock`、1.5 MB 截断文本、`.png`、`.zip`）：

- `.env` / `.env.example` / `.gitignore` / 隐藏文件 / 无扩展名：`eligible=True`（**没有被静默丢弃**）。
- UTF-16 BOM：识别为 `utf-16` 且可解码。
- 1.5 MB 文本：`eligible=True`、`truncated=True`（不会伪装成「完整扫描」）。
- `.png` / `.zip`：`excluded_reason=BINARY`。
- 恒等式成立：`total = Σsize`、`text_size = Σ(text)`；报告级 `total = eligible + excluded`、`eligible = scanned + unscanned`。
- 解码失败/超限/未读取的文件进入 `unscanned` + 冻结词表的原因（`DECODE_FAILED`/`TOO_LARGE`/`DEADLINE_EXCEEDED`），并使覆盖率为 PARTIAL。

**结论：PASS。** 未发现目录逃逸、符号链接跟随、重复覆盖或「应检测但未检测却计为已扫描」的情况。

---

## 7. 静态分析准确性（A03）

| 场景 | 实测 | 判定 |
|---|---|---|
| 纯文档仓库（README + docs + 图片） | `DOCUMENTATION`，PLATFORM/PORTABILITY 整维不适用 | 符合 §5.3 |
| 无 README 的应用 | CMP-001 `FAIL` HIGH/HIGH（扣 20）；CMP-002/003 记为 `NOT_APPLICABLE` | 分数未虚高；语义见 DR-4 |
| 无效 `package.json`/`pyproject.toml` | CMP-004 `NOT_EVALUATED` → coverage PARTIAL → 无正式分数 | 符合契约（DR-3 产品语义风险） |
| Python 库（`pyproject` + `src/lib/__init__.py`） | `LIBRARY`，CMP-005 `NOT_APPLICABLE` | 正确 |
| Rust 库（`Cargo.toml` + `src/lib.rs`） | `LIBRARY` | 正确 |
| Rust 二进制（`src/main.rs`） | `APPLICATION`，entrypoint 有证据 | 正确 |
| 同语言 Monorepo | 根 + `packages/a` + `packages/b`，成员标记正确 | 正确 |
| 未知技术栈（单个 `.xyz`） | `projects=[]`、`technologies=[]`，仅 CMP-001，94 READY | 见 DR-2 |
| 四种 Windows 脚本 | PLT-001…004 各 1 条，证据路径为真实文件 | 正确 |
| PowerShell 7（`#Requires -Version 7`） | PLT-003 降为 `INFO`/`MEDIUM` | 正确 |
| Windows 脚本与 POSIX 并存 | PLT-001 `LOW`/`MEDIUM` | 正确 |
| 注释/字符串里的 `taskkill` | 不报；只有同行有 spawn API 时报（证据行号精确） | 误报控制有效 |
| `darwin`/`window`/`winter` | 无 PLT 命中 | 正确 |
| URL 中的 `/Users/...`、Dockerfile `WORKDIR /home/app`、系统路径、相对路径 | 无 PTH 命中 | 正确 |
| `C:\Users\...` / `C:\tools\...` | PTH-001，前者 HIGH（用户目录），后者 MEDIUM（仅盘符） | 正确 |
| macOS/Linux home、UNC、JSON 转义、`~/`、带空格引号路径 | 分别命中 PTH-002/004/001/005 | 正确 |
| 占位符 / 环境变量引用（`.env.example`、`os.environ`、`${TOKEN}`） | 无 SEC 命中 | 正确 |
| `tests/` 中的真实形状 AWS key | 保留（未丢弃），置信度 HIGH→MEDIUM | 符合 §10.9 |
| Gitleaks × 自定义规则 | 同一 AWS key 合并为一条，`sources=[GITLEAKS, CUSTOM_RULE]`，fingerprint 唯一 | 去重边界正确 |

**结论：PASS。** 未发现新的误报/漏报；已知的语义/策略风险（DR-2…DR-5）单独记录，未计为缺陷。

---

## 8. 评分正确性（A04）

独立手算的 5 组样本（不调用引擎内部工具，直接按 §5.2 公式计算）：

| 样本 | 输入 | 独立计算 | 引擎输出 |
|---|---|---|---|
| 1 | 1×HIGH/HIGH COMPLETENESS | 100−20=80 → raw 0.3×80+70=**94** | 94 / READY |
| 2 | 1×CRITICAL/HIGH SECURITY | 100−40=60 → raw 88 → 安全闸 → **59** | 59 / NOT_READY，gate=true |
| 3 | 同规则 3×HIGH/HIGH | min(60, 2×20)=40 → 60 → raw **88** | 88，`capped=true` |
| 4 | 同规则 2×MEDIUM/MEDIUM | unit 4×0.5=4 → raw 8 → 92 → raw **97.6** → **98** | 98（ROUND_HALF_UP 正确） |
| 5 | 1×HIGH/HIGH + PLATFORM/PORTABILITY 不适用 | 权重 0.5/0.5 → raw **90** | 90，effective_weight 0.5/0.5 |

其他已验证项：

- 权重 30/20/20/30 和 = 1.00；有效权重和 = 1.0000；`Decimal` 全程，无 float 误差。
- `ROUND_HALF_UP` 边界：89.4→89、89.5→90、74.5→75、59.5→60、0.4→0。
- 分档：90/89、75/74、60/59、0/None 全部与冻结阈值一致。
- 同规则累计上限：必须先求 max 再封顶；`applied=min(raw,2×unit)`，`capped` 标志与公式一致。
- 输入顺序无关：5 条跨维度 finding 随机打乱 6 次，`ReadinessScore` 完全一致。
- 风险去重：同 fingerprint 的 MEDIUM/MEDIUM 与 CRITICAL/HIGH 合并为一条，代表项取最严重，`deduplicated_count=1`，安全闸随后触发。
- 低置信度系数 0：CRITICAL/LOW 扣 0 分且**不**触发安全闸。
- 安全闸语义：必须是 SECURITY + CRITICAL + HIGH；COMPLETENESS 的 CRITICAL/HIGH 与 SECURITY 的 CRITICAL/MEDIUM 均不触发。
- 覆盖率不足 / 规则 `NOT_EVALUATED` / 无适用维度 → `provisional=true`，`raw/final=null`，`level=UNKNOWN`；**不存在适用维度时不会给出 100**。
- 扣分明细 `finding_ids` 全部属于本报告，`occurrence_count` 与 finding 的 occurrence 之和一致。

**结论：PASS。** 评分实现与冻结规则逐项一致，未发现计算错误、精度错误或顺序依赖。

---

## 9. 极简仓库评分语义（特别复核：octocat/Hello-World 100 READY）

审查用等价的「仅 README」fixture 端到端复现（真实管线、真实 SQLite、真实 Gitleaks）。

| # | 问题 | 实际结论 |
|---|---|---|
| 1 | 实际项目类型识别 | `DOCUMENTATION`（`projects=[{kind:DOCUMENTATION, root_path:""}]`），`technologies=[]`，`is_documentation_only=true`，`has_known_technology=false` |
| 2 | CMP-001…006 执行状态 | CMP-001 `PASS`；CMP-002/003/004/005/006 全部 `NOT_APPLICABLE`（README 存在但纯文档 → 文档类规则不适用；无项目/无生态 → 清单与入口规则不适用；纯文档 → 环境规则不适用） |
| 3 | 哪些规则 NOT_APPLICABLE | 共 **16/27**：CMP-002…006（5）+ PLT-001…006（6）+ PTH-001…005（5） |
| 4 | 哪些维度参与计算 | COMPLETENESS 与 SECURITY（各 0.5）；PLATFORM/PORTABILITY `applicable=false`、`score=null`、`effective_weight=0` |
| 5 | 是否完全符合冻结规则 | **是**。§5.3 规定 PLATFORM/PORTABILITY 仅在 `is_documentation_only` 时不适用；§5.2 第 6 步要求按比例归一（0.3/0.6=0.5、0.3/0.6=0.5）；无风险 → 两个适用维度均 100 → raw 100 → final 100 READY；覆盖率 COMPLETE（1 个 eligible 文件全部扫描，`builtin=OK`、`gitleaks=OK`） |
| 6 | 是否存在「未知项目被误判为不适用」 | 本样本没有：`DOCUMENTATION` 有明确证据（仅文档/中性文件，无任何代码或清单）。但存在相邻风险：**完全无法识别技术栈**的仓库（`projects=[]`、`technologies=[]`）不会被标记为「未知」，只按缺 README 扣 20 分 → **94 READY**（见 DR-2） |
| 7 | 可能造成的产品误导 | ① 用户可能把 100 READY 理解为「工程质量全面优秀」，而实际上 16 条规则从未运行、两个维度被整体排除；② 对「只有 README 的仓库」与「完整工程」给出同样的等级标签；③ 「无风险」= 无 finding，不等于「已检查所有方面」 |
| 8 | 是否需要在报告中补充适用性或扫描范围说明 | **需要（设计风险，非实现缺陷）**。报告已经包含可解释性数据（`dimensions[].applicable`、`rule_results[].status`、`coverage.engine_statuses`），但缺少一句面向用户的适用性/范围声明。建议在报告（或前端）增加：不适用维度列表、`NOT_APPLICABLE` 规则数、`is_documentation_only`/`has_known_technology` 标识，以及「该分数仅覆盖已执行规则」的提示 |

**判定：DESIGN_RISK（DR-1）。** 不虚构评分错误：实现与冻结规则完全一致；问题在「分数语义的对外表达」。同类结论适用于「纯文档仓库」和「未知技术栈仓库」（后者更值得关注，因为连项目类型都识别不出来，却仍给出 94 READY 且没有任何限制说明）。

---

## 10. 持久化与缓存（A05）

### 10.1 复合主键（BE-INT-001 复核）——PASS

- 同一 commit 强制重扫生成 R1/R2，两份报告包含**相同 Finding ID 与 fingerprint**（`uuid5(fingerprint)` 的确定性行为）。
- `GET /reports/R1/findings/{id}` 与 `/reports/R2/findings/{id}` 均 200，返回各自报告内的记录。
- 仅存在于 R2 的 finding 在 R1 下查询 → 404 `FINDING_NOT_FOUND`（不跨报告串读）。
- 扣分明细 `finding_ids` ⊆ 本报告 findings；导出 JSON 只含本报告 findings；Markdown 只含本报告规则。
- 级联删除 R2 后：`report_scores`/`findings`/`ai_advices`/`report_cache_entries` 中 R2 行全部为 0，R1 完好且仍可查询。
- 物理层面：`findings` 主键为 `(report_id, id)`，`UNIQUE(report_id, fingerprint)`；`get_finding` 用映射主键读取，与列序解耦。

### 10.2 原子事务与不可变性——PASS

- `report.save` 在**同一事务**内写 header + score + findings；构造「同一 Finding ID 出现两次（fingerprint 不同）」使第二条插入失败 → 整份报告回滚：`reports`/`report_scores`/`findings` 均无残留（实测）。
- 缓存写失败（注入 `store()` 异常）不影响已持久化报告：任务仍 `COMPLETED`，报告可读。
- 报告重复写入同一 `report.id` → `ReportAlreadyExistsError`（既有回归保留）。
- 报告行缺失 score 行 → `ReportCorruptionError`（fail-closed，不返回残缺报告）。

### 10.3 缓存语义——PASS

| 步骤 | 实测 |
|---|---|
| 首次扫描 | 新报告 R1，`cache_hit=false` |
| 同 commit 再提交 | `cache_hit=true`、`report_id=R1`，无新报告 |
| `force_rescan=true` | 新报告 R2，`cache_hit=false` |
| 之后普通提交 | 命中并返回 R2 |
| PARTIAL 报告 | **不入缓存**：再次提交 `cache_hit=false`，重新扫描 |
| 缓存键 | 8 项全部参与；`Report.is_cacheable` = COMPLETE ∧ !provisional ∧ final≠null；键与报告归属不一致时拒绝 |
| 指针悬空 | 删除被缓存报告后，下次提交不返回悬空指针（重新扫描） |

### 10.4 并发与 PRAGMA——PASS

- 6 个线程并发 `report.save` 全部成功（进程内写锁串行化），无 `database is locked`。
- 每条连接的 `foreign_keys=1`、`journal_mode=wal`、`busy_timeout=5000`。

### 10.5 数据库版本——**FAIL（BE-AUD-002）**

- `initialize()` = `create_all`（对已存在表无操作）+ `schema_meta.schema_version` 相等校验。
- BE-INT-001 把 `findings` 从「`id` 全局主键」改成「`(report_id, id)` 复合主键」，但 `SCHEMA_VERSION` 仍为 `1.0.0`，也没有任何结构自检。
- 实测：人为构造「`schema_version=1.0.0` + 旧 `findings` 主键」的数据库 → 启动**静默通过**；随后同 commit 的第二份报告写入失败（`SQLITE_CONSTRAINT_PRIMARYKEY` → `PersistenceError: database operation failed: report.save`），且既有报告数据仍留在库中。
- 影响范围：仅限 BE-INT-001 修复前初始化过的数据库（本环境卷为空，不存在存量；但升级场景真实存在）。本阶段不引入迁移框架，建议 fail-fast + 明确重建提示（见缺陷表）。

---

## 11. 并发及生命周期（A06）

| 检查 | 结果 |
|---|---|
| 最大并发扫描数 | 由 `SCAN_MAX_CONCURRENT` 个 worker 协程严格控制；实测 `max_concurrent=1` 时同一时刻只有一个 `SCANNING` |
| 最大等待队列 | `SCAN_MAX_QUEUED` 为队列容量；第 3 个**不同仓库**提交返回 429 `SCAN_QUEUE_FULL`，且**未创建任务行**（DB 计数断言） |
| 相同仓库并发提交 | 同一 repo+commit 的并发提交合并为同一 task_id（实测 2 次提交返回同一任务），只产生 1 份报告 |
| `force_rescan` 与运行中任务 | 仍合并到运行中任务（不重复扫描），成功后生成新报告并更新缓存指针 |
| 取消排队任务 | 202 → 轮询至 `CANCELLED`，`report_id=null`、`finished_at` 非空；运行中的任务不受影响 |
| 取消运行中任务 | 202 → `CANCELLED`；协作式扫描器在 ~20 ms 内观察到令牌（`finished=0`）；快照/临时目录为空；下一个扫描正常完成 |
| 任务超时（协作） | 1 s 截止 → `FAILED` + `SCAN_TIMEOUT`，无报告，资源清理，下一任务可执行 |
| 任务超时（非协作） | **FAIL**：截止 + 1.5 s 后仍 `SCANNING`，槽位未释放（BE-AUD-001） |
| 应用关闭与准入竞争 | 关闭时先置 `_accepting=false` 再取准入锁，已在临界区的提交完成后再排空；关闭后提交被拒绝 |
| 关闭时的在途任务 | TestClient 退出（触发 lifespan shutdown）后任务进入 `CANCELLED`/`FAILED`，`finished_at` 非空、无报告、工作目录为空 |
| Gitleaks 子进程回收 | 现有回归（`/proc` 扫描）+ 本次“扫描后工作目录为空”均通过；引擎按 `SIGTERM → 0.5 s → SIGKILL → wait()` 回收 |
| 临时目录清理顺序 | 线程存活时延迟到 `on_idle`；正常路径 finally 立即释放；实测无残留 |
| 并发槽位释放 | 取消/超时/正常完成三种路径下，后续任务均可启动（协作式场景） |
| 终态不可逆 | 终态任务再 `update` → `IllegalTaskTransitionError`；`SCANNING → FETCHING` 回退被拒绝 |
| 重启遗留任务 | 重启后 `FAILED` + `SCAN_INTERRUPTED`、`report_id=null` |

---

## 12. API 与 SSE（A07）

- 12 个操作全部可达；未知路由 404 `NOT_FOUND`、方法不允许 405 `METHOD_NOT_ALLOWED`、非法 UUID 422 `INVALID_REQUEST`，错误均带 `request_id`。
- 成功/失败封套结构一致；`X-Request-ID` 合法时回显、非法时重新生成（普通响应）。
- 分页：`page=0`/`page_size=0`/`page_size=101`/非法枚举 → 422；越界页返回空 items 且 `total_pages` 正确。
- 导出：JSON 顶层 `{report, ai_advice?, ai_advice_source?}`（无建议时两个可选键均不出现，与联调指南一致）；`format=pdf` → 422 `INVALID_REQUEST`；未知报告 → 404；`Content-Disposition` 与扩展名正确。
- `GET /reports/{id}/ai` 的两种 404 可区分：无建议 → `NOT_FOUND`，无报告 → `REPORT_NOT_FOUND`。
- **500 响应**：`code=INTERNAL_ERROR`、消息不含堆栈，但缺 `X-Request-ID`（BE-AUD-006）。

SSE 实测：

| 场景 | 结果 |
|---|---|
| 终态回放 | 1 帧 `scan.completed`，`report_id` 正确，随后关闭；响应头 `text/event-stream`、`Cache-Control: no-cache, no-transform`、`X-Accel-Buffering: no` |
| 扫描中订阅 | 首帧为当前状态快照，随后增量；`progress` 单调不减；`id(sequence)` 严格递增且不重复；末帧 `scan.completed` |
| 中途订阅 / 断线重连 | 重连后首帧即当前状态；已终态时立即发终态并关闭（不依赖 Last-Event-ID） |
| 多订阅者 | 两个订阅者都收到终态帧（EventBus fan-out） |
| 慢订阅者 | 有界队列（64）丢弃最旧进度帧，但**终态帧永不丢失**（实测 queue_size=4 时仍收到终态） |
| 心跳 | `heartbeat=0.2 s` 时出现 `: heartbeat …` 注释帧，且终态仍为最后一帧 |
| 订阅关闭 / 资源释放 | 流结束后 `total_subscribers == 0`；客户端提前断开后也回到 0 |
| 不持有数据库 Session | 流式期间普通请求（`/health`）正常返回；`load_task` 使用短事务（`call_sync`） |

---

## 13. 全链路敏感信息脱敏（A08）

使用唯一标记的人工无效凭据（`sk-…`、`AKIA…`、`ghp_…`、数据库密码）放入源码、`.env`、README、文件名，检查：

| 出口 | 结果 |
|---|---|
| Finding 序列化 / Evidence | PASS：`redacted=true`，无 `raw_secret` 字段，只有 HMAC（≥16 hex） |
| 任务 JSON / SSE | PASS：无标记 |
| 报告 / findings / score API | PASS：无标记（除下述文件名场景） |
| JSON / Markdown 导出 | PASS：无标记；Markdown 对 `<script>`、`javascript:` 做了转义（`\<script\>` 可见，原始标签不存在） |
| SQLite 主文件 + `-wal` | PASS：原始字节中无标记（不含文件名场景） |
| 应用日志（fd 级捕获 stdout/stderr） | PASS：无标记（含 `.env` 扫描、Gitleaks 运行） |
| Gitleaks 临时报告 | 不存在落盘报告（`--report-path -`，内存有界解析）；扫描后工作目录为空 |
| AI 输入上下文 | PASS：仓库正文（含 Prompt Injection 语句）**结构上不进入** prompt；`constraints.untrusted_data_notice` 存在；`neutralisations=0`（因为没有仓库文本被复制进去），独立 sanitizer 能中和指令式文本 |
| AI Mock 输出 / 存储 | PASS：模型输出中的凭据形状文本在入库前被替换为 `<REDACTED>`，并写入 limitations |
| HMAC Key 管理 | PASS：`SecretStr`，`repr(settings)` 不含 key/token/api_key；生产环境缺 key 拒绝启动（既有回归） |
| 配置对象 repr / 环境变量日志 | PASS：`public_dict()` 只输出布尔/数值 |
| **文件名中的凭据** | **FAIL（BE-AUD-003）**：泄漏到 `findings[PTH-001].evidence[0].file_path`、`technologies[].evidence_paths`、`projects[].technologies[].evidence_paths`，并随之进入 API/导出/DB |
| **Gitleaks 暂存目录** | **FAIL（BE-AUD-004）**：强杀后 `WORK_DIR/repolens-gitleaks-*/repo/.env` 保留明文，启动不清理 |

---

## 14. AI Mock（A09）

| 检查 | 结果 |
|---|---|
| mock 来源标识 | `provider_mode=mock`、`simulated=true`、`model=repolens-mock-advice-1`、`prompt_version=1.0.0` |
| Finding 引用 | `remediation_plan[].related_finding_ids` ⊆ 本报告 findings（实测全部命中）；`affected_files` ⊆ 证据路径 |
| 重复请求 | 返回同一 `advice.id`；`force_regenerate=true` 会重新生成但结果维度确定（同一 id、同一内容） |
| 并发生成 | 3 个并发 `generate()` → 1 次 Provider 调用、同一 advice id（按 report 加锁 + 复用） |
| 失败映射 | `provider_error`/`timeout`/`rate_limited` → 502 `AI_PROVIDER_FAILED`；`invalid_json`/`invalid_schema`/`hallucination` → 502 `AI_RESPONSE_INVALID`；失败建议入库但 `status=FAILED`、`summary=""`、`remediation_plan=[]` |
| disabled / real | 503 `AI_NOT_CONFIGURED`；real 建议 `provider_mode=real`、`simulated=false`、`summary=""`、limitations 明确“未替换 mock 内容” |
| 报告可用性 | AI 前后 `GET /reports/{id}` 与 `/score` 逐字段相等（AI 不改变静态评分） |
| Mock/Real 缓存隔离 | 复合键含 `provider_mode`/`provider`/`model`/`prompt_version`/`context_hash`；mock 与 real 各自独立的最新建议可同时存在 |
| 输出脱敏 | 注入带 `sk-…` 的 finding 标题后，建议 JSON 中无标记，limitations 出现“redacted”说明 |
| 零真实网络 | monkeypatch `socket.connect/connect_ex/create_connection` 全部禁网，完整 mock 流程仍 200 |
| BE-11 接缝 | `ProviderFactory(real_provider=StubRealProvider())` → `is_available(real)=true`，`create()` 返回 stub；`AIAdvisorService` 在 real 模式下产出 `simulated=false` 的建议并通过 provenance/schema/引用校验。**新增真实 Provider + 调整装配即可接入，无需重写业务模块** |

---

## 15. 性能与资源（A10，实测数字）

| 指标 | 实测 |
|---|---|
| 单次扫描（6 文件 fixture，含真实 Gitleaks） | **0.382 s** |
| 命中缓存后的任务 | **0.005 s**（约 76× 收益） |
| 报告 JSON 体积 | **10 535 B** |
| 每文件读取次数（README/Dockerfile/清单/源码） | **4–5 次**（完整性、平台、可移植性、安全、Gitleaks staging 各一遍），无病态放大 |
| 对抗性正则（11 个样本：2 万字符、`=`×2 万、长 token、PEM、UNC、`~/`…） | 全部合计 **0.058 s**，无灾难性回溯 |
| 临时目录 | 扫描结束后 `snapshots/`、`tmp/`、`repolens-gitleaks-*` 均为空 |
| AI 缓存 | LRU 上限 128（写入 300 条后 `len ≤ 128`） |
| SSE 订阅队列 | 有界 64，慢客户端丢进度不丢终态 |
| Gitleaks 输出 | 有界缓冲（stdout 8 MB / stderr 64 KB），溢出即降级 |
| 事件序号表 | **无界增长**（BE-AUD-008，P3） |
| GitHub API 调用/次扫描 | **4 次（2×metadata + 2×commit）+ 1 次下载**（BE-AUD-005，P2） |

未做大规模压力测试（按任务约束）；以上数字只代表小型 fixture，不构成容量结论。

---

## 16. 工程质量（A11）

| 检查 | 结果 |
|---|---|
| Domain 是否依赖 Infrastructure/API/Application/FastAPI/SQLAlchemy/httpx | **无**（静态扫描全部通过） |
| Fake/Stub 是否进入生产装配 | **无**（`tests.` 未被 import；生产代码无 `Fake*/Stub*` 命名） |
| 重复评分实现 | **无**：只有 `domain/scoring/{deduction,engine}.py` 计算，其他模块只消费常量（精度常量除外） |
| 重复指纹算法 | **无**：`build_fingerprint` 唯一实现在 `domain/rules/canonical.py` |
| 公共契约被绕过 | 未发现（`model_copy` 只用于测试与只读视图；状态写入统一走 `apply_update` 重新校验） |
| 未注册的规则 | 无：静态目录 27 条 = 运行时 `rule_results` 27 条（6+6+5+10） |
| 静默异常吞噬 | 有 3 处**有意** `suppress(ValueError)`/`except`（缓存写失败、AI 重复写入、`last_scanned_at` 失败），均有日志或注释，属合理设计 |
| 无意义测试 | 未新增；既有套件断言业务值而非仅 HTTP 200 |
| 硬编码服务凭据 | 无（`DEV_EVIDENCE_HMAC_KEY` 明确标注 dev-only，生产拒绝启动） |
| 不合理全局可变状态 | `Database._LOCKS`（按路径共享 RLock）是受控的进程级锁；`ScanEventPublisher._sequences` 是唯一的无界状态（P3） |
| 生产路径中的 TODO/pass/NotImplementedError | 无（`except NotImplementedError` 用于 ZIP 压缩方法兜底，非未实现功能） |

架构分层、单一装配入口（`app/composition.py`）、单一评分/聚合/指纹实现均保持完好；未发现“生产扫描调用空 Scanner”一类真实缺陷。

---

## 17. 已确认缺陷

详见 `docs/development/BACKEND_DEFECT_REGISTER.md`。摘要：

| ID | Severity | 标题 | 复现测试 |
|---|---|---|---|
| BE-AUD-001 | P1 | 扫描超时无看门狗：任务可永久停在 `SCANNING` 并占住槽位 | `test_a06_lifecycle.py::test_deadline_is_not_enforced_while_a_scanner_ignores_it` |
| BE-AUD-002 | P2 | 旧 `findings` 主键结构被静默接受，强制重扫运行期失败 | `test_a05_persistence.py::test_legacy_findings_schema_is_rejected_at_startup` 等 2 个 |
| BE-AUD-003 | P2 | 文件名中的凭据未统一脱敏，泄漏到证据/技术栈/API/DB/导出 | `test_a08_redaction.py::test_credentials_in_a_file_name_are_redacted_in_every_output` |
| BE-AUD-004 | P2 | Gitleaks 暂存目录崩溃后残留明文，启动不清理 | `test_a08_redaction.py::test_stale_gitleaks_staging_directory_is_removed_at_startup` |
| BE-AUD-005 | P2 | 每次扫描重复调用 metadata/commit 接口，限流容量减半 | `test_a10_resources.py::test_provider_metadata_is_resolved_once_per_scan` |
| BE-AUD-006 | P2 | 兜底 500 响应缺 `X-Request-ID`，request_id 不可关联 | `test_a07_api_sse.py::test_internal_error_response_carries_the_request_id_header` |
| BE-AUD-007 | P3 | `UNSUPPORTED_PROVIDER` 不可达（BE-INT-008 复核） | `test_a01_contract.py::test_unsupported_provider_error_code_is_reachable` |
| BE-AUD-008 | P3 | 事件序号表按任务无界增长 | `test_a10_resources.py::test_event_publisher_forgets_finished_tasks` |

---

## 18. 设计风险及已知限制

### 18.1 设计风险（6）

| ID | 风险 | 建议 |
|---|---|---|
| DR-1 | 极简/纯文档仓库 100 READY：16/27 规则 `NOT_APPLICABLE`、2/4 维度整维排除、权重归一为 0.5/0.5 | 不改分数；在报告/UI 增加适用性与范围说明（不适用维度、N/A 规则数、`is_documentation_only`） |
| DR-2 | 未知技术栈仓库 94 READY，且没有任何“技术栈未识别”的限制说明 | 把 `has_known_technology=false` 转成 `coverage.limitations` 或报告字段 |
| DR-3 | 单个不可解析清单（如坏掉的 `pyproject.toml`）使整份报告 `PARTIAL`、无正式分数 | 契约正确；产品需明确展示“哪些规则未评估”，避免只显示 UNKNOWN |
| DR-4 | README 缺失时 CMP-002/003 记为 `NOT_APPLICABLE` 而非 `NOT_EVALUATED`，覆盖率仍 COMPLETE | 契约负责人确认语义；CMP-001 已扣分，分数不虚高 |
| DR-5 | 排除模式按任意目录名匹配（`bin/`、`build/`、`dist/`、`target/`、`obj/`、`vendor/`），可静默排除真实源码（Rust `src/bin/`） | 增加白名单或输出被排除路径清单 |
| DR-6 | 健康检查用独立连接打开（不存在的）数据库文件并执行 `PRAGMA journal_mode=WAL`，可能创建空库并误报 `ok` | 只读打开或先判存在 |

### 18.2 已知限制（BE-09 已声明，本次确认仍在）

单 worker；线程不可强杀；无迁移框架；`total_files` 为下界；real AI 不可用；导出文件名两套风格；P2 接口未实现；重启无法续跑；`Report.ai_status` 恒为 `NOT_REQUESTED`。

### 18.3 未验证（6）

真实 GitHub 限流/重定向长期行为；多客户端慢网络 SSE；`WORK_DIR` 只读/磁盘写满；真实 LLM 超时/重试/限流组合；存量旧库是否存在；接近上限的大规模仓库耗时与内存。

---

## 19. 待修复建议（按优先级）

1. **P1 — 看门狗**：`DefaultScanPipeline.run` 用 `timeout + abandon_grace` 包裹 `_execute`，超时写 `FAILED/SCAN_TIMEOUT`、`request_cancel()`、把快照释放交给 `ThreadTracker.on_idle`、立即释放槽位。不要改扫描器。
2. **P2 — 旧库自检**：提升 `SCHEMA_VERSION` 或启动时校验 `findings` 主键包含 `report_id`；不匹配 fail-fast 并提示重建。
3. **P2 — 出口层路径脱敏**：把 `sanitize_path` 提升为共享能力，在聚合/报告构造处统一作用于 `evidence.file_path`、`technology.evidence_paths`、`manifest/entrypoint` 路径。
4. **P2 — staging 清理**：把 Gitleaks 暂存目录纳入 `cleanup_orphans`，或建在 `tmp/<snapshot>` 之下；启动时清理并告警。
5. **P2 — 复用受理结果**：pipeline 使用 `ScanSubmission.metadata/commit`，仅在缺失时回退 Provider。
6. **P2 — 500 关联**：最外层中间件写 `X-Request-ID`，或让兜底处理器在用户中间件内生成 500 封套。
7. **P3 — 序号回收**：终态后 `publisher.forget(task_id)`。
8. **P3 — 契约仲裁**：DTO 是否只校验 URL 形态（让 `UNSUPPORTED_PROVIDER` 可达），或更新 `CONTRACTS §6.4` 的说明。

修复验收：`tests/audit/` 中当前 9 个失败用例全部转绿，且既有 1693 项回归保持通过。

---

## 20. BE-11 接入条件

| 条件 | 状态 |
|---|---|
| 新增真实 Provider 是否需要改业务模块 | **不需要**：`LLMProvider` 端口 + `ProviderFactory(real_provider=..., real_model=...)` 已可注入；本次用 stub real provider 端到端验证了 real 模式的建议生成、provenance 校验与持久化 |
| 缓存隔离 | 已就绪：缓存键含 `provider_mode`/`provider`/`model`/`prompt_version`/`context_hash`；mock 与 real 建议互不覆盖 |
| 来源标识 | 已就绪：`simulated`/`provider_mode`/`model` 由 Provider 响应驱动，`real` 模式禁止 `simulated=true` |
| 超时 / 重试 / 限流 | 已有 `AI_TIMEOUT_SECONDS`/`AI_MAX_RETRIES`/退避；真实 Provider 需实现 `LLMProviderError` 家族映射 |
| 安全 | 输入上下文已结构化脱敏（不含文件内容/片段/原始凭据）；输出统一走 `ResponseValidator` + `AISanitizer`；真实 Provider 仍需自行保证不记录 prompt |
| 阻塞项 | **无契约阻塞**。建议先修复 BE-AUD-001（P1）与 P2 项，再进入真实 AI 接入（由 ChatGPT 决定） |

---

## 21. 最终审查结论

- **审查状态**：COMPLETED（契约、归档、扫描器、评分、持久化、生命周期、API/SSE、脱敏、AI Mock、性能、工程质量全部覆盖）。
- **审查判定**：`REMEDIATION_REQUIRED`。存在 1 个 P1（超时无看门狗）与 5 个 P2（旧库静默不兼容、文件名凭据泄漏、Gitleaks 明文残留、重复 API 调用、500 缺请求关联），需要先修复再进入下一阶段。
- **核心功能判断**：扫描链路真实可运行；评分与去重确定性正确；复合主键修复有效且跨报告隔离；缓存、SSE、AI Mock 行为符合冻结契约。
- **是否需要契约变更**：仅 BE-AUD-007（DTO 是否只校验形态）需要契约负责人裁决；其余为实现补齐。
- **BE-11**：接缝已就绪，但本 Agent **无权启动**；是否进入真实 AI 接入阶段由 ChatGPT 决定。

```yaml
agent: BE-10
project: RepoLens
status: COMPLETED

audit:
  contract_compliance: FAIL      # UNSUPPORTED_PROVIDER 不可达；500 缺 X-Request-ID
  repository_security: PASS
  archive_security: PASS
  scanner_accuracy: PASS
  scoring_correctness: PASS
  persistence_integrity: FAIL    # 旧 findings 主键结构被静默接受
  cache_consistency: PASS
  task_lifecycle: FAIL           # 无超时看门狗
  concurrency: PASS
  rest_api: PASS
  sse: PASS
  sensitive_data_redaction: FAIL # 文件名凭据 + Gitleaks 明文暂存残留
  ai_mock: PASS
  resource_management: FAIL      # 事件序号表无界增长

testing:
  existing_regression_passed: 1693
  existing_regression_failed: 0
  existing_regression_skipped: 3
  audit_tests_added: 182
  audit_tests_passed: 173
  audit_tests_failed: 9
  lint: PASS
  format: PASS

defects:
  confirmed_total: 8
  p0: 0
  p1: 1
  p2: 5
  p3: 2
  design_risks: 6
  unverified_items: 6

special_reviews:
  minimal_repository_score: "符合冻结规则：DOCUMENTATION；16/27 规则 N/A；PLATFORM/PORTABILITY 不适用；权重 0.5/0.5；100 READY。结论为 DESIGN_RISK，需补充适用性与扫描范围说明"
  finding_composite_key: PASS
  unsupported_provider_contract: FAIL
  old_database_schema: FAIL
  timeout_resource_release: FAIL

ai:
  mode: mock
  real_api_calls: 0

changes:
  business_code_modified: false
  public_contract_modified: false
  existing_tests_modified: false
  remote_git_operations: false

deliverables:
  - docs/development/BE-10_REPORT.md
  - docs/development/BACKEND_DEFECT_REGISTER.md
  - backend/tests/audit/

release_decision: REMEDIATION_REQUIRED
remediation_required: true
real_ai_integration_ready: true
next_stage_execution: NOT_STARTED
```
