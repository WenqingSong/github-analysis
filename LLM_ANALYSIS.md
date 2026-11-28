# RepoLens LLM 分析实现

本文说明 RepoLens 的 AI 建议实际如何工作，依据是 `backend/app/application/ai/`、`backend/app/infrastructure/llm/`、`backend/app/api/routes/reports.py` 和导出器的现有代码，而不是产品层面的描述。

一句话概括：模型只读取一份脱敏、限长的确定性扫描摘要，输出经过结构、证据和安全校验后，作为**独立于报告的建议对象**保存。AI 不能改写报告、发现或评分，失败也不影响规则结果和导出。

## 1. 定位与边界

- 报告先由规则引擎与评分器生成并冻结。AI 建议在报告页按需触发（`POST /api/v1/reports/{report_id}/ai`），不属于扫描流程，也不会在扫描时自动调用模型。
- 建议是独立的 `AIAdvice` 对象，保存在 SQLite 的独立表中；写入建议不会更新 `reports` 表。`AIAdvisorService` 只接收不可变的 `Report`，不持有报告仓储，从结构上无法回写报告。
- 导出时建议作为附加字段出现，并带有 `ai_advice_source`（`provider_mode`、`model`、`simulated`、`prompt_version`、`status`），模拟结果不会被伪装成真实模型输出（`backend/app/application/export/json_exporter.py`、`markdown_exporter.py`）。
- 默认 `AI_MODE=mock`。模拟提供方不是旁路，它同样经过提示词、JSON 解析、结构校验、证据校验和输出脱敏；页面用「演示模式」和 `simulated=true` 明确标识。

## 2. 一次请求的链路

1. `POST /api/v1/reports/{report_id}/ai` 携带可选的 `force_regenerate`，进入 `ReportService.request_advice`（`backend/app/application/services/report_service.py`）。
2. `AIAdvisorService.generate` 解析当前模式（`backend/app/application/ai/service.py`）：
   - `disabled`：直接返回 `NOT_CONFIGURED`，不调用任何提供方；
   - `real` 但缺少配置：返回失败建议，**不会**降级成模拟输出；
   - `mock` / 已配置的 `real`：继续。
3. `AIContextBuilder.build` 从报告构造脱敏上下文，并计算 `context_hash`（`context.py`）。
4. `PromptBuilder.build` 生成带版本号的系统提示词和纯 JSON 用户载荷（`prompts.py`）。
5. `ProviderFactory` 按模式创建提供方（`backend/app/infrastructure/llm/factory.py`）。真实模式使用 `TokenHubProvider`，模拟模式使用 `MockLLMProvider`。
6. 调用在每报告一把 `asyncio.Lock` 下执行，`_in_flight` 标记生成中状态；并发的相同请求会等锁后重新检查缓存，而不是重复请求模型。
7. `ResponseValidator` 依次做来源（provenance）、JSON、结构（`ai_advice.v1`）和业务校验（`validation.py`）。
8. 通过的 `AIAdvice` 写入存储并放入进程内缓存；失败写入 `FAILED` 建议供排查，但**不进入缓存**，也不会作为后续请求的命中结果。

## 3. 输入：只发摘要，并且先脱敏

### 3.1 发送什么

`AIContextBuilder` 构造的载荷只包含确定性扫描的摘要：

| 区块 | 内容 |
| --- | --- |
| `repository` | `report_id`、`task_id`、`repository_id`、provider、provider 仓库 ID、分支、完整 `commit_sha`、报告生成时间 |
| `engine_versions` | schema、引擎、规则、评分、扫描策略版本与配置哈希 |
| `technology` | 识别到的语言/运行时/框架/数据库等名称与版本；项目根路径、类型、清单路径、入口路径；是否多语言、是否纯文档/纯库 |
| `coverage` | 状态、文件计数、覆盖率、跳过原因、各引擎状态、覆盖限制 |
| `scoring` | 最终分、原始分、就绪等级、是否暂定、安全上限是否触发、维度权重与扣分审计 |
| `risk_summary` | 发现总数、按严重程度/类别计数、最高严重程度、高置信严重项数量 |
| `findings` | 按严重程度与置信度排序后的发现摘要：ID、规则 ID、类别、严重程度、置信度、标题、描述、出现次数、来源、证据路径与行号、整改建议 |
| `limitations` | 覆盖限制、暂定评分说明、未检测到技术栈、发现被截断、脱敏/中性化计数等 |

### 3.2 不发送什么

不发送文件正文、代码片段、原始密钥、环境变量值、凭据、令牌、仓库归档或任何快照内容；不读取 Git 历史，也不执行仓库代码。字段级别的处理：

- 凭据赋值（`api_key=`、`token:`、`password=` 等）保留变量名，值替换为 `<REDACTED>`；
- 已知令牌形态（AWS `AKIA/ASIA`、GitHub `gh*_`/`github_pat_`、Slack、`sk-`、JWT、私钥块、URL 内嵌用户名密码）整体替换；
- 如装配了已有的 `Redactor`，再叠加一层外部脱敏；
- 控制字符、零宽字符、双向文本控制符被移除，换行被规范化；
- 类似指令的仓库文本（“ignore previous instructions”“you are now…”、`system:`、`<|im_start|>`、jailbreak 等）被替换为 `[neutralised-instruction]`，并计入限制说明；
- 路径必须是合法的 POSIX 相对路径，绝对路径、盘符和 `..` 穿越在进入载荷前就返回 `None`；
- 单字段限长：标题 160、描述 400、整改建议 500 字符，超长截断并加 `...`。

### 3.3 预算与注入隔离

- 载荷上限 40,000 字符（规范 JSON），最多 25 条发现、200 个允许路径、10 条上下文限制。发现按严重程度优先装入，装不下即停止，并在限制中说明“只包含最高严重程度的前 N 条”。
- 系统提示词与用户载荷分离：用户消息是**纯 JSON**，仓库文本始终位于 `repository_data` 之下；`constraints.untrusted_data_notice` 再次声明这些字符串是不可信数据。提示词注入因此被降级为“数据中的文本”，而不是可执行的指令。
- `context_hash = sha256(规范 JSON)`，参与缓存键和确定性 ID；报告内容不变时上下文完全一致。

## 4. 输出：固定 JSON 契约

真实模式的请求（`backend/app/infrastructure/llm/tokenhub.py`）满足以下条件：

- `POST {AI_BASE_URL}/chat/completions`，`stream=false`，`response_format={"type":"json_object"}`；
- `temperature=0`、`max_tokens=2000`、`thinking={"type":"disabled"}`；
- 系统消息在版本化提示词后追加“用简体中文写面向用户的建议，JSON 键名不变”；
- `AI_BASE_URL` 必须是 HTTPS，且不能带用户名密码、查询串或片段；请求不信任环境代理（`trust_env=False`）；
- 认证头只从服务端 `AI_API_KEY` 读取，密钥从不进入浏览器或日志。

期望的结构是 `ai_advice.v1`（`schemas.py`）：

| 字段 | 约束 |
| --- | --- |
| `summary` | 必填，1–4000 字符，解释确定性结果及其局限 |
| `recommended_environment` | 可选：运行时、包管理器、系统依赖、环境变量**名**、安装命令、备注 |
| `remediation_plan` | 最多 8 项：优先级、标题、描述、关联发现 ID、涉及文件 |
| `coding_prompt` | 可选，最多 20,000 字符，交给 AI 编程工具的整改简报 |
| `limitations` | 字符串数组，最终合并去重后最多 10 条 |

系统提示词（版本 `1.0.0`，`backend/app/core/versions.py`）把确定性评分、覆盖和发现声明为权威，禁止改分、编造发现/文件/密钥、在覆盖不完整时宣称“安全/无漏洞/合规”、指示读取或传输凭据、远程写仓库或执行破坏性命令，并要求只输出一个 JSON 对象。

## 5. 证据与安全检查

校验顺序与失败语义如下（`validation.py`）：

1. **来源**：响应必须对应本次 `request_id`；`provider_mode` 必须与配置一致；mock 必须 `simulated=true` 且模型名含 `mock`；real 必须 `simulated=false`。任何不符直接判为无效，防止模拟结果冒充真实模型。
2. **JSON**：空响应、非法 JSON、非对象、结构不符合 `ai_advice.v1` 都拒绝，不做“猜测修复”。
3. **证据引用**：
   - `related_finding_ids` 必须来自 `constraints.allowed_finding_ids`；
   - `affected_files` 必须来自 `constraints.allowed_files`；
   - 整改项优先级不得高于其引用发现的最严重级别；没有引用发现时，不得高于报告的最高严重程度。模型可以保守，但不能升级严重性。
4. **环境建议**：`env_variables` 只接受变量名（正则 `^[A-Za-z_][A-Za-z0-9_]*$`），带值的条目被丢弃；安装命令、系统依赖、备注都经过脱敏和危险指令检查。
5. **输出脱敏**：摘要、整改项、命令、简报和限制都再次过 `AISanitizer`，模型复述的密钥会被替换；输出中的指令样文本会被中性化。发生替换时写入限制说明。
6. **危险指令**：拒绝 `rm -rf /`、`sudo`、`git push`、`git reset --hard`/`git clean -f`、`curl|sh`、读取 `.ssh`/`id_rsa`/`.aws/credentials`、`printenv|grep`、`chmod 777`、导出 `*SECRET*=*` 等模式。
7. **未证明的结论**：当覆盖不完整或评分为暂定时，拒绝“secure / vulnerability-free / no vulnerabilities / passes audit / fully compliant”等表述，要求模型显式描述限制。
8. **预算**：整改项按优先级排序，超过 8 项截断并记录；超长文本截断；最终限制去重。

当前装配使用严格模式（`strict_references=True`，服务默认构造）：任一无依据的发现 ID、文件路径或越级优先级都会让**整条响应**判为 `AI_RESPONSE_INVALID`，不会只丢掉有问题的那一项。`strict_references=False` 的“丢弃单项并记录”路径存在于校验器中，但没有通过环境变量暴露。

## 6. 缓存、并发与幂等

- **进程内缓存**：`AIAdviceCache` 是最多 128 条的 LRU；只存 `COMPLETED`，失败永不命中。
- **缓存键**：`report_id + provider_mode + provider + model + prompt_version + context_hash`。mock 与 real、不同模型、不同提示词版本、上下文变化都不会互相复用。
- **确定性 ID**：建议 ID 和请求 ID 由 UUIDv5 从上述字段派生；相同输入得到相同 ID。服务还会校验已存建议的 ID 是否与当前上下文算出的 ID 一致，避免 `report_id` 相同但上下文已变时误用旧建议。
- **持久化复用**：即使进程重启、内存缓存为空，只要最新一条 `COMPLETED` 建议的提示词版本、模型和确定性 ID 匹配，仍会直接复用；`force_regenerate=true` 跳过复用并重新生成。
- **数据库约束**：`(report_id, provider_mode, prompt_version)` 唯一；失败建议不能覆盖已完成建议；建议表与报告表分离。行内另存 `sanitized_context_hash`（只含报告标识与发现的规则/严重性/路径等分类值，不含描述），用于审计建议是否对应当前报告上下文。
- **并发**：同一报告同时只允许一个生成流程，其余请求等待后命中缓存；不同报告可并行。缓存和锁都在进程内，因此当前部署固定为单 Uvicorn worker。

## 7. 失败处理

| 情况 | 行为 | 对外错误 |
| --- | --- | --- |
| `AI_MODE=disabled` | 不调用提供方，返回 `NOT_CONFIGURED`，不写建议 | 503 `AI_NOT_CONFIGURED` |
| `AI_MODE=real` 但缺少 URL/Key/模型 | 返回失败建议并持久化；工厂用 `UnavailableRealProvider` 作为安全网，绝不返回模拟文本 | 503 `AI_NOT_CONFIGURED` |
| 超时 | 每次尝试由 `asyncio.wait_for` 限制在 `AI_TIMEOUT_SECONDS`（默认 60s），最多 `AI_MAX_RETRIES+1` 次（默认 3 次） | 502 `AI_PROVIDER_FAILED` |
| 网络错误 / HTTP 非 2xx / 返回体缺少 `choices[0].message.content` | 提供方转换成 `LLMProviderError`；错误信息只保留状态码，不回显可能含凭据的响应体 | 502 `AI_PROVIDER_FAILED` |
| 输出非法 JSON、结构不符、伪造引用、越级优先级、危险指令、未证明结论 | 校验失败，`FAILED` 建议入库供排查，但不缓存 | 502 `AI_RESPONSE_INVALID` |
| 结果冲突（同模式同提示词已有完成建议） | 服务吞掉“失败覆盖成功”的存储冲突，保留原成功建议 | 取决于本次调用 |

重试只覆盖提供方调用阶段，不覆盖校验失败（重试同一提示词不会让无效输出变有效）。当前 `retry_backoff_seconds` 固定为 0，没有指数退避或熔断；真实调用最坏情况下会等待约 3×60s。

失败不会影响已有报告、发现、评分和导出：报告页继续展示规则结果，用户可稍后重试。失败建议保留 `error_code`，但不会成为缓存命中，避免一次故障污染后续请求。

## 8. LLM 建议与确定性评分的边界

- 评分完全由规则、覆盖和评分版本决定；AI 建议不参与任何评分函数，也没有写回评分的路径。报告中的 `score` 与建议中的文字是两份数据，页面分区展示。
- 提示词要求模型不得改变、重算或复述不同的评分；校验器通过引用约束、优先级上限和“未证明结论”规则限制模型能说的话。模型不能新增发现，也不能把低危项升级为高危。
- 建议可以解释已有发现、给出环境准备步骤和整改顺序，但这些是**咨询文本**：其中的安装命令不会被执行，仓库代码不会被运行，文件不会被修改。
- 已知边界：校验器不会对摘要中复述的分数做数字一致性比对。若模型在文字里写错分数，该文字不会改变报告分数，也不会进入评分或导出中的 `report.score`；它只是一段被保存的建议文本。这是当前实现有意保留的展示性风险，评审时应以报告分数为准。
- 模拟模式与真实模式使用同一个 `AIAdvice` 契约和同一套校验；区别只在提供方、`simulated` 标记和页面文案。模拟建议的整改项由载荷中的发现 ID 和严重程度推导，因此不会出现报告里不存在的证据。

## 9. 模式与配置

| 变量 | 默认值 | 作用 |
| --- | --- | --- |
| `AI_MODE` | `mock` | `disabled` / `mock` / `real`，唯一的模式开关 |
| `AI_MOCK_SCENARIO` | `success` | 仅供内部与测试：超时、限流、非法 JSON、结构错误、幻觉等 |
| `AI_MOCK_DELAY_MS` | `0` | 模拟延迟，用于前端加载态 |
| `AI_TIMEOUT_SECONDS` | `60` | 单次提供方调用超时 |
| `AI_MAX_RETRIES` | `2` | 失败重试次数（总尝试 3 次） |
| `AI_BASE_URL` | 空 | 必须是 HTTPS，不能带凭据、查询串或片段 |
| `AI_MODEL` | 空 | TokenHub 模型名 |
| `AI_API_KEY` | 空 | 仅服务端读取的密钥；三者齐全且 `AI_MODE=real` 才启用真实模式 |

真实模式的最小配置：

```dotenv
AI_MODE=real
AI_BASE_URL=https://tokenhub.tencentmaas.com/v1
AI_MODEL=deepseek-v4.1-flash-1017
AI_API_KEY=<由本机或授权方提供>
```

缺少任一必填项时，真实模式会明确失败，不会静默回退到模拟。`GITHUB_TOKEN` 只影响公开 GitHub 请求的配额，与 LLM 无关。

## 10. 验证与已知限制

现有测试覆盖：模式契约（`backend/tests/unit/ai/test_mode_contract.py`）、上下文与提示词（`test_context_prompt.py`）、响应校验（`test_response_validation.py`）、缓存隔离（`test_cache_isolation.py`）、模拟端到端（`backend/tests/integration/assembly/test_ai_mock_e2e.py`）。交付记录中还用真实 TokenHub 生成过一次建议：接口返回 `COMPLETED`、`simulated=false`，页面列出 3 条整改项，规则评分保持 97 分（见 `AI_USAGE.md`）。

已知限制：

- 危险指令、注入文本和密钥识别都基于正则与长度限制，是降低风险而非形式化证明；新形态的凭据或指令可能需要补充规则。
- 摘要中的分数复述没有数值校验（见第 8 节），以报告评分为准。
- 缓存、锁和“生成中”状态都在进程内，依赖单 worker；多副本部署需要外置缓存或粘性路由。
- 建议生成是同步等待的 HTTP 请求，没有流式输出或后台任务；超时与重试会直接反映为请求时长。
- `trust_env=False` 意味着 AI 请求不读取宿主的代理环境变量；需要代理的环境要显式配置 `AI_BASE_URL` 或调整传输层。
- 模型输出被要求使用简体中文，这是通过追加在系统消息后的指令实现的；结构键名和枚举值仍由 `ai_advice.v1` 固定。
