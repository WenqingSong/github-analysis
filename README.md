# RepoLens · Git 仓库接入体检

RepoLens 面向第一次接手代码的人。输入公开 GitHub 仓库首页链接，页面会检查默认分支当前提交，给出接入就绪度、覆盖情况和按严重程度排序的风险。可以展开脱敏证据，按检查维度和风险级别筛选，或下载 Markdown / JSON 报告。

## 给 AI 分析者

分析这个项目时，先读 [LLM_ANALYSIS.md](LLM_ANALYSIS.md)。它依据 `backend/app/application/ai/` 与 `backend/app/infrastructure/llm/` 的实际代码，写清了脱敏输入、结构化输出、证据校验、缓存与失败处理，以及 LLM 建议与确定性评分的边界。AI 相关实现不需要再从头通读全部代码；其余跨模块契约见 [docs/development/CONTRACTS.md](docs/development/CONTRACTS.md)，AI 协作与复核记录见 [AI_USAGE.md](AI_USAGE.md)。

## 快速启动

需要 Docker 和 Docker Compose v2，`make` 目标还需要 GNU Make。默认优先拉取已发布的双架构镜像，拉取失败时自动从当前源码构建：

```bash
make
```

打开 [http://127.0.0.1:8000](http://127.0.0.1:8000)。默认端口被占用时运行 `APP_PORT=8025 make`。停止服务用 `make down`，命名卷保留报告。

| 镜像 | 内容 |
| --- | --- |
| `docker.cnb.cool/framework-station/github-analysis:v1.1.0` | FastAPI 与 React 静态文件 |
| `docker.cnb.cool/framework-station/github-analysis/runtime-base:v1.1.0` | Python 3.12、依赖与 Gitleaks 8.30.1 |

两个镜像都发布 `linux/amd64` 和 `linux/arm64`，已验证无需 Registry 登录即可拉取。`make` 会先执行 `docker compose -f docker-compose.demo.yml pull api`，成功后用该镜像启动；失败则回退到 `docker compose up -d --build api`。可用 `REPOLENS_IMAGE` 覆盖镜像地址。

始终从源码构建：

```bash
docker compose up --build -d
```

打开页面后点选示例仓库填入链接，再点击「开始体检」。示例是 [pallets/itsdangerous](https://github.com/pallets/itsdangerous)，也可以替换成任意公开 GitHub 仓库首页链接。Swagger 文档位于 `/docs`，健康检查位于 `/api/v1/health`。

默认无需账号或密钥，AI 以页面标注的模拟模式运行。可复制 `.env.example` 为 `.env` 设置 `APP_PORT`、`GITHUB_TOKEN` 和可选的 AI 参数。Compose 默认只监听本机。SQLite 保存任务和报告，应用进程内处理队列，容器运行单 Uvicorn worker。

没有 Docker 时，先用 Node.js 22.12+ 在 `frontend/` 执行 `npm ci && npm run build`。在 `backend/` 用 Python 3.12+ 创建虚拟环境并运行 `pip install -r requirements.txt`。安装 Gitleaks 8.30.1 并使 `gitleaks` 在 `PATH` 中可用，再执行 `WORK_DIR=./work uvicorn app.main:app --host 127.0.0.1 --port 8000`。

开发前端时，在 `frontend/` 执行 `npm run dev`，Vite 会将 API 请求代理到 `http://127.0.0.1:8000`。后端使用其他端口时，设置 `REPOLENS_PROXY_URL`。执行 `npm run typecheck` 可单独检查 TypeScript。

首页样本取自一次真实扫描，显示该次扫描的提交、时间和结果摘要。它可以离线阅读。点选示例仓库只会填入链接，开始体检后才提交扫描请求。

## 检查结果怎么读

| 维度 | 权重 | 核心检查 |
| --- | ---: | --- |
| 接入完整度 | 30% | README、安装和启动说明、依赖清单、可用启动入口 |
| 平台兼容性 | 20% | `.bat`、`.cmd`、`.ps1`、`.vbs` 与 Windows 专用命令 |
| 路径可移植性 | 20% | Windows 盘符、`/Users/`、用户目录与其他环境绑定路径 |
| 敏感信息 | 30% | `sk-`、腾讯云 `AKID`、Bearer 令牌、私钥和已入库的 `.env` 等风险 |

规则按严重程度和置信度扣分，不适用维度的权重分配给其余维度。高置信度的严重敏感信息风险会把总分上限降至 59。若覆盖不完整或检查引擎降级，页面保留发现和覆盖限制，暂不显示最终分数。

扫描使用所选提交的源码快照，适用范围包括静态文件及文档。仓库代码、脚本和依赖均不会执行。提交历史、已删除文件以及运行时环境不在快照范围内。敏感信息检查输出脱敏证据，疑似命中仍需人工确认。

## AI 接入建议（可选）

默认使用带有「演示模式」标识的模拟建议。要接入腾讯云 TokenHub，在本地 `.env` 中配置并填入自己的 `AI_API_KEY`：

```dotenv
AI_MODE=real
AI_BASE_URL=https://tokenhub.tencentmaas.com/v1
AI_MODEL=deepseek-v4.1-flash-1017
AI_API_KEY=
```

首次启动前配好 `.env`，再运行 `make`。已有容器需要重载配置时执行 `docker compose -f docker-compose.demo.yml up -d --force-recreate api`（源码构建路径用 `docker compose up -d --force-recreate api`）。在报告里点击「生成建议」，模型根据脱敏的规则结果、技术栈与风险摘要给出环境建议和整改顺序。请求不携带仓库快照、文件内容或证据片段。模型输出经过 JSON 结构、证据引用和脱敏校验。AI 超时、限流或输出无效时，原始规则报告和导出仍可使用；建议不会改变确定性评分。`AI_MODE=disabled` 可关闭建议。实现细节、脱敏与校验边界见 [LLM_ANALYSIS.md](LLM_ANALYSIS.md)，模型请求格式见 [TokenHub DeepSeek 调用指南](https://cloud.tencent.com/document/product/1823/132248)。

## 更新跟踪

| 阶段 | 当前行为 | 后续自动更新设计 |
| --- | --- | --- |
| 发现更新 | 每次提交扫描时读取 GitHub 仓库元数据和默认分支 HEAD SHA。 | 对已订阅仓库定时发条件请求，使用 ETag 和 `If-None-Match`。如果仓库维护者愿意授权，可接收经过签名验证的默认分支 push webhook，队列按仓库和 SHA 幂等合并。 |
| 避免全量重算 | 仓库 ID、完整 SHA、引擎和规则版本、评分版本、扫描策略版本及配置哈希都一致时，复用完整报告，不重新下载快照。相同提交的进行中请求共享任务。新 SHA 目前扫描全量快照。 | 为文件局部规则缓存 `仓库 ID + blob SHA + 路径或路径语义 + 规则及配置版本` 的结果。比较新旧提交的文件树，重跑新增或修改文件，移除已删除文件的发现，重新评估重命名及 README、依赖和入口等跨文件规则，再汇总覆盖和评分。版本变化或差异不可用时回退到全量扫描。 |
| 绑定报告 | 快照下载和报告都绑定完整 SHA。页面与导出标注分支、SHA、生成时间；导出还附带规则、评分和策略版本。不同提交保留各自报告。 | 将「最新检测到的 HEAD」与「最近成功报告的 SHA」分别存储，成功后再切换最新报告索引，历史 URL 继续指向原报告。 |
| 失败与限流 | 保留已有报告及链接。新请求失败时提示重试，原报告不会被覆盖。部分结果单独标记，且不会进入完整报告缓存。 | 根据 `Retry-After` 或限流重置时间延后重试，网络错误采用带抖动的退避。显示最近成功报告、对应 SHA 和待更新状态；连续失败保留旧报告并等待下次调度。 |

## 验证

```bash
make verify      # Ruff、格式检查及默认离线测试
make smoke-live  # 公开 GitHub 仓库端到端扫描
```

发布的两个镜像已在不登录 Registry 的配置下实际拉取，并用 `APP_PORT=8025 make` 启动：首页返回 200，`/api/v1/health` 返回 `ai_mode=mock`，数据库与 Gitleaks 8.30.1 均为 ok。

交付验收覆盖 `octocat/Hello-World` 和 `pallets/itsdangerous` 的实际 GitHub 请求、快照扫描和报告生成。另在内置浏览器验证了示例报告、风险筛选、脱敏证据及同提交缓存，并验证 JSON / Markdown 下载与真实 TokenHub 建议。验收时 `pallets/itsdangerous` 的提交 `672971d66a2ef9f85151e53283113f33d642dabd` 得到 97 分、4 项发现。上游更新后，复测结果随提交变化。

AI 协作和复核记录见 [AI_USAGE.md](AI_USAGE.md)。
