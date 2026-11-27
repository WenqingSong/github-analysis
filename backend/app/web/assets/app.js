const get = (id) => document.getElementById(id);
const API = '/api/v1';
const example = 'https://github.com/pallets/itsdangerous';
const categories = {
  COMPLETENESS: '接入完整度', PLATFORM: '平台兼容性',
  PORTABILITY: '路径可移植性', SECURITY: '敏感信息',
};
const severities = { CRITICAL: '严重', HIGH: '高风险', MEDIUM: '中风险', LOW: '低风险', INFO: '提示' };
const readiness = {
  READY: '可接入', MOSTLY_READY: '基本就绪', NEEDS_REMEDIATION: '需先整改',
  NOT_READY: '暂不建议接入', UNKNOWN: '暂无法给出结论',
};
const stages = {
  QUEUED: '等待执行', FETCHING: '获取仓库快照', INDEXING: '建立文件索引',
  SCANNING: '检查仓库文件', SCORING: '计算接入评分', GENERATING_REPORT: '生成报告',
};
const ruleStatuses = { PASS: '通过', FAIL: '发现问题', NOT_APPLICABLE: '不适用', NOT_EVALUATED: '未检查' };
const errors = {
  INVALID_REQUEST: '请输入公开 GitHub 仓库首页链接，例如 https://github.com/pallets/itsdangerous。',
  INVALID_REPOSITORY_URL: '请输入公开 GitHub 仓库首页链接。',
  UNSUPPORTED_PROVIDER: '当前只支持公开 GitHub 仓库。',
  REPOSITORY_NOT_FOUND: '找不到该公开仓库。请确认链接和仓库的公开状态。',
  REPOSITORY_EMPTY: '仓库没有可分析的提交。',
  REPOSITORY_TOO_LARGE: '仓库超过扫描体积或文件数限制。',
  UNSAFE_ARCHIVE: '仓库快照无法安全读取。',
  GITHUB_RATE_LIMITED: 'GitHub 请求受限，请稍后再试。',
  SNAPSHOT_DOWNLOAD_FAILED: '暂时无法获取 GitHub 快照，请稍后再试。',
  SCAN_QUEUE_FULL: '扫描队列已满，请稍后再试。',
  SCAN_TIMEOUT: '本次扫描超时，请稍后重试。',
  SCAN_INTERRUPTED: '服务重启中断了本次扫描，可以重新提交。',
  REPORT_NOT_FOUND: '找不到该报告，可能来自其他设备或已被清理。',
  AI_NOT_CONFIGURED: '此服务未配置 AI 接入建议。',
  AI_PROVIDER_FAILED: 'AI 服务暂时不可用，可以稍后重试。',
  AI_RESPONSE_INVALID: '模型输出未通过校验，可以重新生成。',
  NETWORK: '无法连接服务，请检查网络后重试。',
};
const dateFormat = new Intl.DateTimeFormat('zh-CN', { dateStyle: 'medium', timeStyle: 'short' });
const numberFormat = new Intl.NumberFormat('zh-CN', { maximumFractionDigits: 1 });
const percentFormat = new Intl.NumberFormat('zh-CN', { style: 'percent', maximumFractionDigits: 1 });

let activeTask = null;
let currentReport = null;
let findingsRequest = 0;
let findingsPage = 0;
let aiRequest = 0;
let aiMode = null;

function element(tag, text, className) {
  const node = document.createElement(tag);
  if (text != null) node.textContent = text;
  if (className) node.className = className;
  return node;
}

function message(id, text) {
  const node = get(id);
  node.hidden = !text;
  node.textContent = text || '';
}

async function request(path, payload, timeout = 30000) {
  let response;
  try {
    response = await fetch(`${API}${path}`, {
      ...(payload === undefined ? {} : {
        method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload),
      }),
      signal: AbortSignal.timeout(timeout),
    });
  } catch {
    throw new ApiError('NETWORK');
  }
  const data = await response.json().catch(() => null);
  if (!response.ok || data?.code !== 'OK') throw new ApiError(data?.code);
  return data.data;
}

class ApiError extends Error {
  constructor(code) {
    super(errors[code] ?? '服务未能完成请求，请稍后再试。');
    this.code = code;
  }
}

function reportPath(id) {
  return `/reports/${encodeURIComponent(id)}`;
}

function setScanning(scanning) {
  for (const id of ['scan-button', 'repository-url', 'example']) get(id).disabled = scanning;
  get('scan-progress').hidden = !scanning;
  get('cancel').hidden = true;
  get('cancel').disabled = false;
  get('scan-button').textContent = scanning ? '体检中…' : '开始体检';
  if (scanning) {
    get('progress-value').value = 0;
    get('stage').textContent = '正在提交…';
  }
}

async function watchTask(id) {
  let disconnects = 0;
  while (true) {
    let task;
    try {
      task = await request(`/scans/${id}`);
      disconnects = 0;
    } catch (error) {
      if (error.code !== 'NETWORK' || ++disconnects >= 3) throw error;
      get('stage').textContent = '连接中断，正在重连…';
    }
    if (task?.report_id) return task;
    if (task?.status === 'FAILED') throw new ApiError(task.error_code);
    if (task?.status === 'CANCELLED') return null;
    if (task) {
      get('progress-value').value = task.progress;
      const label = `${stages[task.status] ?? '处理中'} · ${task.progress}%`;
      if (get('stage').textContent !== label) get('stage').textContent = label;
    }
    await new Promise((resolve) => setTimeout(resolve, 800));
  }
}

get('example').addEventListener('click', () => {
  get('repository-url').value = example;
  get('repository-url').focus();
});

get('cancel').addEventListener('click', async () => {
  const id = activeTask;
  if (!id) return;
  get('cancel').disabled = true;
  try {
    await request(`/scans/${id}/cancel`, null);
  } catch (error) {
    if (activeTask !== id || error.code === 'SCAN_NOT_CANCELLABLE') return;
    message('error-message', error.message);
    get('cancel').disabled = false;
  }
});

get('scan-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  if (get('scan-button').disabled) return;
  message('error-message', '');
  message('scan-notice', '');
  const url = get('repository-url').value.trim();
  if (!/^https:\/\/(?:www\.)?github\.com\/[\w.-]+\/[\w.-]+\/?$/i.test(url)) {
    message('error-message', errors.INVALID_REQUEST);
    get('repository-url').focus();
    return;
  }
  setScanning(true);
  try {
    const accepted = await request('/scans', { repository_url: url });
    activeTask = accepted.task_id;
    get('cancel').hidden = false;
    const task = await watchTask(activeTask);
    activeTask = null;
    get('cancel').hidden = true;
    if (!task) {
      message('scan-notice', '扫描已取消。');
      return;
    }
    const result = await request(reportPath(task.report_id));
    renderReport(result, { url, cacheHit: task.cache_hit, focus: true });
    history.replaceState(null, '', `?report=${encodeURIComponent(result.id)}`);
  } catch (error) {
    message('error-message', error.message);
  } finally {
    activeTask = null;
    setScanning(false);
  }
});

function metric(label, value, width, severity) {
  const row = element('div', null, 'metric');
  if (severity) row.dataset.severity = severity;
  const bar = element('div', null, 'meter');
  bar.setAttribute('aria-hidden', 'true');
  const fill = element('span');
  fill.style.width = `${Math.min(100, Math.max(0, width))}%`;
  bar.append(fill);
  row.append(element('span', label), bar, element('span', value, 'metric-value'));
  return row;
}

function renderReport(report, { url, cacheHit, focus } = {}) {
  currentReport = report.id;
  const path = `${API}${reportPath(report.id)}`;
  get('export-md').href = `${path}/export?format=markdown`;
  get('export-json').href = `${path}/export?format=json`;
  message('repo-name', url ? new URL(url).pathname.replace(/^\/|\/$|\.git$/g, '') : '');
  get('report-meta').textContent = [
    report.branch || 'GitHub', `提交 ${report.commit_sha}`, dateFormat.format(new Date(report.created_at)),
    ...(cacheHit ? ['复用同提交报告'] : []),
  ].join('  ·  ');

  const { coverage, score } = report;
  message('coverage-warning', score.provisional ? '本次扫描覆盖不完整。报告保留已确认的发现，暂不显示最终评分。' : '');
  const final = score.final_score;
  get('score-value').textContent = final ?? '—';
  get('score-ring').style.setProperty('--score', `${final ?? 0}%`);
  get('readiness').textContent = readiness[score.readiness_level];
  get('score-note').textContent = score.security_gate_triggered ? '已触发安全扣分上限' : '满分 100 分';
  get('dimensions').replaceChildren(...score.dimensions.map((item) => metric(
    categories[item.category], item.applicable ? `${numberFormat.format(item.score)} 分` : '不适用', item.score ?? 0,
  )));
  const { eligible_files: eligible, scanned_files: scanned, excluded_files: excluded } = coverage;
  get('coverage-copy').textContent = `已检查 ${scanned} / ${eligible} 个可扫描文件（${percentFormat.format(coverage.coverage_ratio)}），排除 ${excluded} 个文件。`;
  const engineLabels = { OK: '正常', DEGRADED: '降级', UNAVAILABLE: '不可用', FAILED: '失败', SKIPPED: '跳过' };
  const coverageItems = [
    ...coverage.limitations,
    ...Object.entries(coverage.engine_statuses).map(([name, status]) => `${name} · ${engineLabels[status] ?? status}`),
  ];
  get('coverage-details').hidden = !coverageItems.length;
  get('coverage-details').open = false;
  get('coverage-items').replaceChildren(...coverageItems.map((item) => element('li', item)));
  const technologies = report.technologies.map((item) => item.name);
  message('technologies', technologies.length ? `技术栈 · ${[...new Set(technologies)].join(' / ')}` : '');
  const { by_severity: counts, total_findings: total } = report.risk_summary;
  get('severity-metrics').replaceChildren(...Object.entries(severities).map(([key, label]) => (
    metric(label, `${counts[key]} 项`, total ? counts[key] * 100 / total : 0, key)
  )));
  get('rules').replaceChildren(...report.rule_results.map((item) => {
    const row = element('div', null, 'rule');
    row.append(element('code', item.rule_id), element('span', `${ruleStatuses[item.status]} · ${item.message}`));
    return row;
  }));
  get('rule-details').open = false;
  get('category').value = '';
  get('severity').value = '';
  resetAdvice(report.id);
  get('scope').hidden = true;
  get('report').hidden = false;
  loadFindings();
  if (focus) get('report-title').focus();
}

function findingCard(item) {
  const card = element('article', null, 'finding');
  const details = element('div', null, 'finding-meta');
  const severity = element('span', severities[item.severity], 'pill');
  severity.dataset.severity = item.severity;
  details.append(severity, element('span', categories[item.category]), element('code', item.rule_id));
  card.append(details, element('h4', item.title), element('p', item.description));
  if (item.remediation) card.append(element('p', `建议 · ${item.remediation}`));
  const evidence = element('details');
  evidence.append(element('summary', `查看脱敏证据（${item.evidence.length}）`));
  const list = element('ul', null, 'evidence');
  for (const location of item.evidence) {
    const row = element('li');
    const lines = location.start_line ? `:${location.start_line}${location.end_line > location.start_line ? `–${location.end_line}` : ''}` : '';
    row.append(element('code', `${location.file_path ?? '仓库'}${lines}`));
    if (location.snippet) row.append(element('code', ` ${location.snippet}`));
    list.append(row);
  }
  evidence.append(list);
  card.append(evidence);
  return card;
}

async function loadFindings(append = false) {
  if (!currentReport) return;
  const sequence = ++findingsRequest;
  const page = append ? findingsPage + 1 : 1;
  const params = new URLSearchParams({ page, page_size: '10' });
  for (const select of ['category', 'severity']) {
    if (get(select).value) params.set(select, get(select).value);
  }
  get('more').disabled = true;
  if (!append) {
    get('more').textContent = '显示更多风险';
    delete get('more').dataset.retry;
    get('findings').replaceChildren();
    get('more').hidden = true;
    message('risk-count', '正在加载…');
  }
  try {
    const data = await request(`${reportPath(currentReport)}/findings?${params}`);
    if (sequence !== findingsRequest) return;
    findingsPage = page;
    get('findings').append(...data.items.map(findingCard));
    if (!data.total) get('findings').append(element('p', '当前筛选条件下暂无发现。', 'empty'));
    message('risk-count', `共 ${data.total} 项 · 按严重程度排序`);
    get('more').hidden = page >= data.total_pages;
  } catch (error) {
    if (sequence !== findingsRequest) return;
    message('risk-count', error.message);
    get('more').hidden = false;
    get('more').textContent = '重试加载风险';
    get('more').dataset.retry = append ? 'next' : 'first';
  } finally {
    if (sequence === findingsRequest) get('more').disabled = false;
  }
}

for (const [id, labels] of [['category', categories], ['severity', severities]]) {
  for (const [key, label] of Object.entries(labels)) get(id).add(new Option(label, key));
  get(id).addEventListener('change', () => loadFindings());
}
get('more').addEventListener('click', () => {
  const append = get('more').dataset.retry !== 'first';
  get('more').textContent = '显示更多风险';
  delete get('more').dataset.retry;
  loadFindings(append);
});

function renderAdvice(advice) {
  if (advice.status !== 'COMPLETED') {
    message('ai-status', errors[advice.error_code] ?? '建议暂不可用。');
    return;
  }
  message('ai-status', advice.simulated ? '演示模式 · 模拟建议' : `模型 · ${advice.model}`);
  const nodes = [element('p', advice.summary)];
  const environment = advice.recommended_environment;
  if (environment) {
    const setup = element('details');
    setup.append(element('summary', '查看建议的本地开发环境'));
    const list = element('ul');
    for (const item of [environment.language_runtime, environment.package_manager, ...environment.system_dependencies, ...environment.env_variables, ...environment.setup_commands, environment.notes]) {
      if (item) list.append(element('li', item));
    }
    if (list.children.length) {
      setup.append(list);
      nodes.push(setup);
    }
  }
  if (advice.remediation_plan.length) {
    const list = element('ol');
    for (const item of advice.remediation_plan) {
      const row = element('li');
      row.append(element('strong', `${severities[item.priority]} · ${item.title}`), element('p', item.description));
      if (item.affected_files.length) row.append(element('code', item.affected_files.join(' · ')));
      list.append(row);
    }
    nodes.push(element('h4', '整改顺序'), list);
  }
  if (advice.coding_prompt) {
    const details = element('details');
    details.append(element('summary', '查看给编码工具的实施提示'), element('pre', advice.coding_prompt));
    nodes.push(details);
  }
  if (advice.limitations.length) {
    const details = element('details');
    const list = element('ul');
    list.append(...advice.limitations.map((item) => element('li', item)));
    details.append(element('summary', '建议的适用范围'), list);
    nodes.push(details);
  }
  get('advice').replaceChildren(...nodes);
}

async function resetAdvice(reportId) {
  const sequence = ++aiRequest;
  get('advice').replaceChildren();
  message('ai-status', '');
  get('generate-ai').disabled = aiMode === 'disabled';
  get('generate-ai').textContent = '生成建议';
  get('generate-ai').dataset.generated = 'false';
  try {
    const advice = await request(`${reportPath(reportId)}/ai${aiMode ? `?mode=${aiMode}` : ''}`);
    if (sequence !== aiRequest || advice.status !== 'COMPLETED') return;
    renderAdvice(advice);
    get('generate-ai').dataset.generated = 'true';
    get('generate-ai').textContent = '重新生成';
  } catch {
    // A report can legitimately have no saved advice yet.
  }
}

get('generate-ai').addEventListener('click', async () => {
  const sequence = ++aiRequest;
  const button = get('generate-ai');
  button.disabled = true;
  get('advice').replaceChildren();
  message('ai-status', '正在生成建议，报告评分保持不变…');
  try {
    const advice = await request(`${reportPath(currentReport)}/ai`, { force_regenerate: button.dataset.generated === 'true' }, 240000);
    if (sequence !== aiRequest) return;
    renderAdvice(advice);
    if (advice.status === 'COMPLETED') {
      button.dataset.generated = 'true';
      button.textContent = '重新生成';
    }
  } catch (error) {
    if (sequence === aiRequest) message('ai-status', error.message);
  } finally {
    if (sequence === aiRequest) button.disabled = aiMode === 'disabled';
  }
});

async function initialize() {
  const record = new URLSearchParams(location.search).get('report');
  const health = await request('/health', undefined, 5000).catch(() => null);
  aiMode = health?.ai_mode;
  if (aiMode === 'mock') message('ai-mode', '演示模式，生成模拟建议。');
  if (aiMode === 'disabled') message('ai-mode', '此服务已关闭 AI 建议。');
  if (record && !get('scan-button').disabled && !currentReport) {
    try {
      const report = await request(reportPath(record));
      if (!get('scan-button').disabled && !currentReport) renderReport(report, { focus: true });
    } catch (error) {
      if (!get('scan-button').disabled && !currentReport) message('error-message', error.code === 'INVALID_REQUEST' ? errors.REPORT_NOT_FOUND : error.message);
    }
  }
}

initialize();
