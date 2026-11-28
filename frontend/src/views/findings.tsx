import { useDeferredValue, useMemo, useState } from 'react';
import { ChevronLeft, ChevronRight, FileCode2, ListChecks, Search } from 'lucide-react';
import { Button, CopyButton, DialogWindow, Notice, Picker, SeverityMark } from '../components/ui';
import { categories, confidence, severities } from '../labels';
import { evidenceLocation, findingTitle, ruleCopy } from '../rule-copy';
import type { Category, Confidence, Finding, Severity } from '../types';

const pageSize = 15;
const severityRank: Record<Severity, number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4 };
const confidenceRank: Record<Confidence, number> = { HIGH: 0, MEDIUM: 1, LOW: 2 };
const sourceNames = { GITLEAKS: 'Gitleaks', CUSTOM_RULE: '自定义规则', BUILTIN_RULE: '内置规则', HEURISTIC: '启发式检查' };
const all = 'all' as const;
const severityChoices = [{ value: all, label: '全部级别' }, ...Object.entries(severities).map(([value, label]) => ({ value: value as Severity, label }))];
const categoryChoices = [{ value: all, label: '全部维度' }, ...Object.entries(categories).map(([value, label]) => ({ value: value as Category, label }))];
const confidenceChoices = [{ value: all, label: '全部置信度' }, ...Object.entries(confidence).map(([value, label]) => ({ value: value as Confidence, label: `${label}置信度` }))];
const sortChoices = [
  { value: 'severity', label: '按严重程度' }, { value: 'confidence', label: '按置信度' }, { value: 'path', label: '按文件路径' },
] as const;
type Sort = typeof sortChoices[number]['value'];

export function orderFindings(items: Finding[], sort: Sort = 'severity') {
  return [...items].sort((a, b) => {
    const bySeverity = severityRank[a.severity] - severityRank[b.severity];
    const byConfidence = confidenceRank[a.confidence] - confidenceRank[b.confidence];
    const byPath = (a.evidence[0]?.file_path ?? '').localeCompare(b.evidence[0]?.file_path ?? '');
    const tie = a.rule_id.localeCompare(b.rule_id) || a.id.localeCompare(b.id);
    if (sort === 'path') return byPath || bySeverity || byConfidence || tie;
    return (sort === 'confidence' ? byConfidence || bySeverity : bySeverity || byConfidence) || byPath || tie;
  });
}

export function FindingRows({ items, onOpen }: { items: Finding[]; onOpen: (item: Finding, trigger: HTMLButtonElement) => void }) {
  return <ul className="issues-list">{items.map((item) => <li key={item.id}>
    <button className="issue-row" type="button" aria-haspopup="dialog" onClick={(event) => onOpen(item, event.currentTarget)}>
      <SeverityMark level={item.severity} />
      <span className="issue-main">
        <strong>{findingTitle(item)}</strong>
        <span className="issue-meta"><code>{item.rule_id}</code><span>{categories[item.category]}</span><span className="inline-confidence">{confidence[item.confidence]}置信度</span></span>
        <span className="inline-path"><FileCode2 size={13} aria-hidden="true" /><code>{evidenceLocation(item.evidence[0])}</code></span>
      </span>
      <span className="issue-path"><code>{evidenceLocation(item.evidence[0])}</code></span>
      <span className="issue-confidence">{confidence[item.confidence]}置信度</span>
      <ChevronRight className="issue-open" size={15} aria-hidden="true" />
    </button>
  </li>)}</ul>;
}

export function FindingsView({ items, onOpen }: { items: Finding[]; onOpen: (item: Finding, trigger: HTMLButtonElement) => void }) {
  const [query, setQuery] = useState('');
  const searchable = useDeferredValue(query.trim().toLowerCase());
  const [severity, setSeverity] = useState<Severity | typeof all>(all);
  const [category, setCategory] = useState<Category | typeof all>(all);
  const [certainty, setCertainty] = useState<Confidence | typeof all>(all);
  const [sort, setSort] = useState<Sort>('severity');
  const [page, setPage] = useState(1);
  const matching = useMemo(() => orderFindings(items.filter((item) => (
    (severity === all || severity === item.severity) && (category === all || category === item.category)
    && (certainty === all || certainty === item.confidence)
    && (!searchable || [item.rule_id, findingTitle(item), item.title, ...item.evidence.map((entry) => entry.file_path ?? '')]
      .some((value) => value.toLowerCase().includes(searchable)))
  )), sort), [items, severity, category, certainty, searchable, sort]);
  const last = Math.max(1, Math.ceil(matching.length / pageSize));
  const current = Math.min(page, last);
  const visible = matching.slice((current - 1) * pageSize, current * pageSize);
  const filtered = severity !== all || category !== all || certainty !== all || Boolean(query.trim());

  function reset() {
    setSeverity(all); setCategory(all); setCertainty(all); setQuery(''); setPage(1);
  }
  return <section className="view findings-view" aria-labelledby="findings-heading">
    <div className="section-heading"><h2 id="findings-heading" tabIndex={-1}>风险清单</h2><p>按规则、文件与置信度核对扫描发现。</p></div>
    <div className="issue-tools" aria-label="风险筛选">
      <label className="input-field search-input"><Search size={15} aria-hidden="true" />
        <span className="sr-only">搜索标题、规则或文件</span><input type="search" value={query} placeholder="搜索标题、规则或文件"
          onChange={(event) => { setQuery(event.target.value); setPage(1); }} />
      </label>
      <div className="filters">
        <Picker label="风险级别" value={severity} options={severityChoices} onChange={(value) => { setSeverity(value); setPage(1); }} />
        <Picker label="检测维度" value={category} options={categoryChoices} onChange={(value) => { setCategory(value); setPage(1); }} />
        <Picker label="置信度" value={certainty} options={confidenceChoices} onChange={(value) => { setCertainty(value); setPage(1); }} />
        <Picker label="排序" value={sort} options={[...sortChoices]} onChange={(value) => { setSort(value); setPage(1); }} />
      </div>
    </div>
    <div className="issue-set">
      <div className="issue-set-header"><p role="status">{matching.length} 项{filtered && ` / 共 ${items.length} 项`}</p>
        {filtered && <Button className="button-small" variant="quiet" onClick={reset}>清除筛选</Button>}</div>
      {visible.length > 0 ? <>
        <div className="issue-columns" aria-hidden="true"><span>级别</span><span>问题与规则</span><span>文件位置</span><span>置信度</span></div>
        <FindingRows items={visible} onOpen={onOpen} />
      </> : <div className="empty-state"><ListChecks size={22} aria-hidden="true" /><strong>{filtered ? '没有匹配的发现' : '本次扫描未发现风险'}</strong>
        <p>{filtered ? '清除筛选或调整搜索词。' : '结论仅覆盖当前提交中已扫描的文件及已运行的规则。'}</p></div>}
      {last > 1 && <nav className="pagination" aria-label="风险分页">
        <span>第 {current} / {last} 页</span>
        <div><Button className="button-small" disabled={current === 1} onClick={() => setPage(current - 1)}><ChevronLeft size={14} aria-hidden="true" />上一页</Button>
          <Button className="button-small" disabled={current === last} onClick={() => setPage(current + 1)}>下一页<ChevronRight size={14} aria-hidden="true" /></Button></div>
      </nav>}
    </div>
  </section>;
}

export function EvidenceList({ items }: { items: Finding['evidence'] }) {
  return <ul className="evidence-list">{items.map((item, index) => <li key={`${evidenceLocation(item)}:${index}`}>
    <div className="evidence-head"><FileCode2 size={14} aria-hidden="true" /><code>{evidenceLocation(item)}</code>
      {item.file_path && <CopyButton value={evidenceLocation(item)} label="复制证据位置" />}
    </div>
    {item.snippet && <pre><code>{item.snippet}</code></pre>}
    {item.source_url?.startsWith('https://github.com/') && <a className="text-link evidence-source" href={item.source_url}>查看 GitHub 源文件</a>}
  </li>)}</ul>;
}

export function FindingDrawer({ item, open, close, restoreFocus }: {
  item: Finding | undefined; open: boolean; close: () => void; restoreFocus: () => void;
}) {
  return <DialogWindow title={item ? findingTitle(item) : '找不到该发现'} side open={open}
    onOpenChange={(next) => { if (!next) close(); }} description={item ? `${item.rule_id} · ${categories[item.category]}` : '该发现编号不属于当前报告。'}
    restoreFocus={restoreFocus}>
    {item && <div className="finding-detail">
      <dl className="finding-facts">
        <div><dt>风险等级</dt><dd><SeverityMark level={item.severity} /></dd></div>
        <div><dt>检测置信度</dt><dd>{confidence[item.confidence]}</dd></div>
        <div><dt>出现次数</dt><dd>{item.occurrence_count}</dd></div>
        <div><dt>检测来源</dt><dd>{item.sources.map((source) => sourceNames[source]).join('、')}</dd></div>
      </dl>
      {item.confidence === 'LOW' && <Notice>低置信度发现，需要结合仓库上下文人工核对。</Notice>}
      <section><h3>问题说明</h3><p>{ruleCopy(item)?.reason ?? item.description}</p>
        {ruleCopy(item) && <details className="plain-disclosure"><summary>查看原始检测说明</summary><p>{item.description}</p></details>}
      </section>
      <section><h3>检测证据 <span>已脱敏</span></h3><EvidenceList items={item.evidence} /></section>
      <section><h3>整改建议</h3>
        <p>{ruleCopy(item)?.action ?? item.remediation ?? '该规则没有提供具体的整改建议。'}</p>
        {ruleCopy(item) && item.remediation && <details className="plain-disclosure"><summary>查看原始整改建议</summary><p>{item.remediation}</p></details>}
      </section>
    </div>}
  </DialogWindow>;
}
