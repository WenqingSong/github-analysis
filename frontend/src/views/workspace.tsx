import { useEffect, useMemo, useRef, useState, type MouseEventHandler } from 'react';
import * as Dropdown from '@radix-ui/react-dropdown-menu';
import { ArrowLeft, ChevronDown, ChevronRight, Clock3, Download, FileCode2, GitBranch, Hash, LayoutPanelTop, ListChecks, RotateCw, Scale, Sparkles } from 'lucide-react';
import { reportPath } from '../api';
import { RepositoryForm, ScanFeedback } from '../components/scan';
import { SiteNavigation } from '../components/site-navigation';
import { Button, CopyButton, DialogWindow, Notice } from '../components/ui';
import { coverageStatus, date, viewLabels } from '../labels';
import { reportHref, sameTab } from '../routing';
import { evidenceLocation } from '../rule-copy';
import type { AiMode, Finding, Report, ReportRecord, ScanMessage, ScanProgress, View } from '../types';
import { AdviceView } from './advice';
import { FindingDrawer, FindingsView } from './findings';
import { Overview } from './overview';
import { ScoreView } from './score';

const nav = [
  { view: 'overview', icon: LayoutPanelTop }, { view: 'findings', icon: ListChecks },
  { view: 'score', icon: Scale }, { view: 'ai', icon: Sparkles },
] as const;

function ExportMenu({ id }: { id: string }) {
  const path = `/api/v1${reportPath(id)}`;
  return <Dropdown.Root>
    <Dropdown.Trigger asChild><Button><Download size={15} aria-hidden="true" /> 导出 <ChevronDown size={14} aria-hidden="true" /></Button></Dropdown.Trigger>
    <Dropdown.Portal>
      <Dropdown.Content className="popup export-menu" sideOffset={6} align="end">
        <Dropdown.Item className="popup-item" asChild><a download href={`${path}/export?format=markdown`}><FileCode2 size={15} aria-hidden="true" />下载 Markdown</a></Dropdown.Item>
        <Dropdown.Item className="popup-item" asChild><a download href={`${path}/export?format=json`}><FileCode2 size={15} aria-hidden="true" />下载 JSON</a></Dropdown.Item>
      </Dropdown.Content>
    </Dropdown.Portal>
  </Dropdown.Root>;
}

function ReportContext({ report, onOpen }: {
  report: Report; onOpen: (finding: Finding, trigger: HTMLButtonElement) => void;
}) {
  const files = useMemo(() => {
    const locations = new Map<string, { location: string; finding: Finding }>();
    for (const finding of report.findings) {
      for (const evidence of finding.evidence) {
        if (!evidence.file_path || locations.has(evidence.file_path)) continue;
        locations.set(evidence.file_path, { location: evidenceLocation(evidence), finding });
        if (locations.size === 5) return [...locations.values()];
      }
    }
    return [...locations.values()];
  }, [report.findings]);
  const technologies = [...new Set(report.technologies.map(({ name }) => name))];

  return <aside className="work-context" aria-label="报告参考资料">
    <section className="context-panel" aria-labelledby="snapshot-heading">
      <h2 id="snapshot-heading"><Clock3 size={14} aria-hidden="true" />扫描快照</h2>
      <dl className="snapshot-facts">
        <div><dt>扫描时间</dt><dd><time dateTime={report.created_at}>{date.format(new Date(report.created_at))}</time></dd></div>
        <div><dt>覆盖状态</dt><dd>{coverageStatus[report.coverage.status]}</dd></div>
        <div><dt>引擎 / 规则</dt><dd><code>{report.engine_version} / {report.rule_version}</code></dd></div>
        {technologies.length > 0 && <div><dt>识别到的技术栈</dt><dd>{technologies.join('、')}</dd></div>}
      </dl>
    </section>
    {files.length > 0 && <section className="context-panel context-files" aria-labelledby="source-heading">
      <h2 id="source-heading"><FileCode2 size={14} aria-hidden="true" />证据文件</h2>
      <ul>{files.map(({ location, finding }) => <li key={location}>
        <button type="button" aria-haspopup="dialog" onClick={(event) => onOpen(finding, event.currentTarget)}>
          <code>{location}</code><ChevronRight size={13} aria-hidden="true" />
        </button>
      </li>)}</ul>
    </section>}
  </aside>;
}

function WorkspaceHeader({ record, busy, onSubmit, onHome }: {
  record: ReportRecord; busy: boolean; onSubmit: (url: string) => void; onHome: MouseEventHandler<HTMLAnchorElement>;
}) {
  const { report } = record;
  const [revision, setRevision] = useState(false);
  const [scan, setScan] = useState(false);
  const commitButton = useRef<HTMLButtonElement>(null);
  const scanButton = useRef<HTMLButtonElement>(null);
  const title = useRef<HTMLHeadingElement>(null);
  return <SiteNavigation report onHome={onHome}>
    <div className="workspace-identity">
      <h1 ref={title} tabIndex={-1}>{record.repository?.name ?? `GitHub 仓库 #${report.provider_repository_id}`}</h1>
      <div className="workspace-meta">
        {report.branch && <span><GitBranch size={14} aria-hidden="true" /><code>{report.branch}</code></span>}
        <button className="commit-button" type="button" ref={commitButton} onClick={() => setRevision(true)} aria-label="查看完整 Commit SHA" aria-haspopup="dialog">
          <Hash size={13} aria-hidden="true" /><code>{report.commit_sha.slice(0, 8)}</code>
        </button>
        {record.cached && <span className="cached">已复用同提交报告</span>}
      </div>
    </div>
    <div className="workspace-actions">
      <Button ref={scanButton} variant="primary" busy={busy} onClick={() => setScan(true)} aria-haspopup="dialog">
        {!busy && <RotateCw size={15} aria-hidden="true" />}{busy ? '检测中' : '重新检测'}
      </Button><ExportMenu id={report.id} />
    </div>
    <DialogWindow open={revision} onOpenChange={setRevision} title="扫描提交" description="报告中的文件和结论对应此提交快照。"
      restoreFocus={() => commitButton.current?.focus()}>
      <div className="revision-value"><code>{report.commit_sha}</code><CopyButton value={report.commit_sha} label="复制完整 Commit SHA" /></div>
      {record.repository && <a className="text-link" href={`${record.repository.url.replace(/\/?$/, '').replace(/\.git$/i, '')}/commit/${report.commit_sha}`}>在 GitHub 查看提交</a>}
    </DialogWindow>
    <DialogWindow open={scan} onOpenChange={setScan} title="重新检测" description="重新读取仓库，生成一份新的扫描报告。"
      restoreFocus={() => (scanButton.current?.disabled ? title.current : scanButton.current)?.focus({ preventScroll: true })}>
      <RepositoryForm initialUrl={record.repository?.url} retry busy={busy} onSubmit={(url) => { setScan(false); onSubmit(url); }} />
    </DialogWindow>
  </SiteNavigation>;
}

export function Workspace({ record, view, findingId, mode, progress, message, cancelling, navigate, onScan, onCancel, onRetry, onHome }: {
  record: ReportRecord; view: View; findingId: string | null; mode: AiMode | undefined;
  progress: ScanProgress | null; message: ScanMessage | null; cancelling: boolean;
  navigate: (view: View, findingId?: string | null, replace?: boolean) => void;
  onScan: (url: string) => void; onCancel: () => void; onRetry: () => void; onHome: MouseEventHandler<HTMLAnchorElement>;
}) {
  const { report } = record;
  const focusRoot = useRef<HTMLDivElement>(null);
  const previousFocus = useRef<HTMLButtonElement>(null);
  const currentFinding = useMemo(() => report.findings.find((item) => item.id === findingId), [report, findingId]);
  const viewChanged = useRef(true);

  useEffect(() => {
    viewChanged.current = true;
  }, [view, report.id]);
  useEffect(() => {
    if (!findingId && viewChanged.current) {
      focusRoot.current?.querySelector<HTMLElement>('[data-view-active="true"] h2')?.focus({ preventScroll: true });
      viewChanged.current = false;
    }
  }, [findingId, view, report.id]);

  function showFinding(finding: Finding, trigger: HTMLButtonElement) {
    previousFocus.current = trigger;
    navigate(view, finding.id);
  }
  return <>
    <WorkspaceHeader record={record} busy={Boolean(progress)} onSubmit={onScan} onHome={onHome} />
    <main className="workspace workspace-shell" id="main" tabIndex={-1}>
      <aside className="work-sidebar">
        <p className="report-nav-caption" aria-hidden="true">报告章节</p>
        <nav aria-label="报告导航" className="report-nav">
          {nav.map(({ view: value, icon: Icon }) => <a key={value} href={reportHref(report.id, value)} className="nav-item"
            aria-current={view === value ? 'page' : undefined} onClick={(event) => { if (sameTab(event)) navigate(value); }}>
            <Icon size={16} aria-hidden="true" /><span>{viewLabels[value]}</span>{value === 'findings' && <small>{report.risk_summary.total_findings}</small>}
          </a>)}
        </nav>
        <a className="new-scan" href="/" onClick={onHome}><ArrowLeft size={15} aria-hidden="true" />检查另一个仓库</a>
      </aside>
      <div className="work-main" ref={focusRoot}>
        <ScanFeedback progress={progress} message={message} cancelling={cancelling} onCancel={onCancel} onRetry={onRetry} />
        {report.score.provisional && view !== 'score' && <Notice tone="warning">扫描未覆盖全部适用范围。本次报告没有最终评分。</Notice>}
        <div className="report-body" key={report.id}>
          <div hidden={view !== 'overview'} data-view-active={view === 'overview'}><Overview report={report} onNavigate={navigate} onFinding={showFinding} /></div>
          <div hidden={view !== 'findings'} data-view-active={view === 'findings'}><FindingsView items={report.findings} onOpen={showFinding} /></div>
          <div hidden={view !== 'score'} data-view-active={view === 'score'}><ScoreView report={report} onFinding={showFinding} /></div>
          <div hidden={view !== 'ai'} data-view-active={view === 'ai'}><AdviceView report={report} mode={mode} hidden={view !== 'ai'} onFinding={showFinding} /></div>
        </div>
      </div>
      <ReportContext report={report} onOpen={showFinding} />
      <FindingDrawer item={currentFinding} open={Boolean(findingId)} close={() => navigate(view, null, true)} restoreFocus={() => {
        const trigger = previousFocus.current;
        if (trigger?.isConnected && trigger.getClientRects().length) trigger.focus();
        else focusRoot.current?.querySelector<HTMLElement>('[data-view-active="true"] h2')?.focus();
        previousFocus.current = null;
      }} />
    </main>
  </>;
}
