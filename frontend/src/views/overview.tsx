import { ArrowRight, ShieldCheck } from 'lucide-react';
import { SeverityMark } from '../components/ui';
import { coveragePercent, number, readiness, severities } from '../labels';
import { reportHref, sameTab } from '../routing';
import type { Finding, Report, Severity, View } from '../types';
import { FindingRows, orderFindings } from './findings';
import { coverageNote } from './score';

export function Overview({ report, onNavigate, onFinding }: {
  report: Report; onNavigate: (view: View) => void; onFinding: (finding: Finding, trigger: HTMLButtonElement) => void;
}) {
  const { score, coverage, risk_summary: risks } = report;
  const priority = risks.by_severity.CRITICAL + risks.by_severity.HIGH;
  const top = orderFindings(report.findings).slice(0, 4);
  return <div className="view overview-view">
    <div className="section-heading"><h2 id="overview-heading" tabIndex={-1}>总览</h2><p>基于当前提交的接入判断与优先排查项。</p></div>
    <dl className="overview-metrics">
      <div><dt>接入就绪度</dt><dd>{score.final_score ?? '—'}{score.final_score != null && <span> / 100</span>}</dd><small>{readiness[score.readiness_level]}</small></div>
      <div><dt>扫描覆盖率</dt><dd>{coveragePercent(coverage)}</dd><small>{number.format(coverage.scanned_files)} / {number.format(coverage.eligible_files)} 个可扫描文件</small></div>
      <div><dt>风险发现</dt><dd>{number.format(risks.total_findings)}<span> 项</span></dd><small>{priority ? `${priority} 项严重或高风险` : '严重与高风险 0 项'}</small></div>
    </dl>
    <section className="report-section priority-section" aria-labelledby="primary-heading">
      <div className="section-line"><h3 id="primary-heading">优先排查</h3>
        <a className="text-link" href={reportHref(report.id, 'findings')} onClick={(event) => { if (sameTab(event)) onNavigate('findings'); }}>
          查看全部发现 <ArrowRight size={14} aria-hidden="true" />
        </a>
      </div>
      {top.length > 0 ? <div className="issue-set compact-issues"><FindingRows items={top} onOpen={onFinding} /></div> :
        <div className="empty-state"><ShieldCheck size={22} aria-hidden="true" /><strong>本次扫描未发现风险</strong><p>{coverageNote}</p></div>}
    </section>
    <section className="report-section risk-distribution" aria-labelledby="risk-distribution-heading">
      <h3 id="risk-distribution-heading">风险分布</h3>
      <dl className="distribution">
        {(Object.keys(severities) as Severity[]).map((level) => <div key={level}>
          <dt><SeverityMark level={level} /></dt><dd>{number.format(risks.by_severity[level])}</dd>
        </div>)}
      </dl>
    </section>
  </div>;
}
