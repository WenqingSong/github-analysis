import { ArrowUpRight, CircleCheck, CircleMinus } from 'lucide-react';
import { Notice } from '../components/ui';
import { categories, confidence, coveragePercent, coverageStatus, engineStatus, ignoredReasons, number, percent, ruleStatus } from '../labels';
import type { Finding, Report } from '../types';

export const coverageNote = '覆盖率按可扫描文件计算。即使达到 100%，结论也仅适用于当前提交和已运行的规则。';

export function ScoreView({ report, onFinding }: { report: Report; onFinding: (finding: Finding, trigger: HTMLButtonElement) => void }) {
  const { score, coverage } = report;
  const findings = new Map(report.findings.map((item) => [item.id, item]));
  return <div className="view score-view">
    <div className="section-heading"><h2 id="score-heading" tabIndex={-1}>评分与覆盖</h2><p>查看权重、扣分来源和本次扫描的适用范围。</p></div>
    {score.provisional && <Notice tone="warning">覆盖状态为{coverageStatus[coverage.status]}，本次报告没有最终接入评分。</Notice>}
    {score.security_gate_triggered && <Notice tone="warning">安全评分门槛已触发。{score.security_gate_reason && <span>{score.security_gate_reason}</span>}</Notice>}
    <div className="analysis-layout">
      <section className="report-section" aria-labelledby="dimension-heading">
        <h3 id="dimension-heading">维度评分</h3>
        <table className="data-table dimensions-table">
          <thead><tr><th scope="col">检查维度</th><th scope="col">权重</th><th scope="col">扣分</th><th scope="col">评分</th></tr></thead>
          <tbody>{score.dimensions.map((item) => <tr key={item.category}>
            <th scope="row">{categories[item.category]}{!item.applicable && <small>不适用</small>}</th>
            <td>{percent.format(item.effective_weight)}
              {item.weight !== item.effective_weight && <small>原 {percent.format(item.weight)}</small>}</td>
            <td>{item.applicable ? number.format(item.deduction) : '—'}</td>
            <td><strong>{item.score == null ? '—' : number.format(item.score)}</strong></td>
          </tr>)}</tbody>
          <tfoot><tr><th scope="row" colSpan={3}>最终接入评分</th><td><strong>{score.final_score == null ? '—' : `${score.final_score} / 100`}</strong></td></tr></tfoot>
        </table>
      </section>
      <section className="report-section" aria-labelledby="coverage-heading">
        <h3 id="coverage-heading">扫描覆盖</h3>
        <div className="coverage-head"><strong>{coveragePercent(coverage)}</strong><span>{coverageStatus[coverage.status]}</span></div>
        <dl className="compact-facts">
          <div><dt>快照内文件</dt><dd>{number.format(coverage.total_files)}</dd></div>
          <div><dt>扫描 / 可扫描</dt><dd>{number.format(coverage.scanned_files)} / {number.format(coverage.eligible_files)}</dd></div>
          <div><dt>已排除 / 未扫描</dt><dd>{number.format(coverage.excluded_files)} / {number.format(coverage.unscanned_files)}</dd></div>
        </dl>
        <p className="section-note">{coverageNote}</p>
      </section>
      <section className="report-section" aria-labelledby="deduction-heading">
        <h3 id="deduction-heading">扣分明细</h3>
        {score.deductions.length ? <ul className="deduction-list">{score.deductions.map((item) => (
          <li key={`${item.category}:${item.rule_family}:${item.rule_id}`}>
            <div className="deduction-title"><strong><code>{item.rule_id}</code> · {categories[item.category]}</strong><span>扣 {number.format(item.applied_deduction)} 分</span></div>
            <p>{confidence[item.confidence]}置信度 · {item.occurrence_count} 次命中{item.capped && ' · 已达扣分上限'}</p>
            <details className="plain-disclosure"><summary>查看扣分依据</summary>
              <p>每次 {number.format(item.unit_deduction)} 分，原始扣分 {number.format(item.raw_deduction)}，最终应用 {number.format(item.applied_deduction)}。</p>
              <ul className="evidence-links">{item.finding_ids.flatMap((id) => {
                const finding = findings.get(id);
                return finding ? [<li key={id}><button type="button" className="text-link" onClick={(event) => onFinding(finding, event.currentTarget)}>
                  <code>{finding.rule_id}</code> 查看关联证据 <ArrowUpRight size={13} aria-hidden="true" />
                </button></li>] : [];
              })}</ul>
            </details>
          </li>
        ))}</ul> : <p className="section-note">本次报告没有扣分记录。</p>}
      </section>
      <section className="report-section" aria-labelledby="engine-heading">
        <h3 id="engine-heading">检查引擎</h3>
        {Object.keys(coverage.engine_statuses).length ? <dl className="compact-facts engines-list">
          {Object.entries(coverage.engine_statuses).map(([name, state]) => <div key={name}>
            <dt><code>{name}</code></dt><dd data-state-tone={state === 'OK' ? 'positive' : 'warning'}>
              {state === 'OK' ? <CircleCheck size={14} aria-hidden="true" /> : <CircleMinus size={14} aria-hidden="true" />}{engineStatus[state] ?? state}
            </dd>
          </div>)}
        </dl> : <p className="section-note">报告未返回引擎状态。</p>}
        {(coverage.limitations.length > 0 || Object.keys(coverage.skipped_reasons).length > 0) && <details className="plain-disclosure">
          <summary>查看扫描限制与排除原因</summary>
          <ul>{coverage.limitations.map((item, index) => <li key={index}>{item}</li>)}
            {Object.entries(coverage.skipped_reasons).map(([reason, count]) => <li key={reason}>{ignoredReasons[reason] ?? reason} · {count} 个</li>)}
          </ul>
        </details>}
      </section>
    </div>
    {report.rule_results.length > 0 && <details className="section-disclosure">
      <summary>规则检查状态 <span>{report.rule_results.length} 项</span></summary>
      <ul className="rules-list">{report.rule_results.map((item) => <li key={item.rule_id}>
        <code>{item.rule_id}</code><span>{item.message}</span><strong>{ruleStatus[item.status] ?? item.status}</strong>
      </li>)}</ul>
    </details>}
  </div>;
}
