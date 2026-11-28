import { useEffect, useRef, useState } from 'react';
import { ArrowUpRight, Sparkles } from 'lucide-react';
import { ApiError, errorText, reportPath, request } from '../api';
import { Button, Notice, SeverityMark, Skeleton } from '../components/ui';
import { confidence, date } from '../labels';
import { evidenceLocation, findingTitle, ruleCopy } from '../rule-copy';
import type { AiAdvice, AiMode, Finding, Report } from '../types';

function OutputText({ text }: { text: string }) {
  const parts = text.split(/```[^\n]*\n([\s\S]*?)```/g);
  return <div className="output-text">{parts.map((part, index) => {
    if (!part.trim()) return null;
    return index % 2 ? <pre key={index}><code>{part.trim()}</code></pre> : <p key={index}>{part.trim()}</p>;
  })}</div>;
}

function AdvisoryText({ text, label, fold = false }: { text: string; label: string; fold?: boolean }) {
  if (fold || (text.length > 140 && !/\p{Script=Han}/u.test(text))) {
    return <details className="plain-disclosure"><summary>{label}</summary><OutputText text={text} /></details>;
  }
  return <OutputText text={text} />;
}

function PlanItem({ item, simulated, related, onFinding }: {
  item: AiAdvice['remediation_plan'][number]; simulated: boolean; related: Finding[];
  onFinding: (finding: Finding, trigger: HTMLButtonElement) => void;
}) {
  const first = related[0];
  const translation = simulated && first ? ruleCopy(first) : null;
  const title = simulated && first ? findingTitle(first) : item.title;
  const files = [...new Set(item.affected_files)];
  const problems = [...new Set(related.map(findingTitle))].filter((problem) => problem !== title);
  return <li className="plan-item">
    <div className="plan-heading"><h4>{title}</h4><SeverityMark level={item.priority} /></div>
    {files.length > 0 && <ul className="plan-files" aria-label="受影响文件">{files.map((file) => <li key={file}><code>{file}</code></li>)}</ul>}
    <dl className="plan-fields">
      {problems.length > 0 && <div><dt>具体问题</dt><dd>{problems.join('、')}</dd></div>}
      <div><dt>推荐操作</dt><dd>{translation ? translation.action : <AdvisoryText text={item.description} label="展开操作原文" fold={simulated} />}</dd></div>
      {first && <div><dt>技术原因</dt><dd>{translation ? translation.reason : <AdvisoryText text={first.description} label="展开检测原因" />}</dd></div>}
    </dl>
    {related.length > 0 && <div className="plan-evidence"><p>关联检测证据</p><ul className="evidence-links">
      {related.map((finding) => <li key={finding.id}><button type="button" className="text-link" onClick={(event) => onFinding(finding, event.currentTarget)}>
        <code>{finding.rule_id}</code><code>{evidenceLocation(finding.evidence[0])}</code> · {confidence[finding.confidence]}置信度 <ArrowUpRight size={13} aria-hidden="true" />
      </button></li>)}
    </ul></div>}
    {translation && <details className="plain-disclosure"><summary>查看原始模拟建议</summary><OutputText text={item.description} /></details>}
  </li>;
}

function Environment({ environment }: { environment: NonNullable<AiAdvice['recommended_environment']> }) {
  return <div className="environment">
    <dl className="compact-facts">
      {environment.language_runtime && <div><dt>运行环境</dt><dd>{environment.language_runtime}</dd></div>}
      {environment.package_manager && <div><dt>包管理器</dt><dd>{environment.package_manager}</dd></div>}
      {environment.system_dependencies.length > 0 && <div><dt>系统依赖</dt><dd>{environment.system_dependencies.join('、')}</dd></div>}
      {environment.env_variables.length > 0 && <div><dt>环境变量</dt><dd><code>{environment.env_variables.join(' · ')}</code></dd></div>}
    </dl>
    {environment.setup_commands.length > 0 && <><h4>建议的安装命令</h4><pre><code>{environment.setup_commands.join('\n')}</code></pre></>}
    {environment.notes && <details className="plain-disclosure"><summary>环境说明</summary><p>{environment.notes}</p></details>}
  </div>;
}

export function AdviceView({ report, mode, hidden, onFinding }: {
  report: Report; mode: AiMode | undefined; hidden: boolean;
  onFinding: (finding: Finding, trigger: HTMLButtonElement) => void;
}) {
  const [advice, setAdvice] = useState<AiAdvice | null>(null);
  const [generating, setGenerating] = useState(false);
  const [reading, setReading] = useState(false);
  const [error, setError] = useState('');
  const [visited, setVisited] = useState(!hidden);
  const generation = useRef<AbortController>(null);
  const path = `${reportPath(report.id)}/ai`;
  useEffect(() => { if (!hidden) setVisited(true); }, [hidden]);

  useEffect(() => {
    if (!visited || mode === 'disabled' || !mode) return;
    const controller = new AbortController();
    setReading(true);
    request<AiAdvice>(`${path}?mode=${mode}`, { signal: controller.signal }).then((result) => {
      if (!controller.signal.aborted && !generation.current && result.status === 'COMPLETED') setAdvice(result);
    }).catch((failure) => {
      if (!controller.signal.aborted && !generation.current && !(failure instanceof ApiError && failure.code === 'AI_NOT_CONFIGURED')) setError(errorText(failure));
    }).finally(() => { if (!controller.signal.aborted) setReading(false); });
    return () => controller.abort();
  }, [path, mode, visited]);

  useEffect(() => () => { generation.current?.abort(); }, []);

  async function generate() {
    if (generation.current) return;
    const controller = new AbortController();
    generation.current = controller;
    setGenerating(true); setError('');
    try {
      const result = await request<AiAdvice>(path, { body: { force_regenerate: Boolean(advice) }, signal: controller.signal, timeout: 240000 });
      if (result.status !== 'COMPLETED') throw new ApiError(result.error_code ?? undefined);
      if (!controller.signal.aborted) setAdvice(result);
    } catch (failure) {
      if (!controller.signal.aborted) setError(errorText(failure));
    } finally {
      generation.current = null;
      if (!controller.signal.aborted) setGenerating(false);
    }
  }

  const findings = new Map(report.findings.map((item) => [item.id, item]));
  const simulated = advice?.simulated ?? mode === 'mock';
  return <section className="view advice-view" hidden={hidden} aria-labelledby="ai-heading">
    <div className="section-heading">
      <div><h2 id="ai-heading" tabIndex={-1}>AI 建议</h2><p>整改建议与确定性评分独立展示。</p></div>
      <Button variant="primary" busy={generating} disabled={reading || mode === 'disabled'} onClick={generate}>
        {!generating && <Sparkles size={15} aria-hidden="true" />}{generating ? '正在生成' : advice ? '重新生成' : '生成建议'}
      </Button>
    </div>
    {mode === 'disabled' ? <Notice>此服务已关闭 AI 建议。</Notice> : simulated && <Notice>演示模式 · 以下建议由模拟提供方生成。</Notice>}
    {error && <Notice tone="error">{error}</Notice>}
    {(reading || generating) && !advice && <Skeleton label={generating ? '正在生成建议' : '正在读取建议'} />}
    {!reading && !generating && !advice && mode !== 'disabled' && !error && <div className="empty-state">
      <Sparkles size={22} aria-hidden="true" /><strong>尚未生成建议</strong><p>生成后可查看整改顺序、相关文件和证据。</p>
    </div>}
    {advice && <div className="advice-content">
      <section className="report-section advice-summary">
        <div className="section-line"><h3>摘要</h3><span>{advice.simulated ? '模拟建议' : advice.model} · <time dateTime={advice.created_at}>{date.format(new Date(advice.created_at))}</time></span></div>
        {advice.simulated ? <>
          <p>本次模拟建议包含 {advice.remediation_plan.length} 项操作。{advice.remediation_plan.length > 0 ? '可按下方顺序逐项核对关联发现。' : '当前没有需要列入模拟计划的发现。'}</p>
          <details className="plain-disclosure"><summary>查看原始模拟摘要</summary><OutputText text={advice.summary} /></details>
        </> : <AdvisoryText text={advice.summary} label="展开模型摘要" />}
      </section>
      {advice.remediation_plan.length > 0 && <section className="report-section">
        <h3>整改顺序</h3>
        <ol className="plan-list">{advice.remediation_plan.map((item, index) => <PlanItem item={item} simulated={advice.simulated}
          related={item.related_finding_ids.flatMap((id) => { const finding = findings.get(id); return finding ? [finding] : []; })}
          onFinding={onFinding} key={`${advice.id}:${index}`} />)}</ol>
      </section>}
      {advice.recommended_environment && <details className="section-disclosure"><summary>本地开发环境</summary><Environment environment={advice.recommended_environment} /></details>}
      {advice.coding_prompt && <details className="section-disclosure"><summary>给编码工具的实施提示</summary><OutputText text={advice.coding_prompt} /></details>}
      {advice.limitations.length > 0 && <details className="section-disclosure"><summary>建议的适用范围</summary>
        <ul className="advice-limitations">{advice.limitations.map((item, index) => <li key={index}>{item}</li>)}</ul>
      </details>}
    </div>}
  </section>;
}
