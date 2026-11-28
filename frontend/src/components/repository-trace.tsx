import { useEffect, useRef, useState, type CSSProperties } from 'react';
import { ArrowUpRight, Crosshair, GitBranch } from 'lucide-react';
import report from '../example-report.json';
import { stages } from '../labels';
import { findingTitle } from '../rule-copy';
import type { ScanProgress, Severity } from '../types';
import { SeverityMark } from './ui';

type Point = readonly [number, number];
type Scene = { x: number; y: number; layer: number };
const width = 680;
const height = 326;
const faceLabels: Record<string, string> = { 'CMP-002': 'README', 'PTH-005': '路径', 'PLT-001': 'Windows' };
const layerSpacing = 51;
const nodes: readonly Point[] = [[.35, .61], [.56, .4], [.73, .6]];
const frame: readonly Point[] = [[.08, .13], [.78, .13], [.94, .68], [.23, .68]];
const initial: Scene = { x: 0, y: 0, layer: 0 };

function drawTrace(canvas: HTMLCanvasElement, scene: Scene, scanning: boolean) {
  const ctx = canvas.getContext('2d');
  if (!ctx) return;
  ctx.setTransform(canvas.width / width, 0, 0, canvas.height / height, 0, 0);
  ctx.clearRect(0, 0, width, height);

  function point(u: number, v: number, layer: number): Point {
    const x = 65 + u * 493 + v * 94;
    const y = 71 - u * 61 + v * 90 + layer * layerSpacing;
    return [x + scene.x * (10 - layer * 2), y + scene.y * (8 - layer * 2)];
  }

  const line = (from: Point, to: Point) => {
    ctx.moveTo(...from);
    ctx.lineTo(...to);
  };

  // Printed registration marks keep the connected layers readable at rest.
  ctx.strokeStyle = '#82879659';
  ctx.lineWidth = 1;
  ctx.beginPath();
  for (const [x, y] of [[24, 27], [656, 27], [24, 298], [656, 298]]) {
    line([x - 6, y], [x + 6, y]);
    line([x, y - 6], [x, y + 6]);
  }
  ctx.stroke();

  ctx.fillStyle = '#b8becd27';
  for (let x = 24; x <= 656; x += 18) {
    for (let y = 27; y <= 298; y += 18) {
      ctx.fillRect(x, y, 1, 1);
    }
  }

  ctx.strokeStyle = '#a1a9ba57';
  ctx.setLineDash([3, 6]);
  ctx.beginPath();
  for (const [u, v] of frame) line(point(u, v, 0), point(u, v, 3.1));
  ctx.stroke();
  ctx.setLineDash([]);

  for (let layer = 3; layer >= 0; layer--) {
    const active = Math.max(0, 1 - Math.abs(scene.layer - layer));
    const corners = [point(0, 0, layer), point(1, 0, layer), point(1, 1, layer), point(0, 1, layer)];
    const fill = ctx.createLinearGradient(60, 80 + layer * layerSpacing, 650, 94 + layer * layerSpacing);
    fill.addColorStop(0, 'rgba(23, 24, 29, .82)');
    fill.addColorStop(.62, `rgba(${23 + active * 22}, ${24 - active * 5}, ${29 - active * 3}, .75)`);
    fill.addColorStop(1, 'rgba(19, 20, 24, .88)');
    ctx.beginPath();
    ctx.moveTo(...corners[0]);
    corners.slice(1).forEach((corner) => ctx.lineTo(...corner));
    ctx.closePath();
    ctx.fillStyle = fill;
    ctx.fill();
    ctx.strokeStyle = `rgba(${142 + active * 101}, ${150 - active * 75}, ${167 - active * 74}, ${.45 + active * .48})`;
    ctx.lineWidth = 1.05 + active * .55;
    ctx.stroke();

    ctx.beginPath();
    ctx.strokeStyle = `rgba(182, 189, 204, ${.15 + active * .07})`;
    ctx.lineWidth = 1;
    for (let column = 1; column < 10; column++) line(point(column / 10, .09, layer), point(column / 10, .91, layer));
    for (let row = 1; row <= 3; row++) line(point(.04, row / 4, layer), point(.96, row / 4, layer));
    ctx.stroke();

    const node = nodes[layer];
    if (!node || scanning) continue;
    const [u, v] = node;
    const marker = point(u, v, layer);
    ctx.beginPath();
    ctx.strokeStyle = `rgba(${161 + active * 94}, ${168 - active * 73}, ${186 - active * 78}, ${.36 + active * .58})`;
    ctx.moveTo(...point(.15, .83, layer));
    ctx.lineTo(...point(u, .83, layer));
    ctx.lineTo(...marker);
    ctx.lineTo(...point(.91, v, layer));
    ctx.stroke();
    ctx.beginPath();
    ctx.arc(...marker, 3 + active * 2, 0, Math.PI * 2);
    ctx.fillStyle = active > .45 ? '#ffc0c6' : '#8e96a6';
    if (active > .1) {
      ctx.shadowColor = '#ff4a5d';
      ctx.shadowBlur = 13 * active;
    }
    ctx.fill();
    ctx.shadowBlur = 0;
  }

  const origin = point(0, .94, scene.layer);
  const end = point(1, .94, scene.layer);
  const beam = ctx.createLinearGradient(...origin, ...end);
  beam.addColorStop(0, '#f7435800');
  beam.addColorStop(.5, '#ff6978ef');
  beam.addColorStop(1, '#f7435800');
  ctx.beginPath();
  line(origin, end);
  ctx.lineWidth = 1.8;
  ctx.strokeStyle = beam;
  ctx.shadowColor = '#ff4a5d';
  ctx.shadowBlur = 10;
  ctx.stroke();
  ctx.shadowBlur = 0;

  // Link the active layer to the measurement rail without drawing invented findings.
  ctx.beginPath();
  ctx.strokeStyle = '#a0a7b84d';
  ctx.lineWidth = 1;
  line([655, 81], [655, 253]);
  for (let y = 81; y <= 253; y += 12) line([650, y], [655, y]);
  ctx.stroke();
}

function TraceCanvas({ layer, scanning }: { layer: number; scanning: boolean }) {
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const scene = useRef<Scene>({ ...initial, layer });
  const target = useRef<Scene>({ ...initial, layer });
  const running = useRef(0);
  const scanningRef = useRef(scanning);
  const motionPreference = useRef<MediaQueryList>(null);
  const redraw = useRef<() => void>(() => {});

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const reduce = matchMedia('(prefers-reduced-motion: reduce)');
    motionPreference.current = reduce;
    let last = 0;

    function render(time: number) {
      if (!canvas) return;
      running.current = 0;
      const delta = last ? Math.min(64, time - last) : 16;
      last = time;
      const current = scene.current;
      const next = target.current;
      const ease = reduce.matches ? 1 : 1 - Math.exp(-delta / 86);
      const distance = Math.max(Math.abs(next.x - current.x), Math.abs(next.y - current.y), Math.abs(next.layer - current.layer));
      scene.current = distance < .003 ? { ...next } : {
        x: current.x + (next.x - current.x) * ease,
        y: current.y + (next.y - current.y) * ease,
        layer: current.layer + (next.layer - current.layer) * ease,
      };
      drawTrace(canvas, scene.current, scanningRef.current);
      if (!reduce.matches && distance >= .003) running.current = requestAnimationFrame(render);
    }

    redraw.current = () => {
      if (running.current) return;
      last = 0;
      running.current = requestAnimationFrame(render);
    };
    const resize = new ResizeObserver(() => {
      const bounds = canvas.getBoundingClientRect();
      const density = Math.min(devicePixelRatio || 1, 2);
      canvas.width = Math.max(1, Math.round(bounds.width * density));
      canvas.height = Math.max(1, Math.round(bounds.height * density));
      redraw.current();
    });
    resize.observe(canvas);
    const onMotionChange = () => {
      if (reduce.matches) Object.assign(target.current, { x: 0, y: 0 });
      redraw.current();
    };
    reduce.addEventListener('change', onMotionChange);
    return () => {
      resize.disconnect();
      reduce.removeEventListener('change', onMotionChange);
      cancelAnimationFrame(running.current);
      running.current = 0;
    };
  }, []);

  useEffect(() => {
    target.current.layer = layer;
    scanningRef.current = scanning;
    redraw.current();
  }, [layer, scanning]);

  return <canvas ref={canvasRef} className="trace-canvas" aria-hidden="true"
    onPointerMove={(event) => {
      if (event.pointerType !== 'mouse' || motionPreference.current?.matches) return;
      const bounds = event.currentTarget.getBoundingClientRect();
      target.current.x = 2 * (event.clientX - bounds.left) / bounds.width - 1;
      target.current.y = 2 * (event.clientY - bounds.top) / bounds.height - 1;
      redraw.current();
    }}
    onPointerLeave={() => {
      Object.assign(target.current, { x: 0, y: 0 });
      redraw.current();
    }} />;
}

export function RepositoryTrace({ progress }: { progress: ScanProgress | null }) {
  const [selected, setSelected] = useState(0);
  const finding = report.findings[selected] ?? report.findings[0];
  const path = finding.line ? `${finding.path}:${finding.line}` : finding.path;
  const source = finding.path.split('/').map(encodeURIComponent).join('/');
  const status = progress?.reconnecting ? '连接中断，正在重试' : progress?.status ? stages[progress.status] : '提交检测请求';
  const layer = progress ? Math.max(0, Math.min(100, progress.progress)) * .03 : selected;

  return <section className="repository-trace" aria-label="交互式扫描预览">
    <div className="trace-header">
      <div className="trace-title"><span className="trace-emblem"><Crosshair size={15} aria-hidden="true" /></span>{progress ? '当前检测' : '样例快照'}</div>
      {progress ? <code>{progress.progress}%</code> : <a className="trace-commit" href={`https://github.com/${report.repository}/commit/${report.commit}`} aria-label="在 GitHub 查看样例提交">
        <GitBranch size={13} aria-hidden="true" /><code>{report.commit.slice(0, 8)}</code><ArrowUpRight size={12} aria-hidden="true" />
      </a>}
    </div>
    <TraceCanvas layer={layer} scanning={Boolean(progress)} />
    {progress ? <div className="trace-task">
      <p>{status}</p>
      <div className="trace-progress" aria-hidden="true"><span style={{ width: progress.progress + '%' }} /></div>
    </div> : <>
      <div className="trace-choices" aria-label="选择样例发现" role="group"
        style={{ '--trace-index': selected, '--trace-count': report.findings.length } as CSSProperties}>
        {report.findings.map((item, index) => <button type="button" key={item.rule_id} aria-pressed={selected === index}
          aria-controls="trace-finding" onClick={() => setSelected(index)}>{faceLabels[item.rule_id] ?? item.rule_id}</button>)}
      </div>
      <div className="trace-detail" id="trace-finding" aria-live="polite">
        <div className="trace-detail-copy">
          <p>{findingTitle(finding)}</p>
          <a href={`https://github.com/${report.repository}/blob/${report.commit}/${source}${finding.line ? '#L' + finding.line : ''}`}
            aria-label={`在 GitHub 查看 ${path}`}><code>{path}</code><ArrowUpRight size={12} aria-hidden="true" /></a>
        </div>
        <SeverityMark level={finding.severity as Severity} />
      </div>
    </>}
  </section>;
}
