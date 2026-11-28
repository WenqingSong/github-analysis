import { useId, useRef, useState } from 'react';
import * as Progress from '@radix-ui/react-progress';
import { ArrowRight, ArrowUpLeft, GitBranch, Link2, LoaderCircle } from 'lucide-react';
import { stages } from '../labels';
import type { ScanMessage, ScanProgress } from '../types';
import { Button, Notice } from './ui';

export const exampleUrl = 'https://github.com/pallets/itsdangerous';
export const exampleName = 'pallets/itsdangerous';
const repositoryUrl = /^https:\/\/(?:www\.)?github\.com\/[\w.-]+\/[\w.-]+\/?$/i;

export function repositoryOf(value: string) {
  const input = value.trim();
  const url = /^(?:www\.)?github\.com\//i.test(input) ? `https://${input}` : input;
  if (!repositoryUrl.test(url)) return null;
  return { url, name: new URL(url).pathname.replace(/^\/|\/$|\.git$/gi, '') };
}

export function RepositoryForm({ initialUrl = '', busy, retry, appearance, onSubmit }: {
  initialUrl?: string; busy: boolean; retry?: boolean; appearance?: 'launch'; onSubmit: (url: string) => void;
}) {
  const launch = appearance === 'launch';
  const InputIcon = launch ? GitBranch : Link2;
  const id = useId();
  const input = useRef<HTMLInputElement>(null);
  const [url, setUrl] = useState(initialUrl);
  const [invalid, setInvalid] = useState(false);

  return <form className="repository-form" aria-label="体检 GitHub 仓库" noValidate onSubmit={(event) => {
    event.preventDefault();
    if (busy) return;
    const parsed = repositoryOf(url);
    if (!parsed) { setInvalid(true); input.current?.focus(); return; }
    setInvalid(false);
    onSubmit(parsed.url);
  }}>
    <label htmlFor={id}>公开 GitHub 仓库链接</label>
    <div className="input-combo">
      <div className="input-field" data-invalid={invalid || undefined}>
        <InputIcon size={16} aria-hidden="true" />
        <input ref={input} id={id} type="url" inputMode="url" autoComplete="off" autoCapitalize="off" spellCheck={false}
          placeholder="github.com/owner/repo" value={url} autoFocus={retry} maxLength={2048} required disabled={busy}
          aria-invalid={invalid || undefined} aria-describedby={invalid ? `${id}-error` : undefined}
          onChange={(event) => { setUrl(event.target.value); setInvalid(false); }} />
      </div>
      <Button type="submit" busy={busy} variant="primary">
        {busy ? '体检中' : retry ? '重新检测' : '开始体检'}{launch && !busy && <ArrowRight size={15} className="launch-submit-arrow" aria-hidden="true" />}
      </Button>
    </div>
    {invalid && <p id={`${id}-error`} className="field-error" role="alert">请输入有效的公开 GitHub 仓库链接。</p>}
    {launch && <div className="example-link">
      示例仓库 <button type="button" disabled={busy} onClick={() => {
        setUrl(exampleUrl); setInvalid(false); input.current?.focus();
      }}><code>{exampleName}</code><ArrowUpLeft size={13} aria-hidden="true" /></button>
    </div>}
  </form>;
}

export function ScanFeedback({ progress, message, cancelling, onCancel, onRetry }: {
  progress: ScanProgress | null; message: ScanMessage | null; cancelling: boolean; onCancel: () => void; onRetry?: () => void;
}) {
  if (!progress && !message) return null;
  return <div className="scan-feedback">
    {progress && <div className="scan-progress">
      <div className="progress-header">
        <span role="status"><LoaderCircle size={14} className="spin" aria-hidden="true" />
          {progress.reconnecting ? '连接已中断，正在重试' : progress.status ? stages[progress.status] : '提交检测请求'}
        </span>
        <div><code>{progress.progress}%</code>{progress.id && <Button className="button-small" variant="quiet" disabled={cancelling} onClick={onCancel}>{cancelling ? '正在取消' : '取消'}</Button>}</div>
      </div>
      <Progress.Root value={progress.progress} aria-label="体检进度" className="progress-track">
        <Progress.Indicator style={{ transform: `translateX(${progress.progress - 100}%)` }} />
      </Progress.Root>
    </div>}
    {message && <Notice tone={message.tone}>
      <div className="notice-content">{message.text}{!progress && message.tone === 'error' && onRetry && <Button variant="quiet" className="button-small" onClick={onRetry}>重试</Button>}</div>
    </Notice>}
  </div>;
}
