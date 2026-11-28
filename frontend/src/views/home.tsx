import { useRef } from 'react';
import { LaunchBackdrop } from '../components/launch-backdrop';
import { RepositoryTrace } from '../components/repository-trace';
import { RepositoryForm, ScanFeedback } from '../components/scan';
import type { ScanMessage, ScanProgress } from '../types';

export function Home({ progress, message, cancelling, onSubmit, onCancel, onRetry }: {
  progress: ScanProgress | null; message: ScanMessage | null; cancelling: boolean;
  onSubmit: (url: string) => void; onCancel: () => void; onRetry: () => void;
}) {
  const stage = useRef<HTMLElement>(null);

  return <main className="launch" id="main" tabIndex={-1}>
    <section className="launch-stage" ref={stage} aria-labelledby="launch-title">
      <LaunchBackdrop stage={stage} />
      <div className="launch-shell launch-stage-layout">
        <div className="launch-content">
          <div className="launch-intro">
            <p className="launch-category">GitHub 仓库体检</p>
            <h1 id="launch-title"><span>看清仓库。</span><span>再接入。</span></h1>
            <p className="launch-lede">检查依赖、跨平台限制和敏感信息风险。</p>
          </div>
          <div className="launch-command">
            <RepositoryForm busy={Boolean(progress)} appearance="launch" onSubmit={onSubmit} />
            <ScanFeedback progress={progress} message={message} cancelling={cancelling} onCancel={onCancel} onRetry={onRetry} />
          </div>
        </div>
        <RepositoryTrace progress={progress} />
      </div>
    </section>
  </main>;
}
