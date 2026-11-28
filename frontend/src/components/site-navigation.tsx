import type { MouseEventHandler, ReactNode } from 'react';
import { ArrowUpRight, BookOpen, ScanLine } from 'lucide-react';

export function SiteNavigation({ report = false, onHome, children }: {
  report?: boolean;
  onHome: MouseEventHandler<HTMLAnchorElement>;
  children?: ReactNode;
}) {
  return <header className={`site-navigation ${report ? 'report-bar' : 'launch-header'}`}>
    <div className={report ? 'workspace-shell report-bar-inner' : 'launch-shell launch-navigation'}>
      <a className="site-nav-control site-wordmark" href="/" aria-label="RepoLens 首页" onClick={onHome}>
        <span className="site-brand-mark"><ScanLine size={17} aria-hidden="true" /></span>RepoLens
      </a>
      {children}
      <a className="site-nav-control site-docs" href="/docs">
        <BookOpen size={15} aria-hidden="true" />API 文档<ArrowUpRight size={13} aria-hidden="true" />
      </a>
    </div>
  </header>;
}
