import { useEffect, useRef, useState, type MouseEventHandler } from 'react';
import { ApiError, errorText, reportPath, request, watchScan } from './api';
import { repositoryOf } from './components/scan';
import { SiteNavigation } from './components/site-navigation';
import { Button, Notice, Skeleton } from './components/ui';
import sample from './example-report.json';
import { readRoute, reportHref, sameTab } from './routing';
import type { AiMode, Report, ReportRecord, ScanAcceptance, ScanMessage, ScanProgress, View } from './types';
import { Home } from './views/home';
import { Workspace } from './views/workspace';

function Footer() {
  return <footer className="site-footer"><div className="shell footer-inner workspace-shell"><strong>RepoLens</strong><span>公开 GitHub 仓库接入体检</span></div></footer>;
}

function currentRecord(report: Report): ReportRecord {
  const state = history.state;
  const stateName = state?.reportId === report.id && typeof state.name === 'string' ? state.name : '';
  const stateUrl = state?.reportId === report.id && typeof state.repositoryUrl === 'string' ? state.repositoryUrl : '';
  const snapshotMatches = report.provider_repository_id === sample.provider_repository_id && report.commit_sha === sample.commit;
  const url = stateUrl || (stateName ? `https://github.com/${stateName}` : snapshotMatches ? `https://github.com/${sample.repository}` : '');
  return { report, repository: repositoryOf(url), cached: state?.reportId === report.id && state.cached === true };
}

export function App() {
  const [route, setRoute] = useState(readRoute);
  const [record, setRecord] = useState<ReportRecord | null>(null);
  const lastRecord = useRef<ReportRecord | null>(null);
  const [loadError, setLoadError] = useState('');
  const [reload, setReload] = useState(0);
  const [mode, setMode] = useState<AiMode>();
  const [progress, setProgress] = useState<ScanProgress | null>(null);
  const [message, setMessage] = useState<ScanMessage | null>(null);
  const [cancelling, setCancelling] = useState(false);
  const active = useRef<AbortController | null>(null);
  const lastScan = useRef<{ url: string; force: boolean } | null>(null);
  const displayedReport = useRef(route.reportId);
  const focusHome = useRef(false);

  useEffect(() => {
    const controller = new AbortController();
    const onPop = () => setRoute(readRoute());
    window.addEventListener('popstate', onPop);
    request<{ ai_mode: AiMode }>('/health', { signal: controller.signal, timeout: 5000 }).then(({ ai_mode }) => {
      if (!controller.signal.aborted) setMode(ai_mode);
    }).catch(() => {});
    return () => { window.removeEventListener('popstate', onPop); controller.abort(); active.current?.abort(); };
  }, []);

  useEffect(() => {
    const id = route.reportId;
    setLoadError('');
    if (!id || lastRecord.current?.report.id === id) return;
    if (!/^[\da-f]{8}(?:-[\da-f]{4}){3}-[\da-f]{12}$/i.test(id)) {
      setLoadError('报告链接中的编号格式不正确。');
      return;
    }
    const controller = new AbortController();
    request<Report>(reportPath(id), { signal: controller.signal }).then((report) => {
      if (controller.signal.aborted) return;
      const next = currentRecord(report);
      lastRecord.current = next;
      setRecord(next);
    }).catch((failure) => { if (!controller.signal.aborted) setLoadError(errorText(failure)); });
    return () => controller.abort();
  }, [route.reportId, reload]);

  useEffect(() => {
    const leavingReport = displayedReport.current !== route.reportId && !route.reportId;
    displayedReport.current = route.reportId;
    if (leavingReport) {
      // Leaving the report releases its local progress view without cancelling the server task.
      active.current?.abort();
      active.current = null;
      lastScan.current = null;
      setProgress(null);
      setMessage(null);
      setCancelling(false);
    }
    if (leavingReport && focusHome.current) {
      focusHome.current = false;
      document.getElementById('main')?.focus({ preventScroll: true });
      window.scrollTo(0, 0);
    }
  }, [route.reportId]);

  const goHome: MouseEventHandler<HTMLAnchorElement> = (event) => {
    if (!sameTab(event)) return;
    if (route.reportId) {
      focusHome.current = true;
      history.pushState(null, '', '/');
      setRoute(readRoute());
    } else {
      if (location.search || location.hash) history.replaceState(null, '', '/');
      window.scrollTo(0, 0);
    }
  };

  function navigate(view: View, findingId: string | null = null, replace = false) {
    if (!route.reportId || (route.view === view && route.findingId === findingId)) return;
    const href = reportHref(route.reportId, view, findingId);
    if (replace) history.replaceState(history.state, '', href);
    else history.pushState(history.state, '', href);
    setRoute({ ...route, view, findingId });
    if (route.view !== view && !findingId) window.scrollTo(0, 0);
  }

  async function scan(url: string, force = false) {
    if (active.current) return;
    const repository = repositoryOf(url);
    if (!repository) return;
    const originatingReport = route.reportId;
    lastScan.current = { url: repository.url, force };
    setMessage(null); setProgress({ progress: 0 });
    const controller = new AbortController();
    active.current = controller;
    const { signal } = controller;
    try {
      const started = await request<ScanAcceptance>('/scans', { body: { repository_url: repository.url, force_rescan: force }, signal });
      setProgress({ id: started.task_id, status: started.status, progress: started.progress });
      const task = await watchScan(started.task_id, (update) => setProgress((value) => ({ progress: value?.progress ?? 0, ...value, ...update, reconnecting: update.reconnecting ?? false })), signal);
      if (!task?.report_id) { setMessage({ tone: 'info', text: '已取消检测。' }); return; }
      setProgress({ status: task.status, progress: task.progress });
      const report = await request<Report>(reportPath(task.report_id), { signal });
      if (signal.aborted || readRoute().reportId !== originatingReport) return;
      const next = { report, repository, cached: task.cache_hit };
      lastRecord.current = next;
      setRecord(next);
      history.pushState({ reportId: report.id, repositoryUrl: repository.url, cached: next.cached }, '', reportHref(report.id));
      setRoute({ reportId: report.id, view: 'overview', findingId: null });
      window.scrollTo(0, 0);
    } catch (failure) {
      if (!signal.aborted) setMessage({ tone: 'error', text: errorText(failure) });
    } finally {
      if (active.current === controller) {
        active.current = null;
        setProgress(null); setCancelling(false);
      }
    }
  }

  async function cancel() {
    if (!progress?.id || cancelling) return;
    const controller = active.current;
    setCancelling(true);
    try {
      await request(`/scans/${progress.id}/cancel`, { body: null, signal: controller?.signal });
    } catch (failure) {
      if (active.current !== controller) return;
      if (!(failure instanceof ApiError && failure.code === 'SCAN_NOT_CANCELLABLE')) setMessage({ tone: 'error', text: errorText(failure) });
      setCancelling(false);
    }
  }

  function retry() {
    if (lastScan.current) void scan(lastScan.current.url, lastScan.current.force);
  }

  return <>
    <a className="skip" href="#main">跳到主要内容</a>
    {!route.reportId ? <>
      <SiteNavigation onHome={goHome} />
      <Home progress={progress} message={message} cancelling={cancelling} onSubmit={scan} onCancel={cancel} onRetry={retry} />
    </> : <div className="report-frame">
      {record?.report.id === route.reportId ? <Workspace record={record} view={route.view} findingId={route.findingId} mode={mode}
        progress={progress} message={message} cancelling={cancelling} navigate={navigate} onScan={(url) => void scan(url, true)} onCancel={cancel} onRetry={retry} onHome={goHome} />
      : <>
        <SiteNavigation report onHome={goHome}><span className="report-bar-name">仓库报告</span></SiteNavigation>
        <main id="main" className="workspace-shell route-state" tabIndex={-1}>
          <h1>仓库报告</h1>
          {loadError ? <><Notice tone="error">{loadError}</Notice><div className="route-actions">
            <Button onClick={() => setReload((value) => value + 1)}>重试读取</Button><a className="text-link" href="/" onClick={goHome}>返回首页</a>
          </div></> : <Skeleton label="正在读取报告" />}
        </main>
      </>}
      <Footer />
    </div>}
  </>;
}
