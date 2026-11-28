import type { ScanProgress, ScanTask } from './types';

const messages: Record<string, string> = {
  INVALID_REQUEST: '请输入公开 GitHub 仓库首页链接。',
  INVALID_REPOSITORY_URL: '请输入公开 GitHub 仓库首页链接。',
  UNSUPPORTED_PROVIDER: '当前支持公开 GitHub 仓库。',
  REPOSITORY_NOT_FOUND: '找不到该公开仓库，请确认链接和仓库的公开状态。',
  REPOSITORY_EMPTY: '仓库没有可分析的提交。',
  REPOSITORY_TOO_LARGE: '仓库超过扫描体积或文件数限制。',
  UNSAFE_ARCHIVE: '仓库快照无法安全读取。',
  GITHUB_RATE_LIMITED: 'GitHub 请求受限，请稍后再试。',
  SNAPSHOT_DOWNLOAD_FAILED: '暂时无法获取 GitHub 快照，请稍后再试。',
  SCAN_QUEUE_FULL: '扫描队列已满，请稍后再试。',
  SCAN_TIMEOUT: '本次扫描超时，请稍后重试。',
  SCAN_INTERRUPTED: '服务重启中断了本次扫描，可以重新提交。',
  REPORT_NOT_FOUND: '找不到该报告，可能来自其他设备或已被清理。',
  AI_NOT_CONFIGURED: '此服务未配置 AI 接入建议。',
  AI_PROVIDER_FAILED: 'AI 服务暂时不可用，可以稍后重试。',
  AI_RESPONSE_INVALID: '模型输出未通过校验，可以重新生成。',
  NETWORK: '无法连接服务，请检查网络后重试。',
};

export class ApiError extends Error {
  readonly code: string;

  constructor(code = 'UNEXPECTED') {
    super(messages[code] ?? '服务未能完成请求，请稍后再试。');
    this.code = code;
  }
}

interface RequestOptions { body?: object | null; signal?: AbortSignal; timeout?: number }
interface Envelope<T> { code: string; data: T | null }

export async function request<T>(path: string, { body, signal, timeout = 30000 }: RequestOptions = {}): Promise<T> {
  const deadline = AbortSignal.timeout(timeout);
  let response;
  try {
    response = await fetch(`/api/v1${path}`, {
      ...(body === undefined ? {} : {
        method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body),
      }),
      signal: signal ? AbortSignal.any([signal, deadline]) : deadline,
    });
  } catch (error) {
    if (signal?.aborted) throw error;
    throw new ApiError('NETWORK');
  }
  const result: Envelope<T> | null = await response.json().catch(() => null);
  if (!response.ok || result?.code !== 'OK' || result.data === null) throw new ApiError(result?.code);
  return result.data;
}

export const reportPath = (id: string) => `/reports/${encodeURIComponent(id)}`;

export async function watchScan(
  id: string, onUpdate: (update: Partial<ScanProgress>) => void, signal: AbortSignal,
): Promise<ScanTask | null> {
  let disconnects = 0;
  while (!signal.aborted) {
    let task;
    try {
      task = await request<ScanTask>(`/scans/${id}`, { signal });
      disconnects = 0;
    } catch (error) {
      if (!(error instanceof ApiError) || error.code !== 'NETWORK' || ++disconnects >= 3) throw error;
      onUpdate({ reconnecting: true });
    }
    if (task?.report_id) return task;
    if (task?.status === 'FAILED') throw new ApiError(task.error_code ?? undefined);
    if (task?.status === 'CANCELLED') return null;
    if (task) onUpdate(task);
    await new Promise((resolve) => setTimeout(resolve, 800));
  }
  throw signal.reason;
}

export function errorText(error: unknown) {
  return error instanceof Error ? error.message : new ApiError().message;
}
