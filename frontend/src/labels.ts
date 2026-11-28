import type { Category, Confidence, CoverageStatus, EngineStatus, Readiness, Report, RuleStatus, ScanStatus, Severity, View } from './types';

export const categories: Record<Category, string> = {
  COMPLETENESS: '接入完整度', PLATFORM: '平台兼容性', PORTABILITY: '路径可移植性', SECURITY: '敏感信息',
};
export const severities: Record<Severity, string> = {
  CRITICAL: '严重', HIGH: '高风险', MEDIUM: '中风险', LOW: '低风险', INFO: '提示',
};
export const confidence: Record<Confidence, string> = { HIGH: '高', MEDIUM: '中', LOW: '低' };
export const readiness: Record<Readiness, string> = {
  READY: '可接入', MOSTLY_READY: '基本就绪', NEEDS_REMEDIATION: '需先整改', NOT_READY: '暂不建议接入', UNKNOWN: '暂无最终判断',
};
export const coverageStatus: Record<CoverageStatus, string> = { COMPLETE: '完整', PARTIAL: '部分覆盖', FAILED: '失败' };
export const engineStatus: Record<EngineStatus, string> = { OK: '正常', DEGRADED: '降级', UNAVAILABLE: '不可用', FAILED: '失败', SKIPPED: '跳过' };
export const ruleStatus: Record<RuleStatus, string> = { PASS: '通过', FAIL: '有发现', NOT_APPLICABLE: '不适用', NOT_EVALUATED: '未检查' };
export const stages: Record<ScanStatus, string> = {
  QUEUED: '等待执行', FETCHING: '下载仓库快照', INDEXING: '建立文件索引', SCANNING: '检查文件',
  SCORING: '计算接入评分', GENERATING_REPORT: '生成报告', COMPLETED: '已完成', PARTIAL: '部分完成', FAILED: '检查失败', CANCELLED: '已取消',
};
export const viewLabels: Record<View, string> = { overview: '总览', findings: '风险清单', score: '评分与覆盖', ai: 'AI 建议' };
export const percent = new Intl.NumberFormat('zh-CN', { style: 'percent', maximumFractionDigits: 1 });
export const number = new Intl.NumberFormat('zh-CN', { maximumFractionDigits: 2 });
export const date = new Intl.DateTimeFormat('zh-CN', { dateStyle: 'medium', timeStyle: 'short' });
export const ignoredReasons: Record<string, string> = {
  BINARY: '二进制文件', TOO_LARGE: '超出单文件限制', EXCLUDED_PATTERN: '扫描策略排除',
  SYMLINK: '符号链接', UNSAFE_PATH: '不安全路径', DUPLICATE: '重复文件', UNSUPPORTED: '不支持的文件',
};

export function coveragePercent({ eligible_files, coverage_ratio }: Report['coverage']) {
  return eligible_files > 0 ? percent.format(coverage_ratio) : '—';
}
