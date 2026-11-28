import type { Finding } from './types';

// Local presentation for fixed built-in rule titles. The original finding text remains available.
const rules: Record<string, { original: string; title: string; action: string; reason: string }> = {
  'CMP-002': {
    original: 'README does not explain installation or dependencies', title: 'README 缺少依赖安装说明',
    action: '在 README 的安装章节注明依赖和安装命令。', reason: '缺少可复现的依赖安装步骤会影响首次环境准备。',
  },
  'PTH-005': {
    original: 'Hardcoded environment bound absolute path', title: '绝对路径绑定了特定环境',
    action: '改用仓库相对路径、配置项或由运行时解析的路径。', reason: '绑定目录可能在另一操作系统或机器上不存在。',
  },
  'PLT-001': {
    original: 'Windows batch script (.bat) present', title: '发现 Windows 批处理脚本（.bat）',
    action: '补充等效的跨平台启动入口，或在说明中注明适用的操作系统。', reason: 'Windows 批处理无法直接在 POSIX shell 中运行。',
  },
  'PLT-005': {
    original: 'Windows-only commands used in automation', title: '自动化使用 Windows 专用命令',
    action: '将命令替换为跨平台实现，或根据运行平台选择对应命令。', reason: 'Windows 内置命令可能在其他系统的 shell 中不可用。',
  },
};

export function ruleCopy({ rule_id, title }: Pick<Finding, 'rule_id' | 'title'>) {
  const copy = rules[rule_id];
  return copy?.original === title ? copy : null;
}

export function findingTitle(item: Pick<Finding, 'rule_id' | 'title'>) {
  return ruleCopy(item)?.title ?? item.title;
}

export function evidenceLocation(evidence?: Finding['evidence'][number]) {
  if (!evidence?.file_path) return '仓库快照';
  const { file_path: path, start_line: start, end_line: end } = evidence;
  return start ? `${path}:${start}${end && end > start ? `–${end}` : ''}` : path;
}
