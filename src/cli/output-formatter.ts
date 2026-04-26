/**
 * CLI 输出格式化工具
 * 飞检漏洞蒙特卡洛风险排序模拟系统
 *
 * 提供表格、进度条、风险等级颜色等格式化功能
 */

// ANSI 颜色码
const colors = {
  reset: '\x1b[0m',
  bold: '\x1b[1m',
  dim: '\x1b[2m',

  // 风险等级颜色
  red: '\x1b[91m',      // 高风险
  yellow: '\x1b[93m',   // 中风险
  green: '\x1b[92m',    // 低风险
  cyan: '\x1b[96m',     // 信息
  magenta: '\x1b[95m',  // 标题

  // 表格颜色
  header: '\x1b[1m\x1b[97m',  // 白色加粗
  border: '\x1b[90m',         // 灰色
};

const noColors = {
  reset: '',
  bold: '',
  dim: '',
  red: '',
  yellow: '',
  green: '',
  cyan: '',
  magenta: '',
  header: '',
  border: '',
};

// 检测是否支持颜色
const supportsColor = process.stdout.isTTY === false ? false : true;
const c = supportsColor ? colors : noColors;

/**
 * 格式化表格
 * @param headers 表头
 * @param rows 行数据
 * @param options 格式化选项
 */
export function formatTable(
  headers: string[],
  rows: string[][],
  options: {
    columnWidths?: number[];
    align?: ('left' | 'center' | 'right')[];
    showBorder?: boolean;
  } = {}
): string {
  const {
    columnWidths,
    align = headers.map(() => 'left'),
    showBorder = true,
  } = options;

  // 计算每列宽度
  const widths = columnWidths || headers.map((h, i) => {
    const maxContent = rows.reduce((max, row) => {
      const cellLen = getDisplayLength(String(row[i] || ''));
      return Math.max(max, cellLen);
    }, getDisplayLength(h));
    return Math.max(maxContent, 8);
  });

  const totalWidth = widths.reduce((sum, w) => sum + w, 0) + headers.length * 3 + 1;

  const lines: string[] = [];

  // 顶部边框
  if (showBorder) {
    lines.push(c.border + '┌' + widths.map(w => '─'.repeat(w)).join('┬') + '┐' + c.reset);
  }

  // 表头
  const headerCells = headers.map((h, i) => {
    const padding = widths[i] - getDisplayLength(h);
    const leftPad = align[i] === 'right' ? padding : Math.floor(padding / 2);
    const rightPad = align[i] === 'right' ? Math.ceil(padding / 2) : padding - leftPad;
    return ' '.repeat(leftPad + 1) + c.header + h + c.reset + ' '.repeat(rightPad + 1);
  });
  if (showBorder) {
    lines.push(c.border + '│' + headerCells.join('│') + '│' + c.reset);
    lines.push(c.border + '├' + widths.map(w => '─'.repeat(w)).join('┼') + '┤' + c.reset);
  } else {
    lines.push(headerCells.join('  '));
  }

  // 数据行
  for (const row of rows) {
    const cells = row.map((cell, i) => {
      const content = String(cell || '');
      const displayLen = getDisplayLength(content);
      const padding = widths[i] - displayLen;
      let leftPad: number, rightPad: number;

      if (align[i] === 'right') {
        leftPad = padding;
        rightPad = 0;
      } else if (align[i] === 'center') {
        leftPad = Math.floor(padding / 2);
        rightPad = padding - leftPad;
      } else {
        leftPad = 0;
        rightPad = padding;
      }

      return ' '.repeat(leftPad + 1) + content + ' '.repeat(rightPad + 1);
    });

    if (showBorder) {
      lines.push(c.border + '│' + cells.join('│') + '│' + c.reset);
    } else {
      lines.push(cells.join('  '));
    }
  }

  // 底部边框
  if (showBorder) {
    lines.push(c.border + '└' + widths.map(w => '─'.repeat(w)).join('┴') + '┘' + c.reset);
  }

  return lines.join('\n');
}

/**
 * 获取字符显示长度（中文字符按 2 算）
 */
function getDisplayLength(str: string): number {
  let len = 0;
  for (const char of str) {
    len += char.charCodeAt(0) > 255 ? 2 : 1;
  }
  return len;
}

/**
 * 格式化进度条
 * @param current 当前进度
 * @param total 总数
 * @param options 选项
 */
export function formatProgressBar(
  current: number,
  total: number,
  options: {
    width?: number;
    showText?: boolean;
    prefix?: string;
    suffix?: string;
  } = {}
): string {
  const {
    width = 40,
    showText = true,
    prefix = '',
    suffix = '',
  } = options;

  const percentage = Math.min(1, Math.max(0, current / total));
  const filled = Math.round(percentage * width);
  const empty = width - filled;

  const progressChar = supportsColor ? '█' : '=';
  const emptyChar = supportsColor ? '░' : '-';

  const bar = c.cyan + progressChar.repeat(filled) + c.dim + emptyChar.repeat(empty) + c.reset;
  const text = showText
    ? `${c.bold}${Math.round(percentage * 100)}%${c.reset} (${current.toLocaleString()}/${total.toLocaleString()})`
    : '';

  return `${prefix}${bar}${suffix} ${text}`;
}

/**
 * 格式化风险等级
 * @param score 风险评分（可以是期望损失、概率等）
 * @param threshold 配置阈值
 */
export function formatRiskLevel(
  score: number,
  threshold?: { high: number; medium: number }
): { label: string; color: string; tag: string } {
  const t = threshold || { high: 50000, medium: 20000 };

  if (score >= t.high) {
    return {
      label: '高风险',
      color: c.red,
      tag: supportsColor ? '[高]' : '[HIGH]',
    };
  } else if (score >= t.medium) {
    return {
      label: '中风险',
      color: c.yellow,
      tag: supportsColor ? '[中]' : '[MED]',
    };
  } else {
    return {
      label: '低风险',
      color: c.green,
      tag: supportsColor ? '[低]' : '[LOW]',
    };
  }
}

/**
 * 彩色输出文本
 */
export function colorize(text: string, color: keyof typeof colors): string {
  return c[color] + text + c.reset;
}

/**
 * 格式化标题（带装饰线）
 */
export function formatSection(title: string, width: number = 60): string {
  const line = c.magenta + '━'.repeat(width) + c.reset;
  return [
    line,
    `  ${c.bold}${c.magenta}${title}${c.reset}`,
    line,
  ].join('\n');
}

/**
 * 格式化列表项（带序号）
 */
export function formatListItem(
  index: number,
  text: string,
  options: {
    indent?: number;
    color?: keyof typeof colors;
  } = {}
): string {
  const { indent = 2, color = 'reset' } = options;
  const numStr = String(index).padStart(2, ' ');
  const prefix = ' '.repeat(indent) + c.cyan + numStr + c.reset + '  ';
  return prefix + c[color] + text + c.reset;
}

/**
 * 进度动画（返回更新函数）
 */
export function createProgressTracker(
  total: number,
  label: string = '进度'
): {
  update: (current: number) => string;
  complete: () => string;
  getBar: () => string;
} {
  let current = 0;
  const startTime = Date.now();

  return {
    update: (newCurrent: number): string => {
      current = Math.min(total, Math.max(0, newCurrent));
      const elapsed = Date.now() - startTime;
      const rate = current / (elapsed / 1000);
      const eta = rate > 0 ? Math.round((total - current) / rate) : 0;

      return `${formatProgressBar(current, total, {
        prefix: `${c.dim}[${label}]${c.reset} `,
        width: 30,
      })} ${c.dim}ETA: ${eta}s${c.reset}`;
    },

    complete: (): string => {
      const elapsed = ((Date.now() - startTime) / 1000).toFixed(1);
      return `${c.green}✓${c.reset} ${label} 完成 (${elapsed}s)`;
    },

    getBar: (): string => {
      return formatProgressBar(current, total, {
        prefix: `${c.dim}[${label}]${c.reset} `,
        width: 30,
      });
    },
  };
}
