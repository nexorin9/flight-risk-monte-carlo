/**
 * 漏洞时间趋势分析模块
 * 飞检漏洞蒙特卡洛风险排序模拟系统
 *
 * 核心功能：
 * - 加载历年飞检数据
 * - 分析漏洞类型的频率趋势
 * - 生成趋势预测
 */

import { readFileSync, existsSync } from 'fs';
import { resolve, dirname } from 'path';
import { fileURLToPath } from 'url';
import type {
  HistoricalVulnerabilityData,
  TrendResult,
  VulnerabilityType,
} from '../models/vulnerability.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);

/**
 * 加载历史漏洞数据
 * 支持自定义路径和默认内置数据
 */
export function loadHistoricalData(filePath?: string): HistoricalVulnerabilityData[] {
  // 尝试加载自定义路径
  if (filePath) {
    const fullPath = resolve(filePath);
    if (existsSync(fullPath)) {
      try {
        const data = JSON.parse(readFileSync(fullPath, 'utf-8'));
        return normalizeHistoricalData(data);
      } catch (e) {
        console.warn(`  警告: 无法解析历史数据文件 ${fullPath}，使用内置数据`);
      }
    }
  }

  // 尝试加载默认内置数据
  const defaultPath = resolve(__dirname, '../../data/historical-vulnerability-data.json');
  if (existsSync(defaultPath)) {
    try {
      const data = JSON.parse(readFileSync(defaultPath, 'utf-8'));
      return normalizeHistoricalData(data);
    } catch (e) {
      // 使用内置合成数据
    }
  }

  // 返回内置合成历史数据
  return generateSyntheticHistoricalData();
}

/**
 * 规范化历史数据格式
 */
function normalizeHistoricalData(data: unknown): HistoricalVulnerabilityData[] {
  if (Array.isArray(data)) {
    return data.map(item => ({
      vulnerabilityId: String(item.vulnerabilityId || item.vulnId || item.id || ''),
      year: Number(item.year || 2024),
      frequency: Number(item.frequency || item.freq || 0.1),
      penaltyAmount: Number(item.penaltyAmount || item.penalty || 0),
      detectionCount: Number(item.detectionCount || item.count || 0),
    }));
  }

  // 可能是 { data: [...] } 格式（我们的JSON文件格式）
  if (typeof data === 'object' && data !== null) {
    const obj = data as Record<string, unknown>;
    if (Array.isArray(obj.data)) {
      return normalizeHistoricalData(obj.data);
    }

    // 可能是 { year: { vulnerabilityId: data } } 格式
    const entries = Object.entries(data);
    const result: HistoricalVulnerabilityData[] = [];
    for (const [yearStr, vulnsObj] of entries) {
      if (typeof vulnsObj === 'object' && vulnsObj !== null) {
        for (const [vulnId, values] of Object.entries(vulnsObj)) {
          if (typeof values === 'object' && values !== null) {
            result.push({
              vulnerabilityId: vulnId,
              year: parseInt(yearStr, 10),
              frequency: Number((values as Record<string, unknown>).frequency || 0.1),
              penaltyAmount: Number((values as Record<string, unknown>).penaltyAmount || 0),
              detectionCount: Number((values as Record<string, unknown>).detectionCount || 0),
            });
          }
        }
      }
    }
    return result;
  }

  return generateSyntheticHistoricalData();
}

/**
 * 生成合成历史数据（用于演示）
 * 基于漏洞数据库中的频率，模拟 2019-2024 年的趋势
 */
function generateSyntheticHistoricalData(): HistoricalVulnerabilityData[] {
  const baseFrequencies: Record<string, { base: number; trend: number }> = {
    'V001': { base: 0.22, trend: 0.02 },  // 挂床住院 - 略有上升
    'V002': { base: 0.18, trend: 0.03 },  // 分解住院 - 上升（DRG实施后）
    'V003': { base: 0.25, trend: -0.01 }, // 药品虚记 - 略有下降
    'V004': { base: 0.20, trend: 0.01 },  // 串换项目 - 持平
    'V005': { base: 0.28, trend: 0.02 },  // 超限用药 - 上升
    'V006': { base: 0.30, trend: 0.01 },  // 过度检查 - 上升
    'V007': { base: 0.15, trend: 0.00 },  // 检验项目虚计 - 持平
    'V008': { base: 0.18, trend: 0.01 },  // 耗材重复计费 - 略有上升
    'V009': { base: 0.22, trend: 0.02 },  // 病历记录与收费不符 - 上升
    'V010': { base: 0.10, trend: -0.02 }, // 冒名就医 - 下降（监管加强）
    'V011': { base: 0.16, trend: 0.01 },  // 虚增服务次数 - 略有上升
    'V012': { base: 0.20, trend: 0.00 },  // 超标准收费 - 持平
    'V013': { base: 0.24, trend: 0.03 },  // 不合理用药 - 上升（重点监控）
    'V014': { base: 0.14, trend: -0.01 }, // 床位费超标 - 略有下降
    'V015': { base: 0.12, trend: 0.02 },  // 诊疗项目打包 - 上升
  };

  const years = [2019, 2020, 2021, 2022, 2023, 2024];
  const result: HistoricalVulnerabilityData[] = [];

  for (const [vulnId, config] of Object.entries(baseFrequencies)) {
    for (let i = 0; i < years.length; i++) {
      const year = years[i];
      // 添加一些随机波动
      const randomFactor = 0.9 + Math.random() * 0.2;
      // 趋势累积：每年变化 trend / 5
      const trendAdjustment = 1 + config.trend * (i - 2.5) / 2.5;
      const frequency = Math.min(0.95, Math.max(0.01, config.base * trendAdjustment * randomFactor));

      result.push({
        vulnerabilityId: vulnId,
        year,
        frequency,
        penaltyAmount: 30000 + Math.round((year - 2019) * 2000 * randomFactor),
        detectionCount: Math.round(50 + (year - 2019) * 10 * randomFactor),
      });
    }
  }

  return result;
}

/**
 * 计算趋势分析结果
 * 使用线性回归计算趋势
 */
export function calculateTrend(
  historical: HistoricalVulnerabilityData[],
  vulns?: VulnerabilityType[]
): TrendResult[] {
  // 按漏洞ID分组
  const groupedByVuln = new Map<string, HistoricalVulnerabilityData[]>();

  for (const item of historical) {
    if (!groupedByVuln.has(item.vulnerabilityId)) {
      groupedByVuln.set(item.vulnerabilityId, []);
    }
    groupedByVuln.get(item.vulnerabilityId)!.push(item);
  }

  const results: TrendResult[] = [];

  for (const [vulnId, items] of groupedByVuln) {
    // 按年份排序
    const sorted = items.sort((a, b) => a.year - b.year);

    if (sorted.length < 2) {
      continue;
    }

    // 线性回归计算趋势
    const n = sorted.length;
    const sumX = sorted.reduce((sum, item) => sum + item.year, 0);
    const sumY = sorted.reduce((sum, item) => sum + item.frequency, 0);
    const sumXY = sorted.reduce((sum, item) => sum + item.year * item.frequency, 0);
    const sumX2 = sorted.reduce((sum, item) => sum + item.year * item.year, 0);

    const slope = (n * sumXY - sumX * sumY) / (n * sumX2 - sumX * sumX);
    const intercept = (sumY - slope * sumX) / n;

    // 计算变化率（相对于平均频率）
    const avgFrequency = sumY / n;
    const changeRate = n >= 2 ? slope * n / avgFrequency : 0;

    // 预测下一年频率
    const maxYear = Math.max(...sorted.map(s => s.year));
    const predictedFrequency = Math.min(0.95, Math.max(0.01, intercept + slope * (maxYear + 1)));

    // 判断趋势方向
    let trend: 'increasing' | 'decreasing' | 'stable';
    if (changeRate > 0.05) {
      trend = 'increasing';
    } else if (changeRate < -0.05) {
      trend = 'decreasing';
    } else {
      trend = 'stable';
    }

    // 获取漏洞名称
    let vulnerabilityName = vulnId;
    if (vulns) {
      const vuln = vulns.find(v => v.id === vulnId);
      if (vuln) {
        vulnerabilityName = vuln.name;
      }
    }

    results.push({
      vulnerabilityId: vulnId,
      vulnerabilityName,
      trend,
      changeRate,
      currentFrequency: sorted[sorted.length - 1].frequency,
      predictedFrequency,
    });
  }

  // 按变化率绝对值排序（风险变化最大的在前）
  results.sort((a, b) => Math.abs(b.changeRate) - Math.abs(a.changeRate));

  return results;
}

/**
 * 获取趋势箭头符号
 */
export function getTrendArrow(trend: 'increasing' | 'decreasing' | 'stable'): string {
  switch (trend) {
    case 'increasing':
      return '↑'; // 风险上升
    case 'decreasing':
      return '↓'; // 风险改善
    case 'stable':
      return '→'; // 稳定
  }
}

/**
 * 获取趋势描述
 */
export function getTrendDescription(trend: 'increasing' | 'decreasing' | 'stable'): string {
  switch (trend) {
    case 'increasing':
      return '风险上升';
    case 'decreasing':
      return '风险改善';
    case 'stable':
      return '基本稳定';
  }
}

/**
 * 格式化趋势报告（控制台输出）
 */
export function formatTrendReport(
  trends: TrendResult[],
  topN: number = 10
): string {
  if (trends.length === 0) {
    return '暂无趋势数据';
  }

  const lines: string[] = [];
  lines.push('━'.repeat(60));
  lines.push('  漏洞趋势分析 (2019-2024 历史数据)');
  lines.push('━'.repeat(60));
  lines.push('');
  lines.push('  趋势说明: ↑ 表示风险上升, ↓ 表示风险改善, → 表示基本稳定');
  lines.push('');

  // 显示TOP趋势变化
  lines.push('  变化趋势 TOP ' + topN + ':');
  lines.push('  ' + '─'.repeat(56));
  lines.push('  漏洞名称            趋势    变化率    当前频率    预测频率');
  lines.push('  ' + '─'.repeat(56));

  const topTrends = trends.slice(0, topN);

  for (const t of topTrends) {
    const name = t.vulnerabilityName.padEnd(16, '　');
    const arrow = getTrendArrow(t.trend).padEnd(4);
    const changeRate = (t.changeRate * 100).toFixed(1).padStart(6) + '%';
    const currentFreq = (t.currentFrequency * 100).toFixed(1).padStart(8) + '%';
    const predictFreq = (t.predictedFrequency * 100).toFixed(1).padStart(10) + '%';

    lines.push(`  ${name} ${arrow} ${changeRate} ${currentFreq} ${predictFreq}`);
  }

  lines.push('');
  lines.push('  注: 预测频率基于历年数据线性回归，仅供参考');
  lines.push('      院方应结合最新政策与自查情况综合判断');

  return lines.join('\n');
}

/**
 * 构建趋势折线图 SVG
 */
export function buildTrendLineChart(
  historical: HistoricalVulnerabilityData[],
  trends: TrendResult[],
  vulns?: VulnerabilityType[]
): string {
  if (historical.length === 0) {
    return '<p>暂无历史趋势数据</p>';
  }

  // 按漏洞分组，取TOP 5 趋势变化最大的
  const topTrends = trends.slice(0, 5);
  const topVulnIds = new Set(topTrends.map(t => t.vulnerabilityId));

  // 过滤并组织数据
  const filteredData = historical.filter(h => topVulnIds.has(h.vulnerabilityId));

  const groupedByVuln = new Map<string, HistoricalVulnerabilityData[]>();
  for (const item of filteredData) {
    if (!groupedByVuln.has(item.vulnerabilityId)) {
      groupedByVuln.set(item.vulnerabilityId, []);
    }
    groupedByVuln.get(item.vulnerabilityId)!.push(item);
  }

  // 获取所有年份
  const allYears = [...new Set(historical.map(h => h.year))].sort();

  // 图表尺寸
  const chartWidth = 700;
  const chartHeight = 300;
  const chartPadding = { top: 30, right: 120, bottom: 50, left: 60 };
  const plotWidth = chartWidth - chartPadding.left - chartPadding.right;
  const plotHeight = chartHeight - chartPadding.top - chartPadding.bottom;

  // 颜色映射
  const colors = ['#d32f2f', '#1976d2', '#388e3c', '#f57c00', '#7b1fa2'];
  let colorIndex = 0;

  // 计算坐标范围
  const maxFreq = Math.max(...filteredData.map(h => h.frequency), 0.01);
  const minFreq = Math.min(...filteredData.map(h => h.frequency), 0);

  // 生成X轴刻度
  const xScale = (year: number): number => {
    const index = allYears.indexOf(year);
    return chartPadding.left + (index / (allYears.length - 1)) * plotWidth;
  };

  // 生成Y轴刻度
  const yScale = (freq: number): number => {
    return chartPadding.top + plotHeight - ((freq - minFreq) / (maxFreq - minFreq)) * plotHeight;
  };

  let svgContent = '';

  // 绘制网格线和Y轴标签
  const yTicks = 5;
  for (let i = 0; i <= yTicks; i++) {
    const freq = minFreq + ((maxFreq - minFreq) / yTicks) * (yTicks - i);
    const y = chartPadding.top + (i / yTicks) * plotHeight;
    svgContent += `<line x1="${chartPadding.left}" y1="${y}" x2="${chartWidth - chartPadding.right}" y2="${y}" stroke="#e8eaed" stroke-width="1"/>`;
    svgContent += `<text x="${chartPadding.left - 10}" y="${y + 4}" text-anchor="end" font-size="11" fill="#666">${(freq * 100).toFixed(0)}%</text>`;
  }

  // X轴标签
  for (const year of allYears) {
    const x = xScale(year);
    svgContent += `<text x="${x}" y="${chartHeight - 15}" text-anchor="middle" font-size="11" fill="#666">${year}</text>`;
  }

  // 绘制每个漏洞的折线
  let legendItems = '';

  for (const [vulnId, items] of groupedByVuln) {
    const sorted = items.sort((a, b) => a.year - b.year);
    if (sorted.length < 2) continue;

    const color = colors[colorIndex % colors.length];

    // 获取漏洞名称
    let vulnName = vulnId;
    if (vulns) {
      const vuln = vulns.find(v => v.id === vulnId);
      if (vuln) vulnName = vuln.name;
    }
    const shortName = vulnName.length > 8 ? vulnName.substring(0, 7) + '...' : vulnName;

    // 绘制折线
    let polylinePoints = '';
    for (const item of sorted) {
      const x = xScale(item.year);
      const y = yScale(item.frequency);
      polylinePoints += `${x},${y} `;
    }
    svgContent += `<polyline points="${polylinePoints}" fill="none" stroke="${color}" stroke-width="2" stroke-linejoin="round"/>`;

    // 绘制数据点
    for (const item of sorted) {
      const x = xScale(item.year);
      const y = yScale(item.frequency);
      svgContent += `<circle cx="${x}" cy="${y}" r="4" fill="${color}"/>`;
    }

    // 添加图例
    const legendY = chartPadding.top + (colorIndex % 5) * 24;
    svgContent += `<rect x="${chartWidth - chartPadding.right + 10}" y="${legendY - 8}" width="14" height="14" fill="${color}" rx="2"/>`;
    svgContent += `<text x="${chartWidth - chartPadding.right + 30}" y="${legendY + 4}" font-size="11" fill="#333">${shortName}</text>`;

    colorIndex++;
  }

  // 图表标题
  svgContent += `<text x="${chartWidth / 2}" y="${chartPadding.top - 10}" text-anchor="middle" font-size="14" font-weight="600" fill="#333">漏洞频率趋势图 (TOP 5 变化)</text>`;

  // Y轴标题
  svgContent += `<text x="15" y="${chartHeight / 2}" text-anchor="middle" font-size="12" fill="#333" transform="rotate(-90 15 ${chartHeight / 2})">发生频率</text>`;

  // X轴标题
  svgContent += `<text x="${chartWidth / 2}" y="${chartHeight - 2}" text-anchor="middle" font-size="12" fill="#333">年份</text>`;

  return `<svg width="${chartWidth}" height="${chartHeight}" viewBox="0 0 ${chartWidth} ${chartHeight}">
    ${svgContent}
  </svg>`;
}

/**
 * 生成趋势摘要表格 HTML
 */
export function buildTrendSummaryTable(trends: TrendResult[]): string {
  if (trends.length === 0) {
    return '<p>暂无趋势数据</p>';
  }

  let rows = '';
  for (const t of trends) {
    const arrow = getTrendArrow(t.trend);
    const trendClass = t.trend === 'increasing' ? 'risk-high' : t.trend === 'decreasing' ? 'risk-low' : 'risk-medium';
    const trendText = getTrendDescription(t.trend);

    rows += `<tr>
      <td>${t.vulnerabilityName}</td>
      <td class="${trendClass}">${arrow} ${trendText}</td>
      <td>${(t.changeRate * 100).toFixed(1)}%</td>
      <td>${(t.currentFrequency * 100).toFixed(1)}%</td>
      <td>${(t.predictedFrequency * 100).toFixed(1)}%</td>
    </tr>`;
  }

  return `<table>
    <thead>
      <tr>
        <th>漏洞名称</th>
        <th>趋势</th>
        <th>变化率</th>
        <th>当前频率</th>
        <th>预测频率</th>
      </tr>
    </thead>
    <tbody>
      ${rows}
    </tbody>
  </table>`;
}