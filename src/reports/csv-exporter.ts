/**
 * CSV 导出模块
 * 飞检漏洞蒙特卡洛风险排序模拟系统
 */

import { writeFileSync } from 'fs';
import type {
  SimulationResult,
  RemediationSuggestion,
  VulnerabilityType,
} from '../models/vulnerability.js';

/**
 * 将数组转换为 CSV 字符串
 */
function toCSV<T>(headers: string[], rows: T[], mapper: (item: T) => string[]): string {
  const headerLine = headers.join(',');
  const dataLines = rows.map(mapper);
  return [headerLine, ...dataLines].join('\n');
}

/**
 * 转义 CSV 字段（处理包含逗号、引号、空格的字段）
 */
function escapeCSVField(value: string | number): string {
  const str = String(value);
  if (str.includes(',') || str.includes('"') || str.includes('\n')) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

/**
 * 导出模拟结果为 CSV
 * @param results 模拟结果数组
 * @param filePath 输出文件路径
 */
export function exportResultsCSV(results: SimulationResult[], filePath: string): void {
  const headers = [
    '漏洞ID',
    '期望损失(元)',
    '被检出次数',
    '检出概率',
    '置信区间下限',
    '置信区间上限',
  ];

  const csv = toCSV(headers, results, (result) => [
    escapeCSVField(result.vulnerabilityId),
    escapeCSVField(result.expectedLoss.toFixed(2)),
    escapeCSVField(result.timesDetected),
    escapeCSVField((result.probabilityOfDetection * 100).toFixed(2) + '%'),
    escapeCSVField(result.confidenceInterval[0].toFixed(2)),
    escapeCSVField(result.confidenceInterval[1].toFixed(2)),
  ]);

  writeFileSync(filePath, '\ufeff' + csv, 'utf-8'); // BOM for Excel compatibility
}

/**
 * 导出整改建议为 CSV
 * @param suggestions 整改建议数组
 * @param filePath 输出文件路径
 */
export function exportSuggestionsCSV(suggestions: RemediationSuggestion[], filePath: string): void {
  const headers = [
    '优先级',
    '漏洞ID',
    '漏洞名称',
    '整改建议',
    '预估整改成本(元)',
    '预期风险降低比例',
  ];

  const csv = toCSV(headers, suggestions, (s) => [
    escapeCSVField(s.priority),
    escapeCSVField(s.vulnerabilityId),
    escapeCSVField(s.vulnerabilityName),
    escapeCSVField(s.suggestion),
    escapeCSVField(s.estimatedCost.toFixed(2)),
    escapeCSVField((s.expectedRiskReduction * 100).toFixed(2) + '%'),
  ]);

  writeFileSync(filePath, '\ufeff' + csv, 'utf-8');
}

/**
 * 导出漏洞数据库为 CSV
 * @param vulns 漏洞类型数组
 * @param filePath 输出文件路径
 */
export function exportVulnerabilityDB(vulns: VulnerabilityType[], filePath: string): void {
  const headers = [
    '漏洞ID',
    '漏洞名称',
    '类别',
    '描述',
    '历史频率',
    '平均处罚金额(元)',
    '检出概率(存在时)',
    '相关科室',
    '备注',
  ];

  const csv = toCSV(headers, vulns, (v) => [
    escapeCSVField(v.id),
    escapeCSVField(v.name),
    escapeCSVField(v.category),
    escapeCSVField(v.description),
    escapeCSVField((v.historicalFrequency * 100).toFixed(2) + '%'),
    escapeCSVField(v.avgPenaltyAmount.toFixed(2)),
    escapeCSVField((v.detectionProbabilityGivenExists * 100).toFixed(2) + '%'),
    escapeCSVField(v.relatedDepartments.join(';')),
    escapeCSVField(v.notes),
  ]);

  writeFileSync(filePath, '\ufeff' + csv, 'utf-8');
}
