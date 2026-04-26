/**
 * 多医院对比分析模块
 * 支持同时模拟多家医院的风险画像，输出横向对比报告
 */

import { readFileSync, readdirSync } from 'fs';
import { resolve, extname, dirname } from 'path';
import { fileURLToPath } from 'url';
import type {
  VulnerabilityType,
  HospitalProfile,
  ComparativeResult,
  SimulationResult,
} from '../models/vulnerability.js';
import {
  runSimulation,
  rankVulnerabilities,
  buildHospitalRiskProfile,
} from './index.js';

// 获取当前文件的目录（ES module 下替代 __dirname）
const __filename = fileURLToPath(import.meta.url);
const __dirname = resolve(dirname(__filename));

/**
 * 加载多个医院画像
 * @param pattern 目录路径或文件路径（支持目录批量加载）
 * @returns 医院画像数组
 */
export function loadMultipleProfiles(pattern: string): HospitalProfile[] {
  const profiles: HospitalProfile[] = [];

  try {
    // 尝试作为目录处理
    const files = readdirSync(pattern);
    const jsonFiles = files.filter(f => extname(f) === '.json');

    for (const file of jsonFiles) {
      try {
        const filePath = resolve(pattern, file);
        const raw = readFileSync(filePath, 'utf-8');
        const profile = JSON.parse(raw) as HospitalProfile;

        // 基本验证
        if (profile.hospitalId && profile.hospitalName) {
          profiles.push(profile);
        }
      } catch {
        // 跳过无效文件
      }
    }

    return profiles;
  } catch {
    // 如果不是目录，尝试作为单个文件处理
    try {
      const raw = readFileSync(pattern, 'utf-8');
      const profile = JSON.parse(raw) as HospitalProfile;
      if (profile.hospitalId && profile.hospitalName) {
        profiles.push(profile);
      }
      return profiles;
    } catch {
      throw new Error(`无法加载医院配置文件: ${pattern}`);
    }
  }
}

/**
 * 运行对比模拟
 * @param profiles 医院画像数组
 * @param vulns 漏洞类型数组
 * @param trials 模拟次数
 * @param seed 随机种子
 * @returns 对比结果数组
 */
export function runComparativeSimulation(
  profiles: HospitalProfile[],
  vulns: VulnerabilityType[],
  trials: number,
  seed?: number
): ComparativeResult[] {
  const results: ComparativeResult[] = [];

  for (const profile of profiles) {
    // 构建医院风险画像
    const instances = buildHospitalRiskProfile(profile, vulns);

    // 运行模拟
    const simulationResults = runSimulation(vulns, instances, { trials, seed });

    // 计算总期望损失
    const totalExpectedLoss = simulationResults.reduce(
      (sum, r) => sum + r.expectedLoss,
      0
    );

    // 获取 TOP 5 漏洞
    const topVulns = rankVulnerabilities(simulationResults, vulns, 5);
    const topResults: SimulationResult[] = topVulns.map(v =>
      simulationResults.find(r => r.vulnerabilityId === v.id)!
    );

    results.push({
      hospitalId: profile.hospitalId,
      hospitalName: profile.hospitalName,
      totalExpectedLoss,
      topVulnerabilities: topResults,
      riskRank: 0, // 稍后计算
    });
  }

  // 计算风险排名（按总期望损失降序）
  results.sort((a, b) => b.totalExpectedLoss - a.totalExpectedLoss);
  for (let i = 0; i < results.length; i++) {
    results[i].riskRank = i + 1;
  }

  return results;
}

/**
 * 构建对比表格
 * @param results 对比结果数组
 * @returns 格式化的表格字符串
 */
export function buildComparisonTable(results: ComparativeResult[]): string {
  if (results.length === 0) {
    return '无对比数据';
  }

  const lines: string[] = [];

  // 表头
  lines.push('');
  lines.push('━'.repeat(70));
  lines.push('  多医院风险对比报告');
  lines.push('━'.repeat(70));
  lines.push('');

  // 排名表头
  lines.push(
    '  排名  医院名称              类型         床位数     期望损失       风险等级'
  );
  lines.push('  '.repeat(70).replace(/ /g, '─'));

  // 查找最大损失用于计算相对风险
  const maxLoss = Math.max(...results.map(r => r.totalExpectedLoss));

  for (const result of results) {
    const rank = String(result.riskRank).padStart(2, ' ');
    const name = result.hospitalName.substring(0, 12).padEnd(12, '　');
    const level = getComparativeRiskLevel(result.totalExpectedLoss, maxLoss);
    const levelTag = level === '高风险' ? '[高]' : level === '中等' ? '[中]' : '[低]';

    lines.push(
      `   ${rank}   ${name}  ${levelTag}  ${formatCurrency(result.totalExpectedLoss).padStart(10)}`
    );
  }

  lines.push('');
  lines.push('━'.repeat(70));
  lines.push('  TOP 风险漏洞对比 (各院最高风险漏洞)');
  lines.push('━'.repeat(70));
  lines.push('');

  // 各院 TOP 1 漏洞对比
  lines.push('  医院名称          最高风险漏洞              期望损失     检出概率');
  lines.push('  '.repeat(70).replace(/ /g, '─'));

  for (const result of results) {
    const name = result.hospitalName.substring(0, 12).padEnd(12, '　');
    const topVuln = result.topVulnerabilities[0];

    if (topVuln) {
      const lossStr = formatCurrency(topVuln.expectedLoss).padStart(10);
      const probStr = (topVuln.probabilityOfDetection * 100).toFixed(2) + '%';
      lines.push(`  ${name}  ${topVuln.vulnerabilityId.padEnd(14)}  ${lossStr}  ${probStr.padStart(8)}`);
    } else {
      lines.push(`  ${name}  无数据`);
    }
  }

  lines.push('');
  lines.push('━'.repeat(70));
  lines.push('  风险差异分析');
  lines.push('━'.repeat(70));
  lines.push('');

  // 计算风险差异
  if (results.length >= 2) {
    const maxResult = results[0];
    const minResult = results[results.length - 1];
    const diff = maxResult.totalExpectedLoss - minResult.totalExpectedLoss;
    const diffPercent = maxLoss > 0 ? ((diff / maxLoss) * 100).toFixed(1) : '0.0';

    lines.push(`  最高风险医院: ${maxResult.hospitalName} (期望损失: ${formatCurrency(maxResult.totalExpectedLoss)})`);
    lines.push(`  最低风险医院: ${minResult.hospitalName} (期望损失: ${formatCurrency(minResult.totalExpectedLoss)})`);
    lines.push(`  风险差距: ${formatCurrency(diff)} (${diffPercent}%)`);
    lines.push('');
  }

  return lines.join('\n');
}

/**
 * 获取对比风险等级
 */
function getComparativeRiskLevel(expectedLoss: number, maxLoss: number): string {
  if (maxLoss === 0) return '无风险';
  const ratio = expectedLoss / maxLoss;
  if (ratio >= 0.7) return '高风险';
  if (ratio >= 0.3) return '中等';
  return '低风险';
}

/**
 * 格式化货币
 */
function formatCurrency(amount: number): string {
  if (amount >= 10000) {
    return (amount / 10000).toFixed(1) + '万';
  }
  return amount.toLocaleString('zh-CN');
}

/**
 * 生成对比报告摘要
 */
export function generateComparisonSummary(results: ComparativeResult[]): {
  totalHospitals: number;
  avgExpectedLoss: number;
  highestRiskHospital: string;
  lowestRiskHospital: string;
  riskSpread: number;
} {
  if (results.length === 0) {
    return {
      totalHospitals: 0,
      avgExpectedLoss: 0,
      highestRiskHospital: 'N/A',
      lowestRiskHospital: 'N/A',
      riskSpread: 0,
    };
  }

  const totalLoss = results.reduce((sum, r) => sum + r.totalExpectedLoss, 0);
  const highest = results[0];
  const lowest = results[results.length - 1];

  return {
    totalHospitals: results.length,
    avgExpectedLoss: totalLoss / results.length,
    highestRiskHospital: highest.hospitalName,
    lowestRiskHospital: lowest.hospitalName,
    riskSpread: highest.totalExpectedLoss - lowest.totalExpectedLoss,
  };
}
