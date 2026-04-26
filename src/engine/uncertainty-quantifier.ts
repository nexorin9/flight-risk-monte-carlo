/**
 * 不确定性量化模块
 * 飞检漏洞蒙特卡洛风险排序模拟系统
 *
 * 核心功能：
 * - Bootstrap 方法计算置信区间
 * - 敏感性分析（单因素扰动：频率变化对期望损失的影响）
 * - 不确定性报告生成
 *
 * 数据来源说明：
 * - 所有数据均为基于公开飞检通报合成
 * - 院方应结合自身实际调整使用
 */

import type {
  VulnerabilityType,
  VulnerabilityInstance,
  SimulationResult,
} from '../models/vulnerability.js';

// Bootstrap 重采样次数
const DEFAULT_BOOTSTRAP_ITERATIONS = 1000;

/**
 * Bootstrap 置信区间结果
 */
export interface BootstrapCI {
  vulnerabilityId: string;
  originalExpectedLoss: number;        // 原始期望损失
  ciLower: number;                    // 置信区间下限
  ciUpper: number;                    // 置信区间上限
  ciWidth: number;                    // 置信区间宽度
  relativeMarginOfError: number;      // 相对误差边际 = (上界-下界)/(2*均值)
  bootstrapStdError: number;          // Bootstrap 标准误
  interpretation: 'high' | 'medium' | 'low'; // 不确定性程度
}

/**
 * 敏感性分析结果
 */
export interface SensitivityResult {
  vulnerabilityId: string;
  vulnerabilityName: string;
  originalFrequency: number;          // 原始频率
  originalExpectedLoss: number;       // 原始期望损失
  perturbations: FrequencyPerturbation[];  // 频率扰动结果
  mostSensitiveDirection: 'increase' | 'decrease' | 'neutral';
  sensitivityIndex: number;            // 灵敏度指数（损失变化%/频率变化%）
  interpretation: string;             // 结果解读
}

/**
 * 频率扰动结果
 */
export interface FrequencyPerturbation {
  direction: 'increase' | 'decrease';
  magnitude: number;                  // 扰动幅度（如 0.1 表示 ±10%）
  perturbedFrequency: number;         // 扰动后的频率
  perturbedExpectedLoss: number;      // 扰动后的期望损失
  lossChangeAbsolute: number;         // 绝对损失变化
  lossChangePercent: number;          // 百分比变化
}

/**
 * 不确定性报告
 */
export interface UncertaintyReport {
  generatedAt: string;
  bootstrapResults: BootstrapCI[];
  sensitivityResults: SensitivityResult[];
  overallUncertaintyLevel: 'high' | 'medium' | 'low';
  mostUncertainVulnerabilities: string[];  // 不确定性最高的漏洞ID
  mostSensitiveVulnerabilities: string[];  // 敏感性最高的漏洞ID
  disclaimer: string;                 // 数据来源与使用声明
}

/**
 * 使用 Bootstrap 方法计算置信区间
 *
 * 对每种漏洞的模拟试验结果进行重采样，计算期望损失的置信区间
 *
 * @param results 模拟结果列表
 * @param vulns 漏洞类型列表
 * @param instances 漏洞实例列表
 * @param iterations Bootstrap 重采样次数
 * @param confidenceLevel 置信水平（默认 0.95）
 * @param seed 随机种子（用于确定性测试）
 */
export function computeBootstrapCI(
  results: SimulationResult[],
  vulns: VulnerabilityType[],
  instances: VulnerabilityInstance[],
  iterations: number = DEFAULT_BOOTSTRAP_ITERATIONS,
  confidenceLevel: number = 0.95
): BootstrapCI[] {
  // 创建映射
  const vulnMap = new Map<string, VulnerabilityType>();
  for (const v of vulns) {
    vulnMap.set(v.id, v);
  }

  const instanceMap = new Map<string, VulnerabilityInstance>();
  for (const inst of instances) {
    instanceMap.set(inst.vulnerabilityId, inst);
  }

  const bootstrapResults: BootstrapCI[] = [];

  for (const result of results) {
    const vuln = vulnMap.get(result.vulnerabilityId);
    if (!vuln) continue;

    const instance = instanceMap.get(result.vulnerabilityId);
    const existsProbability = instance?.existsProbability ?? vuln.historicalFrequency;
    const penaltyMultiplier = instance?.customPenaltyMultiplier ?? 1.0;
    const adjustedPenalty = vuln.avgPenaltyAmount * penaltyMultiplier;

    // 生成基础试验序列（用于 Bootstrap 重采样）
    // 根据 timesDetected 和 trials 构建伯努利试验序列
    const trialSequence: boolean[] = [];
    for (let i = 0; i < result.timesDetected; i++) {
      trialSequence.push(true);
    }
    for (let i = result.timesDetected; i < result.probabilityOfDetection * 1000; i++) {
      // 使用概率值缩放估算实际试验次数
    }
    // 实际上我们需要根据 detection probability 重建试验序列
    // 使用检测概率作为每次试验的成功概率
    const actualTrials = Math.round(result.timesDetected / Math.max(result.probabilityOfDetection, 0.001));
    const trials = Math.max(actualTrials, 100); // 至少 100 次试验用于 Bootstrap

    // 重建伯努利试验序列
    const bernoulliTrials: boolean[] = [];
    const p = result.probabilityOfDetection;
    for (let i = 0; i < trials; i++) {
      // 确定性方式重建：前 timesDetected 次为 true
      bernoulliTrials.push(i < result.timesDetected);
    }

    // Bootstrap 重采样
    const bootstrapMeans: number[] = [];
    const rng = createBootstrapRNG(iterations);

    for (let b = 0; b < iterations; b++) {
      let sum = 0;
      for (let i = 0; i < trials; i++) {
        // 有放回地重采样
        const idx = Math.floor(rng() * trials);
        if (bernoulliTrials[idx]) {
          sum += adjustedPenalty;
        }
      }
      bootstrapMeans.push(sum / trials);
    }

    // 计算 Bootstrap 统计量
    bootstrapMeans.sort((a, b) => a - b);

    const alpha = 1 - confidenceLevel;
    const lowerIdx = Math.floor(iterations * (alpha / 2));
    const upperIdx = Math.floor(iterations * (1 - alpha / 2));

    const ciLower = bootstrapMeans[lowerIdx];
    const ciUpper = bootstrapMeans[upperIdx];
    const ciWidth = ciUpper - ciLower;

    // 计算标准误
    const mean = bootstrapMeans.reduce((a, b) => a + b, 0) / iterations;
    const variance = bootstrapMeans.reduce((sum, x) => sum + (x - mean) ** 2, 0) / (iterations - 1);
    const bootstrapStdError = Math.sqrt(variance);

    // 计算相对误差边际
    const originalExpectedLoss = result.expectedLoss;
    const relativeMarginOfError = originalExpectedLoss > 0
      ? ciWidth / (2 * originalExpectedLoss)
      : 0;

    // 判断不确定性程度
    let interpretation: 'high' | 'medium' | 'low';
    if (relativeMarginOfError > 0.5) {
      interpretation = 'high';
    } else if (relativeMarginOfError > 0.2) {
      interpretation = 'medium';
    } else {
      interpretation = 'low';
    }

    bootstrapResults.push({
      vulnerabilityId: result.vulnerabilityId,
      originalExpectedLoss,
      ciLower,
      ciUpper,
      ciWidth,
      relativeMarginOfError,
      bootstrapStdError,
      interpretation,
    });
  }

  return bootstrapResults;
}

/**
 * 敏感性分析
 *
 * 对每种漏洞的频率进行 ±10% 扰动，分析期望损失的变化
 *
 * @param results 模拟结果列表
 * @param vulns 漏洞类型列表
 * @param instances 漏洞实例列表
 * @param perturbationMagnitude 扰动幅度（默认 0.1，即 ±10%）
 */
export function computeSensitivityAnalysis(
  results: SimulationResult[],
  vulns: VulnerabilityType[],
  instances: VulnerabilityInstance[],
  perturbationMagnitude: number = 0.1
): SensitivityResult[] {
  const vulnMap = new Map<string, VulnerabilityType>();
  for (const v of vulns) {
    vulnMap.set(v.id, v);
  }

  const instanceMap = new Map<string, VulnerabilityInstance>();
  for (const inst of instances) {
    instanceMap.set(inst.vulnerabilityId, inst);
  }

  const sensitivityResults: SensitivityResult[] = [];

  for (const result of results) {
    const vuln = vulnMap.get(result.vulnerabilityId);
    if (!vuln) continue;

    const instance = instanceMap.get(result.vulnerabilityId);
    const existsProbability = instance?.existsProbability ?? vuln.historicalFrequency;
    const penaltyMultiplier = instance?.customPenaltyMultiplier ?? 1.0;
    const adjustedPenalty = vuln.avgPenaltyAmount * penaltyMultiplier;
    const detectionProbGivenExists = vuln.detectionProbabilityGivenExists;

    // 原始期望损失
    const originalExpectedLoss = result.expectedLoss;

    // +10% 频率扰动
    const freqIncrease = Math.min(existsProbability * (1 + perturbationMagnitude), 1.0);
    const detectionProbIncrease = freqIncrease * detectionProbGivenExists;
    const expectedLossIncrease = detectionProbIncrease * adjustedPenalty;
    const lossChangeIncreaseAbs = expectedLossIncrease - originalExpectedLoss;
    const lossChangeIncreasePct = originalExpectedLoss > 0
      ? (lossChangeIncreaseAbs / originalExpectedLoss) * 100
      : 0;

    // -10% 频率扰动
    const freqDecrease = Math.max(existsProbability * (1 - perturbationMagnitude), 0);
    const detectionProbDecrease = freqDecrease * detectionProbGivenExists;
    const expectedLossDecrease = detectionProbDecrease * adjustedPenalty;
    const lossChangeDecreaseAbs = expectedLossDecrease - originalExpectedLoss;
    const lossChangeDecreasePct = originalExpectedLoss > 0
      ? (lossChangeDecreaseAbs / originalExpectedLoss) * 100
      : 0;

    const perturbations: FrequencyPerturbation[] = [
      {
        direction: 'increase',
        magnitude: perturbationMagnitude,
        perturbedFrequency: freqIncrease,
        perturbedExpectedLoss: expectedLossIncrease,
        lossChangeAbsolute: lossChangeIncreaseAbs,
        lossChangePercent: lossChangeIncreasePct,
      },
      {
        direction: 'decrease',
        magnitude: perturbationMagnitude,
        perturbedFrequency: freqDecrease,
        perturbedExpectedLoss: expectedLossDecrease,
        lossChangeAbsolute: lossChangeDecreaseAbs,
        lossChangePercent: lossChangeDecreasePct,
      },
    ];

    // 确定最敏感方向
    let mostSensitiveDirection: 'increase' | 'decrease' | 'neutral';
    if (Math.abs(lossChangeIncreaseAbs) > Math.abs(lossChangeDecreaseAbs)) {
      mostSensitiveDirection = 'increase';
    } else if (Math.abs(lossChangeDecreaseAbs) > Math.abs(lossChangeIncreaseAbs)) {
      mostSensitiveDirection = 'decrease';
    } else {
      mostSensitiveDirection = 'neutral';
    }

    // 计算灵敏度指数（损失变化百分比 / 频率变化百分比）
    // 即弹性的离散版本
    const freqChangePct = perturbationMagnitude * 100;
    const sensitivityIndex = freqChangePct > 0
      ? (Math.max(Math.abs(lossChangeIncreasePct), Math.abs(lossChangeDecreasePct)) / freqChangePct)
      : 0;

    // 生成解读
    const interpretation = generateSensitivityInterpretation(
      vuln.name,
      mostSensitiveDirection,
      sensitivityIndex,
      lossChangeIncreasePct,
      lossChangeDecreasePct
    );

    sensitivityResults.push({
      vulnerabilityId: result.vulnerabilityId,
      vulnerabilityName: vuln.name,
      originalFrequency: existsProbability,
      originalExpectedLoss,
      perturbations,
      mostSensitiveDirection,
      sensitivityIndex,
      interpretation,
    });
  }

  return sensitivityResults;
}

/**
 * 生成敏感性分析解读文本
 */
function generateSensitivityInterpretation(
  vulnName: string,
  direction: 'increase' | 'decrease' | 'neutral',
  sensitivityIndex: number,
  lossChangeIncreasePct: number,
  lossChangeDecreasePct: number
): string {
  if (sensitivityIndex < 0.1) {
    return `「${vulnName}」频率变化对期望损失影响较小（灵敏度指数=${sensitivityIndex.toFixed(3)}），说明该漏洞的风险主要由处罚金额驱动，频率波动对总风险影响有限。`;
  }

  if (sensitivityIndex > 1.0) {
    const directionText = direction === 'increase' ? '上升' : '下降';
    return `「${vulnName}」对频率变化高度敏感（灵敏度指数=${sensitivityIndex.toFixed(3)}），频率${directionText}10%时期望损失变化约${Math.max(Math.abs(lossChangeIncreasePct), Math.abs(lossChangeDecreasePct)).toFixed(1)}%。建议重点监控该漏洞的实际发生频率，定期复核数据准确性。`;
  }

  return `「${vulnName}」对频率变化中等敏感（灵敏度指数=${sensitivityIndex.toFixed(3)}）。频率上升10%时损失增加约${Math.abs(lossChangeIncreasePct).toFixed(1)}%，下降10%时损失减少约${Math.abs(lossChangeDecreasePct).toFixed(1)}%。`;
}

/**
 * 生成不确定性报告
 */
export function generateUncertaintyReport(
  results: SimulationResult[],
  vulns: VulnerabilityType[],
  instances: VulnerabilityInstance[],
  options?: {
    bootstrapIterations?: number;
    perturbationMagnitude?: number;
    confidenceLevel?: number;
  }
): UncertaintyReport {
  const {
    bootstrapIterations = DEFAULT_BOOTSTRAP_ITERATIONS,
    perturbationMagnitude = 0.1,
    confidenceLevel = 0.95,
  } = options ?? {};

  const bootstrapResults = computeBootstrapCI(
    results,
    vulns,
    instances,
    bootstrapIterations,
    confidenceLevel
  );

  const sensitivityResults = computeSensitivityAnalysis(
    results,
    vulns,
    instances,
    perturbationMagnitude
  );

  // 找出不确定性最高的漏洞
  const uncertainVulns = [...bootstrapResults]
    .sort((a, b) => b.relativeMarginOfError - a.relativeMarginOfError)
    .slice(0, 3)
    .map(r => r.vulnerabilityId);

  // 找出敏感性最高的漏洞
  const sensitiveVulns = [...sensitivityResults]
    .sort((a, b) => b.sensitivityIndex - a.sensitivityIndex)
    .slice(0, 3)
    .map(r => r.vulnerabilityId);

  // 计算整体不确定性水平
  const avgRelativeMargin = bootstrapResults.length > 0
    ? bootstrapResults.reduce((sum, r) => sum + r.relativeMarginOfError, 0) / bootstrapResults.length
    : 0;

  let overallUncertaintyLevel: 'high' | 'medium' | 'low';
  if (avgRelativeMargin > 0.4) {
    overallUncertaintyLevel = 'high';
  } else if (avgRelativeMargin > 0.2) {
    overallUncertaintyLevel = 'medium';
  } else {
    overallUncertaintyLevel = 'low';
  }

  return {
    generatedAt: new Date().toISOString(),
    bootstrapResults,
    sensitivityResults,
    overallUncertaintyLevel,
    mostUncertainVulnerabilities: uncertainVulns,
    mostSensitiveVulnerabilities: sensitiveVulns,
    disclaimer: '数据来源：基于公开飞检通报合成，院方应结合自身实际调整使用。本报告仅供演练参考，不构成合规保证。',
  };
}

/**
 * 格式化不确定性报告为可读字符串
 */
export function formatUncertaintyReport(report: UncertaintyReport): string {
  const lines: string[] = [];

  lines.push('═'.repeat(60));
  lines.push('  不确定性量化分析报告');
  lines.push('═'.repeat(60));
  lines.push(`生成时间: ${report.generatedAt}`);
  lines.push(`整体不确定性水平: ${report.overallUncertaintyLevel.toUpperCase()}`);
  lines.push('');

  // Bootstrap 置信区间部分
  lines.push('【Bootstrap 置信区间分析】');
  lines.push(`(重采样次数: ${DEFAULT_BOOTSTRAP_ITERATIONS}, 置信水平: 95%)`);
  lines.push('');

  for (const ci of report.bootstrapResults) {
    const uncertaintyIcon = ci.interpretation === 'high' ? '⚠️ 高' :
                            ci.interpretation === 'medium' ? '○ 中' : '● 低';
    lines.push(`  漏洞 ${ci.vulnerabilityId}:`);
    lines.push(`    期望损失: ¥${ci.originalExpectedLoss.toFixed(2)}`);
    lines.push(`    95%置信区间: [¥${ci.ciLower.toFixed(2)}, ¥${ci.ciUpper.toFixed(2)}]`);
    lines.push(`    区间宽度: ¥${ci.ciWidth.toFixed(2)} | 相对误差边际: ${(ci.relativeMarginOfError * 100).toFixed(1)}%`);
    lines.push(`    不确定性: ${uncertaintyIcon}`);
    lines.push('');
  }

  // 敏感性分析部分
  lines.push('【敏感性分析 - 频率 ±10% 扰动】');
  lines.push('');

  for (const sr of report.sensitivityResults) {
    lines.push(`  ${sr.vulnerabilityName} (ID: ${sr.vulnerabilityId}):`);
    lines.push(`    原始频率: ${(sr.originalFrequency * 100).toFixed(1)}% | 原始期望损失: ¥${sr.originalExpectedLoss.toFixed(2)}`);
    lines.push(`    频率 +10%: 损失 ¥${sr.perturbations[0].perturbedExpectedLoss.toFixed(2)} (${sr.perturbations[0].lossChangePercent >= 0 ? '+' : ''}${sr.perturbations[0].lossChangePercent.toFixed(1)}%)`);
    lines.push(`    频率 -10%: 损失 ¥${sr.perturbations[1].perturbedExpectedLoss.toFixed(2)} (${sr.perturbations[1].lossChangePercent >= 0 ? '+' : ''}${sr.perturbations[1].lossChangePercent.toFixed(1)}%)`);
    lines.push(`    灵敏度指数: ${sr.sensitivityIndex.toFixed(3)} | ${sr.interpretation}`);
    lines.push('');
  }

  // 关键发现
  lines.push('【关键发现】');
  if (report.mostUncertainVulnerabilities.length > 0) {
    lines.push(`  不确定性最高的漏洞: ${report.mostUncertainVulnerabilities.join(', ')}`);
  }
  if (report.mostSensitiveVulnerabilities.length > 0) {
    lines.push(`  敏感性最高的漏洞: ${report.mostSensitiveVulnerabilities.join(', ')}`);
  }
  lines.push('');

  // 免责声明
  lines.push('─'.repeat(60));
  lines.push(`  ⚠️ ${report.disclaimer}`);
  lines.push('─'.repeat(60));

  return lines.join('\n');
}

/**
 * 创建 Bootstrap 专用随机数生成器
 */
function createBootstrapRNG(seed?: number): () => number {
  let state = seed ?? Date.now();
  const m = 2 ** 32;
  const a = 1103515245;
  const c = 12345;

  return function (): number {
    state = (a * state + c) % m;
    return state / m;
  };
}
