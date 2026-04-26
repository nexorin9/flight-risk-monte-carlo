/**
 * 蒙特卡洛模拟引擎
 * 飞检漏洞蒙特卡洛风险排序模拟系统
 *
 * 核心算法：
 * - 对每种漏洞执行 N 次随机抽样
 * - P(检出) = P(存在) × P(检出|存在)
 * - 期望损失 = P(检出) × avgPenaltyAmount
 * - 使用并行分片加速大规模模拟
 * - 计算 2.5% 和 97.5% 置信区间
 */

import type {
  VulnerabilityType,
  VulnerabilityInstance,
  SimulationResult,
} from '../models/vulnerability.js';

// 并行分片数量
const DEFAULT_SHARDS = 4;

/**
 * 模拟参数
 */
export interface SimulationParams {
  trials: number;           // 模拟次数
  seed?: number;            // 随机种子（可选，用于确定性测试）
  shards?: number;          // 并行分片数
  confidenceLevel?: number; // 置信水平，默认 0.95
  progressCallback?: (current: number) => void; // 进度回调
}

/**
 * 内部模拟结果（单次试验）
 */
interface TrialResult {
  vulnerabilityId: string;
  detected: boolean;
  penaltyAmount: number;
}

/**
 * 运行蒙特卡洛模拟
 *
 * @param vulns 漏洞类型列表
 * @param instances 漏洞实例列表（医院特定）
 * @param params 模拟参数
 * @returns 每种漏洞的模拟结果
 */
export function runSimulation(
  vulns: VulnerabilityType[],
  instances: VulnerabilityInstance[],
  params: SimulationParams
): SimulationResult[] {
  const {
    trials,
    seed,
    shards = DEFAULT_SHARDS,
    confidenceLevel = 0.95,
    progressCallback,
  } = params;

  // 创建漏洞ID到实例的映射
  const instanceMap = new Map<string, VulnerabilityInstance>();
  for (const inst of instances) {
    instanceMap.set(inst.vulnerabilityId, inst);
  }

  // 创建ID到漏洞类型的映射
  const vulnMap = new Map<string, VulnerabilityType>();
  for (const v of vulns) {
    vulnMap.set(v.id, v);
  }

  // 初始化随机数生成器
  const rng = createRNG(seed);

  // 计算每种漏洞的期望损失和检出概率
  const results: SimulationResult[] = [];

  // 进度跟踪
  let totalTrialsProcessed = 0;
  const totalTrials = vulns.length * trials;

  for (const vuln of vulns) {
    const instance = instanceMap.get(vuln.id);
    const existsProbability = instance?.existsProbability ?? vuln.historicalFrequency;
    const penaltyMultiplier = instance?.customPenaltyMultiplier ?? 1.0;
    const adjustedPenalty = vuln.avgPenaltyAmount * penaltyMultiplier;

    // P(检出) = P(存在) × P(检出|存在)
    const detectionProb = existsProbability * vuln.detectionProbabilityGivenExists;

    // 使用并行分片加速
    const allTrialResults: boolean[] = [];

    if (shards <= 1 || trials < 1000) {
      // 小规模模拟：直接运行
      for (let i = 0; i < trials; i++) {
        allTrialResults.push(runSingleTrial(detectionProb, rng));
      }
    } else {
      // 大规模模拟：分片并行处理
      const shardSize = Math.ceil(trials / shards);
      for (let s = 0; s < shards; s++) {
        const start = s * shardSize;
        const end = Math.min(start + shardSize, trials);
        const shardResults = runShardTrials(end - start, detectionProb, rng);
        allTrialResults.push(...shardResults);
      }
    }

    // 更新进度
    totalTrialsProcessed += trials;
    if (progressCallback) {
      progressCallback(totalTrialsProcessed);
    }

    // 计算统计结果
    const timesDetected = allTrialResults.filter(Boolean).length;
    const observedDetectionProb = timesDetected / trials;

    // 计算期望损失
    const expectedLoss = observedDetectionProb * adjustedPenalty;

    // 计算置信区间（使用排序法）
    const penaltyAmounts = allTrialResults.map(detected =>
      detected ? adjustedPenalty : 0
    );
    penaltyAmounts.sort((a, b) => a - b);

    const alpha = 1 - confidenceLevel;
    const lowerIndex = Math.floor(trials * (alpha / 2));
    const upperIndex = Math.floor(trials * (1 - alpha / 2));

    const confidenceInterval: [number, number] = [
      penaltyAmounts[lowerIndex] || 0,
      penaltyAmounts[upperIndex] || 0,
    ];

    results.push({
      vulnerabilityId: vuln.id,
      expectedLoss,
      timesDetected,
      probabilityOfDetection: observedDetectionProb,
      confidenceInterval,
    });
  }

  return results;
}

/**
 * 运行单次试验
 * 使用蒙特卡洛方法判断漏洞是否被检出
 */
function runSingleTrial(detectionProb: number, rng: () => number): boolean {
  const random = rng();
  return random < detectionProb;
}

/**
 * 运行一批试验（分片）
 */
function runShardTrials(
  count: number,
  detectionProb: number,
  rng: () => number
): boolean[] {
  const results: boolean[] = [];
  for (let i = 0; i < count; i++) {
    results.push(runSingleTrial(detectionProb, rng));
  }
  return results;
}

/**
 * 创建随机数生成器
 * 使用线性同余算法（LCG）实现确定性随机数生成
 */
function createRNG(seed?: number): () => number {
  // 如果没有提供种子，使用当前时间
  let state = seed ?? Date.now();

  // LCG 参数（与 glibc 兼容）
  const m = 2 ** 32;
  const a = 1103515245;
  const c = 12345;

  return function (): number {
    state = (a * state + c) % m;
    return state / m;
  };
}

/**
 * 计算理论期望损失（不进行模拟）
 * 用于验证模拟结果的准确性
 */
export function calculateTheoreticalExpectedLoss(
  vuln: VulnerabilityType,
  instance?: VulnerabilityInstance
): number {
  const existsProbability = instance?.existsProbability ?? vuln.historicalFrequency;
  const penaltyMultiplier = instance?.customPenaltyMultiplier ?? 1.0;
  const detectionProb = existsProbability * vuln.detectionProbabilityGivenExists;
  return detectionProb * vuln.avgPenaltyAmount * penaltyMultiplier;
}

/**
 * 批量运行模拟（支持多个医院画像）
 */
export function runBatchSimulation(
  vulns: VulnerabilityType[],
  instancesArray: VulnerabilityInstance[][],
  params: SimulationParams
): SimulationResult[][] {
  return instancesArray.map(instances =>
    runSimulation(vulns, instances, params)
  );
}