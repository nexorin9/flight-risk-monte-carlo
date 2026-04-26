/**
 * 医院风险画像构建器
 * 基于医院类型、规模、历史违规记录，计算每种漏洞的存在概率调整因子
 */

import type {
  VulnerabilityType,
  VulnerabilityInstance,
  HospitalProfile,
} from '../models/vulnerability.js';

// 医院类型风险系数（规模越大、等级越高，通常管理越规范但业务量也越大）
const HOSPITAL_TYPE_RISK_FACTOR: Record<HospitalProfile['hospitalType'], number> = {
  '三级甲等': 1.1,  // 业务量大，检查覆盖面广
  '三级乙等': 1.0,
  '二级甲等': 0.9,
  '二级乙等': 0.85,
  '一级': 0.7,
  '其他': 0.8,
};

// 床位规模风险因子（床位数越多，风险暴露面越大）
function calculateBedCountRiskFactor(bedCount: number): number {
  if (bedCount >= 1500) return 1.3;
  if (bedCount >= 1000) return 1.15;
  if (bedCount >= 500) return 1.0;
  if (bedCount >= 200) return 0.9;
  return 0.8;
}

// 基础风险系数（根据医院类型和床位数计算）
function calculateBaseRiskFactor(profile: HospitalProfile): number {
  const typeFactor = HOSPITAL_TYPE_RISK_FACTOR[profile.hospitalType] ?? 1.0;
  const bedFactor = calculateBedCountRiskFactor(profile.bedCount);
  return typeFactor * bedFactor;
}

// 计算历史违规对某类漏洞的加成
function calculateHistoricalViolationBonus(
  vulnerabilityId: string,
  profile: HospitalProfile
): number {
  if (!profile.historicalViolations || profile.historicalViolations.length === 0) {
    return 1.0;
  }

  // 查找同类漏洞的历史违规
  const sameTypeViolations = profile.historicalViolations.filter(
    (v) => v.vulnerabilityId === vulnerabilityId
  );

  if (sameTypeViolations.length === 0) {
    return 1.0;
  }

  // 每有一次历史违规，该类漏洞概率上调 20%
  const bonus = 1.0 + sameTypeViolations.length * 0.2;
  // 最高上调 100%（即概率翻倍）
  return Math.min(bonus, 2.0);
}

// 计算科室风险因子
export function calculateDeptRiskFactor(
  dept: string,
  profile: HospitalProfile
): number {
  // 直接从配置中获取科室因子
  if (profile.deptRiskFactors && dept in profile.deptRiskFactors) {
    return profile.deptRiskFactors[dept];
  }

  // 默认返回基准因子
  return 1.0;
}

// 调整漏洞存在概率
export function adjustVulnerabilityProbability(
  v: VulnerabilityType,
  instance: VulnerabilityInstance
): number {
  // 基础概率
  let probability = instance.existsProbability;

  // 如果有自定义处罚倍数，也调整概率（但通常只影响处罚金额）
  if (instance.customPenaltyMultiplier !== undefined) {
    // 处罚倍数高可能意味着该漏洞更严重，适当上调检出概率
    if (instance.customPenaltyMultiplier > 1.5) {
      probability = Math.min(probability * 1.1, 1.0);
    }
  }

  // 科室因子调整
  if (instance.deptName) {
    const deptFactor = calculateDeptRiskFactor(instance.deptName, {
      ...instance,
      hospitalId: instance.hospitalId ?? '',
      hospitalName: '',
      hospitalType: '其他',
      bedCount: 0,
      deptRiskFactors: {},
      historicalViolations: [],
    } as HospitalProfile);

    // 科室因子 > 1 表示该科室风险更高
    if (deptFactor > 1.0) {
      // 线性上调，但最多不超过 0.95
      probability = Math.min(probability * deptFactor, 0.95);
    } else if (deptFactor < 1.0) {
      // 科室因子 < 1 表示风险较低
      probability = probability * deptFactor;
    }
  }

  return probability;
}

/**
 * 构建医院风险画像
 * 基于医院配置，计算每种漏洞的存在概率实例
 */
export function buildHospitalRiskProfile(
  profile: HospitalProfile,
  vulns: VulnerabilityType[]
): VulnerabilityInstance[] {
  // 计算医院基础风险系数
  const baseRiskFactor = calculateBaseRiskFactor(profile);

  const instances: VulnerabilityInstance[] = vulns.map((v) => {
    // 1. 基础存在概率 = 历史频率 × 医院基础风险系数
    let existsProbability = v.historicalFrequency * baseRiskFactor;

    // 2. 科室维度调整
    // 找出该漏洞最相关的科室，取风险因子最高的一个
    let maxDeptFactor = 1.0;
    if (v.relatedDepartments && v.relatedDepartments.length > 0) {
      for (const dept of v.relatedDepartments) {
        const deptFactor = calculateDeptRiskFactor(dept, profile);
        if (deptFactor > maxDeptFactor) {
          maxDeptFactor = deptFactor;
        }
      }
    }
    existsProbability *= maxDeptFactor;

    // 3. 历史违规加成
    const violationBonus = calculateHistoricalViolationBonus(v.id, profile);
    existsProbability *= violationBonus;

    // 4. 确保概率在有效范围内
    existsProbability = Math.max(0.01, Math.min(existsProbability, 0.99));

    // 5. 计算处罚金额倍数（如果有历史违规，处罚金额可能更高）
    let customPenaltyMultiplier: number | undefined;
    if (violationBonus > 1.0) {
      // 首次违规后累进，但最高 2 倍
      customPenaltyMultiplier = Math.min(violationBonus, 2.0);
    }

    const instance: VulnerabilityInstance = {
      vulnerabilityId: v.id,
      hospitalId: profile.hospitalId,
      deptName: v.relatedDepartments?.[0], // 关联主要科室
      existsProbability,
      customPenaltyMultiplier,
    };

    return instance;
  });

  return instances;
}

// 获取医院风险画像摘要
export function getHospitalProfileSummary(profile: HospitalProfile): {
  baseRiskFactor: number;
  bedFactor: number;
  typeFactor: number;
  violationCount: number;
  avgHistoricalPenalty: number;
} {
  const typeFactor = HOSPITAL_TYPE_RISK_FACTOR[profile.hospitalType] ?? 1.0;
  const bedFactor = calculateBedCountRiskFactor(profile.bedCount);
  const baseRiskFactor = typeFactor * bedFactor;

  const violationCount = profile.historicalViolations?.length ?? 0;
  const avgHistoricalPenalty =
    violationCount > 0
      ? profile.historicalViolations!.reduce((sum, v) => sum + v.penaltyAmount, 0) /
        violationCount
      : 0;

  return {
    baseRiskFactor,
    bedFactor,
    typeFactor,
    violationCount,
    avgHistoricalPenalty,
  };
}