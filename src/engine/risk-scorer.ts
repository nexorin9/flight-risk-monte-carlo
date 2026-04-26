/**
 * 风险评分器
 * 飞检漏洞蒙特卡洛风险排序模拟系统
 *
 * 核心功能：
 * - 计算期望损失
 * - 计算综合风险评分 = 期望损失 × 紧迫度因子
 * - 对漏洞进行风险排序
 * - 生成整改建议
 */

import type {
  VulnerabilityType,
  SimulationResult,
  RemediationSuggestion,
} from '../models/vulnerability.js';

/**
 * 默认紧迫度因子
 * 基于漏洞类别设置的权重系数
 */
const DEFAULT_URGENCY_FACTORS: Record<string, number> = {
  '挂床住院': 1.2,
  '分解住院': 1.2,
  '药品虚记': 1.5,
  '串换项目收费': 1.4,
  '超限用药': 1.1,
  '过度检查': 1.0,
  '检验项目虚计': 1.4,
  '耗材重复计费': 1.3,
  '病历记录与收费不符': 1.1,
  '冒名就医': 1.5,
  '虚增服务次数': 1.3,
  '超标准收费': 1.1,
  '不合理用药': 1.0,
  '床位费超标': 0.9,
  '诊疗项目打包收费不规范': 1.0,
};

/**
 * 从 SimulationResult 中提取期望损失
 */
export function calculateExpectedLoss(result: SimulationResult): number {
  return result.expectedLoss;
}

/**
 * 计算综合风险评分
 * 风险评分 = 期望损失 × 紧迫度因子
 *
 * @param result 模拟结果
 * @param urgencyFactor 紧迫度因子（默认1.0）
 * @returns 综合风险评分
 */
export function calculateRiskScore(
  result: SimulationResult,
  urgencyFactor: number = 1.0
): number {
  return result.expectedLoss * urgencyFactor;
}

/**
 * 获取漏洞的紧迫度因子
 * 基于漏洞名称匹配默认因子表
 */
export function getUrgencyFactor(vuln: VulnerabilityType): number {
  return DEFAULT_URGENCY_FACTORS[vuln.name] ?? 1.0;
}

/**
 * 对漏洞进行风险排序
 *
 * @param results 模拟结果列表
 * @param vulns 漏洞类型列表（用于查找完整信息）
 * @param topN 返回前 N 个最高风险漏洞
 * @returns 按风险评分降序排列的漏洞列表
 */
export function rankVulnerabilities(
  results: SimulationResult[],
  vulns: VulnerabilityType[],
  topN: number
): VulnerabilityType[] {
  // 创建漏洞ID到类型的映射
  const vulnMap = new Map<string, VulnerabilityType>();
  for (const v of vulns) {
    vulnMap.set(v.id, v);
  }

  // 为每个结果计算风险评分并排序
  const scoredResults = results.map(result => {
    const vuln = vulnMap.get(result.vulnerabilityId);
    const urgencyFactor = vuln ? getUrgencyFactor(vuln) : 1.0;
    const riskScore = calculateRiskScore(result, urgencyFactor);
    return {
      result,
      vuln,
      riskScore,
    };
  });

  // 按风险评分降序排序
  scoredResults.sort((a, b) => b.riskScore - a.riskScore);

  // 返回前 N 个漏洞的完整类型信息
  const ranked: VulnerabilityType[] = [];
  for (let i = 0; i < Math.min(topN, scoredResults.length); i++) {
    const item = scoredResults[i];
    if (item.vuln) {
      ranked.push(item.vuln);
    }
  }

  return ranked;
}

/**
 * 生成整改建议
 *
 * @param ranked 按风险排序的漏洞列表
 * @returns 整改建议列表
 */
export function generateRemediationSuggestions(
  ranked: VulnerabilityType[]
): RemediationSuggestion[] {
  return ranked.map((vuln, index) => {
    const priority = index + 1; // 1 = 最高优先级
    const urgencyFactor = getUrgencyFactor(vuln);

    // 根据紧迫度因子和优先级估算整改成本
    // 优先级越高，整改成本可能越高（需要优先处理）
    const baseCost = 5000; // 基础整改成本
    const priorityMultiplier = 1 + (5 - priority) * 0.2; // 排名靠前，整改成本略高
    const estimatedCost = Math.round(baseCost * priorityMultiplier * urgencyFactor);

    // 预期风险降低比例（根据优先级和紧迫度）
    const expectedRiskReduction = Math.min(
      0.95,
      0.3 + (5 - priority) * 0.12 + (urgencyFactor - 1) * 0.1
    );

    // 生成整改建议文本
    const suggestion = generateSuggestionText(vuln, priority);

    return {
      vulnerabilityId: vuln.id,
      vulnerabilityName: vuln.name,
      priority,
      suggestion,
      estimatedCost,
      expectedRiskReduction,
    };
  });
}

/**
 * 生成单条整改建议文本
 */
function generateSuggestionText(vuln: VulnerabilityType, priority: number): string {
  const deptList = vuln.relatedDepartments.join('、');

  // 根据漏洞类别生成针对性建议
  switch (vuln.category) {
    case '住院管理':
      if (vuln.name.includes('挂床')) {
        return `立即开展挂床住院专项检查，建立每日查房制度，对疑似挂床患者留存影像资料。建议科室：${deptList}`;
      }
      if (vuln.name.includes('分解')) {
        return `规范住院费用结算流程，禁止分解住院人次上传医保结算。建议科室：${deptList}`;
      }
      return `加强住院管理，规范医疗服务项目收费。建议科室：${deptList}`;

    case '药品管理':
      return `核查药品入库、出库、计费一致性，确保药品账物相符。重点关注高值药品和辅助用药。建议科室：${deptList}`;

    case '收费管理':
      if (vuln.name.includes('串换')) {
        return `严禁串换诊疗项目收费，立即开展收费项目自查自纠。相关人员须重新培训《全国医疗服务价格项目规范》。建议科室：${deptList}`;
      }
      if (vuln.name.includes('超标准')) {
        return `核对收费标准公示情况，确保收费不超过政府指导价。立即整改超标准收费项目。建议科室：${deptList}`;
      }
      return `规范医疗服务项目收费，做到应收尽收、不多收、不漏收。建议科室：${deptList}`;

    case '检验检查':
      return `规范检验项目计费逻辑，杜绝虚计检验项目。对检验试剂消耗量与计费数量进行月度核对。建议科室：${deptList}`;

    case '耗材管理':
      return `建立耗材出人库台账，定期盘点高值耗材。对耗材计费与实际消耗进行交叉验证。建议科室：${deptList}`;

    case '病历管理':
      return `规范病历书写与收费记录一致性，确保医嘱、计费、病程记录三方一致。建议科室：${deptList}`;

    case '身份核验':
      return `严格落实患者身份核验制度，在关键环节（挂号、入院、计费）实行双验证。对冒名就医线索一查到底。建议科室：${deptList}`;

    default:
      return `该漏洞类型涉及多个科室，建议开展专项自查。优先整改优先级较高的项目。涉及科室：${deptList}`;
  }
}

/**
 * 计算整体风险评分
 * 用于多医院横向对比
 */
export function calculateOverallRiskScore(results: SimulationResult[], vulns: VulnerabilityType[]): number {
  let totalScore = 0;

  for (const result of results) {
    const vuln = vulns.find(v => v.id === result.vulnerabilityId);
    if (vuln) {
      const urgencyFactor = getUrgencyFactor(vuln);
      totalScore += calculateRiskScore(result, urgencyFactor);
    }
  }

  return totalScore;
}