/**
 * generate 子命令
 * 飞检漏洞蒙特卡洛风险排序模拟系统
 * 生成合成医院数据，用于演示和测试
 */

import { writeFileSync, mkdirSync, existsSync } from 'fs';
import { resolve, dirname } from 'path';
import { fileURLToPath } from 'url';
import type { Command } from 'commander';
import type { HospitalProfile, VulnerabilityType } from '../../models/vulnerability.js';

// ES module 下替代 __dirname
const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);

// 默认漏洞数据库路径
const DEFAULT_DB_PATH = resolve(__dirname, '../../../data/vulnerability-database.json');

// 默认输出目录
const DEFAULT_OUTPUT_DIR = './generated-profiles/';

// 医院类型枚举
const HOSPITAL_TYPES: HospitalProfile['hospitalType'][] = [
  '三级甲等', '三级乙等', '二级甲等', '二级乙等', '一级', '其他'
];

// 科室列表
const DEPARTMENTS = [
  '心内科', '神经内科', '呼吸内科', '消化内科', '内分泌科',
  '普通外科', '骨科', '神经外科', '泌尿外科', '心外科',
  '妇科', '产科', '儿科', '眼科', '耳鼻喉科',
  'ICU', '急诊科', '麻醉科', '检验科', '放射科',
  '超声科', '病理科', '药剂科', '护理部', '医务科',
  '医保办', '信息科', '后勤保障', '财务科', '人事科'
];

// 分布类型
type DistributionType = 'uniform' | 'normal' | 'skewed';

interface GenerateOptions {
  count: number;
  distribution: DistributionType;
  output: string;
  vulnDb?: string;
}

/**
 * 生成指定分布的随机数
 */
function randomFromDistribution(
  min: number,
  max: number,
  distribution: DistributionType
): number {
  const range = max - min;

  switch (distribution) {
    case 'uniform':
      return min + Math.random() * range;

    case 'normal': {
      // Box-Muller 变换生成正态分布随机数
      const u1 = Math.random();
      const u2 = Math.random();
      const z = Math.sqrt(-2 * Math.log(u1)) * Math.cos(2 * Math.PI * u2);
      // 归一化到 [0, 1] 然后映射到 [min, max]
      const normalized = (z + 3) / 6; // z 通常在 [-3, 3]
      return min + Math.max(0, Math.min(1, normalized)) * range;
    }

    case 'skewed': {
      // 使用 Beta 分布产生偏斜随机数
      const alpha = 0.5; // 偏斜参数
      const beta = 2;
      const u = Math.random();
      const v = Math.random();
      const x = Math.pow(u, 1 / alpha);
      const y = Math.pow(v, 1 / beta);
      const skewed = x / (x + y);
      return min + skewed * range;
    }

    default:
      return min + Math.random() * range;
  }
}

/**
 * 随机选择数组中的一个元素
 */
function randomChoice<T>(arr: T[]): T {
  return arr[Math.floor(Math.random() * arr.length)];
}

/**
 * 生成随机医院 ID
 */
function generateHospitalId(): string {
  const prefix = 'H';
  const timestamp = Date.now().toString(36).toUpperCase();
  const random = Math.random().toString(36).substring(2, 6).toUpperCase();
  return `${prefix}${timestamp}${random}`;
}

/**
 * 生成随机医院名称
 */
function generateHospitalName(): string {
  const provinces = ['北京', '上海', '广东', '浙江', '江苏', '四川', '湖北', '湖南', '河南', '山东', '河北', '陕西', '辽宁', '吉林', '黑龙江', '福建', '安徽', '江西', '重庆', '天津'];
  const cityPrefix = ['市第', '县', '区'];
  const names = ['人民医院', '中心医院', '第一医院', '第二医院', '中医院', '附属医院', '总医院', '医学院附属医院'];
  const level = ['三级甲等', '三级乙等', '二级甲等', '二级乙等'];

  const province = randomChoice(provinces);
  const city = randomChoice(cityPrefix);
  const name = randomChoice(names);

  return `${province}${city}${name}`;
}

/**
 * 根据床位数推断医院类型
 */
function inferHospitalType(bedCount: number): HospitalProfile['hospitalType'] {
  if (bedCount >= 1000) return '三级甲等';
  if (bedCount >= 500) return '三级乙等';
  if (bedCount >= 300) return '二级甲等';
  if (bedCount >= 100) return '二级乙等';
  if (bedCount >= 20) return '一级';
  return '其他';
}

/**
 * 生成随机历史违规记录
 */
function generateHistoricalViolations(
  vulns: VulnerabilityType[],
  count: number
): HospitalProfile['historicalViolations'] {
  const violations: HospitalProfile['historicalViolations'] = [];
  const years = [2020, 2021, 2022, 2023, 2024, 2025];

  for (let i = 0; i < count; i++) {
    const vuln = randomChoice(vulns);
    const year = randomChoice(years);
    // 处罚金额在平均处罚金额的 0.5-1.5 倍之间
    const penaltyAmount = Math.round(vuln.avgPenaltyAmount * (0.5 + Math.random()));

    violations.push({
      vulnerabilityId: vuln.id,
      year,
      penaltyAmount
    });
  }

  return violations;
}

/**
 * 生成单个医院风险画像
 */
export function generateHospitalProfile(
  vulns: VulnerabilityType[],
  distribution: DistributionType = 'uniform'
): HospitalProfile {
  // 根据分布生成床位数
  const bedCount = Math.round(randomFromDistribution(100, 2000, distribution));

  // 生成医院类型（主要根据床位推断，也可能随机偏移）
  let hospitalType = inferHospitalType(bedCount);
  if (Math.random() > 0.7) {
    // 30% 概率随机选择类型
    hospitalType = randomChoice(HOSPITAL_TYPES);
  }

  // 生成科室风险因子
  const deptRiskFactors: Record<string, number> = {};
  const numDepts = Math.round(randomFromDistribution(5, 15, distribution));

  for (let i = 0; i < numDepts; i++) {
    const dept = randomChoice(DEPARTMENTS);
    if (!deptRiskFactors[dept]) {
      // 风险因子在 0.5 - 2.0 之间，主要集中在 0.8 - 1.2
      deptRiskFactors[dept] = randomFromDistribution(0.5, 2.0, 'normal');
    }
  }

  // 生成历史违规记录（0-5 条）
  const violationCount = Math.round(randomFromDistribution(0, 5, 'skewed'));
  const historicalViolations = generateHistoricalViolations(vulns, violationCount);

  return {
    hospitalId: generateHospitalId(),
    hospitalName: generateHospitalName(),
    hospitalType,
    bedCount,
    deptRiskFactors,
    historicalViolations
  };
}

/**
 * 加载漏洞数据库
 */
function loadVulnerabilityDatabase(filePath?: string): VulnerabilityType[] {
  const targetPath = filePath || DEFAULT_DB_PATH;

  try {
    const raw = require('fs').readFileSync(targetPath, 'utf-8');
    const db = JSON.parse(raw);
    return db.vulnerabilities || [];
  } catch (err) {
    // 如果加载失败，返回内置的基本漏洞列表
    console.warn(`\x1b[33m警告:\x1b[0m 无法加载漏洞数据库 ${targetPath}，使用内置基本数据`);
    return getBuiltinVulns();
  }
}

/**
 * 获取内置基本漏洞列表（用于生成时的参考）
 */
function getBuiltinVulns(): VulnerabilityType[] {
  return [
    { id: 'V001', name: '挂床住院', category: '住院管理', description: '', historicalFrequency: 0.15, avgPenaltyAmount: 30000, detectionProbabilityGivenExists: 0.7, relatedDepartments: ['医务科', '医保办'], notes: '' },
    { id: 'V002', name: '分解住院', category: '住院管理', description: '', historicalFrequency: 0.12, avgPenaltyAmount: 25000, detectionProbabilityGivenExists: 0.65, relatedDepartments: ['医务科', '医保办'], notes: '' },
    { id: 'V003', name: '药品虚记', category: '药品管理', description: '', historicalFrequency: 0.18, avgPenaltyAmount: 50000, detectionProbabilityGivenExists: 0.8, relatedDepartments: ['药剂科', '医保办'], notes: '' },
    { id: 'V004', name: '串换项目收费', category: '收费管理', description: '', historicalFrequency: 0.14, avgPenaltyAmount: 40000, detectionProbabilityGivenExists: 0.75, relatedDepartments: ['财务科', '医保办'], notes: '' },
    { id: 'V005', name: '超限用药', category: '药品管理', description: '', historicalFrequency: 0.1, avgPenaltyAmount: 20000, detectionProbabilityGivenExists: 0.6, relatedDepartments: ['药剂科', '医务科'], notes: '' }
  ];
}

/**
 * 格式化生成结果输出
 */
function formatGenerateReport(
  profiles: HospitalProfile[],
  outputDir: string,
  distribution: DistributionType
): string {
  const lines: string[] = [];

  lines.push('');
  lines.push('\x1b[36m╔════════════════════════════════════════════════════════════════════════════════════════╗\x1b[0m');
  lines.push('\x1b[36m║                          合成医院数据生成报告                                        ║\x1b[0m');
  lines.push('\x1b[36m╠════════════════════════════════════════════════════════════════════════════════════════╣\x1b[0m');

  // 统计信息
  const avgBeds = Math.round(profiles.reduce((sum, p) => sum + p.bedCount, 0) / profiles.length);
  const typeCount: Record<string, number> = {};
  const totalViolations = profiles.reduce((sum, p) => sum + p.historicalViolations.length, 0);

  for (const p of profiles) {
    typeCount[p.hospitalType] = (typeCount[p.hospitalType] || 0) + 1;
  }

  lines.push(`\x1b[33m│  生成数量:     ${profiles.length} 家医院                                              \x1b[0m`);
  lines.push(`\x1b[33m│  分布类型:     ${distribution}                                                        \x1b[0m`);
  lines.push(`\x1b[33m│  平均床位数:   ${avgBeds} 床                                                          \x1b[0m`);
  lines.push(`\x1b[33m│  历史违规总数: ${totalViolations} 条                                                      \x1b[0m`);
  lines.push('\x1b[36m╟──────────────────────────────────────────────────────────────────────────────────────╢\x1b[0m');
  lines.push('\x1b[32m│  医院类型分布:                                                                   \x1b[0m');

  for (const [type, count] of Object.entries(typeCount)) {
    const bar = '█'.repeat(Math.round(count / profiles.length * 30));
    lines.push(`\x1b[32m│    ${type}: ${count}家 ${bar}\x1b[0m`);
  }

  lines.push('\x1b[36m╟──────────────────────────────────────────────────────────────────────────────────────╢\x1b[0m');
  lines.push(`\x1b[37m│  输出目录: ${outputDir.padEnd(63)}║\x1b[0m`);
  lines.push('\x1b[36m╚════════════════════════════════════════════════════════════════════════════════════════╝\x1b[0m');
  lines.push('');

  // 生成文件列表
  lines.push('\x1b[32m已生成以下文件:\x1b[0m');
  for (const profile of profiles) {
    const filename = `${profile.hospitalId}-${profile.hospitalName.replace(/[^a-zA-Z0-9\u4e00-\u9fa5]/g, '_')}.json`;
    lines.push(`  \x1b[36m→\x1b[0m ${filename}`);
  }
  lines.push('');

  return lines.join('\n');
}

/**
 * generate 命令处理函数
 */
export async function generateCommand(options: Record<string, unknown>, _command: Command): Promise<void> {
  const opts = options as unknown as GenerateOptions;

  const count = opts.count || 5;
  const distribution = (opts.distribution as DistributionType) || 'uniform';
  const outputDir = opts.output || DEFAULT_OUTPUT_DIR;

  // 验证分布类型
  const validDistributions: DistributionType[] = ['uniform', 'normal', 'skewed'];
  if (!validDistributions.includes(distribution)) {
    console.error(`\x1b[31m✗\x1b[0m 无效的分布类型: ${distribution}`);
    console.error(`    有效值: ${validDistributions.join(', ')}`);
    process.exit(1);
  }

  // 验证数量
  if (count < 1 || count > 100) {
    console.error(`\x1b[31m✗\x1b[0m 生成数量必须在 1-100 之间`);
    process.exit(1);
  }

  try {
    // 加载漏洞数据库（用于生成历史违规记录）
    const vulns = loadVulnerabilityDatabase(opts.vulnDb);

    // 生成医院画像
    console.log(`\x1b[33m正在生成 ${count} 家医院的合成数据...\x1b[0m`);
    console.log(`\x1b[90m分布类型: ${distribution}\x1b[0m`);

    const profiles: HospitalProfile[] = [];
    for (let i = 0; i < count; i++) {
      const profile = generateHospitalProfile(vulns, distribution);
      profiles.push(profile);
    }

    // 确保输出目录存在
    const resolvedOutputDir = resolve(outputDir);
    if (!existsSync(resolvedOutputDir)) {
      mkdirSync(resolvedOutputDir, { recursive: true });
    }

    // 保存每个医院画像到单独文件
    for (const profile of profiles) {
      const filename = `${profile.hospitalId}-${profile.hospitalName.replace(/[^a-zA-Z0-9\u4e00-\u9fa5]/g, '_')}.json`;
      const filePath = resolve(resolvedOutputDir, filename);
      writeFileSync(filePath, JSON.stringify(profile, null, 2), 'utf-8');
    }

    // 同时生成汇总文件
    const summaryPath = resolve(resolvedOutputDir, 'summary.json');
    writeFileSync(summaryPath, JSON.stringify({
      generatedAt: new Date().toISOString(),
      count,
      distribution,
      profiles: profiles.map(p => ({
        hospitalId: p.hospitalId,
        hospitalName: p.hospitalName,
        hospitalType: p.hospitalType,
        bedCount: p.bedCount,
        violationCount: p.historicalViolations.length
      }))
    }, null, 2), 'utf-8');

    // 输出报告
    console.log(formatGenerateReport(profiles, resolvedOutputDir, distribution));

  } catch (err) {
    console.error('\x1b[31m✗\x1b[0m 错误:', (err as Error).message);
    process.exit(1);
  }
}
