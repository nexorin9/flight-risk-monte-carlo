/**
 * 预检查模块
 * 飞检漏洞蒙特卡洛风险排序模拟系统
 *
 * 在模拟运行前验证数据完整性、配置有效性和模拟参数
 */

import { existsSync } from 'fs';
import { resolve, dirname } from 'path';
import { fileURLToPath } from 'url';
import type {
  VulnerabilityType,
  HospitalProfile,
  CheckResult,
} from '../models/vulnerability.js';
import {
  validateVulnerabilityDatabase,
  validateHospitalProfile,
  validateSimulationParams,
} from '../validators/index.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);
const DEFAULT_DB_PATH = resolve(__dirname, '../../data/vulnerability-database.json');
const DEFAULT_PROFILE_PATH = resolve(__dirname, '../../data/hospital-profile-example.json');

/**
 * 检查漏洞数据库文件是否存在
 */
export function checkDatabaseFileExists(): CheckResult {
  const exists = existsSync(DEFAULT_DB_PATH);
  return {
    passed: exists,
    message: exists
      ? `漏洞数据库文件存在: ${DEFAULT_DB_PATH}`
      : `漏洞数据库文件不存在: ${DEFAULT_DB_PATH}`,
  };
}

/**
 * 检查配置文件是否存在
 */
export function checkConfigFileExists(profilePath?: string): CheckResult {
  const targetPath = profilePath
    ? resolve(process.cwd(), profilePath)
    : DEFAULT_PROFILE_PATH;
  const exists = existsSync(targetPath);
  return {
    passed: exists,
    message: exists
      ? `医院配置文件存在: ${targetPath}`
      : `医院配置文件不存在: ${targetPath}`,
  };
}

/**
 * 检查漏洞数据库完整性
 */
export function checkDatabaseIntegrity(vulns: VulnerabilityType[]): CheckResult {
  const validation = validateVulnerabilityDatabase(vulns);

  if (validation.valid) {
    return {
      passed: true,
      message: `漏洞数据库完整: ${vulns.length} 种漏洞类型，全部字段有效`,
    };
  }

  const errorMessages = validation.results
    .filter(r => !r.valid)
    .slice(0, 5)
    .map(r => `  - ${r.field}: ${r.message}`);

  const suffix = validation.results.length > 5
    ? `\n  ... 还有 ${validation.results.length - 5} 个错误`
    : '';

  return {
    passed: false,
    message: `漏洞数据库存在 ${validation.results.length} 个错误:\n${errorMessages.join('\n')}${suffix}`,
    details: validation.results.filter(r => !r.valid).map(r => `${r.field}: ${r.message}`),
  };
}

/**
 * 检查医院配置有效性
 */
export function checkConfigValidity(profile: HospitalProfile, profilePath?: string): CheckResult {
  const validationResults = validateHospitalProfile(profile);

  if (validationResults.length === 0) {
    const deptCount = Object.keys(profile.deptRiskFactors || {}).length;
    const violationCount = profile.historicalViolations?.length || 0;
    return {
      passed: true,
      message: `医院配置有效: ${profile.hospitalName} (${profile.hospitalType}), ${profile.bedCount}床, ${deptCount}个科室, ${violationCount}条历史违规`,
    };
  }

  const errorMessages = validationResults
    .slice(0, 5)
    .map(r => `  - ${r.field}: ${r.message}`);

  const suffix = validationResults.length > 5
    ? `\n  ... 还有 ${validationResults.length - 5} 个错误`
    : '';

  return {
    passed: false,
    message: `医院配置存在 ${validationResults.length} 个错误:\n${errorMessages.join('\n')}${suffix}`,
    details: validationResults.map(r => `${r.field}: ${r.message}`),
  };
}

/**
 * 检查模拟参数有效性
 */
export function checkSimulationParams(trials: number, seed?: number): CheckResult {
  const validationResults = validateSimulationParams({ trials, seed });

  if (validationResults.length === 0) {
    return {
      passed: true,
      message: `模拟参数有效: ${trials.toLocaleString()} 次模拟${seed !== undefined ? `, 种子=${seed}` : ''}`,
    };
  }

  const errorMessages = validationResults
    .map(r => `  - ${r.field}: ${r.message}`);

  return {
    passed: false,
    message: `模拟参数存在 ${validationResults.length} 个错误:\n${errorMessages.join('\n')}`,
    details: validationResults.map(r => `${r.field}: ${r.message}`),
  };
}

/**
 * 检查医院配置与漏洞数据库的关联性
 */
export function checkProfileVulnConsistency(
  profile: HospitalProfile,
  vulns: VulnerabilityType[]
): CheckResult {
  const warnings: string[] = [];

  // 检查历史违规中引用的漏洞是否在数据库中
  if (profile.historicalViolations && profile.historicalViolations.length > 0) {
    const vulnIds = new Set(vulns.map(v => v.id));
    for (const hv of profile.historicalViolations) {
      if (!vulnIds.has(hv.vulnerabilityId)) {
        warnings.push(`历史违规引用了不存在的漏洞ID: ${hv.vulnerabilityId}`);
      }
    }
  }

  // 检查科室风险因子中引用的科室是否与漏洞相关科室有交集
  const vulnDepts = new Set<string>();
  for (const v of vulns) {
    for (const d of v.relatedDepartments) {
      vulnDepts.add(d);
    }
  }

  const profileDepts = Object.keys(profile.deptRiskFactors || {});
  const unmatchedDepts = profileDepts.filter(d => !vulnDepts.has(d));
  if (unmatchedDepts.length > 0 && unmatchedDepts.length < profileDepts.length) {
    warnings.push(`以下科室在配置中但不在漏洞相关科室列表中: ${unmatchedDepts.join(', ')}`);
  }

  if (warnings.length === 0) {
    return {
      passed: true,
      message: '医院配置与漏洞数据库关联性检查通过',
    };
  }

  return {
    passed: true, // 关联性检查仅生成警告，不阻塞
    message: `关联性提示 (${warnings.length} 条):\n${warnings.map(w => `  ! ${w}`).join('\n')}`,
    details: warnings,
  };
}

/**
 * 运行所有预检查
 * @returns 返回是否全部通过，以及各检查项结果
 */
export function runPreflightChecks(
  vulns: VulnerabilityType[],
  profile: HospitalProfile,
  trials: number,
  seed?: number,
  profilePath?: string
): { passed: boolean; results: CheckResult[] } {
  const results: CheckResult[] = [];

  // 1. 文件存在性检查
  const dbFileCheck = checkDatabaseFileExists();
  results.push(dbFileCheck);

  const configFileCheck = checkConfigFileExists(profilePath);
  results.push(configFileCheck);

  // 文件不存在时直接返回失败，不再执行后续检查
  if (!dbFileCheck.passed || !configFileCheck.passed) {
    return {
      passed: false,
      results,
    };
  }

  // 2. 数据库完整性检查
  const dbIntegrityCheck = checkDatabaseIntegrity(vulns);
  results.push(dbIntegrityCheck);

  // 3. 配置有效性检查
  const configValidityCheck = checkConfigValidity(profile, profilePath);
  results.push(configValidityCheck);

  // 4. 模拟参数检查
  const paramsCheck = checkSimulationParams(trials, seed);
  results.push(paramsCheck);

  // 5. 关联性检查（警告级别）
  const consistencyCheck = checkProfileVulnConsistency(profile, vulns);
  results.push(consistencyCheck);

  const allPassed = results.every(r => r.passed);

  return { passed: allPassed, results };
}

/**
 * 格式化预检查报告为可读字符串
 */
export function formatPreflightReport(results: CheckResult[]): string {
  const lines: string[] = [];

  lines.push('━'.repeat(58));
  lines.push('  预检查报告');
  lines.push('━'.repeat(58));

  for (const result of results) {
    const icon = result.passed ? '✓' : '✗';
    lines.push(`  ${icon} ${result.message}`);
  }

  lines.push('━'.repeat(58));

  const passedCount = results.filter(r => r.passed).length;
  lines.push(`  检查结果: ${passedCount}/${results.length} 项通过`);

  return lines.join('\n');
}
