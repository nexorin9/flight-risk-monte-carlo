/**
 * simulate 子命令
 * 飞检漏洞蒙特卡洛风险排序模拟系统
 *
 * 完整逻辑：加载数据 → 运行模拟 → 输出结果 → 生成报告
 */

import { Command } from 'commander';
import { mkdirSync, writeFileSync, existsSync } from 'fs';
import { resolve, dirname } from 'path';
import {
  loadVulnerabilityDatabase,
  loadHospitalProfile,
  mergeCliOverrides,
  parseKeyValuePairs,
} from '../../loaders/index.js';
import {
  runSimulation,
  rankVulnerabilities,
  generateRemediationSuggestions,
  calculateOverallRiskScore,
  buildHospitalRiskProfile,
  runPreflightChecks,
  formatPreflightReport,
  generateUncertaintyReport,
  formatUncertaintyReport,
} from '../../engine/index.js';
import {
  generateRiskReport,
  exportResultsCSV,
  exportSuggestionsCSV,
} from '../../reports/index.js';
import {
  generateCacheKey,
  loadFromCache,
  saveToCache,
  hasValidCache,
} from '../../cache/index.js';
import {
  loadMultipleProfiles,
  runComparativeSimulation,
  buildComparisonTable,
  generateComparisonSummary,
} from '../../engine/index.js';
import {
  aggregateRiskByDept,
  rankDeptsByRisk,
  formatDeptRiskReport,
} from '../../engine/index.js';

import {
  loadHistoricalData,
  calculateTrend,
  formatTrendReport,
} from '../../engine/index.js';

// 导入输出格式化工具
import {
  formatTable,
  formatProgressBar,
  formatRiskLevel,
  formatSection,
  colorize,
  createProgressTracker,
} from '../output-formatter.js';

// ANSI 颜色码（用于本地格式化）
const c = {
  reset: '\x1b[0m',
  dim: '\x1b[2m',
  red: '\x1b[91m',
  yellow: '\x1b[93m',
  green: '\x1b[92m',
  cyan: '\x1b[96m',
  magenta: '\x1b[95m',
};
import type {
  VulnerabilityType,
  SimulationResult,
  RiskReport,
  HospitalProfile,
  ComparativeResult,
} from '../../models/vulnerability.js';

export async function simulateCommand(
  options: Record<string, unknown>,
  command: Command
): Promise<void> {
  try {
    // 1. 解析参数
    const trials = parseInt(String(options.trials || '10000'), 10);
    const profilePath = options.profile as string | undefined;
    const outputDir = resolve(String(options.output || './output/'));
    const format = String(options.format || 'both');
    const seed = options.seed ? parseInt(String(options.seed), 10) : undefined;
    const vulnDbPath = options['vuln-db'] as string | undefined;
    const cacheEnabled = options.cache !== false; // --no-cache 时为 false
    const cacheDir = options['cache-dir'] as string | undefined;
    const comparePath = options.compare as string | undefined;

    // 解析 CLI 覆盖参数
    const freqOverride = options['freq-override']
      ? parseKeyValuePairs(String(options['freq-override']))
      : {};
    const penaltyOverride = options['penalty-override']
      ? parseKeyValuePairs(String(options['penalty-override']))
      : {};

    // ========================================
    // 多医院对比模式
    // ========================================
    if (comparePath) {
      console.log('='.repeat(60));
      console.log('飞检漏洞蒙特卡洛风险排序模拟系统 - 多医院对比模式');
      console.log('='.repeat(60));
      console.log(`模拟次数: ${trials.toLocaleString()}`);
      console.log(`对比目录: ${comparePath}`);
      if (seed) console.log(`随机种子: ${seed}`);
      console.log('');

      // 加载漏洞数据库
      console.log('[1/3] 加载漏洞数据库...');
      let vulns = loadVulnerabilityDatabase(vulnDbPath);

      // 应用 CLI 覆盖
      if (Object.keys(freqOverride).length > 0) {
        vulns = vulns.map(v => {
          if (freqOverride[v.id] !== undefined) {
            return { ...v, historicalFrequency: freqOverride[v.id] };
          }
          return v;
        });
      }
      if (Object.keys(penaltyOverride).length > 0) {
        vulns = vulns.map(v => {
          if (penaltyOverride[v.id] !== undefined) {
            return { ...v, avgPenaltyAmount: penaltyOverride[v.id] };
          }
          return v;
        });
      }
      console.log(`  已加载 ${vulns.length} 种漏洞类型`);

      // 加载多个医院配置
      console.log('[2/3] 加载医院配置文件...');
      const profiles = loadMultipleProfiles(comparePath);
      if (profiles.length === 0) {
        console.error('✗ 未找到有效的医院配置文件');
        process.exit(1);
      }
      console.log(`  已加载 ${profiles.length} 家医院配置`);
      for (const p of profiles) {
        console.log(`    - ${p.hospitalName} (${p.hospitalType}, ${p.bedCount}床)`);
      }

      // 运行对比模拟
      console.log(`[3/3] 运行多医院对比模拟 (${trials.toLocaleString()} 次)...`);
      const startTime = Date.now();
      const compareResults = runComparativeSimulation(profiles, vulns, trials, seed);
      const elapsed = Date.now() - startTime;
      console.log(`  模拟完成，耗时 ${elapsed}ms`);

      // 输出对比表格
      const comparisonTable = buildComparisonTable(compareResults);
      console.log(comparisonTable);

      // 保存对比结果
      mkdirSync(outputDir, { recursive: true });
      const comparisonId = `COMPARE-${Date.now().toString(36).toUpperCase()}`;
      const comparisonPath = resolve(outputDir, `comparison-${comparisonId}.json`);
      writeFileSync(comparisonPath, JSON.stringify({
        comparisonId,
        timestamp: new Date().toISOString(),
        totalTrials: trials,
        profiles: profiles.map(p => ({
          hospitalId: p.hospitalId,
          hospitalName: p.hospitalName,
          hospitalType: p.hospitalType,
          bedCount: p.bedCount,
        })),
        results: compareResults,
        summary: generateComparisonSummary(compareResults),
      }, null, 2), 'utf-8');
      console.log(`  已保存对比结果: ${comparisonPath}`);

      console.log('');
      console.log('='.repeat(60));
      console.log('  多医院对比完成!');
      console.log('='.repeat(60));
      return;
    }

    console.log('='.repeat(60));
    console.log('飞检漏洞蒙特卡洛风险排序模拟系统');
    console.log('='.repeat(60));
    console.log(`模拟次数: ${trials.toLocaleString()}`);
    if (seed) console.log(`随机种子: ${seed}`);
    console.log(`输出目录: ${outputDir}`);
    if (cacheEnabled) {
      console.log(`缓存: 启用 ${cacheDir ? `(目录: ${cacheDir})` : '(默认目录)'}`);
    } else {
      console.log('缓存: 禁用');
    }
    console.log('');

    // 2. 加载漏洞数据库
    console.log('[1/5] 加载漏洞数据库...');
    let vulns = loadVulnerabilityDatabase(vulnDbPath);

    // 应用 CLI 频率覆盖
    if (Object.keys(freqOverride).length > 0) {
      vulns = vulns.map(v => {
        if (freqOverride[v.id] !== undefined) {
          return { ...v, historicalFrequency: freqOverride[v.id] };
        }
        return v;
      });
      console.log(`  已应用 ${Object.keys(freqOverride).length} 个频率覆盖`);
    }

    // 应用 CLI 处罚金额覆盖
    if (Object.keys(penaltyOverride).length > 0) {
      vulns = vulns.map(v => {
        if (penaltyOverride[v.id] !== undefined) {
          return { ...v, avgPenaltyAmount: penaltyOverride[v.id] };
        }
        return v;
      });
      console.log(`  已应用 ${Object.keys(penaltyOverride).length} 个处罚金额覆盖`);
    }

    console.log(`  已加载 ${vulns.length} 种漏洞类型`);

    // 3. 加载医院画像
    console.log('[2/5] 构建医院风险画像...');
    let profile = loadHospitalProfile(profilePath);
    profile = mergeCliOverrides(profile, {
      frequency: freqOverride,
      penaltyMultiplier: penaltyOverride,
    });

    console.log(`  医院: ${profile.hospitalName} (${profile.hospitalType})`);
    console.log(`  床位数: ${profile.bedCount}`);
    if (profile.historicalViolations.length > 0) {
      console.log(`  历史违规: ${profile.historicalViolations.length} 条`);
    }

    // 构建漏洞实例
    const instances = buildHospitalRiskProfile(profile, vulns);
    console.log(`  已生成 ${instances.length} 个漏洞实例`);

    // 预检查
    console.log('[预检查] 运行数据完整性检查...');
    const preflight = runPreflightChecks(vulns, profile, trials, seed, profilePath);
    console.log(formatPreflightReport(preflight.results));
    console.log('');

    if (!preflight.passed) {
      console.error('✗ 预检查未通过，请修复上述问题后重新运行');
      process.exit(1);
    }

    console.log('✓ 预检查通过，开始模拟...\n');

    // 4. 检查缓存
    let results: SimulationResult[];
    let report: RiskReport;
    let fromCache = false;

    if (cacheEnabled) {
      const cacheKey = generateCacheKey(
        trials,
        profile,
        vulns,
        seed,
        Object.keys(freqOverride).length > 0 ? freqOverride : undefined,
        Object.keys(penaltyOverride).length > 0 ? penaltyOverride : undefined
      );

      const cachedReport = loadFromCache(cacheKey, cacheDir);
      if (cachedReport) {
        console.log(`[3/5] 从缓存加载模拟结果 (key: ${cacheKey})`);
        console.log(`  缓存时间: ${new Date(cachedReport.timestamp).toLocaleString('zh-CN')}`);
        fromCache = true;
        results = cachedReport.results;
      } else {
        // 运行蒙特卡洛模拟
        console.log(`[3/5] 运行蒙特卡洛模拟 (${trials.toLocaleString()} 次)...`);
        const startTime = Date.now();

        // 使用进度跟踪器（总进度 = 漏洞数 × 模拟次数）
        const totalOperations = vulns.length * trials;
        const progress = createProgressTracker(totalOperations, '模拟');

        results = runSimulation(vulns, instances, {
          trials,
          seed,
          progressCallback: (current) => {
            process.stdout.write('\r' + progress.update(current) + ' ');
          }
        });

        process.stdout.write('\r' + progress.complete() + '\n');
        const elapsed = Date.now() - startTime;
        console.log(`  模拟完成，耗时 ${elapsed}ms`);
      }
    } else {
      // 运行蒙特卡洛模拟
      console.log(`[3/5] 运行蒙特卡洛模拟 (${trials.toLocaleString()} 次)...`);
      const startTime = Date.now();

      // 使用进度跟踪器（总进度 = 漏洞数 × 模拟次数）
      const totalOperations = vulns.length * trials;
      const progress = createProgressTracker(totalOperations, '模拟');

      results = runSimulation(vulns, instances, {
        trials,
        seed,
        progressCallback: (current) => {
          process.stdout.write('\r' + progress.update(current) + ' ');
        }
      });

      process.stdout.write('\r' + progress.complete() + '\n');
      const elapsed = Date.now() - startTime;
      console.log(`  模拟完成，耗时 ${elapsed}ms`);
    }

    // 5. 风险评分与排序
    console.log('[4/5] 计算风险评分...');
    const topRisks = rankVulnerabilities(results, vulns, 5);
    const overallScore = calculateOverallRiskScore(results, vulns);

    // 构建风险报告
    const highestRiskVuln = topRisks[0];
    const deptRiskMap = new Map<string, number>();
    for (const vuln of vulns) {
      const result = results.find(r => r.vulnerabilityId === vuln.id);
      if (result) {
        for (const dept of vuln.relatedDepartments) {
          deptRiskMap.set(dept, (deptRiskMap.get(dept) || 0) + result.expectedLoss);
        }
      }
    }
    let topDept = 'N/A';
    let topDeptLoss = 0;
    for (const [dept, loss] of deptRiskMap) {
      if (loss > topDeptLoss) {
        topDept = dept;
        topDeptLoss = loss;
      }
    }

    if (!fromCache) {
      report = {
        simulationId: `SIM-${Date.now().toString(36).toUpperCase()}`,
        timestamp: new Date().toISOString(),
        totalTrials: trials,
        results,
        topRisks,
        summary: {
          totalExpectedLoss: overallScore,
          highestRiskVulnerability: highestRiskVuln?.name || 'N/A',
          departmentWithMostRisk: topDept,
          confidence: 0.95,
        },
      };

      // 保存到缓存
      if (cacheEnabled) {
        const cacheKey = generateCacheKey(
          trials,
          profile,
          vulns,
          seed,
          Object.keys(freqOverride).length > 0 ? freqOverride : undefined,
          Object.keys(penaltyOverride).length > 0 ? penaltyOverride : undefined
        );
        saveToCache(cacheKey, report, cacheDir);
        console.log(`  已保存到缓存 (key: ${cacheKey})`);
      }
    } else {
      // 使用缓存的报告，但更新 simulationId 以便保存新文件
      report = {
        simulationId: `SIM-${Date.now().toString(36).toUpperCase()}`,
        timestamp: new Date().toISOString(),
        totalTrials: results[0]?.probabilityOfDetection ? trials : (results[0]?.timesDetected ? Math.round(results.reduce((sum, r) => sum + r.timesDetected, 0) / (results[0]?.probabilityOfDetection || 1)) : trials),
        results,
        topRisks,
        summary: {
          totalExpectedLoss: overallScore,
          highestRiskVulnerability: highestRiskVuln?.name || 'N/A',
          departmentWithMostRisk: topDept,
          confidence: 0.95,
        },
      };
    }

    // 生成整改建议
    const suggestions = generateRemediationSuggestions(topRisks);

    // 4.5 不确定性量化分析
    console.log('[4.5/5] 不确定性量化分析 (Bootstrap + 敏感性分析)...');
    const uncertaintyReport = generateUncertaintyReport(
      results,
      vulns,
      instances,
      { bootstrapIterations: 1000, perturbationMagnitude: 0.1 }
    );
    const uncertaintyConsoleOutput = formatUncertaintyReport(uncertaintyReport);
    console.log('');
    console.log(uncertaintyConsoleOutput);
    console.log('');

    // 6. 输出结果
    console.log('[5/5] 输出结果...');
    console.log('');
    console.log(formatSection('模拟结果摘要'));
    console.log(`  预期总损失: ${colorize(formatCurrency(overallScore), 'red')}`);
    console.log(`  最高风险漏洞: ${colorize(highestRiskVuln?.name || 'N/A', 'yellow')}`);
    console.log(`  风险集中科室: ${colorize(topDept, 'cyan')}`);
    console.log('');

    // 控制台表格输出（使用格式化工具）
    console.log(formatSection('TOP 5 风险漏洞'));

    const tableHeaders = ['排名', '漏洞名称', '期望损失', '检出概率', '风险等级'];
    const tableRows = topRisks.map((vuln, i) => {
      const result = results.find(r => r.vulnerabilityId === vuln.id)!;
      const risk = formatRiskLevel(result.expectedLoss, {
        high: vuln.avgPenaltyAmount * 0.5,
        medium: vuln.avgPenaltyAmount * 0.2,
      });
      return [
        String(i + 1),
        vuln.name,
        formatCurrency(result.expectedLoss),
        `${(result.probabilityOfDetection * 100).toFixed(2)}%`,
        risk.tag,
      ];
    });

    console.log(formatTable(tableHeaders, tableRows, {
      columnWidths: [6, 18, 12, 10, 10],
      align: ['center', 'left', 'right', 'right', 'center'],
    }));

    console.log(formatSection('整改建议 (TOP 5)'));

    for (let i = 0; i < Math.min(5, suggestions.length); i++) {
      const s = suggestions[i];
      // priority 是数字 1-5：1=最高优先级(高)，2-3=中，4-5=低
      const priorityLabel = s.priority === 1 ? '高' : s.priority <= 3 ? '中' : '低';
      const priorityColor = s.priority === 1 ? 'red' : s.priority <= 3 ? 'yellow' : 'green';
      console.log(`  ${colorize('[' + priorityLabel + ']', priorityColor)} ${colorize(s.vulnerabilityName, 'cyan')}`);
      console.log(`      ${c.dim}${s.suggestion.substring(0, 50)}...${c.reset}`);
      console.log('');
    }

    // 输出科室风险排行
    const deptSummaries = aggregateRiskByDept(results, vulns);
    const deptRiskReport = formatDeptRiskReport(deptSummaries, 5);
    console.log(deptRiskReport);
    console.log('');

    // 输出漏洞趋势分析
    console.log('[趋势分析] 漏洞频率趋势分析 (2019-2024 历史数据)...');
    const historicalData = loadHistoricalData();
    const trends = calculateTrend(historicalData, vulns);
    const trendConsoleOutput = formatTrendReport(trends, 10);
    console.log(trendConsoleOutput);
    console.log('');

    // 7. 生成报告文件
    mkdirSync(outputDir, { recursive: true });

    // 保存 JSON 结果
    const jsonPath = resolve(outputDir, `simulation-${report.simulationId}.json`);
    writeFileSync(jsonPath, JSON.stringify(report, null, 2), 'utf-8');
    console.log(`  已保存: ${jsonPath}`);

    // 保存不确定性分析报告
    const uncertaintyJsonPath = resolve(outputDir, `uncertainty-${report.simulationId}.json`);
    writeFileSync(uncertaintyJsonPath, JSON.stringify(uncertaintyReport, null, 2), 'utf-8');
    console.log(`  已保存: ${uncertaintyJsonPath}`);

    // HTML 报告
    if (format === 'html' || format === 'both') {
      const htmlPath = resolve(outputDir, `report-${report.simulationId}.html`);
      const html = generateRiskReport(report, undefined, vulns);
      writeFileSync(htmlPath, html, 'utf-8');
      console.log(`  已生成: ${htmlPath}`);
    }

    // CSV 导出
    if (format === 'csv' || format === 'both') {
      const csvPath = resolve(outputDir, `results-${report.simulationId}.csv`);
      exportResultsCSV(results, csvPath);
      console.log(`  已导出: ${csvPath}`);

      const suggCsvPath = resolve(outputDir, `suggestions-${report.simulationId}.csv`);
      exportSuggestionsCSV(suggestions, suggCsvPath);
      console.log(`  已导出: ${suggCsvPath}`);
    }

    console.log('');
    console.log('='.repeat(60));
    console.log('  模拟完成!');
    console.log('='.repeat(60));
    console.log('');
    console.log('  提示: 使用 --format html 仅生成 HTML 报告');
    console.log('       使用 --format csv 仅导出 CSV');
    console.log('       使用 --format both 生成所有格式 (默认)');
    console.log('');

  } catch (error) {
    console.error('');
    console.error('✗ 模拟失败:', (error as Error).message);
    console.error('');
    if ((error as Error).message.includes('ENOENT')) {
      console.error('  请检查文件路径是否正确，或使用 --profile 指定医院配置文件');
    }
    process.exit(1);
  }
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
