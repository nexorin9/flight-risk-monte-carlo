/**
 * 性能基准测试脚本
 * 测试不同模拟次数（1000/10000/100000）的运行时间，验证引擎性能
 */

import { writeFileSync } from 'fs';
import { resolve, dirname } from 'path';
import { fileURLToPath } from 'url';
import { loadVulnerabilityDatabase } from './loaders/vulnerability-loader.js';
import { loadHospitalProfile } from './loaders/vulnerability-loader.js';
import { buildHospitalRiskProfile } from './engine/hospital-profile.js';
import { runSimulation } from './engine/monte-carlo-engine.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);

// 日志文件路径
const LOG_PATH = resolve(__dirname, '../benchmark.log');

interface BenchmarkResult {
  trials: number;
  durationMs: number;
  vulnsPerSecond: number;
  passed: boolean;
}

function log(message: string): void {
  console.log(message);
  writeFileSync(LOG_PATH, message + '\n', { flag: 'a' });
}

function runBenchmark(): void {
  // 清空日志文件
  writeFileSync(LOG_PATH, '');

  log('='.repeat(60));
  log('飞检漏洞蒙特卡洛模拟系统 - 性能基准测试');
  log('='.repeat(60));
  log(`测试时间: ${new Date().toISOString()}`);
  log('');

  // 加载数据
  log('正在加载漏洞数据库...');
  const vulns = loadVulnerabilityDatabase();
  log(`加载完成: ${vulns.length} 种漏洞类型`);

  log('正在加载医院画像...');
  const profile = loadHospitalProfile();
  log(`加载完成: ${profile.hospitalName} (${profile.hospitalType}, ${profile.bedCount}床)`);

  log('正在构建风险画像...');
  const instances = buildHospitalRiskProfile(profile, vulns);
  log(`构建完成: ${instances.length} 个漏洞实例`);
  log('');

  // 测试配置
  const testTrials = [1000, 10000, 100000];
  const results: BenchmarkResult[] = [];
  const PERFORMANCE_TARGET_MS = 30000; // 30秒目标

  log('-'.repeat(60));
  log('开始基准测试');
  log('-'.repeat(60));

  for (const trials of testTrials) {
    log('');
    log(`>>> 模拟次数: ${trials.toLocaleString()}`);

    // 预热（对小规模测试预热）
    if (trials >= 10000) {
      log('预热中...');
      runSimulation(vulns, instances, { trials: 1000, seed: 42 });
    }

    // 正式测试
    const startTime = Date.now();
    const simResults = runSimulation(vulns, instances, {
      trials,
      seed: 42, // 固定种子确保可重复性
      shards: trials >= 100000 ? 4 : 1,
    });
    const endTime = Date.now();

    const durationMs = endTime - startTime;
    const totalTrials = vulns.length * trials;
    const vulnsPerSecond = (totalTrials / durationMs).toFixed(0);

    // 验证结果正确性
    const passed = simResults.length === vulns.length &&
                   simResults.every(r => r.expectedLoss >= 0);

    const result: BenchmarkResult = {
      trials,
      durationMs,
      vulnsPerSecond: parseInt(vulnsPerSecond),
      passed,
    };
    results.push(result);

    log(`    耗时: ${durationMs} ms`);
    log(`    吞吐量: ${vulnsPerSecond} 漏洞检验/秒`);
    log(`    结果验证: ${passed ? '通过 ✓' : '失败 ✗'}`);

    // 100000次测试需要验证是否在30秒内
    if (trials === 100000) {
      if (durationMs <= PERFORMANCE_TARGET_MS) {
        log(`    性能目标 (30秒): 通过 ✓`);
      } else {
        log(`    性能目标 (30秒): 未通过 ✗ (超出 ${durationMs - PERFORMANCE_TARGET_MS} ms)`);
      }
    }
  }

  // 汇总报告
  log('');
  log('-'.repeat(60));
  log('基准测试汇总');
  log('-'.repeat(60));
  log('');
  log('| 模拟次数 | 耗时(ms) | 吞吐量(漏洞/秒) | 结果 |');
  log('|----------|----------|-----------------|------|');
  for (const r of results) {
    const status = r.passed ? '✓' : '✗';
    log(`| ${r.trials.toString().padStart(7)} | ${r.durationMs.toString().padStart(8)} | ${r.vulnsPerSecond.toString().padStart(15)} | ${status} |`);
  }
  log('');

  // 最终判定
  const largeScaleResult = results.find(r => r.trials === 100000);
  if (largeScaleResult) {
    if (largeScaleResult.durationMs <= PERFORMANCE_TARGET_MS && largeScaleResult.passed) {
      log('★★★ 性能基准测试: 全部通过 ★★★');
    } else {
      log('★★★ 性能基准测试: 存在未通过项 ★★★');
      if (largeScaleResult.durationMs > PERFORMANCE_TARGET_MS) {
        log(`    建议: 100000次模拟耗时${largeScaleResult.durationMs}ms，超过了30秒目标`);
        log('    建议优化方向: 减少对象分配、使用TypedArray、提升分片效率');
      }
    }
  }

  log('');
  log(`详细日志已保存到: ${LOG_PATH}`);
  log('='.repeat(60));
}

// 运行基准测试
runBenchmark();