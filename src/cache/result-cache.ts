/**
 * 模拟结果缓存模块
 * 飞检漏洞蒙特卡洛风险排序模拟系统
 *
 * 功能：
 * - 基于参数生成缓存键
 * - 保存/加载模拟结果
 * - 缓存过期机制（默认7天）
 */

import { readFileSync, writeFileSync, existsSync, mkdirSync } from 'fs';
import { resolve, dirname } from 'path';
import { homedir } from 'os';
import type { RiskReport, HospitalProfile, VulnerabilityType } from '../models/vulnerability.js';

// 默认缓存目录
export const DEFAULT_CACHE_DIR = '.flight-risk-cache';
export const DEFAULT_CACHE_EXPIRY_DAYS = 7;

// 缓存条目结构
interface CacheEntry {
  report: RiskReport;
  timestamp: number;
  expiresAt: number;
}

/**
 * 生成缓存键
 * 基于关键参数生成唯一标识
 */
export function generateCacheKey(
  trials: number,
  profile: HospitalProfile,
  vulns: VulnerabilityType[],
  seed?: number,
  freqOverrides?: Record<string, number>,
  penaltyOverrides?: Record<string, number>
): string {
  // 提取关键参数用于生成 hash
  const keyData = {
    trials,
    hospitalType: profile.hospitalType,
    bedCount: profile.bedCount,
    vulnCount: vulns.length,
    vulnIds: vulns.map(v => v.id).sort().join(','),
    seed: seed ?? 'none',
    freqOverrides: freqOverrides ? Object.entries(freqOverrides).sort((a, b) => a[0].localeCompare(b[0])).join(';') : 'none',
    penaltyOverrides: penaltyOverrides ? Object.entries(penaltyOverrides).sort((a, b) => a[0].localeCompare(b[0])).join(';') : 'none',
    // 包含历史违规数量作为标识
    historicalViolationCount: profile.historicalViolations.length,
  };

  // 简单的 hash 函数
  const str = JSON.stringify(keyData);
  let hash = 0;
  for (let i = 0; i < str.length; i++) {
    const char = str.charCodeAt(i);
    hash = ((hash << 5) - hash) + char;
    hash = hash & hash; // 转为32位整数
  }
  return `sim-${Math.abs(hash).toString(36)}`;
}

/**
 * 获取缓存目录路径
 */
export function getCacheDir(customPath?: string): string {
  if (customPath) {
    return resolve(customPath);
  }
  return resolve(homedir(), DEFAULT_CACHE_DIR);
}

/**
 * 保存结果到缓存
 */
export function saveToCache(
  key: string,
  report: RiskReport,
  cacheDir?: string,
  expiryDays: number = DEFAULT_CACHE_EXPIRY_DAYS
): void {
  const dir = getCacheDir(cacheDir);

  // 确保目录存在
  if (!existsSync(dir)) {
    mkdirSync(dir, { recursive: true });
  }

  const now = Date.now();
  const entry: CacheEntry = {
    report,
    timestamp: now,
    expiresAt: now + (expiryDays * 24 * 60 * 60 * 1000),
  };

  const filePath = resolve(dir, `${key}.json`);
  writeFileSync(filePath, JSON.stringify(entry, null, 2), 'utf-8');
}

/**
 * 从缓存加载结果
 * @returns 缓存的报告，如果不存在或已过期则返回 null
 */
export function loadFromCache(
  key: string,
  cacheDir?: string
): RiskReport | null {
  const dir = getCacheDir(cacheDir);
  const filePath = resolve(dir, `${key}.json`);

  if (!existsSync(filePath)) {
    return null;
  }

  try {
    const content = readFileSync(filePath, 'utf-8');
    const entry: CacheEntry = JSON.parse(content);

    // 检查是否过期
    if (Date.now() > entry.expiresAt) {
      return null;
    }

    return entry.report;
  } catch {
    return null;
  }
}

/**
 * 检查缓存是否存在且有效
 */
export function hasValidCache(key: string, cacheDir?: string): boolean {
  return loadFromCache(key, cacheDir) !== null;
}

/**
 * 删除过期缓存
 * @returns 删除的缓存数量
 */
export function cleanExpiredCache(cacheDir?: string): number {
  const dir = getCacheDir(cacheDir);

  if (!existsSync(dir)) {
    return 0;
  }

  let deletedCount = 0;
  const { readdirSync, unlinkSync } = require('fs');

  try {
    const files = readdirSync(dir);
    const now = Date.now();

    for (const file of files) {
      if (!file.endsWith('.json')) continue;

      try {
        const filePath = resolve(dir, file);
        const content = readFileSync(filePath, 'utf-8');
        const entry: CacheEntry = JSON.parse(content);

        if (now > entry.expiresAt) {
          unlinkSync(filePath);
          deletedCount++;
        }
      } catch {
        // 忽略无法解析的文件
      }
    }
  } catch {
    // 目录不存在或无法读取
  }

  return deletedCount;
}

/**
 * 获取缓存统计信息
 */
export function getCacheStats(cacheDir?: string): {
  total: number;
  expired: number;
  valid: number;
  oldest: number | null;
  newest: number | null;
} {
  const dir = getCacheDir(cacheDir);
  const stats = {
    total: 0,
    expired: 0,
    valid: 0,
    oldest: null as number | null,
    newest: null as number | null,
  };

  if (!existsSync(dir)) {
    return stats;
  }

  const { readdirSync } = require('fs');

  try {
    const files = readdirSync(dir);
    const now = Date.now();

    for (const file of files) {
      if (!file.endsWith('.json')) continue;

      try {
        const filePath = resolve(dir, file);
        const content = readFileSync(filePath, 'utf-8');
        const entry: CacheEntry = JSON.parse(content);

        stats.total++;

        if (now > entry.expiresAt) {
          stats.expired++;
        } else {
          stats.valid++;
        }

        if (stats.oldest === null || entry.timestamp < stats.oldest) {
          stats.oldest = entry.timestamp;
        }
        if (stats.newest === null || entry.timestamp > stats.newest) {
          stats.newest = entry.timestamp;
        }
      } catch {
        // 忽略无法解析的文件
      }
    }
  } catch {
    // 目录不存在或无法读取
  }

  return stats;
}

/**
 * 清除所有缓存
 */
export function clearAllCache(cacheDir?: string): number {
  const dir = getCacheDir(cacheDir);

  if (!existsSync(dir)) {
    return 0;
  }

  let deletedCount = 0;
  const { readdirSync, unlinkSync } = require('fs');

  try {
    const files = readdirSync(dir);

    for (const file of files) {
      if (!file.endsWith('.json')) continue;

      try {
        const filePath = resolve(dir, file);
        unlinkSync(filePath);
        deletedCount++;
      } catch {
        // 忽略无法删除的文件
      }
    }
  } catch {
    // 目录不存在或无法读取
  }

  return deletedCount;
}
