/**
 * 缓存模块导出
 * 飞检漏洞蒙特卡洛风险排序模拟系统
 */

export {
  generateCacheKey,
  saveToCache,
  loadFromCache,
  hasValidCache,
  cleanExpiredCache,
  getCacheStats,
  clearAllCache,
  getCacheDir,
  DEFAULT_CACHE_DIR,
  DEFAULT_CACHE_EXPIRY_DAYS,
} from './result-cache.js';
