/**
 * 程序主入口
 * 飞检漏洞蒙特卡洛风险排序模拟系统
 */

import { runCli } from './cli/index.js';

/**
 * 启动 CLI 程序
 */
runCli().catch((err) => {
  console.error('程序启动错误:', err);
  process.exit(1);
});
