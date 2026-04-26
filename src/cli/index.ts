/**
 * CLI 交互工具主入口
 * 飞检漏洞蒙特卡洛风险排序模拟系统
 */

import { createProgram } from './commander-program.js';

/**
 * 启动 CLI 程序
 */
export async function runCli(): Promise<void> {
  const program = createProgram();

  // 解析命令行参数
  program.parse(process.argv);
}
