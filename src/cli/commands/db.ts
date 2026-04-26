/**
 * db 子命令
 * 飞检漏洞蒙特卡洛风险排序模拟系统
 * 管理漏洞数据库：列出、添加、删除、导出
 */

import { readFileSync, writeFileSync, existsSync } from 'fs';
import { resolve, dirname } from 'path';
import { fileURLToPath } from 'url';
import type { Command } from 'commander';
import type { VulnerabilityType } from '../../models/vulnerability.js';
import { exportVulnerabilityDB } from '../../reports/csv-exporter.js';

// ES module 下替代 __dirname
const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);

// 默认数据库路径
const DEFAULT_DB_PATH = resolve(__dirname, '../../../data/vulnerability-database.json');

// 内部加载器（不从 loaders 导入，避免循环依赖）
interface VulnDatabase {
  _comment?: string;
  _dataSource?: string;
  version?: string;
  lastUpdated?: string;
  vulnerabilities: VulnerabilityType[];
  _metadata?: Record<string, unknown>;
}

function loadDatabase(filePath?: string): VulnDatabase {
  const targetPath = filePath || DEFAULT_DB_PATH;
  try {
    const raw = readFileSync(targetPath, 'utf-8');
    return JSON.parse(raw) as VulnDatabase;
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
      throw new Error(`漏洞数据库文件不存在: ${targetPath}`);
    }
    throw err;
  }
}

function saveDatabase(filePath: string | undefined, db: VulnDatabase): void {
  const targetPath = filePath || DEFAULT_DB_PATH;
  writeFileSync(targetPath, JSON.stringify(db, null, 2), 'utf-8');
}

function validateNewVulnerability(v: unknown): { valid: boolean; message: string } {
  const required = ['id', 'name', 'category', 'description', 'historicalFrequency',
    'avgPenaltyAmount', 'detectionProbabilityGivenExists', 'relatedDepartments', 'notes'];
  const obj = v as Record<string, unknown>;

  for (const field of required) {
    if (!(field in obj)) {
      return { valid: false, message: `缺少必填字段: ${field}` };
    }
  }

  if (typeof obj.id !== 'string' || !obj.id.trim()) {
    return { valid: false, message: 'id 必须为非空字符串' };
  }
  if (typeof obj.name !== 'string' || !obj.name.trim()) {
    return { valid: false, message: 'name 必须为非空字符串' };
  }
  if (typeof obj.historicalFrequency !== 'number' || obj.historicalFrequency < 0 || obj.historicalFrequency > 1) {
    return { valid: false, message: 'historicalFrequency 必须在 0-1 之间' };
  }
  if (typeof obj.avgPenaltyAmount !== 'number' || obj.avgPenaltyAmount < 0) {
    return { valid: false, message: 'avgPenaltyAmount 必须为非负数' };
  }
  if (typeof obj.detectionProbabilityGivenExists !== 'number' ||
    obj.detectionProbabilityGivenExists < 0 || obj.detectionProbabilityGivenExists > 1) {
    return { valid: false, message: 'detectionProbabilityGivenExists 必须在 0-1 之间' };
  }
  if (!Array.isArray(obj.relatedDepartments)) {
    return { valid: false, message: 'relatedDepartments 必须为数组' };
  }

  return { valid: true, message: '验证通过' };
}

function formatVulnerabilityList(vulns: VulnerabilityType[]): string {
  const lines: string[] = [];
  lines.push('');
  lines.push('\x1b[36m╔══════════════════════════════════════════════════════════════════════════════════════════╗\x1b[0m');
  lines.push('\x1b[36m║                              飞检漏洞数据库                                   ║\x1b[0m');
  lines.push('\x1b[36m╠══════════════════════════════════════════════════════════════════════════════════════════╣\x1b[0m');
  lines.push(`\x1b[33m│  漏洞ID  │        名称        │     类别     │ 频率  │ 处罚金额(元) │ 检出概率 │\x1b[0m`);
  lines.push('\x1b[36m╟──────────┼────────────────────┼──────────────┼───────┼──────────────┼─────────╢\x1b[0m');

  for (const v of vulns) {
    const id = v.id.padEnd(8);
    const name = v.name.length > 18 ? v.name.substring(0, 16) + '..' : v.name.padEnd(18);
    const category = v.category.length > 10 ? v.category.substring(0, 8) + '..' : v.category.padEnd(10);
    const freq = (v.historicalFrequency * 100).toFixed(1) + '%';
    const penalty = v.avgPenaltyAmount.toLocaleString();
    const detRate = (v.detectionProbabilityGivenExists * 100).toFixed(1) + '%';
    lines.push(`\x1b[37m│ ${id} │ ${name} │ ${category} │ ${freq.padStart(5)} │ ${penalty.padStart(12)} │ ${detRate.padStart(7)} │\x1b[0m`);
  }

  lines.push('\x1b[36m╚══════════════════════════════════════════════════════════════════════════════════════════╝\x1b[0m');
  lines.push(`\x1b[32m共计 ${vulns.length} 种漏洞类型\x1b[0m`);
  lines.push('');
  return lines.join('\n');
}

/**
 * db 命令处理函数
 * 选项：
 *   -l, --list         列出所有漏洞类型
 *   -a, --add <json>   添加新漏洞类型 (JSON 格式)
 *   -r, --remove <id>  删除漏洞类型 (按 ID)
 *   -e, --export <path> 导出数据库到 CSV
 *   --vuln-db <path>   指定漏洞数据库路径
 */
export async function dbCommand(options: Record<string, unknown>, _command: Command): Promise<void> {
  const dbPath = (options['vulnDb'] as string) || undefined;

  try {
    // --list: 列出所有漏洞
    if (options['list']) {
      const db = loadDatabase(dbPath);
      console.log(formatVulnerabilityList(db.vulnerabilities));
      return;
    }

    // --export: 导出数据库到 CSV
    if (options['export']) {
      const db = loadDatabase(dbPath);
      const exportPath = options['export'] as string;
      exportVulnerabilityDB(db.vulnerabilities, exportPath);
      console.log(`\x1b[32m✓\x1b[0m 数据库已导出到: ${exportPath}`);
      console.log(`  共 ${db.vulnerabilities.length} 种漏洞类型`);
      return;
    }

    // --add: 添加新漏洞
    if (options['add']) {
      let newVuln: unknown;
      try {
        newVuln = JSON.parse(options['add'] as string);
      } catch {
        console.error('\x1b[31m✗\x1b[0m JSON 解析失败，请检查格式');
        console.error('    示例: --add \'{"id":"V016","name":"新漏洞","category":"费用管理",...}\'');
        process.exit(1);
      }

      const validation = validateNewVulnerability(newVuln);
      if (!validation.valid) {
        console.error(`\x1b[31m✗\x1b[0m 验证失败: ${validation.message}`);
        process.exit(1);
      }

      const db = loadDatabase(dbPath);
      const vulnObj = newVuln as VulnerabilityType;

      // 检查 ID 是否已存在
      const exists = db.vulnerabilities.find(v => v.id === vulnObj.id);
      if (exists) {
        console.error(`\x1b[31m✗\x1b[0m 漏洞 ID "${vulnObj.id}" 已存在，无法重复添加`);
        process.exit(1);
      }

      db.vulnerabilities.push(vulnObj);
      saveDatabase(dbPath, db);

      console.log(`\x1b[32m✓\x1b[0m 已添加漏洞: ${vulnObj.id} - ${vulnObj.name}`);
      console.log(`  当前数据库共 ${db.vulnerabilities.length} 种漏洞类型`);
      return;
    }

    // --remove: 删除漏洞
    if (options['remove']) {
      const removeId = options['remove'] as string;
      const db = loadDatabase(dbPath);

      const index = db.vulnerabilities.findIndex(v => v.id === removeId);
      if (index === -1) {
        console.error(`\x1b[31m✗\x1b[0m 未找到漏洞 ID "${removeId}"`);
        process.exit(1);
      }

      const removed = db.vulnerabilities.splice(index, 1)[0];
      saveDatabase(dbPath, db);

      console.log(`\x1b[32m✓\x1b[0m 已删除漏洞: ${removed.id} - ${removed.name}`);
      console.log(`  当前数据库共 ${db.vulnerabilities.length} 种漏洞类型`);
      return;
    }

    // 无有效选项时显示帮助
    console.log('\x1b[33m请指定操作选项:\x1b[0m');
    console.log('  -l, --list         列出所有漏洞类型');
    console.log('  -a, --add <json>   添加新漏洞类型 (JSON 格式)');
    console.log('  -r, --remove <id>  删除漏洞类型 (按 ID)');
    console.log('  -e, --export <path> 导出数据库到 CSV');
    console.log('  --vuln-db <path>   指定漏洞数据库路径');

  } catch (err) {
    console.error('\x1b[31m✗\x1b[0m 错误:', (err as Error).message);
    process.exit(1);
  }
}
