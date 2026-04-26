/**
 * config 子命令
 * 飞检漏洞蒙特卡洛风险排序模拟系统
 * 管理配置文件：设置、查看、重置
 */

import type { Command } from 'commander';
import { readFileSync, writeFileSync, existsSync, mkdirSync } from 'fs';
import { resolve, dirname } from 'path';
import { fileURLToPath } from 'url';
import { homedir } from 'os';
import { loadYamlConfig, envVarOverride, getDefaultConfigPath, getDefaultYamlConfigPath, hasYamlConfig } from '../../config/index.js';
import { stringify } from 'yaml';

// ES module 下替代 __dirname
const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);

// 确保配置目录存在
function ensureConfigDir(configPath: string): void {
  const dir = dirname(configPath);
  if (!existsSync(dir)) {
    mkdirSync(dir, { recursive: true });
  }
}

// 格式化配置输出
function formatConfigOutput(config: Record<string, unknown>, key?: string): string {
  const lines: string[] = [];

  if (key) {
    // 查看特定 key
    if (key in config) {
      lines.push('');
      lines.push(`\x1b[36m${key}\x1b[0m: ${JSON.stringify(config[key])}`);
      lines.push('');
    } else {
      lines.push('');
      lines.push(`\x1b[33m配置项 "${key}" 不存在\x1b[0m`);
      lines.push('');
    }
    return lines.join('\n');
  }

  // 查看全部配置
  lines.push('');
  lines.push('\x1b[36m╔══════════════════════════════════════════════════════════════════╗\x1b[0m');
  lines.push('\x1b[36m║                        配置文件内容                              ║\x1b[0m');
  lines.push('\x1b[36m╠══════════════════════════════════════════════════════════════════╣\x1b[0m');

  const keys = Object.keys(config);
  if (keys.length === 0) {
    lines.push('\x1b[33m│  (配置文件为空)                                              ║\x1b[0m');
  } else {
    for (const k of keys) {
      const value = JSON.stringify(config[k]);
      const displayValue = value.length > 50 ? value.substring(0, 47) + '...' : value;
      lines.push(`\x1b[37m│  ${k.padEnd(20)} │ ${displayValue.padEnd(38)} ║\x1b[0m`);
    }
  }

  lines.push('\x1b[36m╚══════════════════════════════════════════════════════════════════╝\x1b[0m');
  lines.push('');
  return lines.join('\n');
}

// 解析 key=value 格式
function parseKeyValue(input: string): { key: string; value: unknown } | null {
  const eqIndex = input.indexOf('=');
  if (eqIndex === -1) {
    console.error('\x1b[31m✗\x1b[0m 格式错误：需要 key=value 格式');
    console.error('    示例: --set hospitalName=测试医院');
    return null;
  }

  const key = input.substring(0, eqIndex).trim();
  const valueStr = input.substring(eqIndex + 1).trim();

  if (!key) {
    console.error('\x1b[31m✗\x1b[0m 错误：key 不能为空');
    return null;
  }

  // 尝试解析为 JSON 值（数字、布尔、字符串）
  let value: unknown = valueStr;
  if (valueStr === 'true') value = true;
  else if (valueStr === 'false') value = false;
  else if (valueStr === 'null') value = null;
  else if (!isNaN(Number(valueStr)) && valueStr !== '') value = Number(valueStr);
  else if ((valueStr.startsWith('"') && valueStr.endsWith('"')) ||
           (valueStr.startsWith("'") && valueStr.endsWith("'"))) {
    value = valueStr.slice(1, -1);
  }

  return { key, value };
}

// 内置配置项说明
const CONFIG_DESCRIPTIONS: Record<string, string> = {
  hospitalName: '医院名称',
  hospitalType: '医院类型 (三级甲等/二级甲等等)',
  bedCount: '床位数量',
  defaultTrials: '默认模拟次数',
  outputDir: '默认输出目录',
  cacheEnabled: '是否启用缓存 (true/false)',
  cacheExpiryDays: '缓存过期天数',
  vulnDbPath: '漏洞数据库路径',
  profilePath: '默认医院画像路径'
};

/**
 * config 命令处理函数
 * 选项：
 *   -s, --set <key=value>  设置配置项
 *   -g, --get [key]        查看配置项（不带参数则显示全部）
 *   --reset                重置配置文件
 *   -p, --path <path>      配置文件路径
 *   --yaml                 使用 YAML 格式配置文件
 */
export async function configCommand(options: Record<string, unknown>, _command: Command): Promise<void> {
  // 确定配置文件路径
  let configPath: string;
  const useYaml = options['yaml'] as boolean;

  if (options['path'] as string) {
    configPath = options['path'] as string;
  } else if (useYaml) {
    configPath = getDefaultYamlConfigPath();
  } else {
    // 默认优先使用 YAML（如果存在），否则用 JSON
    if (hasYamlConfig()) {
      configPath = getDefaultYamlConfigPath();
      console.log(`\x1b[36mℹ\x1b[0m 检测到 YAML 配置文件: ${configPath}`);
    } else {
      configPath = getDefaultConfigPath();
    }
  }

  // 加载配置（支持 JSON 或 YAML）
  function loadConfig(path: string): Record<string, unknown> {
    if (path.endsWith('.yaml') || path.endsWith('.yml')) {
      const yamlConfig = loadYamlConfig(path);
      return envVarOverride(yamlConfig);
    } else {
      const jsonConfig = loadJsonConfig(path);
      return envVarOverride(jsonConfig);
    }
  }

  // 保存配置（根据扩展名决定格式）
  function saveConfig(path: string, config: Record<string, unknown>): void {
    ensureConfigDir(path);
    if (path.endsWith('.yaml') || path.endsWith('.yml')) {
      // YAML 格式保存
      writeFileSync(path, stringify(config), 'utf-8');
    } else {
      // JSON 格式保存
      writeFileSync(path, JSON.stringify(config, null, 2), 'utf-8');
    }
  }

  // 加载 JSON 配置文件
  function loadJsonConfig(path: string): Record<string, unknown> {
    try {
      if (!existsSync(path)) {
        return {};
      }
      const raw = readFileSync(path, 'utf-8');
      return JSON.parse(raw) as Record<string, unknown>;
    } catch (err) {
      console.error(`\x1b[31m✗\x1b[0m 配置文件读取失败: ${(err as Error).message}`);
      return {};
    }
  }

  try {
    // --reset: 重置配置文件
    if (options['reset']) {
      const currentConfig = loadConfig(configPath);
      if (Object.keys(currentConfig).length === 0) {
        console.log('\x1b[33m配置文件已经是空的，无需重置\x1b[0m');
        return;
      }
      // 先备份再清空
      const backupPath = configPath + '.backup';
      saveConfig(backupPath, currentConfig);
      saveConfig(configPath, {});
      console.log(`\x1b[32m✓\x1b[0m 配置文件已重置`);
      console.log(`  原配置已备份到: ${backupPath}`);
      return;
    }

    // --set: 设置配置项（支持多个 --set 在同一次调用中）
    if (options['set']) {
      const config = loadConfig(configPath);
      // 支持单个值或多个值（数组）
      const setValues = Array.isArray(options['set']) ? options['set'] as string[] : [options['set'] as string];
      let hasError = false;

      for (const setValue of setValues) {
        const parsed = parseKeyValue(setValue);
        if (!parsed) {
          hasError = true;
          continue;
        }
        const oldValue = config[parsed.key];
        config[parsed.key] = parsed.value;

        console.log(`\x1b[32m✓\x1b[0m 已设置: ${parsed.key}`);
        if (oldValue !== undefined) {
          console.log(`  原值: ${JSON.stringify(oldValue)}`);
        }
        console.log(`  新值: ${JSON.stringify(parsed.value)}`);
      }

      if (hasError) {
        process.exit(1);
      }

      saveConfig(configPath, config);
      return;
    }

    // --get: 查看配置项（--get 不带参数时 commander 会设置为 true，需要特殊处理）
    if (options['get'] !== undefined && options['get'] !== false) {
      const config = loadConfig(configPath);
      // 当 --get 不带参数时，commander 会设置为 true，此时应显示全部
      const key = options['get'] === true ? undefined : (options['get'] as string);
      console.log(formatConfigOutput(config, key));

      // 如果没有指定 key，显示配置项说明
      if (!key) {
        const keys = Object.keys(CONFIG_DESCRIPTIONS);
        if (keys.length > 0) {
          console.log('\x1b[36m支持的配置项：\x1b[0m');
          for (const [k, desc] of Object.entries(CONFIG_DESCRIPTIONS)) {
            console.log(`  \x1b[33m${k.padEnd(20)}\x1b[0m - ${desc}`);
          }
          console.log('');
          console.log('使用 \x1b[36mflight-risk config --set key=value\x1b[0m 设置配置项');
          console.log('示例: \x1b[36mflight-risk config --set hospitalName=XX医院\x1b[0m');
        }
      }
      return;
    }

    // 无有效选项时显示帮助和全部配置
    const config = loadConfig(configPath);
    console.log(formatConfigOutput(config));

    console.log('\x1b[36m可用选项：\x1b[0m');
    console.log('  -s, --set <key=value>  设置配置项');
    console.log('  -g, --get [key]        查看配置项（不带参数则显示全部）');
    console.log('  --reset                重置配置文件');
    console.log('  -p, --path <path>      指定配置文件路径');
    console.log('');
    console.log(`\x1b[90m配置文件路径: ${configPath}\x1b[0m`);

  } catch (err) {
    console.error('\x1b[31m✗\x1b[0m 错误:', (err as Error).message);
    process.exit(1);
  }
}
