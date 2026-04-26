/**
 * 配置管理器
 * 支持 YAML 配置文件和环境变量覆盖
 * 飞检漏洞蒙特卡洛风险排序模拟系统
 */

import { readFileSync, existsSync } from 'fs';
import { parse } from 'yaml';
import { homedir } from 'os';

// 环境变量前缀
const ENV_PREFIX = 'FLIGHT_RISK_';

/**
 * 从 YAML 文件加载配置
 */
export function loadYamlConfig(path: string): Record<string, unknown> {
  try {
    if (!existsSync(path)) {
      console.error(`\x1b[33m⚠\x1b[0m YAML 配置文件不存在: ${path}`);
      return {};
    }
    const raw = readFileSync(path, 'utf-8');
    const parsed = parse(raw);
    if (typeof parsed !== 'object' || parsed === null) {
      console.error(`\x1b[33m⚠\x1b[0m YAML 配置解析结果无效`);
      return {};
    }
    return parsed as Record<string, unknown>;
  } catch (err) {
    console.error(`\x1b[31m✗\x1b[0m YAML 配置读取失败: ${(err as Error).message}`);
    return {};
  }
}

/**
 * 从环境变量应用配置覆盖
 * 支持 FLIGHT_RISK_* 前缀的环境变量
 * 例如: FLIGHT_RISK_HOSPITAL_NAME=xx医院 -> hospitalName: xx医院
 */
export function envVarOverride(config: Record<string, unknown>): Record<string, unknown> {
  const overridden = { ...config };
  const envVars = Object.keys(process.env).filter(key => key.startsWith(ENV_PREFIX));

  if (envVars.length === 0) {
    return overridden;
  }

  let appliedCount = 0;
  for (const envKey of envVars) {
    // 去掉前缀，转换为驼峰格式
    const configKey = envKey
      .substring(ENV_PREFIX.length)
      .toLowerCase()
      .replace(/_([a-z])/g, (_, letter) => letter.toUpperCase());

    const envValue = process.env[envKey];
    if (envValue === undefined) continue;

    // 尝试解析为合适的类型
    let parsedValue: unknown = envValue;
    if (envValue === 'true') parsedValue = true;
    else if (envValue === 'false') parsedValue = false;
    else if (envValue === 'null') parsedValue = null;
    else if (!isNaN(Number(envValue)) && envValue !== '') parsedValue = Number(envValue);

    overridden[configKey] = parsedValue;
    appliedCount++;
  }

  if (appliedCount > 0) {
    console.log(`\x1b[36mℹ\x1b[0m 已从环境变量应用 ${appliedCount} 项配置覆盖`);
  }

  return overridden;
}

/**
 * 获取默认配置目录
 */
export function getDefaultConfigDir(): string {
  return `${homedir()}/.flight-risk`;
}

/**
 * 获取默认配置文件路径（JSON）
 */
export function getDefaultConfigPath(): string {
  return `${getDefaultConfigDir()}/config.json`;
}

/**
 * 获取默认配置文件路径（YAML）
 */
export function getDefaultYamlConfigPath(): string {
  return `${getDefaultConfigDir()}/config.yaml`;
}

/**
 * 检查是否存在 YAML 配置文件
 */
export function hasYamlConfig(): boolean {
  return existsSync(getDefaultYamlConfigPath());
}
