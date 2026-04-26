/**
 * CLI Commander 程序配置
 * 飞检漏洞蒙特卡洛风险排序模拟系统
 */

import { program } from 'commander';
import { simulateCommand } from './commands/simulate.js';
import { reportCommand } from './commands/report.js';
import { dbCommand } from './commands/db.js';
import { configCommand } from './commands/config.js';
import { generateCommand } from './commands/generate.js';

/**
 * 配置并返回 Commander 程序实例
 */
export function createProgram(): typeof program {
  // 主命令配置
  program
    .name('flight-risk')
    .version('1.0.0')
    .description('飞检漏洞蒙特卡洛风险排序模拟系统 - 基于历年医保飞检案例的漏洞类型-频率-严重度数据，用蒙特卡洛方法模拟评估「若明天飞检，最可能被查出的漏洞」概率排序');

  // 添加全局帮助选项中文说明
  program.addHelpText(
    'beforeAll',
    `
╔══════════════════════════════════════════════════════════════════════╗
║           飞检漏洞蒙特卡洛风险排序模拟系统 v1.0.0                      ║
║           医保飞检演练与自查工具                                      ║
╚══════════════════════════════════════════════════════════════════════╝

`
  );

  // 添加使用示例
  program.addHelpText(
    'afterAll',
    `
┌──────────────────────────────────────────────────────────────────────┐
│  使用示例                                                                │
├──────────────────────────────────────────────────────────────────────┤
│  基础模拟（10000次）:                                                     │
│    $ flight-risk simulate                                                │
│                                                                         │
│  自定义模拟次数:                                                          │
│    $ flight-risk simulate --trials 50000                                │
│                                                                         │
│  指定医院配置:                                                            │
│    $ flight-risk simulate --profile ./my-hospital.json                   │
│                                                                         │
│  覆盖漏洞频率:                                                            │
│    $ flight-risk simulate --freq-override "挂床住院=0.3,分解住院=0.2"      │
│                                                                         │
│  生成仅HTML报告:                                                         │
│    $ flight-risk simulate --format html                                 │
│                                                                         │
│  查看漏洞数据库:                                                          │
│    $ flight-risk db --list                                              │
│                                                                         │
│  管理配置文件:                                                            │
│    $ flight-risk config --get                                           │
│    $ flight-risk config --set hospitalName="XX医院"                     │
│                                                                         │
│  生成合成数据:                                                            │
│    $ flight-risk generate --count 10                                    │
│    $ flight-risk generate --distribution normal                          │
└──────────────────────────────────────────────────────────────────────┘

免责声明：本工具基于公开飞检通报数据合成的演练用工具，
         模拟结果仅供参考，实际风险评估应结合医院实际情况。
`
  );

  // simulate 子命令
  program
    .command('simulate')
    .description('运行蒙特卡洛模拟，评估医院风险漏洞')
    .option(
      '-t, --trials <number>',
      '模拟次数（建议10000以上，次数越多结果越精确）',
      '10000'
    )
    .option(
      '-p, --profile <path>',
      '医院配置文件路径（JSON格式，包含医院类型、床位数、科室风险系数等）'
    )
    .option(
      '-o, --output <path>',
      '输出目录路径（模拟结果和报告将保存在此目录）',
      './output/'
    )
    .option(
      '-f, --format <type>',
      '输出格式：html（网页报告）、csv（数据导出）、both（生成所有格式，默认）',
      'both'
    )
    .option(
      '--seed <number>',
      '随机种子（指定后结果可复现，用于对比不同配置的效果）'
    )
    .option(
      '--no-cache',
      '禁用缓存，强制重新执行模拟（默认启用缓存避免重复计算）'
    )
    .option(
      '--cache-dir <path>',
      '缓存目录路径（默认：~/.flight-risk-cache）'
    )
    .option(
      '--vuln-db <path>',
      '漏洞数据库路径（默认使用内置数据库）'
    )
    .option(
      '--freq-override <k=v>',
      '覆盖漏洞发生频率，格式：漏洞名称=频率值（0-1之间）\n例如：--freq-override "挂床住院=0.3,分解住院=0.2"'
    )
    .option(
      '--penalty-override <k=v>',
      '覆盖处罚金额（元），格式：漏洞名称=金额\n例如：--penalty-override "挂床住院=50000,药品虚记=100000"'
    )
    .option(
      '-c, --compare <path>',
      '多医院对比模式：指定包含多个医院配置文件的目录路径\n输入目录下所有 .json 文件将被视为医院配置文件进行横向对比'
    )
    .action(simulateCommand);

  // report 子命令
  program
    .command('report')
    .description('从已有模拟结果生成可视化报告')
    .option(
      '-i, --input <path>',
      '输入的模拟结果文件路径（JSON格式，由 simulate 命令生成）'
    )
    .option(
      '-o, --output <path>',
      '输出报告文件路径（默认与输入文件同目录）'
    )
    .option(
      '-f, --format <type>',
      '报告格式：html（网页报告）、csv（数据）、pdf（便携文档）、both（所有格式）',
      'html'
    )
    .option(
      '--open',
      '生成报告后自动用系统默认浏览器打开（仅支持html格式）'
    )
    .action(reportCommand);

  // db 子命令
  program
    .command('db')
    .description('管理漏洞数据库（查看、添加、删除、导出）')
    .option(
      '-l, --list',
      '列出漏洞数据库中所有漏洞类型及其详细信息'
    )
    .option(
      '-a, --add <json>',
      '添加新漏洞类型（JSON格式字符串，包含id、name、category等字段）'
    )
    .option(
      '-r, --remove <id>',
      '删除漏洞类型（指定漏洞ID，从数据库中移除）'
    )
    .option(
      '-e, --export <path>',
      '导出漏洞数据库到CSV文件（可用于备份或外部分析）'
    )
    .option(
      '--vuln-db <path>',
      '指定漏洞数据库文件路径（默认使用内置数据库）'
    )
    .action(dbCommand);

  // config 子命令
  program
    .command('config')
    .description('管理医院配置文件（查看、设置、重置）')
    .option(
      '-s, --set <key=value>',
      '设置配置项，格式：key=value\n例如：--set hospitalName="XX医院" --set bedCount=1000'
    )
    .option(
      '-g, --get [key]',
      '查看配置项值（不带参数查看全部，带参数查看指定项）'
    )
    .option(
      '--reset',
      '重置配置文件为默认值（执行前会自动备份原文件）'
    )
    .option(
      '-p, --path <path>',
      '指定配置文件路径（支持 JSON 和 YAML 格式）'
    )
    .option(
      '--yaml',
      '使用 YAML 格式配置文件（默认：~/.flight-risk/config.yaml）'
    )
    .action(configCommand);

  // generate 子命令
  program
    .command('generate')
    .description('生成合成医院数据，用于演示、测试和对比分析')
    .option(
      '-c, --count <number>',
      '生成医院数量（1-100，默认5）',
      '5'
    )
    .option(
      '-d, --distribution <type>',
      '随机分布类型：uniform（均匀）、normal（正态）、skewed（偏斜，默认uniform）',
      'uniform'
    )
    .option(
      '-o, --output <path>',
      '输出目录路径（默认：./generated-profiles/）',
      './generated-profiles/'
    )
    .option(
      '--vuln-db <path>',
      '漏洞数据库路径（用于生成历史违规记录）'
    )
    .action(generateCommand);

  return program;
}
