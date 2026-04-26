/**
 * report 子命令
 * 飞检漏洞蒙特卡洛风险排序模拟系统
 *
 * 从已有模拟结果生成报告
 */

import { Command } from 'commander';
import { readFileSync, existsSync, mkdirSync, writeFileSync } from 'fs';
import { resolve, dirname } from 'path';
import { generateRiskReport, exportResultsCSV, exportSuggestionsCSV, generatePDF } from '../../reports/index.js';
import type { RiskReport, SimulationResult, VulnerabilityType } from '../../models/vulnerability.js';

export async function reportCommand(
  options: Record<string, unknown>,
  command: Command
): Promise<void> {
  try {
    // 1. 解析参数
    const inputPath = options.input as string | undefined;
    const outputPath = options.output as string | undefined;
    const format = String(options.format || 'html');
    const openBrowser = options.open === true;

    // 2. 验证输入文件
    if (!inputPath) {
      console.error('✗ 错误: 请指定输入文件路径 (--input)');
      console.error('');
      console.error('  示例: flight-risk report --input ./output/simulation-xxx.json');
      process.exit(1);
    }

    const resolvedInputPath = resolve(inputPath);
    if (!existsSync(resolvedInputPath)) {
      console.error(`✗ 错误: 输入文件不存在: ${resolvedInputPath}`);
      process.exit(1);
    }

    console.log('='.repeat(60));
    console.log('飞检漏洞蒙特卡洛风险排序模拟系统 - 报告生成');
    console.log('='.repeat(60));
    console.log(`输入文件: ${resolvedInputPath}`);

    // 3. 加载模拟结果
    console.log('[1/3] 加载模拟结果...');
    let report: RiskReport;
    try {
      const rawData = readFileSync(resolvedInputPath, 'utf-8');
      report = JSON.parse(rawData) as RiskReport;
    } catch (parseError) {
      console.error('✗ 错误: 无法解析输入文件 (无效的 JSON 格式)');
      process.exit(1);
    }

    // 验证报告结构
    if (!report.simulationId || !report.results || !report.topRisks) {
      console.error('✗ 错误: 输入文件不是有效的模拟结果报告');
      process.exit(1);
    }

    console.log(`  模拟 ID: ${report.simulationId}`);
    console.log(`  模拟时间: ${new Date(report.timestamp).toLocaleString('zh-CN')}`);
    console.log(`  模拟次数: ${report.totalTrials.toLocaleString()}`);
    console.log(`  漏洞类型数: ${report.results.length}`);

    // 加载漏洞数据库用于生成完整报告
    console.log('[2/3] 加载漏洞数据库...');
    let vulns: VulnerabilityType[] = [];
    try {
      // 尝试从输入文件所在目录的上一级 data 目录加载
      const dataDir = resolve(dirname(resolvedInputPath), '..', 'data');
      const vulnDbPath = resolve(dataDir, 'vulnerability-database.json');
      if (existsSync(vulnDbPath)) {
        const vulnRaw = readFileSync(vulnDbPath, 'utf-8');
        const vulnData = JSON.parse(vulnRaw);
        vulns = (vulnData.vulnerabilities || vulnData) as VulnerabilityType[];
      }
    } catch {
      // 如果加载失败，使用报告中的 topRisks 作为备选
      console.log('  警告: 无法加载完整漏洞数据库，使用报告中的漏洞信息');
      vulns = report.topRisks as VulnerabilityType[];
    }

    // 4. 生成报告
    console.log('[3/3] 生成报告...');
    const outputDir = outputPath ? resolve(dirname(outputPath)) : resolve(dirname(resolvedInputPath));
    const baseName = outputPath ? resolve(outputPath) : resolve(outputDir, `report-${report.simulationId}`);

    mkdirSync(outputDir, { recursive: true });

    // 生成 HTML 报告
    if (format === 'html' || format === 'both') {
      const htmlOutputPath = baseName.endsWith('.html') ? baseName : `${baseName}.html`;
      const html = generateRiskReport(report, undefined, vulns);
      writeFileSync(htmlOutputPath, html, 'utf-8');
      console.log(`  已生成 HTML 报告: ${htmlOutputPath}`);

      // 如果指定了 --open，在浏览器中打开
      if (openBrowser) {
        const openCommand = process.platform === 'win32' ? 'start' : 'open';
        const { execSync } = await import('child_process');
        try {
          execSync(`${openCommand} "${htmlOutputPath}"`, { stdio: 'ignore' });
          console.log(`  已在浏览器中打开报告`);
        } catch {
          console.log(`  无法自动打开浏览器，请手动打开: ${htmlOutputPath}`);
        }
      }
    }

    // 生成 CSV 导出
    if (format === 'csv' || format === 'both') {
      const csvOutputPath = baseName.endsWith('.csv') ? baseName : `${baseName}-results.csv`;
      exportResultsCSV(report.results, csvOutputPath);
      console.log(`  已导出 CSV: ${csvOutputPath}`);
    }

    // 生成 PDF 报告
    if (format === 'pdf' || format === 'both') {
      const pdfOutputPath = baseName.endsWith('.pdf') ? baseName : `${baseName}.pdf`;
      console.log('  正在生成 PDF 报告...');
      await generatePDF(report, pdfOutputPath, vulns);
    }

    console.log('');
    console.log('='.repeat(60));
    console.log('  报告生成完成!');
    console.log('='.repeat(60));

    if (outputPath && format === 'html' && openBrowser) {
      // 已在上方处理
    } else if (!openBrowser) {
      console.log('');
      console.log('  提示: 使用 --open 参数可在浏览器中打开报告');
    }

  } catch (error) {
    console.error('');
    console.error('✗ 报告生成失败:', (error as Error).message);
    console.error('');
    process.exit(1);
  }
}