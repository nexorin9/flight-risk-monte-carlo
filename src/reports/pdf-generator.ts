/**
 * PDF 报告生成器
 * 飞检漏洞蒙特卡洛风险排序模拟系统
 *
 * 使用 html-pdf-node 将 HTML 报告转换为 PDF
 */

import { createRequire } from 'module';
const require = createRequire(import.meta.url);
const { generatePdf } = require('html-pdf-node');
import type { RiskReport, VulnerabilityType } from '../models/vulnerability.js';
import { generateRiskReport } from './html-generator.js';

/**
 * 生成 PDF 报告
 * @param report 风险报告数据
 * @param outputPath PDF 输出路径
 * @param vulns 漏洞类型列表（可选）
 * @returns Promise<void>
 */
export async function generatePDF(
  report: RiskReport,
  outputPath: string,
  vulns?: VulnerabilityType[]
): Promise<void> {
  // 生成 HTML 内容
  const htmlContent = generateRiskReport(report, undefined, vulns);

  // 配置 PDF 选项（html-pdf-node 使用 file 对象和 options 分开）
  const file = {
    content: htmlContent,
  };

  const options = {
    path: outputPath,
    format: 'A4',
    printBackground: true,
    margin: {
      top: '10mm',
      bottom: '10mm',
      left: '10mm',
      right: '10mm',
    },
    displayHeaderFooter: true,
    headerTemplate: `
      <div style="width: 100%; text-align: center; font-size: 10px; color: #666; padding: 5px 0;">
        飞检漏洞风险评估报告 - <span class="pageNumber"></span>/<span class="totalPages"></span>
      </div>
    `,
    footerTemplate: `
      <div style="width: 100%; text-align: center; font-size: 10px; color: #888; padding: 5px 0;">
        本报告基于历史飞检数据进行的蒙特卡洛模拟演练，结果仅供参考
      </div>
    `,
  };

  try {
    // 生成 PDF
    await generatePdf(file, options);
    console.log(`  PDF 报告已生成: ${outputPath}`);
  } catch (error) {
    console.error(`  PDF 生成失败: ${(error as Error).message}`);
    throw error;
  }
}

/**
 * 从 HTML 内容生成 PDF
 * @param html HTML 内容字符串
 * @param outputPath PDF 输出路径
 * @returns Promise<void>
 */
export async function generatePDFFromHtml(
  html: string,
  outputPath: string
): Promise<void> {
  const file = {
    content: html,
  };

  const options = {
    path: outputPath,
    format: 'A4',
    printBackground: true,
    margin: {
      top: '10mm',
      bottom: '10mm',
      left: '10mm',
      right: '10mm',
    },
  };

  await generatePdf(file, options);
  console.log(`  PDF 报告已生成: ${outputPath}`);
}