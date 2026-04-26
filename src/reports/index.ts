/**
 * 报告生成器模块导出
 * 飞检漏洞蒙特卡洛风险排序模拟系统
 */

export {
  generateRiskReport,
  buildSummaryTable,
  buildLossBarChart,
  buildRiskHeatmap,
  buildRemediationList,
} from './html-generator.js';

export {
  exportResultsCSV,
  exportSuggestionsCSV,
  exportVulnerabilityDB,
} from './csv-exporter.js';

export {
  generatePDF,
  generatePDFFromHtml,
} from './pdf-generator.js';
