/**
 * 引擎模块导出
 * 飞检漏洞蒙特卡洛风险排序模拟系统
 */

export {
  runSimulation,
  calculateTheoreticalExpectedLoss,
  runBatchSimulation,
  type SimulationParams,
} from './monte-carlo-engine.js';

export {
  calculateExpectedLoss,
  calculateRiskScore,
  getUrgencyFactor,
  rankVulnerabilities,
  generateRemediationSuggestions,
  calculateOverallRiskScore,
} from './risk-scorer.js';

export {
  buildHospitalRiskProfile,
  calculateDeptRiskFactor,
  adjustVulnerabilityProbability,
  getHospitalProfileSummary,
} from './hospital-profile.js';

export {
  runPreflightChecks,
  checkDatabaseFileExists,
  checkConfigFileExists,
  checkDatabaseIntegrity,
  checkConfigValidity,
  checkSimulationParams,
  checkProfileVulnConsistency,
  formatPreflightReport,
} from './preflight-checker.js';

export {
  computeBootstrapCI,
  computeSensitivityAnalysis,
  generateUncertaintyReport,
  formatUncertaintyReport,
  type BootstrapCI,
  type SensitivityResult,
  type FrequencyPerturbation,
  type UncertaintyReport,
} from './uncertainty-quantifier.js';

export {
  loadMultipleProfiles,
  runComparativeSimulation,
  buildComparisonTable,
  generateComparisonSummary,
} from './multi-hospital-comparator.js';

export {
  aggregateRiskByDept,
  rankDeptsByRisk,
  formatDeptRiskReport,
  buildDeptRiskHeatmap,
  buildDeptVulnCrossTable,
  getDeptRiskLevel,
} from './dept-risk-analyzer.js';

export {
  loadHistoricalData,
  calculateTrend,
  getTrendArrow,
  getTrendDescription,
  formatTrendReport,
  buildTrendLineChart,
  buildTrendSummaryTable,
} from './trend-analyzer.js';
