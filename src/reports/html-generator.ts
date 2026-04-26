/**
 * HTML 报告生成器
 * 飞检漏洞蒙特卡洛风险排序模拟系统
 *
 * 核心功能：
 * - 生成风险摘要表格
 * - 生成期望损失柱状图（SVG + ECharts交互式）
 * - 生成风险热力图（SVG + ECharts交互式）
 * - 生成漏洞趋势折线图（SVG + ECharts交互式可缩放）
 * - 生成整改建议清单
 */

import type {
  VulnerabilityType,
  SimulationResult,
  RemediationSuggestion,
  RiskReport,
  DeptRiskSummary,
  HistoricalVulnerabilityData,
  TrendResult,
} from '../models/vulnerability.js';

import {
  aggregateRiskByDept,
  rankDeptsByRisk,
  buildDeptRiskHeatmap,
  buildDeptVulnCrossTable,
} from '../engine/index.js';

import {
  loadHistoricalData,
  calculateTrend,
  buildTrendLineChart,
  buildTrendSummaryTable,
  getTrendArrow,
  getTrendDescription,
} from '../engine/index.js';

/**
 * 生成完整风险报告 HTML
 */
export function generateRiskReport(
  report: RiskReport,
  templatePath?: string,
  vulns?: VulnerabilityType[]
): string {
  // 如果提供了外部模板路径，则加载模板
  if (templatePath) {
    try {
      const fs = require('fs');
      let template = fs.readFileSync(templatePath, 'utf-8');
      return fillTemplate(template, report, vulns);
    } catch (e) {
      // 模板加载失败，使用内置模板
    }
  }

  // 使用内置 HTML 模板
  return buildHtmlDocument(report, vulns);
}

/**
 * 填充 HTML 模板
 */
function fillTemplate(
  template: string,
  report: RiskReport,
  vulns?: VulnerabilityType[]
): string {
  // 创建漏洞ID到类型的映射
  const vulnMap = new Map<string, VulnerabilityType>();
  if (vulns) {
    for (const v of vulns) {
      vulnMap.set(v.id, v);
    }
  }

  // 科室风险分析
  const deptSummaries = aggregateRiskByDept(report.results, vulns || []);
  const maxDeptScore = deptSummaries.length > 0
    ? Math.max(...deptSummaries.map(d => d.riskScore))
    : 1;
  const deptRiskHeatmap = buildDeptRiskHeatmap(deptSummaries, maxDeptScore);
  const deptVulnCrossTable = buildDeptVulnCrossTable(deptSummaries, vulns || []);

  // 趋势分析
  const historicalData = loadHistoricalData();
  const trends = calculateTrend(historicalData, vulns);
  const trendLineChart = buildTrendLineChart(historicalData, trends, vulns);
  const trendSummaryTable = buildTrendSummaryTable(trends);

  // 替换占位符
  let html = template
    .replace('{{SIMULATION_ID}}', report.simulationId)
    .replace('{{TIMESTAMP}}', new Date(report.timestamp).toLocaleString('zh-CN'))
    .replace('{{TOTAL_TRIALS}}', report.totalTrials.toLocaleString())
    .replace('{{TOTAL_EXPECTED_LOSS}}', formatCurrency(report.summary.totalExpectedLoss))
    .replace('{{HIGHEST_RISK}}', report.summary.highestRiskVulnerability || 'N/A')
    .replace('{{DEPT_MOST_RISK}}', report.summary.departmentWithMostRisk || 'N/A')
    .replace('{{CONFIDENCE}}', (report.summary.confidence * 100).toFixed(1) + '%')
    .replace('{{SUMMARY_TABLE}}', buildSummaryTable(report.results, vulnMap))
    .replace('{{LOSS_BAR_CHART}}', buildLossBarChart(report.results, vulnMap))
    .replace('{{RISK_HEATMAP}}', buildRiskHeatmap(vulns || [], report.results))
    .replace('{{REMEDIATION_LIST}}', buildRemediationList(report.topRisks.map((v, i) => ({
      vulnerabilityId: v.id,
      vulnerabilityName: v.name,
      priority: i + 1,
      suggestion: generateQuickSuggestion(v),
      estimatedCost: 0,
      expectedRiskReduction: 0,
    }))))
    .replace('{{DEPT_RISK_HEATMAP}}', deptRiskHeatmap)
    .replace('{{DEPT_VULN_CROSS_TABLE}}', deptVulnCrossTable)
    .replace('{{TREND_LINE_CHART}}', trendLineChart)
    .replace('{{TREND_SUMMARY_TABLE}}', trendSummaryTable);

  return html;
}

/**
 * 构建完整 HTML 文档
 */
function buildHtmlDocument(report: RiskReport, vulns?: VulnerabilityType[]): string {
  const vulnMap = new Map<string, VulnerabilityType>();
  if (vulns) {
    for (const v of vulns) {
      vulnMap.set(v.id, v);
    }
  }

  const summaryTable = buildSummaryTable(report.results, vulnMap);
  const lossBarChart = buildLossBarChart(report.results, vulnMap);
  const riskHeatmap = buildRiskHeatmap(vulns || [], report.results);
  const remediationList = buildRemediationList(report.topRisks.map((v, i) => ({
    vulnerabilityId: v.id,
    vulnerabilityName: v.name,
    priority: i + 1,
    suggestion: generateQuickSuggestion(v),
    estimatedCost: 0,
    expectedRiskReduction: 0,
  })));

  // 科室风险分析
  const deptSummaries = aggregateRiskByDept(report.results, vulns || []);
  const maxDeptScore = deptSummaries.length > 0
    ? Math.max(...deptSummaries.map(d => d.riskScore))
    : 1;
  const deptRiskHeatmap = buildDeptRiskHeatmap(deptSummaries, maxDeptScore);
  const deptVulnCrossTable = buildDeptVulnCrossTable(deptSummaries, vulns || []);

  // 趋势分析
  const historicalData = loadHistoricalData();
  const trends = calculateTrend(historicalData, vulns);
  const trendLineChart = buildTrendLineChart(historicalData, trends, vulns);
  const trendSummaryTable = buildTrendSummaryTable(trends);

  return `<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>飞检漏洞风险评估报告 - ${report.simulationId}</title>
  <!-- ECharts CDN -->
  <script src="https://cdn.jsdelivr.net/npm/echarts@5.4.3/dist/echarts.min.js"></script>
  <style>
    * {
      margin: 0;
      padding: 0;
      box-sizing: border-box;
    }
    body {
      font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', 'Microsoft YaHei', sans-serif;
      background: #f5f7fa;
      color: #333;
      line-height: 1.6;
      padding: 20px;
    }
    .container {
      max-width: 1200px;
      margin: 0 auto;
    }
    .header {
      background: linear-gradient(135deg, #1a73e8 0%, #0d47a1 100%);
      color: white;
      padding: 30px;
      border-radius: 12px;
      margin-bottom: 24px;
      box-shadow: 0 4px 12px rgba(26, 115, 232, 0.3);
    }
    .header h1 {
      font-size: 28px;
      margin-bottom: 8px;
    }
    .header .meta {
      font-size: 14px;
      opacity: 0.9;
    }
    .summary-cards {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
      gap: 16px;
      margin-bottom: 24px;
    }
    .card {
      background: white;
      border-radius: 10px;
      padding: 20px;
      box-shadow: 0 2px 8px rgba(0,0,0,0.08);
    }
    .card-label {
      font-size: 13px;
      color: #666;
      margin-bottom: 4px;
    }
    .card-value {
      font-size: 24px;
      font-weight: 600;
      color: #1a73e8;
    }
    .card-value.warning {
      color: #f57c00;
    }
    .card-value.danger {
      color: #d32f2f;
    }
    .section {
      background: white;
      border-radius: 10px;
      padding: 24px;
      margin-bottom: 24px;
      box-shadow: 0 2px 8px rgba(0,0,0,0.08);
    }
    .section-title {
      font-size: 18px;
      font-weight: 600;
      color: #1a1a2e;
      margin-bottom: 16px;
      padding-bottom: 12px;
      border-bottom: 2px solid #e8eaed;
    }
    table {
      width: 100%;
      border-collapse: collapse;
      font-size: 14px;
    }
    th {
      background: #f8f9fa;
      padding: 12px 8px;
      text-align: left;
      font-weight: 600;
      color: #555;
      border-bottom: 2px solid #e8eaed;
    }
    td {
      padding: 12px 8px;
      border-bottom: 1px solid #eee;
    }
    tr:hover {
      background: #f8f9fa;
    }
    .risk-high {
      color: #d32f2f;
      font-weight: 600;
    }
    .risk-medium {
      color: #f57c00;
      font-weight: 500;
    }
    .risk-low {
      color: #388e3c;
    }
    .chart-container {
      margin: 20px 0;
      text-align: center;
    }
    .chart-container svg {
      max-width: 100%;
      height: auto;
    }
    .badge {
      display: inline-block;
      padding: 2px 8px;
      border-radius: 4px;
      font-size: 12px;
      font-weight: 500;
    }
    .badge-high {
      background: #ffebee;
      color: #c62828;
    }
    .badge-medium {
      background: #fff3e0;
      color: #ef6c00;
    }
    .badge-low {
      background: #e8f5e9;
      color: #2e7d32;
    }
    .suggestion-item {
      padding: 16px;
      border-left: 4px solid #1a73e8;
      background: #f8f9fa;
      margin-bottom: 12px;
      border-radius: 0 8px 8px 0;
    }
    .suggestion-priority {
      display: inline-block;
      width: 24px;
      height: 24px;
      line-height: 24px;
      text-align: center;
      background: #1a73e8;
      color: white;
      border-radius: 50%;
      font-size: 12px;
      font-weight: 600;
      margin-right: 8px;
    }
    .suggestion-title {
      font-weight: 600;
      color: #1a1a2e;
      margin-bottom: 4px;
    }
    .suggestion-text {
      font-size: 14px;
      color: #555;
    }
    .disclaimer {
      font-size: 12px;
      color: #888;
      text-align: center;
      margin-top: 24px;
      padding: 16px;
      background: #fff8e1;
      border-radius: 8px;
      border: 1px solid #ffe082;
    }
    .legend {
      display: flex;
      justify-content: center;
      gap: 24px;
      margin-top: 12px;
      font-size: 13px;
    }
    .legend-item {
      display: flex;
      align-items: center;
      gap: 6px;
    }
    .legend-color {
      width: 16px;
      height: 16px;
      border-radius: 3px;
    }
    .echarts-container {
      width: 100%;
      min-height: 350px;
    }
    .echarts-container-tall {
      width: 100%;
      min-height: 400px;
    }
    .chart-toggle {
      display: flex;
      gap: 8px;
      margin-bottom: 12px;
    }
    .chart-toggle button {
      padding: 6px 16px;
      border: 1px solid #e8eaed;
      background: #f8f9fa;
      border-radius: 4px;
      cursor: pointer;
      font-size: 13px;
      transition: all 0.2s;
    }
    .chart-toggle button:hover {
      background: #e8eaed;
    }
    .chart-toggle button.active {
      background: #1a73e8;
      color: white;
      border-color: #1a73e8;
    }
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      <h1>飞检漏洞风险评估报告</h1>
      <div class="meta">
        报告编号：${report.simulationId} | 生成时间：${new Date(report.timestamp).toLocaleString('zh-CN')} | 模拟次数：${report.totalTrials.toLocaleString()}
      </div>
    </div>

    <div class="summary-cards">
      <div class="card">
        <div class="card-label">预期总损失</div>
        <div class="card-value danger">${formatCurrency(report.summary.totalExpectedLoss)}</div>
      </div>
      <div class="card">
        <div class="card-label">最高风险漏洞</div>
        <div class="card-value warning">${report.summary.highestRiskVulnerability || 'N/A'}</div>
      </div>
      <div class="card">
        <div class="card-label">风险集中科室</div>
        <div class="card-value">${report.summary.departmentWithMostRisk || 'N/A'}</div>
      </div>
      <div class="card">
        <div class="card-label">置信度</div>
        <div class="card-value">${(report.summary.confidence * 100).toFixed(1)}%</div>
      </div>
    </div>

    <div class="section">
      <h2 class="section-title">风险排名摘要</h2>
      ${summaryTable}
    </div>

    <div class="section">
      <h2 class="section-title">期望损失分布</h2>
      <div class="chart-toggle">
        <button class="active" onclick="switchBarChart('interactive')">交互视图</button>
        <button onclick="switchBarChart('static')">静态视图</button>
      </div>
      <div id="bar-chart-interactive" class="echarts-container" style="display:block;"></div>
      <div id="bar-chart-static" class="chart-container" style="display:none;">
        ${lossBarChart}
      </div>
      <div class="legend">
        <div class="legend-item">
          <div class="legend-color" style="background: #1a73e8;"></div>
          <span>期望损失（元）</span>
        </div>
        <div class="legend-item">
          <div class="legend-color" style="background: #e8eaed;"></div>
          <span>置信区间</span>
        </div>
      </div>
    </div>

    <div class="section">
      <h2 class="section-title">风险热力图</h2>
      <div class="chart-toggle">
        <button class="active" onclick="switchHeatmap('interactive')">交互视图</button>
        <button onclick="switchHeatmap('static')">静态视图</button>
      </div>
      <div id="heatmap-interactive" class="echarts-container" style="display:block;"></div>
      <div id="heatmap-static" class="chart-container" style="display:none;">
        ${riskHeatmap}
      </div>
    </div>

    <div class="section">
      <h2 class="section-title">科室风险分析</h2>
      <div class="chart-container">
        ${deptRiskHeatmap}
      </div>
      <div style="margin-top: 20px;">
        <h3 style="font-size: 15px; color: #555; margin-bottom: 12px;">科室-漏洞交叉分析</h3>
        ${deptVulnCrossTable}
      </div>
    </div>

    <div class="section">
      <h2 class="section-title">漏洞趋势分析 (2019-2024)</h2>
      <div class="chart-toggle">
        <button class="active" onclick="switchTrendChart('interactive')">交互视图</button>
        <button onclick="switchTrendChart('static')">静态视图</button>
      </div>
      <div id="trend-chart-interactive" class="echarts-container-tall" style="display:block;"></div>
      <div id="trend-chart-static" class="chart-container" style="display:none;">
        ${trendLineChart}
      </div>
      <div style="margin-top: 16px;">
        <h3 style="font-size: 15px; color: #555; margin-bottom: 12px;">趋势摘要</h3>
        ${trendSummaryTable}
      </div>
      <p style="font-size: 12px; color: #888; margin-top: 12px;">
        <strong>趋势说明：</strong>↑ 表示风险呈上升趋势，↓ 表示风险改善趋势，→ 表示基本稳定。<br>
        预测频率基于历年数据线性回归，仅供参考。院方应结合最新政策与自查情况综合判断。
      </p>
    </div>

    <div class="section">
      <h2 class="section-title">整改建议清单</h2>
      ${remediationList}
    </div>

    <div class="disclaimer">
      <strong>免责声明：</strong>本报告基于历史飞检数据进行的蒙特卡洛模拟演练，结果仅供参考。数据来源为公开飞检通报案例综合整理，实际风险应以当地医保局核查结果为准。院方应结合自身实际情况综合评估。
    </div>
  </div>

  <script>
  // ========== ECharts 交互式图表数据准备 ==========
  // 期望损失柱状图数据
  const barChartData = ${JSON.stringify(buildBarChartData(report.results, vulnMap))};
  // 风险热力图数据
  const heatmapData = ${JSON.stringify(buildHeatmapData(vulns || [], report.results))};
  // 趋势折线图数据
  const trendChartData = ${JSON.stringify(buildTrendChartData(historicalData, trends, vulns))};

  // ========== ECharts 图表初始化 ==========
  let barChart, heatmapChart, trendChart;

  // 页面加载完成后初始化图表
  document.addEventListener('DOMContentLoaded', function() {
    // 初始化柱状图
    const barContainer = document.getElementById('bar-chart-interactive');
    if (barContainer) {
      barChart = echarts.init(barContainer);
      barChart.setOption(getBarChartOption());
    }

    // 初始化热力图
    const heatmapContainer = document.getElementById('heatmap-interactive');
    if (heatmapContainer) {
      heatmapChart = echarts.init(heatmapContainer);
      heatmapChart.setOption(getHeatmapOption());
    }

    // 初始化趋势折线图
    const trendContainer = document.getElementById('trend-chart-interactive');
    if (trendContainer) {
      trendChart = echarts.init(trendContainer);
      trendChart.setOption(getTrendChartOption());
    }

    // 响应窗口变化，重新渲染图表
    window.addEventListener('resize', function() {
      if (barChart) barChart.resize();
      if (heatmapChart) heatmapChart.resize();
      if (trendChart) trendChart.resize();
    });
  });

  // 柱状图配置
  function getBarChartOption() {
    const names = barChartData.map(d => d.name);
    const values = barChartData.map(d => d.value);
    const ciLow = barChartData.map(d => d.ciLow);
    const ciHigh = barChartData.map(d => d.ciHigh);
    const colors = barChartData.map(d => d.color);

    return {
      tooltip: {
        trigger: 'axis',
        axisPointer: { type: 'shadow' },
        formatter: function(params) {
          const idx = params[0].dataIndex;
          const d = barChartData[idx];
          return '<div style="font-weight:600;">' + d.name + '</div>' +
                 '<div>期望损失: ' + d.formattedValue + '</div>' +
                 '<div>置信区间: ' + d.formattedCiLow + ' ~ ' + d.formattedCiHigh + '</div>' +
                 '<div>历史频率: ' + d.frequency + '%</div>' +
                 '<div>检出概率: ' + d.detectionProb + '%</div>';
        }
      },
      grid: { left: '3%', right: '4%', bottom: '15%', top: '10%', containLabel: true },
      xAxis: {
        type: 'category',
        data: names,
        axisLabel: { rotate: 45, interval: 0, fontSize: 10 },
        name: '漏洞类型',
        nameLocation: 'middle',
        nameGap: 40
      },
      yAxis: {
        type: 'value',
        name: '期望损失（元）',
        axisLabel: {
          formatter: function(v) {
            if (v >= 10000) return (v/10000).toFixed(0) + '万';
            if (v >= 1000) return (v/1000).toFixed(0) + 'k';
            return v;
          }
        }
      },
      series: [{
        type: 'bar',
        data: values.map((v, i) => ({
          value: v,
          itemStyle: { color: colors[i], borderRadius: [4, 4, 0, 0] }
        })),
        barWidth: '60%',
        markPoint: {
          symbol: 'pin',
          data: [
            {
              type: 'min',
              itemStyle: { color: '#888' },
              label: { show: false }
            },
            {
              type: 'max',
              itemStyle: { color: '#d32f2f' },
              label: { show: false }
            }
          ]
        },
        markArea: {
          silent: true,
          data: values.map((_, i) => [{
            yAxis: ciLow[i],
            itemStyle: { color: 'rgba(200,200,200,0.1)' }
          }, {
            yAxis: ciHigh[i]
          }])
        }
      }],
      animation: true,
      animationDuration: 1000
    };
  }

  // 热力图配置
  function getHeatmapOption() {
    const categories = heatmapData.categories;
    const vulnNames = heatmapData.vulnNames;
    const data = heatmapData.dataPoints.map(d => [d[0], d[1], d[2]]);

    return {
      tooltip: {
        formatter: function(params) {
          const cat = categories[params.value[0]];
          const name = vulnNames[params.value[1]];
          const score = params.value[2];
          return '<div style="font-weight:600;">' + name + '</div>' +
                 '<div>类别: ' + cat + '</div>' +
                 '<div>风险评分: ' + score.toFixed(1) + '</div>';
        }
      },
      grid: {
        left: '15%',
        right: '10%',
        top: '5%',
        bottom: '15%'
      },
      xAxis: {
        type: 'category',
        data: categories,
        splitArea: { show: true },
        axisLabel: { fontSize: 11 },
        name: '漏洞类别',
        nameLocation: 'middle',
        nameGap: 30
      },
      yAxis: {
        type: 'category',
        data: vulnNames,
        splitArea: { show: true },
        axisLabel: { fontSize: 10 },
        name: '漏洞名称',
        nameLocation: 'middle',
        nameGap: 80
      },
      visualMap: {
        min: 0,
        max: heatmapData.maxScore,
        calculable: true,
        orient: 'horizontal',
        left: 'center',
        bottom: '0%',
        inRange: {
          color: ['#e8f5e9', '#fff3e0', '#ffebee', '#ffcdd2', '#ef9a9a', '#e57373', '#d32f2f']
        },
        textStyle: { fontSize: 11 }
      },
      series: [{
        type: 'heatmap',
        data: data,
        label: { show: true, fontSize: 10, color: '#333' },
        emphasis: {
          itemStyle: { shadowBlur: 10, shadowColor: 'rgba(0, 0, 0, 0.5)' }
        }
      }],
      animation: true,
      animationDuration: 1000
    };
  }

  // 趋势折线图配置（可缩放）
  function getTrendChartOption() {
    const years = trendChartData.years;
    const series = trendChartData.series;

    return {
      tooltip: {
        trigger: 'axis',
        axisPointer: { type: 'line' },
        formatter: function(params) {
          let result = '<div style="font-weight:600;">' + params[0].axisValue + '年</div>';
          params.forEach(function(p) {
            result += '<div style="color:' + p.color + ';">' + p.seriesName + ': ' + (p.value * 100).toFixed(1) + '%</div>';
          });
          return result;
        }
      },
      legend: {
        data: series.map(s => s.name),
        top: '5%',
        type: 'scroll',
        textStyle: { fontSize: 11 }
      },
      grid: { left: '3%', right: '4%', bottom: '15%', top: '15%', containLabel: true },
      dataZoom: [
        {
          type: 'slider',
          show: true,
          xAxisIndex: 0,
          start: 0,
          end: 100,
          bottom: '5%'
        },
        {
          type: 'inside',
          xAxisIndex: 0,
          start: 0,
          end: 100
        }
      ],
      xAxis: {
        type: 'category',
        data: years,
        name: '年份',
        nameLocation: 'middle',
        nameGap: 30,
        boundaryGap: false
      },
      yAxis: {
        type: 'value',
        name: '发生频率',
        axisLabel: {
          formatter: function(v) { return (v * 100).toFixed(0) + '%'; }
        }
      },
      series: series.map(function(s, i) {
        const colors = ['#d32f2f', '#1976d2', '#388e3c', '#f57c00', '#7b1fa2'];
        return {
          name: s.name,
          type: 'line',
          data: s.data,
          smooth: true,
          lineStyle: { width: 2 },
          itemStyle: { color: colors[i % colors.length] },
          markPoint: {
            symbol: 'circle',
            symbolSize: 8,
            data: [
              { type: 'max', name: '最高' },
              { type: 'min', name: '最低' }
            ]
          },
          markLine: {
            silent: true,
            data: [{ type: 'average', name: '平均值' }]
          }
        };
      }),
      animation: true,
      animationDuration: 1000
    };
  }

  // 切换柱状图视图
  function switchBarChart(view) {
    const interactive = document.getElementById('bar-chart-interactive');
    const staticView = document.getElementById('bar-chart-static');
    const buttons = document.querySelectorAll('#bar-chart-interactive + div + div button, #bar-chart-interactive + .chart-container + .legend + div button');
    const toggleDiv = interactive.parentElement.querySelector('.chart-toggle');

    if (view === 'interactive') {
      interactive.style.display = 'block';
      staticView.style.display = 'none';
      toggleDiv.querySelector('button:first-child').classList.add('active');
      toggleDiv.querySelector('button:last-child').classList.remove('active');
      if (barChart) barChart.resize();
    } else {
      interactive.style.display = 'none';
      staticView.style.display = 'block';
      toggleDiv.querySelector('button:first-child').classList.remove('active');
      toggleDiv.querySelector('button:last-child').classList.add('active');
    }
  }

  // 切换热力图视图
  function switchHeatmap(view) {
    const interactive = document.getElementById('heatmap-interactive');
    const staticView = document.getElementById('heatmap-static');
    const toggleDiv = interactive.parentElement.querySelector('.chart-toggle');

    if (view === 'interactive') {
      interactive.style.display = 'block';
      staticView.style.display = 'none';
      toggleDiv.querySelector('button:first-child').classList.add('active');
      toggleDiv.querySelector('button:last-child').classList.remove('active');
      if (heatmapChart) heatmapChart.resize();
    } else {
      interactive.style.display = 'none';
      staticView.style.display = 'block';
      toggleDiv.querySelector('button:first-child').classList.remove('active');
      toggleDiv.querySelector('button:last-child').classList.add('active');
    }
  }

  // 切换趋势图视图
  function switchTrendChart(view) {
    const interactive = document.getElementById('trend-chart-interactive');
    const staticView = document.getElementById('trend-chart-static');
    const toggleDiv = interactive.parentElement.querySelector('.chart-toggle');

    if (view === 'interactive') {
      interactive.style.display = 'block';
      staticView.style.display = 'none';
      toggleDiv.querySelector('button:first-child').classList.add('active');
      toggleDiv.querySelector('button:last-child').classList.remove('active');
      if (trendChart) trendChart.resize();
    } else {
      interactive.style.display = 'none';
      staticView.style.display = 'block';
      toggleDiv.querySelector('button:first-child').classList.remove('active');
      toggleDiv.querySelector('button:last-child').classList.add('active');
    }
  }
  </script>
</body>
</html>`;
}

/**
 * 构建风险摘要表格
 */
export function buildSummaryTable(
  results: SimulationResult[],
  vulnMap: Map<string, VulnerabilityType>
): string {
  if (results.length === 0) {
    return '<p>暂无模拟结果数据</p>';
  }

  // 按期望损失排序
  const sortedResults = [...results].sort((a, b) => b.expectedLoss - a.expectedLoss);

  let rows = '';
  for (const result of sortedResults) {
    const vuln = vulnMap.get(result.vulnerabilityId);
    if (!vuln) continue;

    const riskLevel = getRiskLevel(result.expectedLoss, vuln.avgPenaltyAmount);
    const riskClass = riskLevel === '高风险' ? 'risk-high' : riskLevel === '中风险' ? 'risk-medium' : 'risk-low';
    const badgeClass = riskLevel === '高风险' ? 'badge-high' : riskLevel === '中风险' ? 'badge-medium' : 'badge-low';

    rows += `<tr>
      <td>${vuln.name}</td>
      <td>${vuln.category}</td>
      <td>${(vuln.historicalFrequency * 100).toFixed(1)}%</td>
      <td class="${riskClass}">${formatCurrency(result.expectedLoss)}</td>
      <td>${(result.probabilityOfDetection * 100).toFixed(1)}%</td>
      <td>${formatCurrency(result.confidenceInterval[0])} ~ ${formatCurrency(result.confidenceInterval[1])}</td>
      <td><span class="badge ${badgeClass}">${riskLevel}</span></td>
    </tr>`;
  }

  return `<table>
    <thead>
      <tr>
        <th>漏洞名称</th>
        <th>类别</th>
        <th>历史频率</th>
        <th>期望损失</th>
        <th>检出概率</th>
        <th>置信区间</th>
        <th>风险等级</th>
      </tr>
    </thead>
    <tbody>
      ${rows}
    </tbody>
  </table>`;
}

/**
 * 构建期望损失柱状图（SVG）
 */
export function buildLossBarChart(
  results: SimulationResult[],
  vulnMap: Map<string, VulnerabilityType>
): string {
  if (results.length === 0) {
    return '<p>暂无数据</p>';
  }

  // 按期望损失排序，取前10
  const sortedResults = [...results]
    .sort((a, b) => b.expectedLoss - a.expectedLoss)
    .slice(0, 10);

  const maxLoss = Math.max(...sortedResults.map(r => r.confidenceInterval[1]));

  const chartWidth = 700;
  const chartHeight = 300;
  const barWidth = 50;
  const barGap = 15;
  const chartPadding = { top: 20, right: 30, bottom: 80, left: 80 };

  const plotWidth = chartWidth - chartPadding.left - chartPadding.right;
  const plotHeight = chartHeight - chartPadding.top - chartPadding.bottom;
  const barAreaWidth = sortedResults.length * (barWidth + barGap) - barGap;

  let bars = '';
  let labels = '';
  let gridLines = '';

  // 网格线
  for (let i = 0; i <= 4; i++) {
    const y = chartPadding.top + (plotHeight / 4) * i;
    const value = maxLoss - (maxLoss / 4) * i;
    gridLines += `<line x1="${chartPadding.left}" y1="${y}" x2="${chartWidth - chartPadding.right}" y2="${y}" stroke="#e8eaed" stroke-width="1"/>`;
    gridLines += `<text x="${chartPadding.left - 10}" y="${y + 4}" text-anchor="end" font-size="11" fill="#666">${formatAxisValue(value)}</text>`;
  }

  // 柱状图和标签
  sortedResults.forEach((result, index) => {
    const vuln = vulnMap.get(result.vulnerabilityId);
    if (!vuln) return;

    const x = chartPadding.left + (plotWidth - barAreaWidth) / 2 + index * (barWidth + barGap);
    const barHeight = (result.expectedLoss / maxLoss) * plotHeight;
    const y = chartPadding.top + plotHeight - barHeight;

    // 置信区间
    const ciBottom = (result.confidenceInterval[0] / maxLoss) * plotHeight;
    const ciTop = (result.confidenceInterval[1] / maxLoss) * plotHeight;
    const ciY = chartPadding.top + plotHeight - ciTop;
    const ciHeight = Math.max(1, ciTop - ciBottom);

    // 柱体颜色根据风险等级
    const riskLevel = getRiskLevel(result.expectedLoss, vuln.avgPenaltyAmount);
    const barColor = riskLevel === '高风险' ? '#d32f2f' : riskLevel === '中风险' ? '#f57c00' : '#388e3c';

    // 置信区间线
    bars += `<line x1="${x + barWidth / 2}" y1="${chartPadding.top + plotHeight - ciBottom}" x2="${x + barWidth / 2}" y2="${ciY}" stroke="#666" stroke-width="1"/>`;
    bars += `<rect x="${x + barWidth / 2 - 4}" y="${ciY}" width="8" height="${ciHeight}" fill="#666"/>`;

    // 主柱体
    bars += `<rect x="${x}" y="${y}" width="${barWidth}" height="${barHeight}" fill="${barColor}" rx="3"/>`;

    // 值标签
    bars += `<text x="${x + barWidth / 2}" y="${y - 5}" text-anchor="middle" font-size="10" fill="#333">${formatAxisValue(result.expectedLoss)}</text>`;

    // X轴标签
    const label = vuln.name.length > 6 ? vuln.name.substring(0, 5) + '...' : vuln.name;
    labels += `<text x="${x + barWidth / 2}" y="${chartHeight - 20}" text-anchor="middle" font-size="10" fill="#666" transform="rotate(-45 ${x + barWidth / 2} ${chartHeight - 20})">${label}</text>`;
  });

  return `<svg width="${chartWidth}" height="${chartHeight}" viewBox="0 0 ${chartWidth} ${chartHeight}">
    ${gridLines}
    ${bars}
    ${labels}
    <text x="${chartWidth / 2}" y="${chartHeight - 5}" text-anchor="middle" font-size="12" fill="#333">漏洞类型</text>
    <text x="15" y="${chartHeight / 2}" text-anchor="middle" font-size="12" fill="#333" transform="rotate(-90 15 ${chartHeight / 2})">期望损失（元）</text>
  </svg>`;
}

/**
 * 构建风险热力图（SVG）
 */
export function buildRiskHeatmap(
  vulns: VulnerabilityType[],
  results: SimulationResult[]
): string {
  if (vulns.length === 0 || results.length === 0) {
    return '<p>暂无数据</p>';
  }

  // 合并为风险评分
  const riskScores = results.map(r => {
    const vuln = vulns.find(v => v.id === r.vulnerabilityId);
    if (!vuln) return { id: r.vulnerabilityId, score: 0, vuln };
    const baseScore = r.expectedLoss / 1000; // 归一化
    const urgency = getUrgencyFactor(vuln);
    return { id: r.vulnerabilityId, score: baseScore * urgency, vuln };
  });

  const categories = [...new Set(vulns.map(v => v.category))];
  const maxScore = Math.max(...riskScores.map(r => r.score), 1);

  const cellSize = 80;
  const cellGap = 4;
  const labelWidth = 120;
  const headerHeight = 40;

  const chartWidth = labelWidth + categories.length * (cellSize + cellGap);
  const chartHeight = headerHeight + riskScores.length * (cellSize + cellGap);

  let headers = '';
  let cells = '';
  let rowLabels = '';

  // 列标题（类别）
  categories.forEach((cat, colIndex) => {
    const x = labelWidth + colIndex * (cellSize + cellGap);
    headers += `<text x="${x + cellSize / 2}" y="${headerHeight - 10}" text-anchor="middle" font-size="11" font-weight="600" fill="#333">${cat}</text>`;
  });

  // 按类别分组
  const groupedByCategory = new Map<string, typeof riskScores>();
  for (const r of riskScores) {
    if (!r.vuln) continue;
    const cat = r.vuln.category;
    if (!groupedByCategory.has(cat)) {
      groupedByCategory.set(cat, []);
    }
    groupedByCategory.get(cat)!.push(r);
  }

  // 行数据
  let rowIndex = 0;
  for (const [cat, items] of groupedByCategory) {
    for (const item of items) {
      if (!item.vuln) continue;
      const y = headerHeight + rowIndex * (cellSize + cellGap);
      const colIndex = categories.indexOf(cat);
      const x = labelWidth + colIndex * (cellSize + cellGap);

      // 单元格颜色
      const intensity = Math.min(1, item.score / maxScore);
      const color = getHeatmapColor(intensity);

      cells += `<rect x="${x}" y="${y}" width="${cellSize}" height="${cellSize}" fill="${color}" rx="4"/>`;
      cells += `<text x="${x + cellSize / 2}" y="${y + cellSize / 2 - 6}" text-anchor="middle" font-size="11" font-weight="600" fill="#fff">${item.vuln.name.substring(0, 4)}</text>`;
      cells += `<text x="${x + cellSize / 2}" y="${y + cellSize / 2 + 10}" text-anchor="middle" font-size="10" fill="#fff">${item.score.toFixed(0)}</text>`;

      // 行标签（漏洞名称）
      rowLabels += `<text x="${labelWidth - 10}" y="${y + cellSize / 2 + 4}" text-anchor="end" font-size="10" fill="#666">${item.vuln.name}</text>`;

      rowIndex++;
    }
  }

  return `<svg width="${chartWidth}" height="${chartHeight}" viewBox="0 0 ${chartWidth} ${chartHeight}">
    ${headers}
    ${cells}
    ${rowLabels}
  </svg>
  <div class="legend" style="margin-top: 16px;">
    <div class="legend-item"><div class="legend-color" style="background: #e8f5e9;"></div><span>低风险</span></div>
    <div class="legend-item"><div class="legend-color" style="background: #fff3e0;"></div><span>中风险</span></div>
    <div class="legend-item"><div class="legend-color" style="background: #ffebee;"></div><span>高风险</span></div>
  </div>`;
}

/**
 * 构建整改建议清单
 */
export function buildRemediationList(suggestions: RemediationSuggestion[]): string {
  if (suggestions.length === 0) {
    return '<p>暂无整改建议</p>';
  }

  return suggestions.map(s => `<div class="suggestion-item">
    <div class="suggestion-title">
      <span class="suggestion-priority">${s.priority}</span>
      ${s.vulnerabilityName}
    </div>
    <div class="suggestion-text">${s.suggestion}</div>
  </div>`).join('');
}

/**
 * 生成快速整改建议（基于漏洞类型）
 */
function generateQuickSuggestion(vuln: VulnerabilityType): string {
  const deptList = vuln.relatedDepartments.join('、');

  switch (vuln.category) {
    case '住院管理':
      return `建议加强住院患者在床管理，规范请假制度。涉及科室：${deptList}`;
    case '费用管理':
      return `建议开展收费项目自查自纠，确保医嘱与计费一致。涉及科室：${deptList}`;
    case '临床管理':
      return `建议加强临床用药和检查合理性审核。涉及科室：${deptList}`;
    case '病案管理':
      return `建议规范病历书写，确保记录与收费一致。涉及科室：${deptList}`;
    case '身份核验':
      return `建议严格落实患者身份核验制度。涉及科室：${deptList}`;
    default:
      return `建议开展专项自查自纠。涉及科室：${deptList}`;
  }
}

/**
 * 获取风险等级
 */
function getRiskLevel(expectedLoss: number, avgPenalty: number): string {
  if (expectedLoss >= avgPenalty * 0.5) return '高风险';
  if (expectedLoss >= avgPenalty * 0.2) return '中风险';
  return '低风险';
}

/**
 * 获取紧迫度因子
 */
function getUrgencyFactor(vuln: VulnerabilityType): number {
  const factors: Record<string, number> = {
    '挂床住院': 1.2,
    '分解住院': 1.2,
    '药品虚记': 1.5,
    '串换项目收费': 1.4,
    '超限用药': 1.1,
    '过度检查': 1.0,
    '检验项目虚计': 1.4,
    '耗材重复计费': 1.3,
    '病历记录与收费不符': 1.1,
    '冒名就医': 1.5,
    '虚增服务次数': 1.3,
    '超标准收费': 1.1,
    '不合理用药（辅助用药）': 1.0,
    '床位费超标': 0.9,
    '诊疗项目打包收费不规范': 1.0,
  };
  return factors[vuln.name] ?? 1.0;
}

/**
 * 格式化货币
 */
function formatCurrency(amount: number): string {
  if (amount >= 10000) {
    return (amount / 10000).toFixed(1) + '万';
  }
  return amount.toLocaleString('zh-CN');
}

/**
 * 格式化轴值
 */
function formatAxisValue(value: number): string {
  if (value >= 10000) {
    return (value / 10000).toFixed(0) + '万';
  }
  if (value >= 1000) {
    return (value / 1000).toFixed(0) + 'k';
  }
  return value.toFixed(0);
}

/**
 * 获取热力图颜色
 */
function getHeatmapColor(intensity: number): string {
  if (intensity < 0.33) {
    // 绿色到黄色
    const t = intensity / 0.33;
    const r = Math.round(232 - (232 - 255) * t);
    const g = Math.round(245 - (245 - 243) * t);
    const b = Math.round(233 - (233 - 224) * t);
    return `rgb(${r},${g},${b})`;
  } else if (intensity < 0.66) {
    // 黄色到橙色
    const t = (intensity - 0.33) / 0.33;
    const r = Math.round(255 - (255 - 255) * t);
    const g = Math.round(243 - (243 - 204) * t);
    const b = Math.round(224 - (224 - 153) * t);
    return `rgb(${r},${g},${b})`;
  } else {
    // 橙色到红色
    const t = (intensity - 0.66) / 0.34;
    const r = Math.round(255 - (255 - 239) * t);
    const g = Math.round(154 - (154 - 83) * t);
    const b = Math.round(80 - (80 - 80) * t);
    return `rgb(${r},${g},${b})`;
  }
}

// ========== ECharts 数据准备函数 ==========

/**
 * 构建柱状图数据（用于 ECharts 交互式图表）
 */
function buildBarChartData(
  results: SimulationResult[],
  vulnMap: Map<string, VulnerabilityType>
): Array<{
  name: string;
  value: number;
  ciLow: number;
  ciHigh: number;
  formattedValue: string;
  formattedCiLow: string;
  formattedCiHigh: string;
  frequency: string;
  detectionProb: string;
  color: string;
}> {
  if (results.length === 0) return [];

  // 按期望损失排序，取前10
  const sortedResults = [...results]
    .sort((a, b) => b.expectedLoss - a.expectedLoss)
    .slice(0, 10);

  return sortedResults.map(result => {
    const vuln = vulnMap.get(result.vulnerabilityId);
    if (!vuln) return null;

    const riskLevel = getRiskLevel(result.expectedLoss, vuln.avgPenaltyAmount);
    const barColor = riskLevel === '高风险' ? '#d32f2f' : riskLevel === '中风险' ? '#f57c00' : '#388e3c';

    return {
      name: vuln.name,
      value: result.expectedLoss,
      ciLow: result.confidenceInterval[0],
      ciHigh: result.confidenceInterval[1],
      formattedValue: formatCurrency(result.expectedLoss),
      formattedCiLow: formatCurrency(result.confidenceInterval[0]),
      formattedCiHigh: formatCurrency(result.confidenceInterval[1]),
      frequency: (vuln.historicalFrequency * 100).toFixed(1),
      detectionProb: (result.probabilityOfDetection * 100).toFixed(1),
      color: barColor
    };
  }).filter(Boolean) as Array<{
    name: string;
    value: number;
    ciLow: number;
    ciHigh: number;
    formattedValue: string;
    formattedCiLow: string;
    formattedCiHigh: string;
    frequency: string;
    detectionProb: string;
    color: string;
  }>;
}

/**
 * 构建热力图数据（用于 ECharts 交互式图表）
 */
function buildHeatmapData(
  vulns: VulnerabilityType[],
  results: SimulationResult[]
): {
  categories: string[];
  vulnNames: string[];
  dataPoints: Array<[number, number, number]>;
  maxScore: number;
} {
  if (vulns.length === 0 || results.length === 0) {
    return { categories: [], vulnNames: [], dataPoints: [], maxScore: 1 };
  }

  // 计算风险评分
  const riskScores = results.map(r => {
    const vuln = vulns.find(v => v.id === r.vulnerabilityId);
    if (!vuln) return { id: r.vulnerabilityId, score: 0, vuln };
    const baseScore = r.expectedLoss / 1000;
    const urgency = getUrgencyFactor(vuln);
    return { id: r.vulnerabilityId, score: baseScore * urgency, vuln };
  });

  const categories = [...new Set(vulns.map(v => v.category))];
  const maxScore = Math.max(...riskScores.map(r => r.score), 1);

  // 按类别和漏洞名排序，确保一致性
  const sortedVulns = [...vulns].sort((a, b) => {
    const catDiff = categories.indexOf(a.category) - categories.indexOf(b.category);
    if (catDiff !== 0) return catDiff;
    return a.name.localeCompare(b.name);
  });

  const vulnNames = sortedVulns.map(v => v.name);

  // 构建热力图数据点 [x(类别索引), y(漏洞索引), score]
  const dataPoints: Array<[number, number, number]> = [];

  for (let yIdx = 0; yIdx < sortedVulns.length; yIdx++) {
    const vuln = sortedVulns[yIdx];
    const result = results.find(r => r.vulnerabilityId === vuln.id);
    if (!result) continue;

    const xIdx = categories.indexOf(vuln.category);
    const baseScore = result.expectedLoss / 1000;
    const urgency = getUrgencyFactor(vuln);
    const score = baseScore * urgency;

    dataPoints.push([xIdx, yIdx, Math.round(score * 100) / 100]);
  }

  return { categories, vulnNames, dataPoints, maxScore };
}

/**
 * 构建趋势折线图数据（用于 ECharts 交互式图表）
 */
function buildTrendChartData(
  historical: HistoricalVulnerabilityData[],
  trends: TrendResult[],
  vulns?: VulnerabilityType[]
): {
  years: number[];
  series: Array<{
    name: string;
    data: number[];
  }>;
} {
  if (historical.length === 0) {
    return { years: [], series: [] };
  }

  // 取 TOP 5 趋势变化最大的
  const topTrends = trends.slice(0, 5);
  const topVulnIds = new Set(topTrends.map(t => t.vulnerabilityId));

  // 获取所有年份并排序
  const allYears = [...new Set(historical.map(h => h.year))].sort((a, b) => a - b);

  // 按漏洞分组
  const groupedByVuln = new Map<string, HistoricalVulnerabilityData[]>();
  for (const item of historical) {
    if (!topVulnIds.has(item.vulnerabilityId)) continue;
    if (!groupedByVuln.has(item.vulnerabilityId)) {
      groupedByVuln.set(item.vulnerabilityId, []);
    }
    groupedByVuln.get(item.vulnerabilityId)!.push(item);
  }

  // 构建 series 数据
  const series: Array<{ name: string; data: number[] }> = [];

  for (const [vulnId, items] of groupedByVuln) {
    const sorted = items.sort((a, b) => a.year - b.year);

    // 获取漏洞名称
    let vulnName = vulnId;
    if (vulns) {
      const vuln = vulns.find(v => v.id === vulnId);
      if (vuln) vulnName = vuln.name;
    }

    // 按年份顺序构建数据
    const data: number[] = allYears.map(year => {
      const item = sorted.find(s => s.year === year);
      return item ? item.frequency : 0;
    });

    series.push({ name: vulnName, data });
  }

  return {
    years: allYears,
    series
  };
}
