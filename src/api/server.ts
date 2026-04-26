/**
 * Web API 服务器
 * 飞检漏洞蒙特卡洛风险排序模拟系统
 *
 * 使用原生 http 模块提供 REST API
 */

import http from 'http';
import { URL } from 'url';
import { loadVulnerabilityDatabase, loadHospitalProfile } from '../loaders/index.js';
import {
  runSimulation,
  rankVulnerabilities,
  generateRemediationSuggestions,
  calculateOverallRiskScore,
  buildHospitalRiskProfile,
} from '../engine/index.js';
import { generateRiskReport } from '../reports/index.js';
import type {
  RiskReport,
  HospitalProfile,
} from '../models/vulnerability.js';

// 内存中存储的报告
const storedReports = new Map<string, RiskReport>();

// 解析请求体
async function parseRequestBody<T>(req: http.IncomingMessage): Promise<T> {
  return new Promise((resolve, reject) => {
    let body = '';
    req.on('data', chunk => {
      body += chunk.toString();
    });
    req.on('end', () => {
      try {
        resolve(body ? JSON.parse(body) : {});
      } catch (e) {
        reject(new Error('Invalid JSON'));
      }
    });
    req.on('error', reject);
  });
}

// 发送 JSON 响应
function sendJson(res: http.ServerResponse, statusCode: number, data: unknown): void {
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type',
  });
  res.end(JSON.stringify(data, null, 2));
}

// 发送纯文本响应
function sendText(res: http.ServerResponse, statusCode: number, text: string): void {
  res.writeHead(statusCode, {
    'Content-Type': 'text/plain; charset=utf-8',
    'Access-Control-Allow-Origin': '*',
  });
  res.end(text);
}

// GET /vulns - 获取漏洞列表
function handleGetVulns(res: http.ServerResponse): void {
  const vulns = loadVulnerabilityDatabase();
  sendJson(res, 200, {
    count: vulns.length,
    vulns: vulns.map(v => ({
      id: v.id,
      name: v.name,
      category: v.category,
      historicalFrequency: v.historicalFrequency,
      avgPenaltyAmount: v.avgPenaltyAmount,
      detectionProbabilityGivenExists: v.detectionProbabilityGivenExists,
      relatedDepartments: v.relatedDepartments,
    })),
  });
}

// POST /simulate - 运行模拟
async function handlePostSimulate(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
  try {
    const body = await parseRequestBody<{
      trials?: number;
      profile?: Partial<HospitalProfile>;
      freqOverride?: Record<string, number>;
      penaltyOverride?: Record<string, number>;
      seed?: number;
    }>(req);

    const trials = body.trials || 10000;
    const seed = body.seed;

    // 加载漏洞数据库
    let vulns = loadVulnerabilityDatabase();

    // 应用频率覆盖
    if (body.freqOverride) {
      vulns = vulns.map(v => {
        if (body.freqOverride![v.id] !== undefined) {
          return { ...v, historicalFrequency: body.freqOverride![v.id] };
        }
        return v;
      });
    }

    // 应用处罚金额覆盖
    if (body.penaltyOverride) {
      vulns = vulns.map(v => {
        if (body.penaltyOverride![v.id] !== undefined) {
          return { ...v, avgPenaltyAmount: body.penaltyOverride![v.id] };
        }
        return v;
      });
    }

    // 构建或使用提供的医院画像
    let profile: HospitalProfile;
    if (body.profile) {
      profile = {
        hospitalId: body.profile.hospitalId || 'API-USER',
        hospitalName: body.profile.hospitalName || 'API用户医院',
        hospitalType: body.profile.hospitalType || '三级甲等',
        bedCount: body.profile.bedCount || 500,
        deptRiskFactors: body.profile.deptRiskFactors || {},
        historicalViolations: body.profile.historicalViolations || [],
      };
    } else {
      profile = loadHospitalProfile();
    }

    // 构建漏洞实例
    const instances = buildHospitalRiskProfile(profile, vulns);

    // 运行模拟
    const results = runSimulation(vulns, instances, { trials, seed });

    // 风险评分与排序
    const topRisks = rankVulnerabilities(results, vulns, 5);
    const overallScore = calculateOverallRiskScore(results, vulns);

    // 构建报告
    const report: RiskReport = {
      simulationId: `API-${Date.now().toString(36).toUpperCase()}`,
      timestamp: new Date().toISOString(),
      totalTrials: trials,
      results,
      topRisks,
      summary: {
        totalExpectedLoss: overallScore,
        highestRiskVulnerability: topRisks[0]?.name || 'N/A',
        departmentWithMostRisk: 'N/A',
        confidence: 0.95,
      },
    };

    // 生成整改建议
    const suggestions = generateRemediationSuggestions(topRisks);

    // 存储报告
    storedReports.set(report.simulationId, report);

    // 生成 HTML 报告
    const html = generateRiskReport(report, undefined, vulns);

    sendJson(res, 200, {
      simulationId: report.simulationId,
      timestamp: report.timestamp,
      totalTrials: trials,
      summary: report.summary,
      topRisks: topRisks.map(v => ({
        id: v.id,
        name: v.name,
        category: v.category,
      })),
      suggestions: suggestions.map(s => ({
        vulnerabilityId: s.vulnerabilityId,
        vulnerabilityName: s.vulnerabilityName,
        priority: s.priority,
        suggestion: s.suggestion,
        estimatedCost: s.estimatedCost,
        expectedRiskReduction: s.expectedRiskReduction,
      })),
      htmlReport: html,
      reportUrl: `/report/${report.simulationId}`,
    });
  } catch (error) {
    sendJson(res, 500, {
      error: 'Simulation failed',
      message: (error as Error).message,
    });
  }
}

// GET /report/:id - 获取指定报告
function handleGetReport(id: string, res: http.ServerResponse): void {
  const report = storedReports.get(id);
  if (!report) {
    sendJson(res, 404, {
      error: 'Report not found',
      message: `Report with ID "${id}" not found. Please run a simulation first.`,
    });
    return;
  }
  sendJson(res, 200, report);
}

// GET /report/:id/html - 获取 HTML 格式报告
function handleGetReportHtml(id: string, res: http.ServerResponse): void {
  const report = storedReports.get(id);
  if (!report) {
    sendText(res, 404, 'Report not found');
    return;
  }

  const vulns = loadVulnerabilityDatabase();
  const html = generateRiskReport(report, undefined, vulns);

  res.writeHead(200, {
    'Content-Type': 'text/html; charset=utf-8',
    'Access-Control-Allow-Origin': '*',
  });
  res.end(html);
}

// GET /reports - 列出所有报告
function handleGetReports(res: http.ServerResponse): void {
  const reports = Array.from(storedReports.entries()).map(([id, report]) => ({
    simulationId: id,
    timestamp: report.timestamp,
    totalTrials: report.totalTrials,
    totalExpectedLoss: report.summary.totalExpectedLoss,
    highestRiskVulnerability: report.summary.highestRiskVulnerability,
  }));
  sendJson(res, 200, {
    count: reports.length,
    reports,
  });
}

// 首页路由
function handleIndex(res: http.ServerResponse): void {
  sendJson(res, 200, {
    name: '飞检漏洞蒙特卡洛风险排序模拟系统 API',
    version: '1.0.0',
    endpoints: [
      { method: 'GET', path: '/vulns', description: '获取漏洞列表' },
      { method: 'POST', path: '/simulate', description: '运行模拟', body: { trials: 10000, profile: {}, seed: 12345 } },
      { method: 'GET', path: '/reports', description: '列出所有报告' },
      { method: 'GET', path: '/report/:id', description: '获取指定报告' },
      { method: 'GET', path: '/report/:id/html', description: '获取 HTML 格式报告' },
    ],
  });
}

// 路由处理
async function handleRequest(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
  try {
    const url = new URL(req.url || '/', 'http://localhost:3000');
    const pathname = url.pathname;

    // 处理 CORS 预检请求
    if (req.method === 'OPTIONS') {
      res.writeHead(204, {
        'Access-Control-Allow-Origin': '*',
        'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
        'Access-Control-Allow-Headers': 'Content-Type',
      });
      res.end();
      return;
    }

    // 首页
    if (pathname === '/' && req.method === 'GET') {
      handleIndex(res);
      return;
    }

    // GET /vulns
    if (pathname === '/vulns' && req.method === 'GET') {
      handleGetVulns(res);
      return;
    }

    // GET /reports
    if (pathname === '/reports' && req.method === 'GET') {
      handleGetReports(res);
      return;
    }

    // POST /simulate
    if (pathname === '/simulate' && req.method === 'POST') {
      await handlePostSimulate(req, res);
      return;
    }

    // GET /report/:id/html
    const htmlMatch = pathname.match(/^\/report\/(.+)\/html$/);
    if (htmlMatch && req.method === 'GET') {
      handleGetReportHtml(htmlMatch[1], res);
      return;
    }

    // GET /report/:id
    const reportMatch = pathname.match(/^\/report\/(.+)$/);
    if (reportMatch && req.method === 'GET') {
      handleGetReport(reportMatch[1], res);
      return;
    }

    // 404
    sendJson(res, 404, {
      error: 'Not found',
      message: `Route "${pathname}" not found`,
    });
  } catch (error) {
    sendJson(res, 500, {
      error: 'Internal server error',
      message: (error as Error).message,
    });
  }
}

// 创建并启动服务器
export function createServer(port: number = 3000): http.Server {
  const server = http.createServer(handleRequest);

  server.listen(port, () => {
    console.log('='.repeat(60));
    console.log('飞检漏洞蒙特卡洛风险排序模拟系统 - API 服务器');
    console.log('='.repeat(60));
    console.log(`服务器已启动: http://localhost:${port}`);
    console.log('');
    console.log('可用端点:');
    console.log(`  GET  /           - API 信息`);
    console.log(`  GET  /vulns      - 获取漏洞列表`);
    console.log(`  POST /simulate   - 运行模拟`);
    console.log(`  GET  /reports    - 列出所有报告`);
    console.log(`  GET  /report/:id - 获取指定报告`);
    console.log(`  GET  /report/:id/html - 获取 HTML 格式报告`);
    console.log('');
    console.log('示例:');
    console.log(`  curl http://localhost:${port}/vulns`);
    console.log(`  curl -X POST http://localhost:${port}/simulate -H "Content-Type: application/json" -d '{"trials":10000}'`);
    console.log('='.repeat(60));
  });

  return server;
}

// CLI 入口
if (import.meta.url === `file://${process.argv[1]}`) {
  const port = parseInt(process.argv[2] || '3000', 10);
  createServer(port);
}
