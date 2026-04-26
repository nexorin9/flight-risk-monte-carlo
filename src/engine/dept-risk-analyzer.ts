/**
 * 科室维度风险分析器
 * 飞检漏洞蒙特卡洛风险排序模拟系统
 *
 * 核心功能：
 * - 按科室聚合风险
 * - 科室风险排行
 * - 科室-漏洞交叉分析
 */

import type {
  VulnerabilityType,
  SimulationResult,
  DeptRiskSummary,
} from '../models/vulnerability.js';

/**
 * 按科室聚合风险
 * 将每种漏洞的期望损失按相关科室分摊
 */
export function aggregateRiskByDept(
  results: SimulationResult[],
  vulns: VulnerabilityType[]
): DeptRiskSummary[] {
  // 创建漏洞ID到类型的映射
  const vulnMap = new Map<string, VulnerabilityType>();
  for (const v of vulns) {
    vulnMap.set(v.id, v);
  }

  // 按科室聚合
  const deptMap = new Map<string, {
    totalExpectedLoss: number;
    vulnerabilityIds: Set<string>;
    topVulnerabilities: { vuln: VulnerabilityType; loss: number }[];
  }>();

  for (const result of results) {
    const vuln = vulnMap.get(result.vulnerabilityId);
    if (!vuln) continue;

    // 将该漏洞的期望损失按相关科室分摊
    const lossPerDept = result.expectedLoss / vuln.relatedDepartments.length;

    for (const dept of vuln.relatedDepartments) {
      if (!deptMap.has(dept)) {
        deptMap.set(dept, {
          totalExpectedLoss: 0,
          vulnerabilityIds: new Set(),
          topVulnerabilities: [],
        });
      }

      const deptData = deptMap.get(dept)!;
      deptData.totalExpectedLoss += lossPerDept;
      deptData.vulnerabilityIds.add(vuln.id);

      // 记录该漏洞在本科室的分摊损失
      const existingVulnIndex = deptData.topVulnerabilities.findIndex(
        tv => tv.vuln.id === vuln.id
      );
      if (existingVulnIndex >= 0) {
        deptData.topVulnerabilities[existingVulnIndex].loss += lossPerDept;
      } else {
        deptData.topVulnerabilities.push({ vuln, loss: lossPerDept });
      }
    }
  }

  // 转换为 DeptRiskSummary 数组
  const summaries: DeptRiskSummary[] = [];
  for (const [deptName, data] of deptMap) {
    // 计算风险评分：期望损失 * 漏洞数量权重
    const riskScore = data.totalExpectedLoss * Math.sqrt(data.vulnerabilityIds.size);

    // 取TOP 3漏洞
    const topVulnsWithLoss = data.topVulnerabilities
      .sort((a, b) => b.loss - a.loss)
      .slice(0, 3);

    summaries.push({
      deptName,
      totalExpectedLoss: Math.round(data.totalExpectedLoss),
      vulnerabilityCount: data.vulnerabilityIds.size,
      riskScore: Math.round(riskScore),
      topVulnerabilities: topVulnsWithLoss,
    });
  }

  return summaries;
}

/**
 * 科室风险排序
 * 按风险评分降序排列
 */
export function rankDeptsByRisk(summary: DeptRiskSummary[]): DeptRiskSummary[] {
  return [...summary].sort((a, b) => b.riskScore - a.riskScore);
}

/**
 * 格式化科室风险报告
 */
export function formatDeptRiskReport(
  summaries: DeptRiskSummary[],
  topN: number = 5
): string {
  const ranked = rankDeptsByRisk(summaries).slice(0, topN);

  if (ranked.length === 0) {
    return '暂无科室风险数据';
  }

  const lines: string[] = [];
  lines.push('━'.repeat(56));
  lines.push('  科室风险排行 (TOP ' + topN + ')');
  lines.push('━'.repeat(56));
  lines.push('  排名  科室名称          期望损失      漏洞数    风险评分');
  lines.push('  '.repeat(56).replace(/ /g, '─'));

  ranked.forEach((dept, index) => {
    const rank = String(index + 1).padStart(2);
    const name = dept.deptName.padEnd(14, '　');
    const loss = formatCurrency(dept.totalExpectedLoss).padStart(10);
    const count = String(dept.vulnerabilityCount).padStart(6);
    const score = dept.riskScore.toLocaleString('zh-CN').padStart(10);

    lines.push(`   ${rank}  ${name} ${loss}  ${count}    ${score}`);
  });

  return lines.join('\n');
}

/**
 * 获取科室风险等级
 */
export function getDeptRiskLevel(score: number, maxScore: number): string {
  const ratio = score / maxScore;
  if (ratio >= 0.7) return '高风险';
  if (ratio >= 0.3) return '中风险';
  return '低风险';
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
 * 构建科室风险热力图（SVG）
 */
export function buildDeptRiskHeatmap(
  deptSummaries: DeptRiskSummary[],
  maxScore: number
): string {
  if (deptSummaries.length === 0) {
    return '<p>暂无科室风险数据</p>';
  }

  const ranked = rankDeptsByRisk(deptSummaries).slice(0, 10); // 最多显示10个科室

  const chartWidth = 600;
  const chartHeight = 40 + ranked.length * 50;
  const labelWidth = 120;
  const barMaxWidth = chartWidth - labelWidth - 150;
  const chartPadding = { top: 20, right: 30, bottom: 20, left: 20 };

  let bars = '';
  let labels = '';
  let values = '';

  ranked.forEach((dept, index) => {
    const y = chartPadding.top + index * 50;
    const barWidth = (dept.riskScore / maxScore) * barMaxWidth;

    // 风险等级颜色
    const riskLevel = getDeptRiskLevel(dept.riskScore, maxScore);
    const barColor = riskLevel === '高风险' ? '#d32f2f' : riskLevel === '中风险' ? '#f57c00' : '#388e3c';

    // 科室名称标签
    labels += `<text x="${labelWidth - 10}" y="${y + 25}" text-anchor="end" font-size="13" fill="#333">${dept.deptName}</text>`;

    // 风险评分柱
    bars += `<rect x="${labelWidth}" y="${y + 5}" width="${barWidth}" height="30" fill="${barColor}" rx="4"/>`;

    // 数值标签
    const valueText = dept.riskScore.toLocaleString('zh-CN');
    values += `<text x="${labelWidth + barWidth + 8}" y="${y + 25}" font-size="12" fill="#333">${valueText}</text>`;

    // 漏洞数标签
    values += `<text x="${chartWidth - chartPadding.right}" y="${y + 25}" text-anchor="end" font-size="11" fill="#888">${dept.vulnerabilityCount}种漏洞</text>`;
  });

  return `<svg width="${chartWidth}" height="${chartHeight}" viewBox="0 0 ${chartWidth} ${chartHeight}">
    ${labels}
    ${bars}
    ${values}
  </svg>`;
}

/**
 * 构建科室-漏洞交叉分析表格
 */
export function buildDeptVulnCrossTable(
  deptSummaries: DeptRiskSummary[],
  vulns: VulnerabilityType[]
): string {
  if (deptSummaries.length === 0) {
    return '<p>暂无数据</p>';
  }

  const ranked = rankDeptsByRisk(deptSummaries).slice(0, 8);

  // 获取所有涉及的漏洞类型
  const allVulnIds = new Set<string>();
  for (const dept of ranked) {
    for (const tv of dept.topVulnerabilities) {
      allVulnIds.add(tv.vuln.id);
    }
  }
  const vulnList = Array.from(allVulnIds).slice(0, 6); // 最多6种漏洞

  // 构建表头
  let header = '<tr><th>科室</th>';
  for (const vulnId of vulnList) {
    const vuln = vulns.find(v => v.id === vulnId);
    const name = vuln ? (vuln.name.length > 6 ? vuln.name.substring(0, 5) + '..' : vuln.name) : vulnId;
    header += `<th>${name}</th>`;
  }
  header += '<th>合计</th></tr>';

  // 构建数据行
  let rows = '';
  for (const dept of ranked) {
    const vulnLossMap = new Map<string, number>();
    for (const tv of dept.topVulnerabilities) {
      vulnLossMap.set(tv.vuln.id, tv.loss);
    }

    rows += `<tr><td><strong>${dept.deptName}</strong></td>`;
    for (const vulnId of vulnList) {
      const loss = vulnLossMap.get(vulnId) || 0;
      if (loss > 0) {
        const riskLevel = getDeptRiskLevel(loss, dept.totalExpectedLoss);
        const colorClass = riskLevel === '高风险' ? 'risk-high' : riskLevel === '中风险' ? 'risk-medium' : 'risk-low';
        rows += `<td class="${colorClass}">${formatCurrency(loss)}</td>`;
      } else {
        rows += '<td>-</td>';
      }
    }
    rows += `<td><strong>${formatCurrency(dept.totalExpectedLoss)}</strong></td></tr>`;
  }

  return `<table>
    <thead>${header}</thead>
    <tbody>${rows}</tbody>
  </table>`;
}