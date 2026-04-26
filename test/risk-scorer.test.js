/**
 * 风险评分器测试
 * 飞检漏洞蒙特卡洛风险排序模拟系统
 */
import { describe, it } from 'node:test';
import assert from 'node:assert';
import { calculateExpectedLoss, calculateRiskScore, getUrgencyFactor, rankVulnerabilities, generateRemediationSuggestions, calculateOverallRiskScore, } from '../dist/engine/risk-scorer.js';
// 测试用漏洞数据
const testVuln1 = {
    id: 'V001',
    name: '挂床住院',
    category: '住院管理',
    description: '挂床住院测试漏洞',
    historicalFrequency: 0.1,
    avgPenaltyAmount: 50000,
    detectionProbabilityGivenExists: 0.8,
    relatedDepartments: ['内科', '医务科'],
    notes: '测试数据',
};
const testVuln2 = {
    id: 'V002',
    name: '药品虚记',
    category: '药品管理',
    description: '药品虚记测试漏洞',
    historicalFrequency: 0.05,
    avgPenaltyAmount: 80000,
    detectionProbabilityGivenExists: 0.9,
    relatedDepartments: ['药房', '医保办'],
    notes: '测试数据',
};
const testVuln3 = {
    id: 'V003',
    name: '冒名就医',
    category: '身份核验',
    description: '冒名就医测试漏洞',
    historicalFrequency: 0.02,
    avgPenaltyAmount: 100000,
    detectionProbabilityGivenExists: 0.7,
    relatedDepartments: ['挂号室', '收费处'],
    notes: '测试数据',
};
const allVulns = [testVuln1, testVuln2, testVuln3];
// 测试用模拟结果
const mockResults = [
    {
        vulnerabilityId: 'V001',
        expectedLoss: 4000,
        timesDetected: 80,
        probabilityOfDetection: 0.08,
        confidenceInterval: [0, 50000],
    },
    {
        vulnerabilityId: 'V002',
        expectedLoss: 3600,
        timesDetected: 45,
        probabilityOfDetection: 0.045,
        confidenceInterval: [0, 80000],
    },
    {
        vulnerabilityId: 'V003',
        expectedLoss: 1400,
        timesDetected: 14,
        probabilityOfDetection: 0.014,
        confidenceInterval: [0, 100000],
    },
];
describe('风险评分器', () => {
    describe('calculateExpectedLoss', () => {
        it('应正确提取期望损失', () => {
            const loss = calculateExpectedLoss(mockResults[0]);
            assert.strictEqual(loss, 4000);
        });
        it('应正确处理零损失', () => {
            const zeroResult = {
                vulnerabilityId: 'V001',
                expectedLoss: 0,
                timesDetected: 0,
                probabilityOfDetection: 0,
                confidenceInterval: [0, 0],
            };
            assert.strictEqual(calculateExpectedLoss(zeroResult), 0);
        });
    });
    describe('calculateRiskScore', () => {
        it('默认紧迫度因子应为 1.0', () => {
            const score = calculateRiskScore(mockResults[0]);
            assert.strictEqual(score, 4000);
        });
        it('自定义紧迫度因子应生效', () => {
            const score = calculateRiskScore(mockResults[0], 1.5);
            assert.strictEqual(score, 6000); // 4000 * 1.5
        });
        it('零紧迫度因子应返回零', () => {
            const score = calculateRiskScore(mockResults[0], 0);
            assert.strictEqual(score, 0);
        });
    });
    describe('getUrgencyFactor', () => {
        it('挂床住院应有紧迫度因子 1.2', () => {
            const factor = getUrgencyFactor(testVuln1);
            assert.strictEqual(factor, 1.2);
        });
        it('药品虚记应有紧迫度因子 1.5', () => {
            const factor = getUrgencyFactor(testVuln2);
            assert.strictEqual(factor, 1.5);
        });
        it('冒名就医应有紧迫度因子 1.5', () => {
            const factor = getUrgencyFactor(testVuln3);
            assert.strictEqual(factor, 1.5);
        });
        it('未知漏洞类型应返回默认因子 1.0', () => {
            const unknownVuln = {
                ...testVuln1,
                id: 'V999',
                name: '未知漏洞',
            };
            const factor = getUrgencyFactor(unknownVuln);
            assert.strictEqual(factor, 1.0);
        });
    });
    describe('rankVulnerabilities', () => {
        it('应按风险评分降序排列', () => {
            const ranked = rankVulnerabilities(mockResults, allVulns, 3);
            assert.strictEqual(ranked.length, 3);
            assert.strictEqual(ranked[0].id, 'V001'); // 期望损失 4000 * 1.2 = 4800
            assert.strictEqual(ranked[1].id, 'V002'); // 期望损失 3600 * 1.5 = 5400 (最高)
            assert.strictEqual(ranked[2].id, 'V003'); // 期望损失 1400 * 1.5 = 2100
        });
        it('应只返回 topN 个结果', () => {
            const ranked = rankVulnerabilities(mockResults, allVulns, 2);
            assert.strictEqual(ranked.length, 2);
        });
        it('topN 大于结果数量时应返回全部', () => {
            const ranked = rankVulnerabilities(mockResults, allVulns, 10);
            assert.strictEqual(ranked.length, 3);
        });
        it('空结果列表应返回空数组', () => {
            const ranked = rankVulnerabilities([], allVulns, 5);
            assert.strictEqual(ranked.length, 0);
        });
        it('V002 应该排在最前面（3600*1.5=5400 > 4000*1.2=4800）', () => {
            const ranked = rankVulnerabilities(mockResults, allVulns, 1);
            assert.strictEqual(ranked[0].id, 'V002');
        });
    });
    describe('generateRemediationSuggestions', () => {
        it('应生成正确数量的整改建议', () => {
            const ranked = rankVulnerabilities(mockResults, allVulns, 3);
            const suggestions = generateRemediationSuggestions(ranked);
            assert.strictEqual(suggestions.length, 3);
        });
        it('整改建议应包含所有必需字段', () => {
            const ranked = rankVulnerabilities(mockResults, allVulns, 1);
            const suggestions = generateRemediationSuggestions(ranked);
            const suggestion = suggestions[0];
            assert.strictEqual(typeof suggestion.vulnerabilityId, 'string');
            assert.strictEqual(typeof suggestion.vulnerabilityName, 'string');
            assert.strictEqual(typeof suggestion.priority, 'number');
            assert.strictEqual(typeof suggestion.suggestion, 'string');
            assert.strictEqual(typeof suggestion.estimatedCost, 'number');
            assert.strictEqual(typeof suggestion.expectedRiskReduction, 'number');
        });
        it('优先级应从 1 开始', () => {
            const ranked = rankVulnerabilities(mockResults, allVulns, 3);
            const suggestions = generateRemediationSuggestions(ranked);
            assert.strictEqual(suggestions[0].priority, 1);
            assert.strictEqual(suggestions[1].priority, 2);
            assert.strictEqual(suggestions[2].priority, 3);
        });
        it('预估整改成本应为正数', () => {
            const ranked = rankVulnerabilities(mockResults, allVulns, 3);
            const suggestions = generateRemediationSuggestions(ranked);
            for (const s of suggestions) {
                assert.ok(s.estimatedCost > 0, '整改成本应为正数');
            }
        });
        it('预期风险降低应在合理范围内', () => {
            const ranked = rankVulnerabilities(mockResults, allVulns, 3);
            const suggestions = generateRemediationSuggestions(ranked);
            for (const s of suggestions) {
                assert.ok(s.expectedRiskReduction >= 0 && s.expectedRiskReduction <= 1, '风险降低应在 [0, 1] 范围内');
            }
        });
        it('空输入应返回空数组', () => {
            const suggestions = generateRemediationSuggestions([]);
            assert.strictEqual(suggestions.length, 0);
        });
        it('整改建议文本应包含相关科室', () => {
            const ranked = rankVulnerabilities(mockResults, allVulns, 1);
            const suggestions = generateRemediationSuggestions(ranked);
            // 建议文本应提及科室
            assert.ok(suggestions[0].suggestion.includes('医务科') ||
                suggestions[0].suggestion.includes('内科'), '建议文本应包含相关科室');
        });
    });
    describe('calculateOverallRiskScore', () => {
        it('应正确计算整体风险评分', () => {
            const overallScore = calculateOverallRiskScore(mockResults, allVulns);
            // V001: 4000 * 1.2 = 4800
            // V002: 3600 * 1.5 = 5400
            // V003: 1400 * 1.5 = 2100
            // 总计: 12300
            assert.strictEqual(overallScore, 12300);
        });
        it('空结果应返回零', () => {
            const overallScore = calculateOverallRiskScore([], allVulns);
            assert.strictEqual(overallScore, 0);
        });
        it('应正确处理未知的漏洞类型', () => {
            const unknownResult = [
                {
                    vulnerabilityId: 'V999',
                    expectedLoss: 5000,
                    timesDetected: 10,
                    probabilityOfDetection: 0.1,
                    confidenceInterval: [0, 50000],
                },
            ];
            const overallScore = calculateOverallRiskScore(unknownResult, allVulns);
            // 未知漏洞使用默认因子 1.0
            assert.strictEqual(overallScore, 5000);
        });
    });
});
//# sourceMappingURL=risk-scorer.test.js.map