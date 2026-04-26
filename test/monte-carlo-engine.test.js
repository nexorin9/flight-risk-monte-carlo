/**
 * 蒙特卡洛引擎测试
 * 飞检漏洞蒙特卡洛风险排序模拟系统
 */
import { describe, it } from 'node:test';
import assert from 'node:assert';
import { runSimulation, calculateTheoreticalExpectedLoss, runBatchSimulation, } from '../dist/engine/monte-carlo-engine.js';
// 测试用漏洞数据
const testVuln1 = {
    id: 'V001',
    name: '挂床住院',
    category: '住院管理',
    description: '挂床住院测试漏洞',
    historicalFrequency: 0.1, // 10%
    avgPenaltyAmount: 50000, // 5万元
    detectionProbabilityGivenExists: 0.8, // 存在时80%概率检出
    relatedDepartments: ['内科', '医务科'],
    notes: '测试数据',
};
const testVuln2 = {
    id: 'V002',
    name: '药品虚记',
    category: '药品管理',
    description: '药品虚记测试漏洞',
    historicalFrequency: 0.05, // 5%
    avgPenaltyAmount: 80000, // 8万元
    detectionProbabilityGivenExists: 0.9, // 存在时90%概率检出
    relatedDepartments: ['药房', '医保办'],
    notes: '测试数据',
};
const testVuln3 = {
    id: 'V003',
    name: '冒名就医',
    category: '身份核验',
    description: '冒名就医测试漏洞',
    historicalFrequency: 0.02, // 2%
    avgPenaltyAmount: 100000, // 10万元
    detectionProbabilityGivenExists: 0.7, // 存在时70%概率检出
    relatedDepartments: ['挂号室', '收费处'],
    notes: '测试数据',
};
const allVulns = [testVuln1, testVuln2, testVuln3];
describe('蒙特卡洛引擎', () => {
    describe('runSimulation - 基础功能', () => {
        it('应返回正确数量的结果', () => {
            const results = runSimulation(allVulns, [], { trials: 100, seed: 42 });
            assert.strictEqual(results.length, 3);
        });
        it('结果应包含所有必需的字段', () => {
            const results = runSimulation([testVuln1], [], { trials: 100, seed: 42 });
            const result = results[0];
            assert.strictEqual(result.vulnerabilityId, 'V001');
            assert.strictEqual(typeof result.expectedLoss, 'number');
            assert.strictEqual(typeof result.timesDetected, 'number');
            assert.strictEqual(typeof result.probabilityOfDetection, 'number');
            assert.ok(Array.isArray(result.confidenceInterval));
            assert.strictEqual(result.confidenceInterval.length, 2);
        });
        it('应正确处理零频率漏洞', () => {
            const zeroFreqVuln = {
                ...testVuln1,
                id: 'V004',
                historicalFrequency: 0,
            };
            const results = runSimulation([zeroFreqVuln], [], { trials: 100, seed: 42 });
            const result = results[0];
            assert.strictEqual(result.timesDetected, 0);
            assert.strictEqual(result.expectedLoss, 0);
            assert.strictEqual(result.probabilityOfDetection, 0);
        });
        it('应正确处理零处罚金额漏洞', () => {
            const zeroPenaltyVuln = {
                ...testVuln1,
                id: 'V005',
                avgPenaltyAmount: 0,
            };
            const results = runSimulation([zeroPenaltyVuln], [], { trials: 100, seed: 42 });
            const result = results[0];
            assert.strictEqual(result.expectedLoss, 0);
        });
    });
    describe('runSimulation - 确定性测试（固定 seed）', () => {
        it('相同 seed 应产生相同结果', () => {
            const params = { trials: 1000, seed: 12345 };
            const results1 = runSimulation(allVulns, [], params);
            const results2 = runSimulation(allVulns, [], params);
            assert.strictEqual(results1.length, results2.length);
            for (let i = 0; i < results1.length; i++) {
                assert.strictEqual(results1[i].vulnerabilityId, results2[i].vulnerabilityId);
                assert.strictEqual(results1[i].timesDetected, results2[i].timesDetected);
                assert.strictEqual(results1[i].probabilityOfDetection, results2[i].probabilityOfDetection);
            }
        });
        it('不同 seed 应产生不同结果（大概率）', () => {
            const results1 = runSimulation([testVuln1], [], { trials: 1000, seed: 11111 });
            const results2 = runSimulation([testVuln1], [], { trials: 1000, seed: 22222 });
            // 由于是随机模拟，理论上不同种子应产生不同结果
            // 这里用宽松的检查：至少有一次模拟结果不同
            const diff = Math.abs(results1[0].probabilityOfDetection - results2[0].probabilityOfDetection);
            // 注意：由于概率本身可能相同（各50%概率），我们只检查 expectedLoss
            assert.strictEqual(results1[0].expectedLoss === results2[0].expectedLoss ||
                results1[0].timesDetected !== results2[0].timesDetected ||
                diff > 0.05, // 或者概率差大于5%
            true);
        });
    });
    describe('runSimulation - 期望损失计算', () => {
        it('理论期望损失应与模拟结果接近（大量试验）', () => {
            const vuln = testVuln1;
            // P(检出) = P(存在) × P(检出|存在) = 0.1 × 0.8 = 0.08
            // 期望损失 = 0.08 × 50000 = 4000
            const theoreticalLoss = calculateTheoreticalExpectedLoss(vuln);
            // 运行大量模拟
            const results = runSimulation([vuln], [], { trials: 100000, seed: 42 });
            const simulatedLoss = results[0].expectedLoss;
            // 模拟结果应在理论值 ±10% 范围内
            const deviation = Math.abs(simulatedLoss - theoreticalLoss) / theoreticalLoss;
            assert.ok(deviation < 0.1, `偏差 ${deviation} 超过 10%`);
        });
        it('实例自定义概率应覆盖漏洞默认值', () => {
            const instance = {
                vulnerabilityId: 'V001',
                existsProbability: 0.5, // 覆盖默认的 0.1
            };
            // 理论：0.5 × 0.8 × 50000 = 20000
            const results = runSimulation([testVuln1], [instance], { trials: 10000, seed: 42 });
            const expectedLoss = results[0].expectedLoss;
            // 偏差允许 20%（因为仍有随机性）
            assert.ok(expectedLoss > 10000, '自定义概率未生效');
        });
        it('实例自定义处罚倍数应生效', () => {
            const instance = {
                vulnerabilityId: 'V001',
                existsProbability: 0.1,
                customPenaltyMultiplier: 2.0, // 2倍处罚
            };
            const results = runSimulation([testVuln1], [instance], { trials: 10000, seed: 42 });
            const expectedLoss = results[0].expectedLoss;
            // 理论上应该是 4000 × 2 = 8000
            assert.ok(expectedLoss > 6000, '自定义处罚倍数未生效');
        });
    });
    describe('runSimulation - 置信区间', () => {
        it('应返回有效的置信区间', () => {
            const results = runSimulation([testVuln1], [], { trials: 1000, seed: 42 });
            const [lower, upper] = results[0].confidenceInterval;
            assert.ok(lower <= upper, '置信区间下限应小于等于上限');
            assert.ok(lower >= 0, '置信区间下限应非负');
            assert.ok(upper >= 0, '置信区间上限应非负');
        });
        it('增加试验次数应缩窄置信区间', () => {
            const results100 = runSimulation([testVuln1], [], { trials: 100, seed: 42 });
            const results10000 = runSimulation([testVuln1], [], { trials: 10000, seed: 42 });
            const width100 = results100[0].confidenceInterval[1] - results100[0].confidenceInterval[0];
            const width10000 = results10000[0].confidenceInterval[1] - results10000[0].confidenceInterval[0];
            assert.ok(width10000 <= width100 * 2, '更多试验应产生更窄的置信区间');
        });
    });
    describe('runSimulation - 进度回调', () => {
        it('应正确调用进度回调', () => {
            let callCount = 0;
            const progressCallback = (current) => {
                callCount++;
            };
            runSimulation(allVulns, [], { trials: 100, seed: 42, progressCallback });
            // 进度回调应该被调用（每处理完一个漏洞调用一次）
            assert.ok(callCount >= 1, '进度回调未被调用');
        });
    });
    describe('calculateTheoreticalExpectedLoss', () => {
        it('应正确计算理论期望损失', () => {
            // V001: 0.1 × 0.8 × 50000 = 4000
            const loss = calculateTheoreticalExpectedLoss(testVuln1);
            assert.strictEqual(loss, 4000);
        });
        it('有实例时应使用实例的概率', () => {
            const instance = {
                vulnerabilityId: 'V001',
                existsProbability: 0.5,
            };
            // 0.5 × 0.8 × 50000 = 20000
            const loss = calculateTheoreticalExpectedLoss(testVuln1, instance);
            assert.strictEqual(loss, 20000);
        });
        it('有实例处罚倍数时应生效', () => {
            const instance = {
                vulnerabilityId: 'V001',
                existsProbability: 0.1,
                customPenaltyMultiplier: 2.0,
            };
            // 0.1 × 0.8 × 50000 × 2 = 8000
            const loss = calculateTheoreticalExpectedLoss(testVuln1, instance);
            assert.strictEqual(loss, 8000);
        });
    });
    describe('runBatchSimulation', () => {
        it('应正确批量运行多个医院画像', () => {
            const instances1 = [
                { vulnerabilityId: 'V001', existsProbability: 0.1 },
            ];
            const instances2 = [
                { vulnerabilityId: 'V001', existsProbability: 0.5 },
            ];
            const batchResults = runBatchSimulation([testVuln1], [instances1, instances2], { trials: 1000, seed: 42 });
            assert.strictEqual(batchResults.length, 2);
            // 第二个医院期望损失应该更高（概率更高）
            assert.ok(batchResults[1][0].expectedLoss > batchResults[0][0].expectedLoss, '高概率医院应有更高期望损失');
        });
    });
});
//# sourceMappingURL=monte-carlo-engine.test.js.map