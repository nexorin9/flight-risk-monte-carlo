# 飞检漏洞蒙特卡洛风险排序模拟系统

基于历年医保飞检案例的漏洞类型-频率-严重度数据，用蒙特卡洛方法模拟评估「若明天飞检，最可能被查出的漏洞」概率排序，输出TOP漏洞清单与整改优先级建议。

## 项目背景

本工具为**演练用途**，旨在帮助医务科、医保办等职能部门提前识别潜在风险点，做好自查整改。数据为基于公开飞检通报的合成数据，供参考演练。

## 核心功能

- **蒙特卡洛模拟引擎**：通过大量随机抽样，评估每种漏洞的期望损失和检出概率
- **风险评分器**：综合期望损失与紧迫度因子，计算综合风险评分
- **医院风险画像**：根据医院类型、规模、历史违规记录，个性化调整风险参数
- **HTML可视化报告**：漏洞排序表、期望损失柱状图、风险热力图、检查建议清单
- **CLI交互工具**：支持 simulate、report、db、config 等子命令

## 技术栈

- Node.js / TypeScript
- Commander.js（CLI框架）
- Chevrotain（Parser，用于配置语言）
- D3.js（数据可视化）
- fs-extra（文件系统操作）

## 快速开始

### 安装

```bash
# 克隆项目后，进入目录安装依赖
cd flight-risk-monte-carlo
npm install

# 构建 TypeScript
npm run build

# 使 CLI 全局可用（需要管理员权限或 sudo）
npm link
```

安装完成后，即可全局使用 `flight-risk` 命令。

### 基础使用示例

```bash
# 运行模拟（默认 10000 次）
flight-risk simulate

# 指定模拟次数（次数越多结果越精确，越耗时）
flight-risk simulate --trials 50000

# 使用自定义医院配置
flight-risk simulate --profile ./data/hospital-profile-example.json

# 指定随机种子（保证结果可复现）
flight-risk simulate --seed 42

# 指定输出目录
flight-risk simulate --output ./output/

# 生成 JSON 格式结果（默认同时生成 HTML 和 CSV）
flight-risk simulate --format json
```

### 进阶使用示例

```bash
# 多医院对比分析（支持通配符加载多个配置文件）
flight-risk simulate --compare "./profiles/*.json"

# 覆盖漏洞频率参数（格式：vulnId:frequency，如 V001:0.3,V002:0.5）
flight-risk simulate --freq-override "V001:0.3,V003:0.4"

# 覆盖处罚金额参数（格式：vulnId:amount）
flight-risk simulate --penalty-override "V001:50000,V002:80000"

# 跳过缓存，强制重新模拟
flight-risk simulate --no-cache

# 自定义缓存目录
flight-risk simulate --cache-dir ./cache/
```

### 报告与查询命令

```bash
# 查看漏洞数据库（列表）
flight-risk db --list

# 添加新漏洞类型（JSON 格式）
flight-risk db --add '{"id":"V016","name":"新技术名称","category":"类别","historicalFrequency":0.05}'

# 删除漏洞类型
flight-risk db --remove V016

# 导出漏洞数据库到 CSV
flight-risk db --export ./vulns.csv

# 基于已有模拟结果生成报告
flight-risk report --input ./output/risk-report.json --output ./reports/

# 用浏览器打开已有报告
flight-risk report --input ./output/risk-report.json --open
```

### 配置管理命令

```bash
# 查看当前配置
flight-risk config --get

# 查看特定配置项
flight-risk config --get hospitalName

# 设置配置项
flight-risk config --set hospitalName "XX医院"
flight-risk config --set defaultTrials 20000

# 重置配置到默认值
flight-risk config --reset

# 指定配置文件路径
flight-risk config --path ./my-config.json --get

# 使用 YAML 格式配置文件
flight-risk config --yaml --get
flight-risk config --yaml --set hospitalName "XX医院"
```

#### 配置文件格式

**JSON 格式**（默认：`~/.flight-risk/config.json`）：

```json
{
  "hospitalName": "XX医院",
  "hospitalType": "三级甲等",
  "bedCount": 800,
  "defaultTrials": 10000,
  "outputDir": "./output/",
  "cacheEnabled": true,
  "cacheExpiryDays": 7
}
```

**YAML 格式**（默认：`~/.flight-risk/config.yaml`）：

```yaml
hospitalName: XX医院
hospitalType: 三级甲等
bedCount: 800
defaultTrials: 10000
outputDir: ./output/
cacheEnabled: true
cacheExpiryDays: 7
```

#### 环境变量覆盖

支持通过环境变量覆盖配置文件中的选项，以 `FLIGHT_RISK_` 为前缀：

| 环境变量 | 对应配置项 |
|---------|-----------|
| `FLIGHT_RISK_HOSPITAL_NAME` | hospitalName |
| `FLIGHT_RISK_HOSPITAL_TYPE` | hospitalType |
| `FLIGHT_RISK_BED_COUNT` | bedCount |
| `FLIGHT_RISK_DEFAULT_TRIALS` | defaultTrials |
| `FLIGHT_RISK_OUTPUT_DIR` | outputDir |
| `FLIGHT_RISK_CACHE_ENABLED` | cacheEnabled |
| `FLIGHT_RISK_CACHE_EXPIRY_DAYS` | cacheExpiryDays |
| `FLIGHT_RISK_VULN_DB_PATH` | vulnDbPath |
| `FLIGHT_RISK_PROFILE_PATH` | profilePath |

**示例**：

```bash
# Linux/macOS
export FLIGHT_RISK_HOSPITAL_NAME="环境变量医院"
export FLIGHT_RISK_BED_COUNT=1000
flight-risk config --get

# Windows (PowerShell)
$env:FLIGHT_RISK_HOSPITAL_NAME="环境变量医院"
$env:FLIGHT_RISK_BED_COUNT=1000
flight-risk config --get

# 或直接在命令行设置（仅对该次调用有效）
FLIGHT_RISK_HOSPITAL_NAME="临时医院" flight-risk config --get
```

环境变量优先级高于配置文件，可用于容器化部署或 CI/CD 场景。

### 合成数据生成命令

生成合成医院数据，用于演示、测试和多医院对比分析。

```bash
# 生成 5 家医院的合成数据（默认）
flight-risk generate

# 生成 10 家医院数据
flight-risk generate --count 10

# 使用正态分布生成数据（更集中的分布）
flight-risk generate --count 20 --distribution normal

# 使用偏斜分布生成数据（多数小医院，少数大医院）
flight-risk generate --count 30 --distribution skewed

# 指定输出目录
flight-risk generate --output ./my-profiles/

# 指定漏洞数据库路径（用于生成历史违规记录）
flight-risk generate --vuln-db ./data/vulnerability-database.json
```

#### 分布类型说明

| 分布 | 说明 |
|------|------|
| `uniform` | 均匀分布，所有值出现概率相近（默认） |
| `normal` | 正态分布，中间值概率高，两端概率低 |
| `skewed` | 偏斜分布，小值概率高，大值概率低 |

生成的文件包含：
- 每家医院的独立 JSON 配置文件
- `summary.json` 汇总文件，包含所有生成医院的基本信息

### Web API 服务器

提供轻量 HTTP API 服务，支持程序化调用模拟功能。

```bash
# 启动 API 服务器（默认端口 3000）
npm run api:start

# 指定端口
node dist/api/server.js 8080
```

#### API 端点

| 方法 | 路径 | 说明 |
|------|------|------|
| GET | `/` | API 信息 |
| GET | `/vulns` | 获取漏洞列表 |
| POST | `/simulate` | 运行模拟 |
| GET | `/reports` | 列出所有报告 |
| GET | `/report/:id` | 获取指定报告 |
| GET | `/report/:id/html` | 获取 HTML 格式报告 |

#### API 使用示例

```bash
# 获取漏洞列表
curl http://localhost:3000/vulns

# 运行模拟（基础）
curl -X POST http://localhost:3000/simulate \
  -H "Content-Type: application/json" \
  -d '{"trials": 10000}'

# 运行模拟（完整参数）
curl -X POST http://localhost:3000/simulate \
  -H "Content-Type: application/json" \
  -d '{
    "trials": 10000,
    "seed": 42,
    "profile": {
      "hospitalName": "XX医院",
      "hospitalType": "三级甲等",
      "bedCount": 800
    },
    "freqOverride": {"V001": 0.15, "V003": 0.2},
    "penaltyOverride": {"V001": 50000}
  }'

# 获取报告
curl http://localhost:3000/report/SIM-XXXXX

# 获取 HTML 报告
curl http://localhost:3000/report/SIM-XXXXX/html
```

#### POST /simulate 请求体参数

| 参数 | 类型 | 说明 |
|------|------|------|
| `trials` | number | 模拟次数，默认 10000 |
| `seed` | number | 随机种子，保证结果可复现 |
| `profile` | object | 医院配置（可选） |
| `profile.hospitalName` | string | 医院名称 |
| `profile.hospitalType` | string | 医院类型（三级甲等/二级等） |
| `profile.bedCount` | number | 床位数 |
| `freqOverride` | object | 漏洞频率覆盖，格式 `{"V001": 0.1}` |
| `penaltyOverride` | object | 处罚金额覆盖，格式 `{"V001": 50000}` |

#### POST /simulate 响应示例

```json
{
  "simulationId": "API-XXXXXXXX",
  "timestamp": "2026-04-17T12:00:00.000Z",
  "totalTrials": 10000,
  "summary": {
    "totalExpectedLoss": 125000,
    "highestRiskVulnerability": "耗材重复计费",
    "departmentWithMostRisk": "医保办",
    "confidence": 0.95
  },
  "topRisks": [
    { "id": "V008", "name": "耗材重复计费", "category": "收费" },
    ...
  ],
  "suggestions": [...],
  "htmlReport": "<html>...</html>",
  "reportUrl": "/report/API-XXXXXXXX"
}
```

## 输出说明

运行后会在指定输出目录生成以下文件：

| 文件名 | 说明 |
|--------|------|
| `risk-report.html` | 风险评估 HTML 报告，包含漏洞排序表、期望损失柱状图、风险热力图、科室风险分析、趋势分析等可视化内容 |
| `risk-report.json` | 完整模拟结果 JSON，含每种漏洞的期望损失、检出概率、置信区间、不确定性量化数据 |
| `results.csv` | 模拟结果 CSV，含漏洞ID、名称、期望损失、检出概率、置信区间上下限 |
| `suggestions.csv` | 整改建议 CSV，含优先级、漏洞名称、建议措施、预期成本、预期风险降低 |

### CLI 输出示例

运行成功后，控制台会输出：

```
╔══════════════════════════════════════════════════════════════╗
║           飞检漏洞蒙特卡洛风险排序模拟系统                      ║
╚══════════════════════════════════════════════════════════════╝

[███████████████] 100% 模拟进度 (10000/10000)

═══════════════════════════════════════
         风险 TOP 5 漏洞排行
═══════════════════════════════════════

  #1  [高风险] 药品虚记 (V003)
      期望损失: ¥12,450  检出概率: 8.3%

  #2  [高风险] 挂床住院 (V001)
      期望损失: ¥8,200  检出概率: 6.8%

  #3  [中风险] 分解住院 (V002)
      期望损失: ¥5,600  检出概率: 4.7%
  ...

═══════════════════════════════════════
           整改优先级建议
═══════════════════════════════════════

  [!] 优先整改: V003, V001
  [~] 次要关注: V002, V005, V008
  ...

报告已生成: ./output/risk-report.html
数据已导出: ./output/results.csv
```

## 免责声明

本工具所有数据均为**基于公开飞检通报合成的模拟数据**，仅供演练、自查参考，不构成任何合规保证。实际飞检结果受多种因素影响，院方应结合实际情况判断。

---

## 支持作者

如果您觉得这个项目对您有帮助，欢迎打赏支持！
Wechat:gdgdmp
![Buy Me a Coffee](buymeacoffee.png)

**Buy me a coffee (crypto)**

| 币种 | 地址 |
|------|------|
| BTC | `bc1qc0f5tv577z7yt59tw8sqaq3tey98xehy32frzd` |
| ETH / USDT | `0x3b7b6c47491e4778157f0756102f134d05070704` |
| SOL | `6Xuk373zc6x6XWcAAuqvbWW92zabJdCmN3CSwpsVM6sd` |
