# ChainLab —— AI 辅助的区块链简易实现与安全分析

> **课程项目**：《应用密码技术》期末大作业 · 选题 28（挑战层）  
> **汇报小组**：2024网络工程 · 迪力亚尔-艾尼瓦尔（组长）、朱家豪、姚安捷  
> **技术栈**：Python 3.12 · FastAPI · Uvicorn · Pydantic v2 · ECDSA (`SECP256k1`) · 原生 HTML5 / CSS3 / ES6+ JS / SVG

**ChainLab** 是一个面向应用密码学教学与安全攻防演示的全栈区块链系统。项目从零实现了完整的密码学基础原语、账户状态机与 PoW 共识引擎，内置 **4 类经典区块链攻击与防御双模式对照演练**，并提供零外部前端构建依赖的可视化单页控制台，同时完整记录了 **7 项「AI 初始代码缺陷 → 人工安全审计修复」** 闭环案例（`AUDIT-01 ~ AUDIT-07`）。

### 核心交付物直达导航

| 交付类别 | 文件说明 | 点击直达 |
| :--- | :--- | :--- |
| **实验报告（Word）** | 按课程论文模板排版的正式可编辑报告（含封面分工、正文、参考文献及完整附录 A） | [2024网络工程-学号-迪力亚尔-艾尼瓦尔-AI辅助的区块链简易实现与安全分析.docx](docs/2024网络工程-学号-迪力亚尔-艾尼瓦尔-AI辅助的区块链简易实现与安全分析.docx) |
| **实验报告（PDF）** | 与 Word 同步的 A4 排版预览稿（含 18 幅高清图表与截图、13 张三线表） | [2024网络工程-学号-迪力亚尔-艾尼瓦尔-AI辅助的区块链简易实现与安全分析.pdf](docs/2024网络工程-学号-迪力亚尔-艾尼瓦尔-AI辅助的区块链简易实现与安全分析.pdf) |
| **实验报告（Markdown）** | 报告纯文本主稿，便于检索与修订 | [docs/dev/选题28_实验报告.md](docs/dev/选题28_实验报告.md) |
| **答辩 PPT（PPTX）** | 16:9 宽屏 15 页答辩演示文稿（含架构图、实机截图、攻防对照、AUDIT-01~07 闭环与演讲备注） | [2024网络工程-学号-迪力亚尔-艾尼瓦尔-AI辅助的区块链简易实现与安全分析_答辩PPT.pptx](ppt/2024网络工程-学号-迪力亚尔-艾尼瓦尔-AI辅助的区块链简易实现与安全分析_答辩PPT.pptx) |
| **答辩演讲脚本** | 3 人分工时间安排、P1–P15 逐页口播脚本与高频 Q&A 备答 | [ppt/答辩大纲与演讲脚本.md](ppt/答辩大纲与演讲脚本.md) |
| **AI 对话记录（PDF）** | L1 完整原始时间戳对话导出档案（5 轮真实开发会话全量记录） | [docs/AI协作对话全过程记录.pdf](docs/AI协作对话全过程记录.pdf) |
| **AI 对话记录（MD）** | L1 原始时间戳对话 Markdown 导出档案 | [docs/dev/AI协作对话全过程记录.md](docs/dev/AI协作对话全过程记录.md) |
| **开发与交付清单** | 阶段一至阶段八全流程进度清单 | [docs/dev/任务清单.md](docs/dev/任务清单.md) |

---

## 一、核心功能与密码学设计

### 1. 密码学基础层（`src/crypto/`）
- **确定性序列化与双 SHA-256（`hash_utils.py`）**：强制 `sort_keys=True`、紧凑分隔符及 `Decimal` 规整化，消除跨环境哈希漂移；使用 $\text{SHA256}(\text{SHA256}(m))$ 对齐比特币抗长度扩展攻击设计；PoW 难度判定同时校验 64 位小写十六进制格式与前导零目标；内置 256-bit 汉明距离雪崩度量。
- **SECP256k1 钱包与数字签名（`wallet.py`）**：支持随机密钥生成、私钥导入恢复与确定性演示种子派生；采用 **RFC6979 确定性签名** 消除随机数 $k$ 复用风险，签验双端强制 **Low-S 规范化**（$1 \le s \le N/2$）防交易延展性；钱包地址采用 `BC1` 前缀 + 22 位公钥摘要 + 4 位双哈希校验码，验签强制校验 `derive_address(public_key) == sender`。
- **域分离 Merkle 树与 SPV 证明（`merkle.py`）**：参照 RFC 6962 为叶子节点加 `0x00` 前缀、内部节点加 `0x01` 前缀防范第二原像攻击；完整保留分层节点结构 `levels` 用于前端 SVG 二叉树可视化；支持单笔交易存在性证明（Merkle Proof）生成与无状态独立轻节点验真。

### 2. 区块链核心引擎（`src/core/`）
- **头体分离数据模型（`models.py`）**：`Transaction` 内部全程采用 `Decimal` 精确运算，杜绝浮点精度误差与负值/NaN/bool 边界漏洞；`signing_payload()` 严格覆盖 `sender`、`recipient`、`amount`、`timestamp`、`nonce`、`public_key` 六大核心字段；`BlockHeader` 与交易体分离。
- **状态机与 Mempool 六重入池校验（`blockchain.py`）**：
  1. 严格正数 `Decimal` 金额校验，禁止外部提交伪造 `COINBASE` 交易；
  2. 发送方与接收方地址格式及内置校验码检查（禁止自转）；
  3. 公钥派生地址与 `sender` 强绑定；
  4. `tx_id` 双哈希一致性与 ECDSA Low-S 数学验签；
  5. 发送方 `nonce` 严格递增与同 Nonce 冲突拦截；
  6. 结合 Mempool Pending 锁定余额校验可用资金，阻断同池双花。
- **PoW 挖矿、全链八重校验与快照持久化**：支持手动难度（`d = 1 ~ 5`）与可选动态难度调节；全链校验逐块验证高度索引、前序链接、区块头重算哈希、PoW 达标、域分离 Merkle Root、Coinbase 唯一性与奖励上限、全量交易签验与余额/Nonce 重放及可选时间戳合规性；`export_json()` / `load_json()` 在恢复快照前强制运行全链校验，拒绝任何篡改快照。

### 3. 四类安全攻击与防御双模式对照（`src/security/`）

所有演练均在真实密码学沙箱中执行，支持同屏对比 **「防御关闭（攻击成功）」 vs 「防御开启（防御拦截）」**：

| 编号 | 攻击类型 | 模块文件 | 防御关闭（攻击成功） | 防御开启（防御拦截） |
| :---: | :--- | :--- | :--- | :--- |
| **T3.1** | 历史区块篡改 | `tamper_attack.py` | 直接改写历史交易金额，关闭校验时静默展示伪造账本 | 全链八重校验精准定位受损高度，展示 ~50% SHA-256 雪崩效应与级联断链（支持同步展示链回看红标断链） |
| **T3.2** | 51% 算力攻击 | `attack_51.py` | 占算力优势的攻击者从分叉点挖出更长私有链，按纯最长链原则触发 Reorg 抹除商户交易 | 启用 **最小确认深度阈值 + 关键高度不可逆检查点（Checkpoint）**，拒绝跨检查点深度重组 |
| **T3.3** | 双花攻击 | `double_spend.py` | 关闭 Nonce 冲突检查与 Pending 余额锁定，同 Nonce 两笔超额交易双双入池 | 启用 **严格递增 Nonce + 同 Nonce 冲突拦截 + Pending 余额实时锁定**，第二笔冲突交易入口即时拒绝 |
| **T3.4** | 时间戳篡改攻击 | `timestamp_attack.py` | 恶意构造极端过去或未来时间戳区块并完成 PoW 上链，干扰动态难度窗口 | 启用 **中位时间过去值（MTP，前 11 块中位数）下限 + `+2h` 最大未来漂移上限**，协议层拒绝非法区块 |

### 4. 可视化单页控制台（`src/web/static/`）
- **区块浏览器**：横向链式卡片拓扑（有效绿 / 篡改红）、一键全链校验、JSON 快照导出与导入验真、一键重置演示链、区块头详情与原生 **SVG Merkle 二叉树 + SPV 独立正反验真**。
- **钱包与挖矿**：ECDSA 钱包管理（脱敏私钥点击显隐）、签名转账签发与回显、Mempool 待打包队列、难度 `1~5` 分段调节与一键 PoW 挖矿统计仪表盘。
- **攻防演练控制台**：4 类攻击参数配置与左右对称双栏对照（逐字符雪崩对比、双轨分叉 SVG 图、双花锁定进度条、时间戳合法窗刻度轴及分步时间线日志）。
- **AI 系统安全评价页**：展示 5 大安全维度评分、核心模块攻击面防御矩阵、`AUDIT-01 ~ AUDIT-07` 左红右绿代码 Diff 对比以及系统局限性与工程改进建议。

---

## 二、项目目录结构

```text
FinalExam/
├── README.md                              # 项目说明与交付物直达导航
├── demand/                                # 课程大作业要求与论文格式模板
├── docs/                                  # 最终导出交付文档（docx/pdf）与开发文档子目录
│   ├── 2024网络工程-学号-迪力亚尔-艾尼瓦尔-AI辅助的区块链简易实现与安全分析.docx
│   ├── 2024网络工程-学号-迪力亚尔-艾尼瓦尔-AI辅助的区块链简易实现与安全分析.pdf
│   ├── AI协作对话全过程记录.pdf           # L1 完整原始时间戳对话 PDF 导出档案
│   ├── dev/                               # 开发过程文档与 Markdown 源稿
│   │   ├── 交付清单与项目规划.md
│   │   ├── 任务清单.md
│   │   ├── 技术栈与功能详细规划.md
│   │   ├── UI样式与前端原型设计方案.md
│   │   ├── 代码注释与来源标注规范.md
│   │   ├── 选题28_实验报告.md
│   │   └── AI协作对话全过程记录.md
│   ├── figures/                           # 论文架构/协议/基准图表及 5 张 AI 对话截图
│   │   ├── fig2_1_architecture.png
│   │   ├── fig3_1_tx_block_flow.png
│   │   ├── fig3_2_pow_merkle_seq.png
│   │   ├── fig3_3_attack_defense.png
│   │   ├── fig5_7_pow_latency.png
│   │   ├── fig5_8_pow_attempts.png
│   │   └── figA_1_chat_s1.png ~ figA_5_chat_s5.png
│   └── benchmark/                         # 性能基准数据、审计报告与 300 DPI 图表
│       ├── pow_benchmark.csv
│       ├── pow_benchmark.json
│       ├── pow_difficulty_vs_time.png
│       ├── pow_attempts_vs_theory.png
│       └── comment_audit_report.json
├── ppt/                                   # 答辩演示文稿、演讲脚本与高清截图素材
│   ├── 2024网络工程-学号-迪力亚尔-艾尼瓦尔-AI辅助的区块链简易实现与安全分析_答辩PPT.pptx
│   ├── 答辩大纲与演讲脚本.md
│   └── assets/                            # Web 控制台 7 张 2x 实机高清运行截图
│       └── ui_01_explorer_merkle.png ~ ui_07_ai_security_report.png
└── src/                                   # 核心源码、脚本与自动化测试
    ├── requirements.txt                   # Python 依赖清单
    ├── run.py                             # 一键启动脚本
    ├── crypto/                            # 密码学基础层
    │   ├── hash_utils.py                  # 规范化 JSON、双 SHA-256、PoW 校验、雪崩度量
    │   ├── wallet.py                      # SECP256k1 钱包、地址校验、RFC6979 + Low-S 签验
    │   └── merkle.py                      # 域分离 Merkle 树与 SPV 存在性证明
    ├── core/                              # 区块链核心引擎
    │   ├── models.py                      # Transaction、BlockHeader、Block 模型
    │   └── blockchain.py                  # 状态机、Mempool、PoW 挖矿、全链校验、持久化
    ├── security/                          # 攻防模拟与 AI 安全评价数据
    │   ├── base.py                        # 统一攻防输出模型 StepLog / SimulationResult
    │   ├── tamper_attack.py               # T3.1 历史区块篡改
    │   ├── attack_51.py                   # T3.2 51% 算力攻击
    │   ├── double_spend.py                # T3.3 双花攻击
    │   ├── timestamp_attack.py            # T3.4 时间戳篡改攻击
    │   └── ai_security_report.json        # 结构化 AI 系统安全评价定稿
    ├── web/                               # FastAPI 后端与原生前端控制台
    │   ├── schemas.py                     # Pydantic v2 请求校验模型
    │   ├── app.py                         # 全量 REST API 路由与静态页面托管
    │   └── static/                        # 原生 HTML5 / CSS3 / JS / SVG 单页控制台
    ├── scripts/                           # 实验与质量审计脚本
    │   ├── benchmark_pow.py               # PoW 难度基准测试与 300 DPI 图表绘制
    │   └── audit_comments.py              # 源码注释与来源标注自动化检查
    └── tests/                             # pytest 自动化测试套件
        ├── test_crypto.py
        ├── test_blockchain.py
        ├── test_security_attacks.py
        └── test_api.py
```

---

## 三、环境配置与快速启动

### 1. 环境要求
- Python 3.10+（已在 Python 3.12.13 下完整验证）
- 推荐使用 [`uv`](https://docs.astral.sh/uv/) 管理虚拟环境，也可使用标准 `venv + pip`

### 2. 安装依赖

**方式 A：使用 `uv`（推荐，项目已预建 `.venv`）**
```bash
cd FinalExam
uv venv .venv
uv pip install --python .venv/bin/python -r src/requirements.txt
```

**方式 B：使用标准 `venv + pip`**
```bash
cd FinalExam
python3 -m venv .venv
source .venv/bin/activate
pip install -r src/requirements.txt
```

### 3. 一键启动服务

```bash
cd FinalExam
.venv/bin/python src/run.py --host 127.0.0.1 --port 8000
```

> 若本地 `8000` 端口已被占用，可通过 `--port` 指定其他端口（例如 `--port 8028`）；开发调试可附加 `--reload`。

启动成功后，在浏览器访问：
- **Web 可视化控制台**：`http://127.0.0.1:8000/`
- **Swagger OpenAPI 交互文档**：`http://127.0.0.1:8000/docs`

---

## 四、REST API 接口一览

| 分组 | 方法与路径 | 功能说明 |
| :--- | :--- | :--- |
| **链与节点** | `GET /api/status` | 获取链高度、当前难度、Mempool 交易数、钱包数、最新哈希与完整性状态 |
| | `GET /api/chain` / `GET /api/blocks/{index}` | 获取全链区块及校验报告 / 查询单个区块详情 |
| | `GET /api/chain/validate` | 显式触发全链八重完整性校验（支持 `?check_timestamps=true`） |
| | `POST /api/chain/reset` | 重置为干净的 4 区块初始演示链与 4 个默认测试账户 |
| | `GET /api/chain/export` / `POST /api/chain/import` | 导出全链 JSON 快照 / 经全链完整性校验后恢复快照（拒绝篡改快照） |
| **钱包与挖矿** | `POST /api/wallets` / `GET /api/wallets` / `GET /api/wallets/{address}` | 创建 SECP256k1 钱包、列出全部账户及单账户余额/锁定额/Nonce |
| | `POST /api/transactions` | 自动签名或校验外部预签名交易并经六重校验提交入池 |
| | `GET /api/mempool` | 查看当前交易池待打包队列 |
| | `POST /api/mine` | 指定矿工打包 Mempool 并执行真实 PoW 挖矿 |
| | `PUT /api/difficulty` | 调节 PoW 静态难度（1–5）或开关动态难度调节 |
| **Merkle 证明** | `GET /api/blocks/{index}/merkle` | 获取指定区块完整域分离 Merkle 树分层节点 |
| | `GET /api/merkle/proof/{tx_id}` | 按交易哈希生成 SPV Merkle Proof 路径 |
| | `GET /api/blocks/{index}/merkle/proof/{tx_index}` | 按区块高度与交易下标生成 SPV Merkle Proof |
| | `POST /api/merkle/verify` | 独立无状态 SPV 验真（支持 `tamper_demo=true` 演示验真失败） |
| **攻防演练** | `POST /api/security/tamper` | T3.1 历史区块篡改与雪崩效应演示（支持 `apply_to_live_chain`） |
| | `POST /api/security/attack-51` | T3.2 51% 算力攻击与确认数/检查点防御模拟 |
| | `POST /api/security/double-spend` | T3.3 同 Nonce 双花攻击与池锁防御模拟 |
| | `POST /api/security/timestamp-attack` | T3.4 过去/未来时间戳操纵与 MTP/漂移防御模拟 |
| **AI 安全评价** | `GET /api/security/ai-report` | 返回结构化安全维度评级、攻击面矩阵与 `AUDIT-01 ~ 07` 修复对比 |

---

## 五、测试、审计与性能基准复现

### 1. 运行自动化测试套件
```bash
PYTHONPATH=src .venv/bin/pytest -v src/tests
```
当前全部 **22 项单元与端到端集成测试** 均通过，覆盖密码学原语、Merkle 证明、Mempool 六重校验、全链篡改定位、快照导出导入、4 类攻防正反路径及全量 FastAPI 接口。

### 2. 运行代码注释与来源标注审计
```bash
.venv/bin/python src/scripts/audit_comments.py
```
审计结果摘要（已导出至 `docs/benchmark/comment_audit_report.json`）：
- Python 源码文件数：**23 个**（总计 **4,395 行**，含 **651 行中文行内注释**）
- 文件头规范合规率：**23 / 23（100%）**
- 函数级来源标注覆盖率：**138 / 138（100%）**，含 `[AI-Generated]` 141 处、`[Human-Audited & Fixed]` 64 处

### 3. 复现 PoW 难度性能基准与高清图表
```bash
.venv/bin/python src/scripts/benchmark_pow.py
```
实测基准数据（单核 Python 双 SHA-256，约 **112k H/s**）：

| 难度 `d` | 采样轮数 | 平均耗时 (ms) | 中位数耗时 (ms) | 实测平均尝试次数 | 理论期望 $16^d$ | 偏差 |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| 1 | 20 | 0.17 | 0.17 | 17.7 | 16 | +10.62% |
| 2 | 20 | 1.99 | 1.56 | 222.1 | 256 | -13.24% |
| 3 | 20 | 42.55 | 28.51 | 4,737.0 | 4,096 | +15.65% |
| 4 | 20 | 525.83 | 374.26 | 58,859.3 | 65,536 | -10.19% |
| 5 | 5 | 5,801.78 | 5,361.96 | 652,189.8 | 1,048,576 | -37.80% |

生成的 300 DPI 论文配图位于 `docs/benchmark/pow_difficulty_vs_time.png` 与 `docs/benchmark/pow_attempts_vs_theory.png`。

---

## 六、代码来源标注与教学边界说明

- **来源标注约定**：所有源码均按 [docs/dev/代码注释与来源标注规范.md](docs/dev/代码注释与来源标注规范.md) 标注 `[AI-Generated]`、`[Human-Audited & Fixed]`（附缺陷编号 `AUDIT-01 ~ AUDIT-07` 与修订原理）或 `[Human-Written]`。
- **教学原型边界**：本项目面向密码学原理与区块链攻防教学演示，采用单进程内存状态机 + JSON 快照持久化，默认测试账户私钥在服务端内存中托管以支持一键签发与脱敏展示；请勿直接将本教学演示代码用于真实金融资产或生产环境。
