# OMNI-SADA 全域安全攻防智能体

> 项目：OMNI-Domain Security Attack-Defense Agent  
> 组织：瑾域安全实验室  
> 平台名称：OMNI-SADA 全域安全攻防智能体  
> 作者：Maurice  
> 当前版本：1.01

OMNI-SADA 是一套面向授权安全测试的全域安全攻防智能体，采用“SKILL.md 主入口路由 + 四份外置完整版提示词 + 70 文件按需加载知识库 + 可选 Nday 情报数据包”的四层解耦架构——四份提示词分别覆盖 Web/API 渗透测试、微信小程序审计、SRC 漏洞赏金与九语言源码白盒审计四大正式入口，并将真实乙方安全服务循环（侦察→深测→复核→报告→复测）固化为 zc1-zc5 五阶段 × R1-R5 五轮递进（广度→深度→拓展→极限→定稿）× D0 及自动 D1-D3 候选驱动追测的可执行合同。

**其核心创新在于：**

- **① 证据化反幻觉体系**——四态发现纪律（CONFIRMED/SUPPORTED/PENDING/REJECTED）、`SRC_SCORE >= 7` 报告硬门与零状态交付契约相互咬合，“指纹→NVD/CISA KEV/EPSS 核验→无害验证”强制流水杜绝扫描器命中即报洞与虚构 CVE，无确认漏洞时如实交付补证路径，绝不静默丢弃；
- **② 工程化合规治理**——EXACT_URL 等 7 种范围模式硬门禁止自动扩大，只读、最小影响、验证存在性即止的请求礼仪与生产口令测试门把攻防自主性约束在授权边界内，全部安全硬门不得移除或绕过；
- **③ 自演进质量闭环**——SL-0 任务内纠偏 → R5 复盘 → 跨任务晋升门的三级学习机制，配合 53 文件 SRC 交付契约、行为评测器与索引/镜像一致性校验链，让每一次实战修复都沉淀为可复用规范。

兼容 Agent Skills 开放格式，可在 **ZCode**、OpenCode、Claude Code、Codex、TRAE 等客户端直接安装使用。

![OMNI-SADA 全域安全攻防智能体架构总览](https://norah.oss-cn-hangzhou.aliyuncs.com/SEC_NoteBook/20261203022018.svg)

## 核心能力

| 能力域 | 说明 |
|---|---|
| Web/API 渗透测试 | 23 大类漏洞覆盖、端口—目录—备份分阶段发现、软 404 基线、业务逻辑与现代协议 |
| 微信小程序审计 | 主/分包、云开发、云函数、WebView、openid/session_key、支付与服务端对照 |
| 源码白盒审计 | Java/.NET/PHP/Go/Python/Node.js/C++/Ruby/Rust 九语言 Sink、Source→Sink 数据流、运行反证 |
| SRC/赏金挖掘 | 多平台资产发现、四态发现模型、`SRC_SCORE >= 7` 硬门、平台政策快照、证据门 |
| 18 个扩展方向 | 取证、红队/AD、云、移动、逆向、密码、IoT、二进制、CTF、威胁情报、合规、DevSecOps、区块链、免杀研究、JS 逆向、AI/LLM 安全、DFIR/蓝队、AI 驱动渗透 |
| 可选 Nday 数据层 | 官方 NVD/CISA KEV/EPSS + 指纹 + 模板候选召回；缺包自动回退内置 reference |

## 合法使用声明（必读）

- **使用者自行承诺合法授权**：使用本项目的每个人须自行承诺，其提交的每个测试目标均已获得合法授权（客户委托、SRC 平台授权、漏洞赏金项目、自有资产、CTF 竞赛环境或授权测试环境），并对该承诺独立承担全部责任。
- 本项目仅用于**授权范围内的安全测试、防御验证与安全研究**；测试遵循只读、最小影响、验证存在性即止原则，禁止破坏性操作、真实资金操作与拒绝服务。
- 项目内置的安全硬门（生产口令测试门、范围模式、四态确认门）不得被移除或绕过。
- 本项目按"现状"提供，不附任何担保；因使用本工具进行未授权测试而产生的一切法律责任由使用者自行承担。

## 仓库结构

```text
OMNI-SADA/
├── README.md                     ← 本说明指南
├── LICENSE                       ← MIT 许可证
├── NOTICE.md                     ← 上游知识来源与致谢
├── docs/
│   └── omni-sada-architecture.svg ← 架构总览图
├── OMNI-SADA提示词模板.txt         ← Web/API 完整版提示词
├── OMNI-SADA-WXMP-提示词模板.txt   ← 微信小程序完整版提示词
├── OMNI-SADA-CR-提示词模板.txt     ← 源码白盒完整版提示词
├── OMNI-SADA-SRC-提示词模板.txt    ← SRC/赏金完整版提示词
└── omni-sada/                    ← Skill 本体（正式基准）
    ├── SKILL.md                 ← 869 行：26 条行为准则 + zc1-zc5 + 五轮动作
    ├── references/              ← 70 个知识文件
    ├── indexes/                 ← 9 个可重建导航/质量/审计索引
    └── scripts/                 ← 18 个查询、构建、审查、评测脚本
```

四份外置提示词适合一次性粘贴给 Agent 使用；`references/prompt-combined.md` 保留四份完整版的逐字镜像，因此只分发 `omni-sada/` 目录时功能不受影响。

## 安装与兼容性

将完整 `omni-sada/` 目录复制到客户端支持的 skills 目录。优先使用 `.agents/skills/` 作为跨客户端共享位置；**不要只复制 `SKILL.md`**，否则 references 和验证脚本不可用。

| 客户端 | 项目级位置 | 用户级位置 |
|---|---|---|
| **ZCode** | `.zcode/skills/omni-sada/` 或 `.agents/skills/omni-sada/` | `~/.zcode/skills/omni-sada/` 或 `~/.agents/skills/omni-sada/` |
| Agent Skills 通用 | `.agents/skills/omni-sada/` | `~/.agents/skills/omni-sada/` |
| Codex | `.agents/skills/omni-sada/` | `~/.agents/skills/omni-sada/` |
| OpenCode | `.agents/skills/omni-sada/` 或 `.opencode/skills/omni-sada/` | `~/.config/opencode/skills/omni-sada/` |
| Claude Code | `.claude/skills/omni-sada/` | `~/.claude/skills/omni-sada/` |
| TRAE | 通过 Settings → Rule & Skills → Skills 导入目录 | 由 TRAE Skills 管理 |
| 其他 Agent | 其 Agent Skills 目录 | 依客户端而定 |

安装后新建会话或重启客户端即可。

## 快速开始

1. **安装**：复制完整 `omni-sada/` 目录到上表对应位置（**不要只复制 `SKILL.md`**，否则 references 与验证脚本不可用），重启客户端或新建会话。
2. **验证安装**（在 `omni-sada/` 目录运行，期望 `warnings=0 errors=0`）：

```bash
python -B scripts/validate_skill.py .
```

3. **选择入口提示词**：按目标类型复制对应完整版——Web/API → `OMNI-SADA提示词模板.txt`、微信小程序 → `OMNI-SADA-WXMP-提示词模板.txt`、SRC/赏金 → `OMNI-SADA-SRC-提示词模板.txt`、源码白盒 → `OMNI-SADA-CR-提示词模板.txt`。
4. **替换执行方占位符**：把提示词中的 `{你的组织/团队名称}` 与 `{出具单位}` 替换为你自己的组织名称；SRC 版按需把 FOFA/Hunter 的 `XXXX-XXXX-XXXX-XXXX` 占位符替换为你自己的 API Key（不配置则如实记录覆盖限制，不伪造结果）。
5. **提交目标**：把提示词全文粘贴给 Agent，写明测试目标（URL / 小程序目录 / 源码目录 / 资产范围）、授权范围（scope_mode）与特殊约束（只读、请求预算、时限等）；对已能自动发现 skill 的客户端，直接说“使用 omni-sada 对 <目标> 做安全评估”也可以。
6. **执行与追测**：Agent 按 zc1–zc5 五阶段（范围/侦察 → 深测 → 复核反证 → HTML 报告 → 复测脚本）× 五轮递进执行；五轮（D0）完成后如存在高价值候选，会自动执行最多 D1-D3 候选驱动增量追测，每轮同步更新全部交付物。
7. **查看交付**：先看 `zc4/vuln_report.html`（自包含 HTML 报告：漏洞统计、完整证据包、加固建议）；再用 `zc3/confirmed_vulns.md`、`false_positives.md`、`pending_risk_pool.md`、`hardening_notes.md` 复核四态结论；需要复测时直接运行 `zc5/zc5_batch_verify.py`（只读验证；零确认漏洞场景复测的是防护基线断言）。

## 输出结构

每个目标一个根目录：`zc-{域名或标识}/`（Web/API）、`zc-mp-{AppID}/`（微信小程序）、`zc-audit-{项目}/`（源码白盒）、`zc-src-{域名}/`（SRC/赏金）、`zc-app-{包名}/`（移动 App）、`zc-{能力域}-{标识}/`（扩展目标）。根目录内部固定为精确的 `zc1/`–`zc5/` 五个阶段目录（禁止改名）：

| 阶段 | 职责 | 关键交付物 |
|---|---|---|
| `zc1/` | 范围、侦察与攻击面建模 | `target_info.md`、`js_analysis.md`、`sensitive_files.md`、`api_interfaces.md`、`info_leakage.md` 等 |
| `zc2/` | 动态测试 / 源码数据流审计 | `vuln_testing.md`、`requests_responses.md`（真实完整请求响应包）、`payloads.md` 等 |
| `zc3/` | 复核反证与四态定稿 | `confirmed_vulns.md`、`false_positives.md`、`pending_risk_pool.md`、`hardening_notes.md`、执行回执与轮次台账等 |
| `zc4/` | 报告 | `vuln_report.html`（单文件自包含、内嵌 CSS）；SRC 任务另含平台提交材料 |
| `zc5/` | 非破坏性复测脚本 | `zc5_vuln_*.py`、`zc5_batch_verify.py`、`requirements.txt`、`README.md` |

SRC 任务遵循 53 文件交付契约（唯一机器来源 `scripts/run_behavior_eval.py` 的 `SRC_REQUIRED_FILES`），可先运行 `python -B scripts/init_delivery.py <输出根目录> --target "<目标>" --scope-mode <范围模式> --authorized-asset "<授权资产>"` 生成零状态骨架，再由真实动作与证据填充。

## 可选 Nday 数据包

大规模官方漏洞数据（NVD CVE / CISA KEV / FIRST EPSS）、指纹规则与候选模板**不在本仓库内**，放在 Skill 同级的 `omni-sada-nday-pack/`。两种使用方式：

- **基础发行（本仓库）**：直接可用。Nday 任务自动回退 `direction-nday-index.md` 等内置 reference，五轮流程完整不受影响；数据包缺失、不可读或损坏不是错误，不得中断任务。
- **自行构建数据包**：在 `omni-sada/scripts/` 中使用以下命令从官方来源构建并同步，并遵守各官方来源的使用条款：

```bash
python -B scripts/sync_official_vuln_data.py                             # 同步官方 NVD / CISA KEV / EPSS 数据
python -B scripts/build_nday_pack.py --official-only                     # 仅用官方数据构建数据包
python -B scripts/sync_nday_incremental.py --since 2026-07-01T00:00:00Z # 增量同步
python -B scripts/search_nday_pack.py "产品名 版本" --limit 5             # 指纹 / CVE / 模板检索
python -B scripts/validate_nday_pack.py                                  # 数据包完整性校验
```

## 验证与维护

在 `omni-sada/` 目录运行：

```bash
python -B scripts/build_reference_index.py          # 重建索引
python -B scripts/audit_reference_sections.py      # 章节审计
python -B scripts/validate_skill.py .              # Skill 总验证
python -B scripts/build_reference_index.py --check
python -B scripts/audit_reference_sections.py --check
```

知识库检索示例：`python -B scripts/search_knowledge.py "微信小程序 云开发 未授权" --limit 12`。

行为评测与 53 文件 SRC 交付契约：`python -B scripts/run_behavior_eval.py delivery "zc-src-目标标识" --profile src`（加 `--behavior-eval` 开启行为评测模式，校验逐轮真实动作、独立非零证据与回执/台账一致性）。任何 reference 修改后必须重建索引。

## 免责声明

- **按“现状”提供，无任何担保**：本项目按“现状”提供，不作任何明示或默示的担保（包括但不限于适销性、特定用途适用性、准确性、完整性与不侵权）；作者与维护者不对使用本项目产生的任何直接或间接损失承担责任，包括但不限于数据丢失、业务中断、系统损坏、利润损失、法律纠纷或第三方索赔。
- **取得工具不等于取得授权**：获取、下载或使用本项目，不等于取得对任何目标系统、网络、账号或数据的测试与访问授权；每个测试目标的合法授权须由使用者自行取得并核验。
- **使用行为责任自负**：任何未经授权的测试及其全部后果，均由行为实施者本人独立承担，与作者、维护者及贡献者无关；不得将相关责任转嫁给本项目，也不得冒用项目名义制造官方行动、委托测试或合作的印象。
- **输出结论须自行复核**：智能体生成的报告、漏洞判定、指纹与 CVE 匹配等结论可能存在错误或遗漏，仅供安全研究参考，不构成正式的法律、合规或安全承诺；使用者在采取任何修复、披露或提交行动前，应自行复核关键结论。
- **遵守当地法律**：使用者应遵守所在国家与地区的法律法规（如《中华人民共和国网络安全法》及《刑法》第二百八十五条、第二百八十六条等相应条款）；在未获得明确授权的系统上使用本工具可能构成违法行为。
- **操作建议**：测试前做好数据备份，优先在非生产或隔离环境中验证，并保留完整的授权文件与操作记录以备查验。
- **继续使用即视为同意**：继续下载、安装或使用本项目，即视为已阅读、理解并同意本声明及[合法使用声明](#合法使用声明必读)。本声明是对 [MIT License](LICENSE) 合法使用附加声明与合法使用声明的补充，不修改其任何条款。

## 许可证与致谢

- 本项目代码与文档以 [MIT License](LICENSE) 发布；**任何使用均须遵守"合法使用声明"**。
- 知识库融合了 WooYun 漏洞案例、先知安全文档、OWASP/WSTG/ASVS 等公开标准，以及 20+ 开源安全项目的方法论与公开案例，完整清单见 [NOTICE.md](NOTICE.md)。各上游项目的原创内容归其作者所有并遵循其原始许可；未标注许可的上游公开资料仅作方法论引用，如权利人提出异议请联系项目维护者处理。
- 安全能力演进：`references/update-mechanism.md` 描述 GHSA/HackerOne/NVD 增量更新流程；`references/self-learning.md` 描述任务内纠偏、R5 复盘与跨任务知识晋升门。
