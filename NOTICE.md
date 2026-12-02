# NOTICE — 知识来源与致谢

OMNI-SADA 的知识库在公开安全资料与开源项目方法论的基础上融合构建。各上游项目的原创内容归其作者所有，并遵循其原始许可条款；本项目引用其方法论、检查清单与公开案例时已保留来源标注。完整融合方法与路由见 `omni-sada/references/reference-catalog.md` 与 `omni-sada/references/update-mechanism.md`。

## 公开标准与漏洞案例库

- OWASP Top 10 2021 / API Security Top 10 2023 / ASVS / WSTG / MASVS / MASTG
- MITRE ATT&CK、CWE Top 25、NIST SP 800-115
- GAARM AI 风险矩阵、OWASP LLM/ASI
- WooYun 漏洞案例库（历史公开镜像）、先知安全文档（历史公开文章）
- NVD CVE 2.0、CISA KEV、FIRST EPSS、OSV、GitHub 安全公告、GHSA

## 融合方法论的公开安全项目

| 上游项目 | 融合方向 |
|---|---|
| 3stoneBrother/code-audit | 九语言代码审计、14 框架、反幻觉与绕过策略 |
| e0e1-wx | 微信小程序深度渗透 |
| mukul975/Anthropic-Cybersecurity-Skills | 全方向 skill 与框架映射（回退母库） |
| PurpleAILAB/Decepticon | CVE 利用链 |
| transilienceai/communitytools | CVE PoC 生成 |
| wgpsec/tchkiller | CNVD 漏洞库 |
| yaklang/yaklang | 渗透编排 |
| wgpsec/AboutSecurity | 红队全流程 |
| H4cking2theGate/AuditSkills | Java 深度验证 |
| bingook/bingo | 边界约束 |
| shuvonsec/claude-bug-bounty | LLM 安全与 Bug 链 |
| 25smoking/Gwxapkg | wxapkg 解包 |
| PHP-Code-Audit-Skill、audit-skills | 代码审计专项 |
| wxmini-security-audit | 小程序安全审计 |
| Pentest-Lyan、boqiqibo/Sec-Skills、Q16G/aster、ShulkwiSEC/bb-huge | 渗透与报告方法论 |
| ctf-skills 系列 | CTF 全方向 |
| VulnClaw、ReVa(Ghidra MCP)、webpentest-skill | AI 驱动渗透与逆向辅助 |

## 使用约束

1. 上游项目许可与本项目许可相互独立；再分发上游衍生内容时以对应上游许可为准。
2. 未标注许可的公开资料仅作方法论引用与致谢，不代表权利人授权再分发；如权利人有异议，请联系项目维护者，我们将在核实后移除或调整对应内容。
3. 本项目整体代码与自研文档以 MIT 许可发布（见 LICENSE），并受"合法使用声明"约束。
4. 可选 Nday 数据包若由使用者自行构建，其内的 Nuclei 模板等第三方内容遵循各自原始许可（如 GPL-3.0），与本项目整体许可无关。
