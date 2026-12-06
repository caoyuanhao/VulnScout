# VulnScout 演示视频录制脚本（2 分钟，无声）

作业要求：录屏展示聊天界面，用户输入和 LLM 输出都要清楚可见，视频不需要声音，要能让人看懂。
所以每一段都配一行**英文屏幕字幕**，在剪辑时加上。

---

## 一、录制前准备（约 10 分钟）

1. **启动界面**（新开 PowerShell）：
   ```powershell
   cd E:\Northeastern\ENCP7375\hw5
   $env:VULNSCOUT_FROZEN = "1"
   $env:VULNSCOUT_AS_OF = "2026-11-17"
   .\.venv\Scripts\python.exe -m vulnscout.web
   ```
2. **浏览器**：
   - 只留 http://127.0.0.1:7860 一个标签页；
   - 按 `Ctrl+Shift+B` 隐藏书签栏；
   - 缩放调到 90% 左右，让问题、步骤和答案尽量出现在同一屏。
3. **先彩排一遍**：把下面 4 个问题都问一次，看每个答案大概什么样、要滚到哪里。彩排花大约 $0.4。
4. **录制工具**，推荐 **Clipchamp**（Windows 自带，开始菜单里搜索就能找到）。它能录屏，也能剪辑、加字幕、加速。
   - 也可以用 `Win + Alt + R`（Xbox Game Bar）录浏览器窗口，再导入 Clipchamp 剪辑。
5. 录制前点 **New conversation**，让会话费用从 $0 开始。

> **等待时间**：每个答案要等十几到几十秒。录的时候照常等，剪辑时把等待部分**加速 4–8 倍**，或者直接剪掉。
> 工具步骤一个个出现的过程建议保留一点、用加速播放，它能体现智能体是一步步查证的。

---

## 二、分镜脚本

| 时间 | 画面操作 | 屏幕字幕（英文） |
|---|---|---|
| **0:00–0:08** | 停在空白界面，鼠标慢慢扫过标题、模型选择和右侧示例问题 | **VulnScout: ask which known vulnerabilities affect a dependency, and what to fix first.** Every fact comes from live security databases, not the model's memory. |
| **0:08–0:15** | 点右侧示例 "Our Java service runs Log4j 2.14.1. What should we fix first?"（或手动输入） | **Question 1: a vulnerable Log4j version** |
| **0:15–0:30** | 工具步骤依次出现，等待部分加速。步骤全部出现后，点开 "Looking up vulnerabilities"，停 3 秒，让人看到 `affected: 10`、`in_cisa_kev: 2`、`upgrade_to_fix_all: 2.25.5` | **Each tool call is shown as a step: product lookup → package registry check → vulnerability lookup.** Expand a step to see the raw data. |
| **0:30–0:48** | 收起该步骤，慢慢往下滚动答案：Summary → CVE-2021-44228（KEV 标记）→ 后面的 CVE → 最后的升级建议 | **Findings are ranked by real-world exploitation (CISA KEV → EPSS → CVSS).** One upgrade, to 2.25.5, fixes all 10. |
| **0:48–0:58** | 点答案里的 CVE-2021-44228 链接，新标签页打开 NVD 页面，停 2 秒，切回来 | **Every CVE, score and KEV status links to its source record.** |
| **0:58–1:05** | 点 **New conversation** | — |
| **1:05–1:25** | 点示例 "We pulled in the npm package lodahs 4.17.21. Any known CVEs?"，等答案出来，滚到关键句 | **Question 2: a misspelled package ("lodahs" instead of "lodash").** VulnScout checks the registry first and flags it, instead of inventing CVEs. |
| **1:25–1:28** | 点 **New conversation** | — |
| **1:28–1:48** | 点示例 "What is insecure deserialization (CWE-502) and how do we prevent it?"，展开 "Searching CWE / ATT&CK" 那一步停 2 秒，再滚动答案 | **Question 3: a concept question.** Answered from the MITRE CWE / ATT&CK knowledge base, with the entries cited. |
| **1:48–2:00** | 停在答案上，或者切回最开始的 Log4j 回答；右下角能看到会话费用 | **On 119 held-out questions: 99.8% recall of affecting CVEs, 0 unsupported CVE IDs (Claude Opus 5.5 + tools).** Without tools: 61.9% recall, 380 unsupported IDs. |

### 时间不够时的取舍
- 优先保留：Log4j 问题（0:08–0:48）和拼错包名的问题（1:05–1:25）。它们最能体现"查证、排序、不编造"。
- 可以删掉：点开 NVD 链接那一段（0:48–0:58）。
- 时间有富余时可以加：在 Log4j 对话里追问 "If we can only upgrade to 2.17.1, what is still open?"，展示多轮对话能记住上下文（先彩排确认答案合理）。

---

## 三、剪辑（Clipchamp）

1. **导入素材**：导入录屏，拖到时间线。
2. **加速**：选中等待答案的片段 → Speed → 4x–8x。
3. **加字幕**：Text → 选一个简洁样式（例如 "Plain" 或 "Subtitle"）。
   - 字幕放在画面底部或顶部空白处，不要挡住答案；
   - 每条停留 4–6 秒。
4. **开头标题卡**（可选，2 秒）：黑底白字 "VulnScout — Yuanhao Cao, INFO7375 Final Project"。
5. **导出前检查**：总时长控制在 **2:00 以内**。
6. **导出**：1080p MP4。

## 四、录完后检查

- [ ] 用户输入和模型输出都清楚可见；
- [ ] 每段都有字幕，关掉声音也能看懂；
- [ ] 画面里没有 API key、终端窗口或其他个人信息（录浏览器窗口，不要录整个桌面）；
- [ ] 时长 ≤ 2:00。
