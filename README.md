# vuln5 — 专项漏洞 PoC 扫描工具

基于 **poc.md 三段式构造原理**（`method → 变量化 path → 特征匹配`）开发的专项漏洞扫描工具。
默认 **每 2 秒 1 个 POC**（全局限速，可配置），内置**零误报五道防线**，命中结果**红色标注**并附带**返回数据**与**危害数据**，扫描完成后自动生成**专项指引报告**。

> 仅限**已获合法授权**的目标使用。未经授权扫描/攻击属违法行为。

---

## 一、功能特性

| 特性 | 说明 |
|---|---|
| 三段式 POC 引擎 | 完整支持 Nuclei YAML 模板（`http`/`requests` 协议，word/regex/status/size/binary/dsl 匹配器，extractors 提取器，payloads 笛卡尔积，raw 原始报文） |
| 全局限速 | 默认 2 秒 1 个 POC，线程并发但请求起始时间严格间隔，避免打爆目标 |
| 零误报 | OAST 未接入不命中 / 通用错误页不作证据 / URL 编码反射剔除（防 ASP.NET 参数回显假命中）/ 命中二次确认（重放一致+无害基线归因差分）/ 探测基线剔除页面固有内容 |
| 范围守卫 | 只请求目标主机，自动剔除 self-contained 越权模板，响应跳转第三方一律不算 |
| 自动转码 | GBK/GB2312/GB18030/CP936 → UTF-8，杜绝乱码 |
| 危害数据提取 | 自动识别响应中的口令/密钥/AWS Key/JWT/连接串/手机号/邮箱/IP |
| 循环模式 | `vuln5.bat` 循环运行，每轮扫完自动回到"请输入目标URL"，不点关闭按钮不退出 |

---

## 二、环境要求

- Windows 10+（或任意 Python3 环境）
- Python 3.10+（实测 3.14 正常）
- 依赖：`requests`、`pyyaml`

```bash
pip install requests pyyaml
```

> **无需手动安装**：`vuln5.bat` 启动时会自动检查 Python 与依赖，缺失则一键自动安装
> （全局失败自动降级 `--user` 安装），然后进入循环扫描模式。仅当不用 bat 直接
> `python vuln5.py` 时才需要手动执行上面的 pip 命令。

---

## 三、快速开始（循环模式）

**方式一：双击 `vuln5.bat`（推荐）**

```
============================================
   vuln5 loop scan mode
   Auto-start a new round after each scan.
   Close this window to exit.
============================================
请输入目标URL: http://192.168.1.100/
```

1. 窗口打开后出现 `请输入目标URL:`，输入目标地址（可省略 `http://`）回车；
2. 工具自动探测存活 → 建立基线 → 加载 POC → 扫描；
3. 命中漏洞时**红色标注漏洞名称**，下方附**返回数据**与**危害数据**；
4. 扫描完成提示 `3 秒后开始下一轮`，随后回到 `请输入目标URL:`；
5. **窗口永不自动关闭**，点右上角关闭按钮才会退出。

**方式二：命令行直接运行**

```bash
python vuln5.py http://192.168.1.100/
```

> 注意：必须带 `.py` 扩展名（`python vuln5` 会报 `No such file or directory`）。

---

## 四、命令行参数

```bash
python vuln5.py [目标URL] [选项]
```

| 参数 | 说明 | 默认值 |
|---|---|---|
| `URL` | 目标地址（留空则交互输入） | - |
| `--delay <秒>` | 每 POC 间隔秒数（限速） | `2` |
| `-c, --workers <N>` | 并发线程数 | `3` |
| `--pocs-dir <目录>` | POC 模板目录 | `pocs\` |
| `--max-pocs <N>` | 仅加载前 N 个模板（按危害排序） | `0`=全部 |
| `--severity crit,high,...` | 按危害过滤 | 全部 |
| `-v, --verbose` | 详细过程输出（指纹/标题） | 关 |

示例：

```bash
# 只打严重/高危
python vuln5.py http://192.168.1.100/ --severity crit,high

# 自定义限速与并发
python vuln5.py http://192.168.1.100/ --delay 2 -c 3

# 使用指定模板库
python vuln5.py http://192.168.1.100/ --pocs-dir E:\pocs --max-pocs 500
```

---

## 五、目录结构

```
E:\AI-Tools\vuln5\
├── vuln5.py            # 主程序
├── vuln5.bat           # 循环启动器（双击运行）
├── test_server.py      # 本地测试靶场（18080 漏洞站 / 18081 安全站）
├── pocs\               # POC 模板库（默认加载目录，递归索引）
│   ├── *.yaml          # Nuclei 格式模板
├── out\                # 输出目录
│   └── 专项指引报告.txt  # 扫描完成后自动生成
└── README.md           # 本教程
```

---

## 六、工作原理（poc.md 三段式）

每个 POC 由三段构成，引擎读取、解析、渲染、执行：

```yaml
id: example-sqli
info:
  name: SQL 注入示例
  severity: high
http:
  - method: GET                      # ① 请求方法
    path:                            # ② 变量化 path（注入点变异）
      - "{{TargetURL}}?{{param}}=1'"
      - "{{TargetURL}}?{{param}}=1\""
    matchers-condition: and
    matchers:
      - type: word                   # ③ 命中特征
        part: body
        words:
          - "you have an error in your sql syntax"
          - "SQL syntax"
```

**可用变量：**

| 变量 | 含义 |
|---|---|
| `{{BaseURL}}` | `scheme://host`（Nuclei 兼容） |
| `{{TargetURL}}` | 用户输入的完整 URL（host+path，去尾斜杠） |
| `{{param}}` | 探测发现的参数名（默认 `id`） |
| `{{Host}}` / `{{hostname}}` / `{{scheme}}` | 主机/协议 |
| `{{randstr}}` / `{{randstr_6}}` | 小写随机字母数字 |
| `{{rand}}` | 随机数 |

**模板编写要点（防误报）：**
- 特征必须"独一无二"：用强证据（ZIP 魔数 `504b0304`、大数乘积 `{{99999*99999}}` 结果 `9999800001`、随机标记 echo 回显），不用弱词（`admin`/`http`）；
- 特征指向"结果"而非"输入"：SSRF 匹配云元数据内容（`ami-id`/`secret-access-key`），不匹配注入的路径；
- 用 `negative: true` 负匹配器排除干扰源（如 Adminer 页面天然含数据库报错特征）；
- 禁止硬编码第三方 URL（`self-contained: true` 模板会被引擎直接剔除）；
- OAST（`interactsh_*`）匹配器未接入回连服务器时一律不命中，优先使用同步可观测特征。

---

## 七、零误报五道防线

1. **范围守卫**：请求主机 ≠ 目标主机 → 跳过；`self-contained` 模板索引期剔除；响应跳转第三方 → 剔除；
2. **通用错误页剔除**：404/500 等错误页内容（nginx/IIS/Spring JSON 错误体）不作漏洞证据（纯 `status` 匹配器例外）；
3. **探测基线剔除**：正常响应也命中匹配器 → 页面固有内容，与攻击无关 → 误报；
4. **URL 编码反射剔除**：特征词若仅出现在 URL 编码回显上下文（如 ASP.NET 把整个查询串编码回显到 `<form action="?id=%3becho+marker">` 属性）→ 参数反射而非命令/表达式执行 → 误报（防 `cmdi-echo-marker` 类 POC 对 ASP.NET 页面的假命中）；
5. **命中二次确认**：整链重放仍命中（排除瞬时抖动）+ 剔除攻击特征的无害基线请求若不命中 → 确认命中；基线也命中 → 判误报。

---

## 八、结果输出与报告

**命中输出（红色标注）：**

```
[漏洞命中] 命令注入(echo 回显标记) [严重]
   → http://192.168.1.100/?id=;echo vuln4marker8nau30 (200 OK)
   [返回数据]
     <html>command output: vuln4marker8nau30</html>
   [危害数据] 口令: Secret@2026
```

- 命中即红色（严重=亮红、高危=红、中危=黄、低危=青）；
- 附带完整请求 URL、状态码、返回数据前 1000 字符、自动提取的危害数据；
- 扫描完成后终端逐条输出**复现指引**（curl 命令 + 预期响应 + 利用建议）。

**专项指引报告：**

扫描完成后自动写入 `E:\AI-Tools\vuln5\out\专项指引报告.txt`，包含：
- 目标/时间/工具版本/加载模板数/限速间隔；
- 每个漏洞：名称、等级、命中模板 ID、发现位置、返回数据、危害数据、复现指引；
- 无漏洞时明确写出"未发现可确认的漏洞"（无造假）。

---

## 九、常见问题

**Q1：窗口扫描完自动关闭？**
已修复。`vuln5.bat` 改为**循环模式**，每轮结束 3 秒后自动进入下一轮，只有点关闭按钮才退出。

**Q2：`python: can't open file '...vuln5'` 报错？**
命令漏了 `.py` 扩展名。正确：`python vuln5.py ...`，或直接双击 `vuln5.bat`。

**Q3：输出中文乱码？**
必须通过 `vuln5.bat` 启动（内部已 `chcp 65001` 设置 UTF-8 代码页）；若手动运行请在执行前先 `chcp 65001`。

**Q4：扫描很慢？**
默认 2 秒/POC 是刻意限速。可 `--delay 0.5` 提速，或 `--max-pocs` 减少模板数。

**Q5：为什么有些模板被跳过？**
统计信息中的 `范围越权/self-contained/OAST跳过` 是引擎防误报、防越权的正常行为，不代表漏洞存在。

---

## 十、Python 脚本 POC 格式（自研，替代 YAML）

从 v5.1 起 POC 采用 **Python 脚本**（`.py`）作为一等格式，与 YAML 并存（引擎自动识别 `.yaml/.yml/.py`）。

### 格式：模块级 `POC` 字典

```python
# -*- coding: utf-8 -*-
# POC: 命令注入(echo 回显随机标记)  [severity: critical]
POC = {'id': 'cmdi-echo-marker',
       'info': {'name': '命令注入(echo 回显随机标记)', 'severity': 'critical'},
       'http': [{'method': 'GET',
                 'path': ['{{TargetURL}}?{{param}}=;echo vuln4marker{{randstr_6}}'],
                 'matchers-condition': 'and',
                 'matchers': [{'type': 'regex',
                               'part': 'body',
                               'regex': ['vuln4marker[a-z0-9]{6}']}]}]}
```

- `vuln5.py` 加载器对 `.py` 文件执行 `exec` 提取模块级 `POC` 字典，**语义与 YAML 完全一致**（含 raw 报文、payloads 笛卡尔积、extractors、dsl）；
- 变量 `{{BaseURL}}/{{TargetURL}}/{{param}}/{{randstr_6}}` 等在运行时统一渲染，规则同上表；
- 由于是 Python，可自由添加逻辑、注释、f-string 生成 payload（引擎只读 `POC` 字典）。

### 批量转换：pocs2（YAML 源）→ pocs（Python 脚本）

```bash
python poc2py.py                # 全量: 149 个 YAML → .py(1:1 精确镜像)
python poc2py.py --max 50       # 仅前 50 个调试
```

转换规则：
- `self-contained: true`（硬编码第三方 URL）与无 `http/requests` 协议键的文件自动跳过；
- 结构 1:1 镜像为 Python 字典，所有字段（info/method/path/headers/body/raw/matchers/extractors/payloads）原样保留；
- 输出到 `pocs\`，每个 `.py` 文件头带来源与等级注释。

---

## 十一、免责声明

本工具仅用于**已获授权**的渗透测试、漏洞复现与安全教育。未经授权对他人系统进行扫描、探测、攻击均属违法行为，一切后果由使用者自行承担。PoC 仅供授权验证使用。

- 扫描目标须为本人自有、内网或已获书面授权；
- 命中漏洞后请通过厂商/管理方渠道上报，勿公开利用；
- 涉及数据库数据仅验证（≤100 条），严禁批量拖库。
