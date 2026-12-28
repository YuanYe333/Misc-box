# 一、环境配置

> 工具箱开箱第一站。所有其他分类的工具能不能跑，取决于这一页的自检结果。

## 这一页解决什么问题

拿到一台新电脑、重装系统、或者某个工具突然双击没反应时，**先跑环境自检**，
它会告诉你「哪个组件缺了、缺的到底是什么、该怎么补」，而不是让你一个个试。

## 目录结构

| 路径 | 内容 |
| --- | --- |
| `_box\setup.ps1` | 环境自检脚本（纯 ASCII，输出红黄绿清单 + `env-report.json`） |
| `_box\检查环境.bat` | 双击即跑自检并停留窗口 |
| `_box\启动器.bat` | 图形启动器入口 |
| `_box\tools.json` | **唯一数据源**：所有分类、工具、路径、说明都在这里 |

## 自检覆盖的内容

- **运行时**：Python 3.14（主）/ 3.12（虚拟环境底座）、Pillow、tkinter、Java、Node
- **工具就位**：按分类逐项检查可执行文件是否存在
- **可写目录**：theHarvester / Volatility 需要的配置目录（首次运行会自动创建）
- **驱动**：Npcap 是否安装（只有实时抓包需要，分析 pcap 文件不需要）

## 自检的三种跑法

```powershell
# 1. 完整清单（人看）
powershell -NoProfile -ExecutionPolicy Bypass -File D:\杂项工具\_box\setup.ps1

# 2. 只看问题项
powershell -NoProfile -ExecutionPolicy Bypass -File D:\杂项工具\_box\setup.ps1 -Quiet

# 3. JSON 输出（给脚本/CI 用）
powershell -NoProfile -ExecutionPolicy Bypass -File D:\杂项工具\_box\setup.ps1 -Json
```

## 状态含义

| 标记 | 含义 | 要不要管 |
| --- | --- | --- |
| `OK` | 就绪 | 不用 |
| `WARN` | 缺了，但只影响部分功能 | 看你的题需不需要该功能 |
| `MISS` | 缺了，对应工具无法使用 | 要补 |
| `INFO` | 可选组件，没有也不影响 | 不用 |

## 本机环境备忘（踩过的坑）

| 现象 | 真实原因 | 处理 |
| --- | --- | --- |
| `curl`/`Invoke-WebRequest` 报 TLS 凭证错误 | 沙箱限制，不是网络不通 | 换更宽的权限，或直接用 `curl.exe` |
| `.ps1` 直接跑报语法错误，且错误行附近有中文 | PS 5.1 无 BOM 时按 GBK 读 | 存成 **UTF-8 with BOM**，或正文保持纯 ASCII |
| `pip install --upgrade pip` 长时间空转 | 本机已知问题 | 跳过升级，直接装目标包 |
| GitHub 直连只有 20 KB/s 甚至 0 | 线路问题 | 用 `ghfast.top` / `gh-proxy.com` 前缀加速，并用官方 SHA256 校验 |
| 中文路径下 Perl 的 XS 模块加载失败 | 非 ASCII 路径 + PATH 缺 `perl\bin` | 两个 `bin` 都加进 PATH；必要时用 ASCII 目录联接 |
| `vol` 报 `unable to open database file` | `%APPDATA%` 不可写 | 启动脚本已把 `APPDATA` 指到 `_box\cache` |

## 怎么补装（按需，逐条执行）

```powershell
# Pillow（图片处理）
$env:LOCALAPPDATA\Python\pythoncore-3.14-64\python.exe -m pip install pillow ^
  -i https://pypi.tuna.tsinghua.edu.cn/simple

# Volatility 3
C:\Python312\python.exe -m venv D:\杂项工具\06-取证\volatility3\venv
D:\杂项工具\06-取证\volatility3\venv\Scripts\python.exe -m pip install volatility3 ^
  -i https://pypi.tuna.tsinghua.edu.cn/simple

# theHarvester（必须从源码装，PyPI 上的是抢注空壳）
... -m pip install https://github.com/laramies/theHarvester/archive/refs/tags/4.11.1.tar.gz
```

## 下一步

自检全绿之后，按题目类型进入对应分类：拿到乱码去 **编码识别**，拿到图片去 **隐写**，
拿到压缩包去 **压缩包与文件修复**。

## 本分类工具一览

| 工具 | 版本 | 一句话说明 |
| --- | --- | --- |
| [Java 运行时](#java-runtime) | 17 | StegSolve、部分 JAR 版工具的依赖。 |
| [Python 运行时](#python-runtime) | 3.14.8 / 3.12.10 | 工具箱内自研脚本与 Python 系工具的基础运行时，两个版本并存。 |
| [环境自检](#setup) | 1.0.0 | 一键探测本机运行时与全部工具是否就绪，输出红黄绿清单并生成环境报告。 |
| [环境体检](#envcheck) | 1.0 | 下载后第一件事：查这台机器缺什么、28 个自带脚本是否正常、目录结构是否完整。 |

> 本分类有 1 个工具可以直接在图形界面里跑：选中卡片 → 把文件拖进窗口 → 点「▶ 运行」→ 看输出。每个工具的「界面里怎么跑」一节列出了它的全部预设。

---

<a id="java-runtime"></a>

## Java 运行时 · OpenJDK

**版本**：17  
**类型**：runtime  
**位置**：`C:/Program Files/Microsoft/jdk-17.0.20.101-hotspot/bin/java.exe`

> StegSolve、部分 JAR 版工具的依赖。

### 什么时候用

StegSolve 双击无反应，或提示找不到 java 时。

### 怎么用

**验证**

```
java -version
```

### 踩坑提醒

- StegSolve 需要 Java 8+，本机 17 可用

---

<a id="python-runtime"></a>

## Python 运行时 · Python

**版本**：3.14.8 / 3.12.10  
**类型**：runtime  
**位置**：`%LOCALAPPDATA%/Python/pythoncore-3.14-64/python.exe`

> 工具箱内自研脚本与 Python 系工具的基础运行时，两个版本并存。

### 什么时候用

运行各分类 scripts/ 下的自研 Python 工具、CyberChef 之外的本地 Python 工具时。

### 怎么用

**3.14（主运行时，含 Pillow）**

```
$env:LOCALAPPDATA\Python\pythoncore-3.14-64\python.exe -X utf8 脚本.py
```

**3.12（供 binwalk/volatility3/theHarvester 虚拟环境）**

```
C:\Python312\python.exe -V
```

### 踩坑提醒

- 调用 Python 脚本务必加 -X utf8，否则中文路径与中文输出会乱码
- 不要把 binwalk 装进系统 Python，它有自己的独立虚拟环境

---

<a id="setup"></a>

## 环境自检 · MiscBox Setup

**版本**：1.0.0  
**类型**：internal  
**位置**：`_box/setup.ps1`

> 一键探测本机运行时与全部工具是否就绪，输出红黄绿清单并生成环境报告。

### 什么时候用

第一次使用工具箱、换电脑、重装系统、或某个工具突然打不开时。

### 怎么用

**图形方式**

1. 双击 _box\启动器.bat
2. 左侧点「环境配置」→ 卡片「环境自检」→「打开工具」
3. 或直接双击 _box\检查环境.bat

**命令行**

```
powershell -NoProfile -ExecutionPolicy Bypass -File "D:\杂项工具\_box\setup.ps1"
```

### 参数速查

| 参数 | 说明 |
| --- | --- |
| `-Fix` | 对可自动补齐的缺失项执行安装（会逐项询问） |
| `-Json` | 以 JSON 输出，便于脚本消费 |
| `-Quiet` | 只输出问题项，不打印全量清单 |

### 踩坑提醒

- 本机 PowerShell 执行策略较严，.ps1 需用 -ExecutionPolicy Bypass 运行
- 脚本正文含中文时务必保存为 UTF-8 with BOM，否则 PS 5.1 按 GBK 读会报语法错误
- pip 自我升级（pip install --upgrade pip）在本机曾出现长时间空转，建议跳过

---

<a id="envcheck"></a>

## 环境体检 · envcheck.py

**版本**：1.0  
**类型**：script  
**位置**：`01-环境配置/scripts/envcheck.py`

> 下载后第一件事：查这台机器缺什么、28 个自带脚本是否正常、目录结构是否完整。

### 什么时候用

刚 clone 完不确定能不能用；或者某个工具打不开，想知道是环境问题还是工具问题。

### 怎么用

**双击跑一遍**

1. 双击 01-环境配置\scripts\envcheck.bat
2. 会列出外部程序（7z/tshark/nmap 等）是否可用、缺哪些
3. 再列出 28 个自带脚本是否齐全、语法是否正常
4. 最后给结论：环境正常 / 缺什么 / 该跑哪个脚本补

**命令行跑（看完不暂停）**

```
python -X utf8 envcheck.py
```

**输出 JSON（给脚本或 CI 用）**

```
python -X utf8 envcheck.py --json
```

### 参数速查

| 参数 | 说明 |
| --- | --- |
| `--json` | 输出 JSON 而不是人读文本，退出码 0 表示环境正常 |

### 界面里怎么跑

体检运行时依赖，给出补齐建议。

选中这个工具后点「▶ 运行」即可，不需要文件。

「运行方式」下拉里的预设：

| 运行方式 | 说明 |
| --- | --- |
| 体检并给结论 | `` |
| 输出 JSON | `--json` |

> 输出会实时刷在下方面板，跑出来的文件在 `_box\work\runs\<时间戳>_<工具id>\`，点「📂 输出目录」直接打开。

### 踩坑提醒

- 只读探测，不联网、不改任何文件，可以放心反复跑。
- 它只查「程序在不在、能不能报出版本」，不保证功能一定对；真要用还是点开对应工具试一下。
- 7z / tshark 这类装在 C:\Program Files 但没进 PATH 的，脚本会去常见目录找，找不到才判缺失。
- 报告「可选工具未装」不算错误——那些是 bootstrap.ps1 负责下载的，不影响 28 个自带脚本使用。
- 必需项缺失时退出码为 1，方便脚本判断；正常为 0。

### 下一步

环境自检 → Python 运行时 → Java 运行时

---


← 返回 [工具箱总览](../README.md)
