# 四、压缩包与文件修复

> CTF 里最高频的一类。压缩包本身往往就是题目。

## 排查顺序（先诊断再动手）

```
1. 7z l            看里面有什么（不解压）
2. 7z l -slt       看加密标记 / 压缩方式 / CRC
3. 7z t            测完整性，判断是不是文件损坏
4. 判断类型：
   ├─ 伪加密     → 改标志位（见下）
   ├─ 真加密     → 有已知明文用 bkcrack；否则 john 提哈希 → hashcat / ARCHPR
   ├─ 分卷缺失   → 补全分卷
   ├─ 头部损坏   → 手工修文件头
   └─ 嵌套       → 逐层解
```

## 工具速查

### 7-Zip：诊断主力

```powershell
7z l 题目.zip                  # 列表
7z l -slt 题目.zip             # 技术详情（看 Encrypted / Method / CRC）
7z t 题目.zip                  # 完整性测试
7z x 题目.zip -o输出           # 解压（-o 后无空格！）
7z x -p密码 题目.zip           # 带密码
7z x 题目.zip flag.txt         # 只解单个文件
```

### 伪加密：不用爆破

ZIP 伪加密的本质是**通用位标记（general purpose bit flag）第 0 位被置 1**，
数据其实没加密。

**判断方法**：
```powershell
7z l -slt 题目.zip | findstr /i "Encrypted"
# 显示 Encrypted = + 但解压时 7z 直接成功 → 伪加密
# 或：用 010Editor 看本地文件头 offset 6-7 字节
```

**修复方法**（任一）：
1. 用 010Editor / HxD 打开 zip，找到每个文件的本地文件头，
   把第 6-7 字节（flag）的 bit0 清掉（`09 00` → `00 00`，或 `01 00` → `00 00`）。
2. 注意**中央目录里也有同样的 flag**，两处都要改。
3. 改完 `7z t` 验证。

### 真加密：四条路线

**路线 A：ARCHPR（图形，快）**

双击 `ARCHPR\ARCHPR.loader.exe` → 打开压缩包 → 选字典/掩码/暴力 → 开始。
字典在 `ARCHPR\dict\`（拼音、键盘序、弱口令），大字典 `dict.txt`（133 MB）。

**路线 B：john 提哈希 → hashcat 爆破（GPU，快得多）**

```powershell
cd D:\杂项工具\john\john-1.9.0-jumbo-1-win64\run
.\zip2john.exe D:\work\secret.zip > h.txt      # ZIP
.\rar2john.exe D:\work\secret.rar > h.txt      # RAR
perl 7z2john.pl D:\work\secret.7z > h.txt       # 7z（需 Perl）

cd D:\杂项工具\hashcat
.\hashcat.exe -m 17200 -a 0 h.txt 字典.txt       # PKZIP deflate
.\hashcat.exe -m 17210 -a 0 h.txt 字典.txt       # PKZIP store
.\hashcat.exe -m 13000 -a 0 h.txt 字典.txt       # RAR5
.\hashcat.exe -m 11600 -a 0 h.txt 字典.txt       # 7-Zip
.\hashcat.exe -m 17200 h.txt --show              # 看结果
```

**⚠️ 压缩类型对应表**（选错会报 unsupported compression type）

| 压缩包 | hashcat -m | 备注 |
| --- | --- | --- |
| ZIP (deflate) | 17200 | 最常见 |
| ZIP (store/不压缩) | 17210 | 无压缩时 |
| ZIP (AES) | 13600 | WinZip AES |
| RAR3 | 23700 | 老版本 RAR |
| RAR5 | 13000 | 新版 RAR |
| 7-Zip | 11600 | 需 Perl 提哈希 |

**路线 C：Hashcat 面板（图形，最省事）**

双击 `hashcat面板\程序\HashcatPanel.exe` → 选压缩包 → 点「提取哈希」
（自动调 john 并选好 -m）→ 选字典 → 开始破解。

**路线 D：bkcrack（有已知明文，秒破）**

只对 ZIP 传统加密（ZipCrypto）有效：`bkcrack -L 题目.zip` 显示 ZipCrypto 才打得了；
AES 加密（7-Zip 显示 AES/AE-1/AE-2）用不了。先找至少 8 字节连续已知明文
（另一份未加密的原文件、已知文件头如 PNG/ZIP、或压缩后的数据），再：

```powershell
cd D:\杂项工具\bkcrack
.\bkcrack.exe -L 题目.zip                                      # 先看条目与加密方式
.\bkcrack.exe -C 题目.zip -c 密文条目名 -p D:\work\普通.txt    # 已知明文攻击，输出 Keys
.\bkcrack.exe -C 题目.zip -k X Y Z -U D:\work\unlocked.zip 123456   # 密钥改密码，另存新包
.\bkcrack.exe -C 题目.zip -k X Y Z -r 4..8 ?l?d               # 由密钥枚举还原原口令
```

### 文件头修复

| 损坏类型 | 表现 | 修法 |
| --- | --- | --- |
| ZIP 头被改 | `7z l` 报 Cannot open as archive | 改回 `50 4B 03 04` |
| PNG 头被改 | 图片打不开 | 改回 `89 50 4E 47 0D 0A 1A 0A` |
| PNG 长宽被改 | 显示异常 | 用 imgsize.py 反推真实值 |
| CRC 错误 | `7z t` 报 CRC Failed | 换 7z 的 `-memuse` 或跳过该文件 |

### 分卷合并

```powershell
# 分卷命名通常是 xxx.z01, xxx.z02 ... xxx.zip
7z x 题目.zip            # 7z 会自动识别同目录的分卷
# 或先合并：
cmd /c copy /b 题目.zip.001 + 题目.zip.002 合并.zip
```

## 常见陷阱

1. **`-o` 后面不能有空格**：`-o输出` 正确，`-o 输出` 会把「输出」当成文件参数。
2. **zip2john 不支持中文路径**：它是 cygwin 编译的，先复制到 `D:\work` 这类纯 ASCII 目录。
3. **7z2john 需要 Perl 且 PATH 要含 `perl\bin`**：否则报 XS 模块加载失败。
4. **hashcat 必须在自己的目录下运行**：否则找不到 `OpenCL\`。
5. **hashcat 吃不了 .zip**：必须先提哈希，直接丢 zip 会报 `Signature unmatched`。
6. **ARCHPR 是绿化版**：目录里有历史 CrashLog，崩溃就换 hashcat 路线。
7. **bkcrack 只打 ZipCrypto**：AES 包用不了；明文位置不对会报 `Could not find the keys`，用 `-o` 调偏移或 `-x` 补已知字节。
8. **bkcrack 的 Keys 不是口令**：X Y Z 是内部密钥，要原口令只能用 `-r` 按字符集枚举（没有字典模式）。

## 下一步

解出的图片 → **隐写**。
解出的 pcap → **流量分析**。
解出的乱码文本 → **编码识别**。

## 本分类工具一览

| 工具 | 版本 | 一句话说明 |
| --- | --- | --- |
| [7-Zip](#7zip) | 26.03（系统）/ 24.09（便携） | 解压/打包 zip、7z、rar、tar；处理伪加密、分卷、嵌套压缩包。 |
| [ARCHPR](#archpr) | 4.66 | 压缩包口令恢复：字典/掩码/暴力/明文攻击，图形界面直接选包。 |
| [bkcrack](#bkcrack) | 1.7.1 | ZIP 传统加密（ZipCrypto）已知明文攻击：反推内部密钥、解密整包或单条目、改密码、恢复原口令。 |
| [CRC32 反推/修复](#crc32bf) | 1.0 | 暴力反推 CRC32 缺失的短字节，或一键修复 PNG 所有块 CRC。 |
| [伪加密判定](#fakeenc) | 1.1 | 判定 ZIP/RAR4/RAR5/7Z 的伪加密；ZIP 与 RAR4 可一键清标志位直接解压。 |
| [文件雕取](#filecarve) | 1.0 | 从裸数据里按魔数找出内嵌文件并切出来（binwalk 的轻量替代）。 |
| [文件类型识别](#filetype) | 1.1 | 按魔数识别文件真实类型并检查扩展名，还能识别文件头被截断的残缺文件（如 PNG 缺 89 50）。 |
| [hashcat](#hashcat) | 7.1.2 | GPU 口令爆破：字典/掩码/规则/组合，支持 300+ 哈希类型。 |
| [Hashcat 面板](#hashcat-panel) | 2.1 | hashcat 图形外壳：字典/掩码/纯暴力/混合情景分开，规则中文说明，掩码占位符界面常驻对照表并实时解析，未知长度逐位加长，支持压缩包提取哈希。 |
| [John the Ripper](#john) | 1.9.0-jumbo-1 | 提供 zip2john / rar2john / 7z2john 等哈希提取器，把加密压缩包转成 hashcat 能吃的哈希。 |
| [Strawberry Perl](#perl) | 5.42.3.1 | 便携版 Perl，用于运行 john 的 7z2john.pl、pdf2john.pl 等 Perl 脚本。 |
| [ZIP 结构体检](#zipfix) | 1.0 | 逐条对账 ZIP 的中央目录/CRC/大小字段，能重建被删的中央目录。 |

> 本分类有 9 个工具可以直接在图形界面里跑：选中卡片 → 把文件拖进窗口 → 点「▶ 运行」→ 看输出。每个工具的「界面里怎么跑」一节列出了它的全部预设。

---

<a id="7zip"></a>

## 7-Zip · 7-Zip

**版本**：26.03（系统）/ 24.09（便携）  
**类型**：cli-gui  
**位置**：`CTF-tools/7zip/7z.exe`

> 解压/打包 zip、7z、rar、tar；处理伪加密、分卷、嵌套压缩包。

### 什么时候用

拿到压缩包第一步永远是 `7z l` 看结构，而不是直接解压。

### 怎么用

**列目录（不解压）**

```
7z l 题目.zip
```

**解压到指定目录**

```
7z x 题目.zip -o输出
```

**带密码解压**

```
7z x -p密码 题目.zip
```

**测试完整性**

```
7z t 题目.zip
```

**只解某个文件**

```
7z x 题目.zip flag.txt
```

**查看是否加密（伪加密判断）**

```
7z l -slt 题目.zip | findstr /i "Encrypted Method"
```

### 参数速查

| 参数 | 说明 |
| --- | --- |
| `l` | 列出内容（含 CRC、加密标记） |
| `x` | 解压并保留目录结构 |
| `e` | 解压到当前目录（丢弃路径） |
| `t` | 完整性测试 |
| `-p` | 指定密码，-p 后直接跟密码 |
| `-o` | 指定输出目录（注意 -o 后无空格） |
| `-slt` | 技术信息详细列表 |

### 界面里怎么跑

压缩包列表 / 测试 / 解压。

把文件拖进窗口，或点拖放区选文件，然后点「▶ 运行」。

「运行方式」下拉里的预设：

| 运行方式 | 说明 |
| --- | --- |
| 列出内容 | `l {file}` |
| 显示技术信息（-slt） | `l -slt {file}` |
| 测试完整性 | `t {file}` |
| 解压到运行目录 | `x {file} -o{outdir} -y` |
| 按原结构解压（含子目录） | `x {file} -o{outdir} -y -r` |

> 输出会实时刷在下方面板，跑出来的文件在 `_box\work\runs\<时间戳>_<工具id>\`，点「📂 输出目录」直接打开。

### 踩坑提醒

- -o 与路径之间不能有空格：-o输出 而非 -o 输出
- 中文密码/中文路径在命令行下需 UTF-8 控制台，建议用 Windows Terminal
- CTF-tools/7zip 是 24.09 便携副本，系统另有 26.03，两者都能用

### 下一步

ARCHPR → John the Ripper → hashcat

---

<a id="archpr"></a>

## ARCHPR · Advanced Archive Password Recovery

**版本**：4.66  
**类型**：gui  
**位置**：`ARCHPR/ARCHPR.loader.exe`

> 压缩包口令恢复：字典/掩码/暴力/明文攻击，图形界面直接选包。

### 什么时候用

压缩包有密码且字典可能命中时；不想折腾 hashcat 提取哈希就用它。

### 怎么用

**图形方式**

1. 双击 ARCHPR/ARCHPR.loader.exe
2. 「打开」选压缩包 → 选「暴力」或「字典」
3. 字典选 ARCHPR/dict/ 下的弱口令/拼音/键盘序，或根目录 dict.txt
4. 「开始」等待结果

### 参数速查

| 参数 | 说明 |
| --- | --- |
| `字典攻击` | 按字典逐条尝试，最快 |
| `掩码攻击` | 已知格式（如 4 位数字）时极快 |
| `暴力攻击` | 穷举所有组合，慢但保证覆盖 |
| `明文攻击` | 已知包内某文件明文时可秒破 ZIP |

### 踩坑提醒

- 本机这份是绿化版，目录内有历史 CrashLog，若启动崩溃可改用 hashcat 路线
- 中文界面：Options → Language → chinese_simp.lng
- 商业软件，仅限自有题目与授权场景；不要公开分发

### 下一步

John the Ripper → hashcat

---

<a id="bkcrack"></a>

## bkcrack · bkcrack

**版本**：1.7.1  
**类型**：cli  
**位置**：`bkcrack/bkcrack.exe`

> ZIP 传统加密（ZipCrypto）已知明文攻击：反推内部密钥、解密整包或单条目、改密码、恢复原口令。

### 什么时候用

压缩包是真加密（bkcrack -L 显示 ZipCrypto，不是伪加密也不是 AES），并且能拿到至少 8 字节连续已知明文（另一份原文件、已知文件头、或另一个 ZIP 里的条目）时用；比字典/暴力爆破快得多，也不依赖 GPU。

### 怎么用

**第 1 步｜列出条目，确认能不能打**

1. 把要处理的 .zip 拖进上方「把文件拖到这里」。一次只接一个 ZIP；明文文件不要拖，它的路径在第 2 步的 {plain} 里填
2. 「运行方式」选「列出 ZIP 条目（先看它）」，点「▶ 运行」
3. 看输出的 Encryption 列：是 ZipCrypto 才能用 bkcrack；是 AES / AE-1 / AE-2 就换 hashcat（bkcrack 打不了）
4. 记下 Name 列的条目名，下一步的 {entry} 要原样填它；Compression=Store 的条目最容易做已知明文攻击

```
.\bkcrack.exe -L 题目.zip
```

**第 2 步｜已知明文攻击：拿到 Keys**

1. 「运行方式」选「已知明文攻击：明文文件（得 Keys）」
2. {entry} 填上一步 Name 列的条目名（例：明文.txt；不加引号、不加空格）
3. {plain} 填已知明文文件在磁盘上的绝对路径（例：D:\work\明文.txt）。点进输入框直接 Ctrl+V 粘贴；路径长时输入框会滚动，按 Home 核对开头、按 End 核对结尾；中文、全角逗号要原样
4. 点「▶ 运行」，等进度跑完，输出里会出现 Keys: 和三组 8 位十六进制（例：1c288272 60d1c53e fc8c4aa1），依次记为 k1、k2、k3
5. 什么算「对得上」：Store 条目就是磁盘文件的原始字节；Deflate 条目是压缩后的流（通常要自己用相同方式压一份，或者改打 Store 条目）
6. 报 Could not find the keys 是条目名、明文或偏移不对（见下方踩坑）；报 not enough contiguous plaintext 是连续已知明文不足 8 字节

```
.\bkcrack.exe -C 题目.zip -c 明文.txt -p D:\work\明文.txt
```

**第 3 步｜用 Keys 打开压缩包**

1. 改密码另存（推荐）：运行方式选「用密钥改密码（-U）」，{k1} {k2} {k3} 依次填上一步的三段 Keys，{newpass} 填新密码 → 运行 → 输出 Wrote unlocked archive.
2. 点「📂 输出目录」找到 unlocked.zip。用 7-Zip 解压时输入刚设的新密码（不是 Keys，也不是原口令）
3. 只要某一个条目的内容：运行方式选「用密钥解密单个条目（-d）」，{entry} 填条目名 → 运行 → 输出目录里的 deciphered.bin 就是解密结果
4. 要去掉密码得到整包副本：选「用密钥解密整包（-D）」。个别异常包会报 Zip error: could not find local file header，那就改用 -U 或 -d
5. 原始压缩包和明文文件不会被修改；产出都在 _box\work\runs\<时间戳>_bkcrack\，只保留最近 40 次，要留的及时拷走

```
.\bkcrack.exe -C 题目.zip -k 1c288272 60d1c53e fc8c4aa1 -U D:\work\unlocked.zip 123456
```

**第 4 步（可选）｜用 Keys 还原原口令**

1. 「运行方式」选「用密钥恢复原口令（-r 字符集枚举）」
2. 填 {k1} {k2} {k3}；{range} 填长度或范围（如 4..8、8、4..、..8）；{charset} 填字符集（如 ?l?d）
3. 字符集简写：?l 小写字母、?u 大写字母、?d 数字、?s 符号、?a 字母+数字、?p 可打印 ASCII。长度范围越窄越快
4. 运行后输出 Password: 后面的就是原口令（例：wosimima）
5. bkcrack 没有字典模式；口令又长又复杂时枚举会很慢，通常没必要还原口令，直接用 Keys 解密即可

```
.\bkcrack.exe -C 题目.zip -k 1c288272 60d1c53e fc8c4aa1 -r 4..8 ?l?d
```

**其他预设｜明文不在开头 / 没有明文文件 / 明文在别的 ZIP**

1. 明文在条目内不是从开头开始：选「明文文件 + 偏移（-o）」，多填 {offset}（从 0 起算，可负；先试 0 再调）
2. 没有明文文件，只知道固定字节：选「十六进制字节（-x）」，{offset} 填起始偏移，{hex} 填十六进制串。至少 8 字节连续（16 个十六进制字符）；例：PNG 固定开头 89504e470d0a1a0a0000000d49484452、偏移 0；ZIP 头 504b0304 只有 4 字节，不够
3. 已知明文在另一个 ZIP 里：选「明文在另一个 ZIP（-P）」，{plainzip} 填那个 ZIP 的绝对路径，{plainentry} 填明文在其中的条目名
4. -x 打的仍是条目解密后的数据：Store 条目是原文件字节，Deflate 条目是压缩流字节；压缩流对不上就先用 7zip 看 Compression 列

```
.\bkcrack.exe -C 题目.zip -c 密文条目名 -p D:\work\明文.txt -o 12
.\bkcrack.exe -C 题目.zip -c 密文条目名 -x 0 89504e470d0a1a0a0000000d49484452
```

**运行页输入框速查（{xxx} 填什么）**

1. {entry}：ZIP 内被攻击的条目名，从 -L 输出的 Name 列原样复制
2. {plain}：已知明文文件的绝对路径；{plainzip} + {plainentry}：明文在另一个 ZIP 中
3. {offset}：偏移，从 0 起算，可负；{hex}：十六进制已知字节，至少 16 个十六进制字符
4. {k1} {k2} {k3}：攻击输出 Keys: 的三组 8 位十六进制，依次对应 X Y Z
5. {newpass}：-U 要设置的新密码；{range}：长度或范围（如 4..8）；{charset}：字符集（如 ?l?d）
6. 这些输入框都是必填的，留空会提示「请先填写：…」；切换运行方式后要重新点「▶ 运行」

### 参数速查

| 参数 | 说明 |
| --- | --- |
| `-L` | 列出 ZIP 条目与加密方式，先确认是 ZipCrypto |
| `-C / -c` | -C 指定加密压缩包，-c 指定其中被攻击的条目名 |
| `-p / -P` | -p 已知明文文件（磁盘上）；-P 指定另一个 ZIP，-p 则是其中条目名 |
| `-o / -x` | -o 明文在条目内的偏移；-x 用十六进制直接给已知字节：-x 偏移 十六进制串 |
| `-k` | 三个内部密钥 X Y Z（十六进制），从攻击输出 Keys: 一行复制 |
| `-D / -d` | -D 解密整包另存；-d 只解密指定条目 |
| `-U` | 用密钥给整包设置新密码：-U 输出包 新密码 |
| `-r` | 由密钥枚举还原口令：-r 长度范围/长度 字符集（如 4..8 ?l?d） |
| `-b / -l` | 按字符集枚举候选口令 / 限定长度；-r 是二者的简写 |

### 界面里怎么跑

ZIP 已知明文攻击：先 -L 看条目，再用「明文攻击」拿 Keys，最后用「密钥」预设解密/改密码。

把文件拖进窗口，或点拖放区选文件，然后点「▶ 运行」。

接受：`.zip`

「运行方式」下拉里的预设：

| 运行方式 | 说明 |
| --- | --- |
| 列出 ZIP 条目（先看它） | `-L {file}` |
| 已知明文攻击：明文文件（得 Keys） | `-C {file} -c {entry} -p {plain}` |
| 已知明文攻击：明文文件 + 偏移（-o） | `-C {file} -c {entry} -p {plain} -o {offset}` |
| 已知明文攻击：十六进制字节（-x） | `-C {file} -c {entry} -x {offset} {hex}` |
| 已知明文攻击：明文在另一个 ZIP（-P） | `-C {file} -c {entry} -P {plainzip} -p {plainentry}` |
| 用密钥解密整包（-D，去掉密码） | `-C {file} -k {k1} {k2} {k3} -D {outdir}/decrypted.zip` |
| 用密钥解密单个条目（-d） | `-C {file} -c {entry} -k {k1} {k2} {k3} -d {outdir}/deciphered.bin` |
| 用密钥改密码（-U） | `-C {file} -k {k1} {k2} {k3} -U {outdir}/unlocked.zip {newpass}` |
| 用密钥恢复原口令（-r 字符集枚举） | `-C {file} -k {k1} {k2} {k3} -r {range} {charset}` |
| 查看版本（--version） | `--version（不需要文件）` |

> 输出会实时刷在下方面板，跑出来的文件在 `_box\work\runs\<时间戳>_<工具id>\`，点「📂 输出目录」直接打开。

### 踩坑提醒

- 只打 ZipCrypto（传统加密）；AES 加密（7-Zip 显示 AES/AE-1/AE-2）用不了，-L 一眼可见
- 明文文件不要拖进拖放区（那里只接一个 ZIP，且会被当成被攻击的包）；明文路径填 {plain}。切换运行方式后要重新点「▶ 运行」
- 至少需要 8 字节连续已知明文；报 not enough contiguous plaintext 就补 -x 或换一段已知内容
- 报 Could not find the keys：多半是明文位置/内容不对（用 -o 调偏移）或不是同一份文件；已知明文是压缩后数据时，喂 deflate 后字节或打 Store 条目
- Keys 是内部密钥（X Y Z），不等于原口令；要原口令用 -r 枚举（bkcrack 没有字典模式）
- -D 个别异常压缩包会报 Zip error: could not find local file header；改用 -U 或 -d 更稳（样本 4.zip 实测）
- 运行目录是 _box\work\runs\<时间戳>_bkcrack，-p / -P 的明文路径建议写绝对路径
- 产出文件写在运行目录（-D/-U/-d 已自动指到 {outdir}），不会修改原始压缩包

### 下一步

7-Zip → ARCHPR → John the Ripper

---

<a id="crc32bf"></a>

## CRC32 反推/修复 · crc32bf.py

**版本**：1.0  
**类型**：script  
**位置**：`04-压缩包与文件修复/scripts/crc32bf.py`

> 暴力反推 CRC32 缺失的短字节，或一键修复 PNG 所有块 CRC。

### 什么时候用

PNG 块 CRC 被改导致打不开，或已知 CRC 缺几个字符要还原。

### 怎么用

**反推缺失字节**

```
python -X utf8 crc32bf.py --prefix "AB" --crc 0x112787e6 --len 2
```

**修 PNG 的 CRC**

```
python -X utf8 crc32bf.py --fix-png 坏图.png -o 修好.png
```

### 参数速查

| 参数 | 说明 |
| --- | --- |
| `--prefix` | 已知的前缀内容 |
| `--crc` | 目标 CRC32（0x 开头或十进制） |
| `--len` | 缺失字节数（默认 2，超过 4 会很慢） |
| `--charset` | printable/lower/upper/digit/alnum/hex/flag |

### 界面里怎么跑

CRC32 反推缺失字节。修 PNG 直接拖图；纯爆破请用文本框给参数。

把文件拖进窗口，或点拖放区选文件，然后点「▶ 运行」。

接受：`.png`

「运行方式」下拉里的预设：

| 运行方式 | 说明 |
| --- | --- |
| 修 PNG 的 CRC（拖图即可） | `--fix-png {file} -o {outdir}/{stem}_crc.png` |
| 爆破：前缀 + 目标CRC + 长度 | `--prefix {text} --crc {crc} --len {len}` |

> 输出会实时刷在下方面板，跑出来的文件在 `_box\work\runs\<时间戳>_<工具id>\`，点「📂 输出目录」直接打开。

### 踩坑提醒

- 暴力枚举限制在 4 字节以内；4 字节 95^4 要跑几分钟
- 只支持 CRC32（IEEE 0xEDB88320），不支持 CRC16/CRC64
- --fix-png 只修 CRC，修不了「数据本身被改坏」

### 下一步

文件雕取

---

<a id="fakeenc"></a>

## 伪加密判定 · fakeenc.py

**版本**：1.1  
**类型**：script  
**位置**：`04-压缩包与文件修复/scripts/fakeenc.py`

> 判定 ZIP/RAR4/RAR5/7Z 的伪加密；ZIP 与 RAR4 可一键清标志位直接解压。

### 什么时候用

压缩包要密码，但怀疑只是标志位被改；支持 ZIP/RAR4/RAR5/7Z，RAR5/7Z 只判定不修复。

### 怎么用

**先判定（ZIP / RAR / 7z）**

```
python -X utf8 fakeenc.py 可疑.zip
```

**判定 RAR4 并修复伪加密**

```
python -X utf8 fakeenc.py 可疑.rar -o 明文.rar
```

**判定 7z（只判定）**

```
python -X utf8 fakeenc.py 可疑.7z
```

### 参数速查

| 参数 | 说明 |
| --- | --- |
| `-o` | 清除伪加密后另存（仅 ZIP / RAR4；RAR5、7Z 只判定） |
| `--force` | 允许覆盖已存在的输出文件 |

### 界面里怎么跑

伪加密判定（ZIP/RAR4/RAR5/7Z）。确认是伪加密后再另存修好的副本（仅 ZIP/RAR4）。

把文件拖进窗口，或点拖放区选文件，然后点「▶ 运行」。

接受：`.zip`  `.rar`  `.7z`  `.gz`  `.bz2`  `.xz`  `.tar`

「运行方式」下拉里的预设：

| 运行方式 | 说明 |
| --- | --- |
| 只判定 | `{file}` |
| 判定并另存（清除伪加密，ZIP/RAR4） | `{file} -o {outdir}/{stem}_fixed{ext}` |

> 输出会实时刷在下方面板，跑出来的文件在 `_box\work\runs\<时间戳>_<工具id>\`，点「📂 输出目录」直接打开。

### 踩坑提醒

- 真加密（数据区确实是密文）无法破解，只报告；RAR5/7Z 加密还要用 7z2john 提哈希后跑 john/hashcat
- RAR5 和 7Z 只判定不自动修复，判定依赖 7z.exe（优先用工具箱自带的）
- RAR4 只处理文件头 LHD_PASSWORD(0x0004) 标志位造假；如果整个头部被加密（MHD_PASSWORD）或数据确实被加密，会判成真加密
- ZIP 的 AES 加密（method 99）不处理

### 下一步

ARCHPR → John the Ripper → hashcat

---

<a id="filecarve"></a>

## 文件雕取 · filecarve.py

**版本**：1.0  
**类型**：script  
**位置**：`04-压缩包与文件修复/scripts/filecarve.py`

> 从裸数据里按魔数找出内嵌文件并切出来（binwalk 的轻量替代）。

### 什么时候用

镜像文件、内存转储、图片尾部疑似藏了 ZIP/PNG。

### 怎么用

**先扫描看有什么**

```
python -X utf8 filecarve.py 镜像.bin
```

**实际切出来**

```
python -X utf8 filecarve.py 镜像.bin -o 输出目录
```

**只看尾部附加数据**

```
python -X utf8 filecarve.py 图片.png --tail
```

### 参数速查

| 参数 | 说明 |
| --- | --- |
| `-o` | 把雕出的文件写到这个目录 |
| `--tail` | 只显示第一个文件结束之后的附加数据 |
| `--min-size` | 小于这个字节数的片段不雕（默认 16） |

### 界面里怎么跑

按魔数从裸数据里雕出文件，binwalk 的轻量替代。

把文件拖进窗口，或点拖放区选文件，然后点「▶ 运行」。

「运行方式」下拉里的预设：

| 运行方式 | 说明 |
| --- | --- |
| 雕刻到输出目录 | `{file} -o {outdir}/carved` |
| 只看尾部附加数据 | `{file} --tail` |

> 输出会实时刷在下方面板，跑出来的文件在 `_box\work\runs\<时间戳>_<工具id>\`，点「📂 输出目录」直接打开。

### 踩坑提醒

- 只雕自带明确结束标记的格式（PNG/JPG/GIF/ZIP/PDF 等）
- 没有长度字段又没结束标记的（如原始 PE 段）只报位置不雕
- 一个文件被分成两段时会各雕一半，需要人工拼接

### 下一步

7-Zip

---

<a id="filetype"></a>

## 文件类型识别 · filetype.py

**版本**：1.1  
**类型**：script  
**位置**：`04-压缩包与文件修复/scripts/filetype.py`

> 按魔数识别文件真实类型并检查扩展名，还能识别文件头被截断的残缺文件（如 PNG 缺 89 50）。

### 什么时候用

拿到可疑文件先跑它；扩展名不可信，或怀疑文件头被删/改了时。

### 怎么用

**看单个文件**

```
python -X utf8 filetype.py 可疑文件
```

**整目录递归**

```
python -X utf8 filetype.py 题目目录 -r
```

**识别残缺文件（文件头缺字节）**

```
python -X utf8 filetype.py 残缺的.png
```

### 参数速查

| 参数 | 说明 |
| --- | --- |
| `-r` | 递归子目录 |
| `-f` | 额外打印开头 32 字节的 hex |

### 界面里怎么跑

魔数识别（含文件头缺字节的残缺文件）+ 扩展名与真实内容是否一致。

把文件（可多个）拖进窗口，或点拖放区选文件，然后点「▶ 运行」。

> 输出会实时刷在下方面板，跑出来的文件在 `_box\work\runs\<时间戳>_<工具id>\`，点「📂 输出目录」直接打开。

### 踩坑提醒

- 只对开头被截掉少量字节的常见情况做兜底识别（PNG 缺 1~4 字节、JPEG 缺首个 FF）；缺得更多或中间损坏不会识别，需要 binwalk/filecarve 或手动修复。脚本只给出补字节建议，不会改你的文件。
- 魔数只是开头几字节，精心构造的文件可以让它撒谎
- .txt 里其实是 PNG 是最典型的「扩展名骗人」，脚本会明确报出来
- 分卷压缩包 .z01/.z02 的魔数和主包不同，已单独处理

### 下一步

文件雕取

---

<a id="hashcat"></a>

## hashcat · hashcat

**版本**：7.1.2  
**类型**：cli  
**位置**：`hashcat/hashcat.exe`

> GPU 口令爆破：字典/掩码/规则/组合，支持 300+ 哈希类型。

### 什么时候用

压缩包、Office、PDF、系统哈希等需要高速爆破时；本机 RTX 5060 实测 MD5 约 17345 MH/s。

### 怎么用

**字典攻击（最常用）**

```
cd D:\杂项工具\hashcat
.\hashcat.exe -m 0 -a 0 hash.txt 字典.txt
```

**掩码爆破**

```
.\hashcat.exe -m 0 -a 3 hash.txt ?a?a?a?a?a?a
```

**字典 + 规则变形**

```
.\hashcat.exe -m 0 -a 0 hash.txt 字典.txt -r rules\best66.rule
```

**字典 + 掩码混合**

```
.\hashcat.exe -m 0 -a 6 hash.txt 字典.txt ?d?d
```

**逐位加长**

```
.\hashcat.exe -m 0 -a 3 hash.txt ?a?a?a?a?a?a?a?a --increment --increment-min 1
```

**查看结果**

```
.\hashcat.exe -m 0 hash.txt --show
```

**查哈希类型编号**

```
.\hashcat.exe -m 17200 --example-hashes
```

### 参数速查

| 参数 | 说明 |
| --- | --- |
| `-m` | 哈希类型：0=MD5 100=SHA1 1400=SHA256 17200=PKZIP 17210=PKZIP-store 13000=RAR5 23700=RAR3 11600=7-Zip 10500=PDF |
| `-a` | 攻击模式：0=字典 1=组合 3=掩码 6=字典+掩码 7=掩码+字典 |
| `--show / --left` | 查看已破解 / 未破解 |
| `--increment` | 掩码逐位加长 |
| `-O` | 优化内核，更快但密码长度受限（≤31） |
| `-w` | 工作负载 1~4（默认 2，3 更激进） |
| `-D 1` | 只用 GPU |
| `--runtime` | 限时秒数后自动停止 |
| `--session + --restore` | 长任务断点续跑 |

### 界面里怎么跑

GPU 爆破。先看设备与识别类型，再选 hash mode。

把文件拖进窗口，或点拖放区选文件，然后点「▶ 运行」。

「运行方式」下拉里的预设：

| 运行方式 | 说明 |
| --- | --- |
| 列出 GPU/OpenCL 设备 | `-I（不需要文件）` |
| 识别哈希类型 | `--identify {file}` |
| 字典爆破（ZIP mode 17200） | `-m 17200 -a 0 {file} example.dict` |

> 输出会实时刷在下方面板，跑出来的文件在 `_box\work\runs\<时间戳>_<工具id>\`，点「📂 输出目录」直接打开。

### 踩坑提醒

- 必须在 hashcat 目录下运行，否则找不到 OpenCL/
- hashcat 不能直接吃 .zip/.rar，必须先用 john 提取哈希
- PKZIP deflate 用 17200，store 用 17210，选反会报 unsupported compression type
- 启动打印 CUDA SDK Toolkit not installed 并回退 OpenCL 属正常现象
- --potfile-path 绝对路径在 Windows 版有 Permission denied 的 bug

### 下一步

John the Ripper → Hashcat 面板

---

<a id="hashcat-panel"></a>

## Hashcat 面板 · HashcatPanel

**版本**：2.1  
**类型**：gui  
**位置**：`hashcat面板/程序/HashcatPanel.exe`

> hashcat 图形外壳：字典/掩码/纯暴力/混合情景分开，规则中文说明，掩码占位符界面常驻对照表并实时解析，未知长度逐位加长，支持压缩包提取哈希。

### 什么时候用

不想记 -m/-a 编号和 --increment 参数、或想一键完成 zip/rar 提取哈希再爆破。

### 怎么用

**字典破解（先试这个）**

1. 双击 程序/HashcatPanel.exe
2. 选 Hash 文件（或选压缩包点「提取哈希」）
3. 破解情景选「字典破解」，字典文件选 D:\字典\06-rockyou\rockyou.txt
4. 规则可选「best66：常用小规则集」；点「开始破解」→「查看结果」

**纯暴力（不知道密码长度）**

1. 破解情景选「纯暴力破解（不知道长度，自动逐位加长）」
2. 勾选字符集（数字/小写/大写/符号/全部），填最小~最大长度
3. 点「开始破解」——面板自动生成掩码和 --increment 参数

**掩码（已知格式）**

1. 破解情景选「掩码破解（已知格式和长度）」
2. 掩码填 ?d?d?d?d（4 位数字）或 ?u?l?l?l 等；?d=数字 ?l=小写 ?u=大写 ?s=符号 ?a=全部可打印（输入框下方有对照表，右侧「掩码说明」有完整例子）
3. 点「开始破解」

### 踩坑提醒

- 程序/ 整个文件夹必须保留，exe 依赖同目录 _internal/
- 7z 的 7z2john.pl 需 Perl；装了工具箱的 perl 条目即可用
- 中文路径会先自动转到临时 ASCII 目录处理
- 纯暴力勾选「全部可打印字符」且长度很长时组合数会爆炸，先看界面上的预计组合数再点开始
- 规则只改变字典里的词，本身不含密码；「不使用规则」时字典原样尝试
- 多文件混合的 ZIP 哈希在 hashcat 里要用 -m 17225（PKZIP Mixed Multi-File）；用 17200/17210 会报 Hash-value exception / No hashes loaded（v2.0 已会自动识别）
- 掩码占位符 ?d=数字 ?l=小写字母 ?u=大写字母 ?s=符号 ?a=全部可打印 ?b=任意字节 ??=问号本身，界面有常驻对照表并实时解析；?love 会被读成 ?l + 固定 ove，想固定写 love 就直接写 love

### 下一步

hashcat → John the Ripper

---

<a id="john"></a>

## John the Ripper · John the Ripper jumbo

**版本**：1.9.0-jumbo-1  
**类型**：cli  
**位置**：`john/john-1.9.0-jumbo-1-win64/run/john.exe`

> 提供 zip2john / rar2john / 7z2john 等哈希提取器，把加密压缩包转成 hashcat 能吃的哈希。

### 什么时候用

要用 GPU（hashcat）跑压缩包口令时，先用它提取哈希。

### 怎么用

**ZIP → 哈希**

```
cd D:\杂项工具\john\john-1.9.0-jumbo-1-win64\run
.\zip2john.exe D:\work\secret.zip > h.txt
```

**RAR → 哈希**

```
.\rar2john.exe D:\work\secret.rar > h.txt
```

**7z → 哈希（需 Perl，见 perl 条目）**

```
perl 7z2john.pl D:\work\secret.7z > h.txt
```

### 参数速查

| 参数 | 说明 |
| --- | --- |
| `zip2john` | ZIP 提取（deflate/store 都支持） |
| `rar2john` | RAR3/RAR5 提取 |
| `7z2john.pl` | 7z 提取，Perl 脚本 |
| `office2john.py` | Office 文档提取 |
| `pdf2john.pl` | PDF 提取 |

### 界面里怎么跑

先从文件提取哈希（2john），再跑 john 破解。

把文件拖进窗口，或点拖放区选文件，然后点「▶ 运行」。

接受：`.zip`  `.rar`  `.pdf`  `.7z`  `.docx`  `.xlsx`  `.txt`

「运行方式」下拉里的预设：

| 运行方式 | 说明 |
| --- | --- |
| ZIP → 提取哈希 | `{file}` |
| RAR → 提取哈希 | `{file}` |
| Office 文档 → 提取哈希 | `{file}` |
| PDF → 提取哈希（走 perl） | `{file}` |
| 7z → 提取哈希（走 perl） | `{file}` |
| 破解已提取的哈希文件（拖 hash.txt） | `{file}` |
| 列出支持的格式 | `--list=formats` |

> 输出会实时刷在下方面板，跑出来的文件在 `_box\work\runs\<时间戳>_<工具id>\`，点「📂 输出目录」直接打开。

### 踩坑提醒

- zip2john 是 cygwin 编译，不支持中文路径，先复制到纯 ASCII 目录（如 D:\work）
- 7z2john.pl 需要 Perl 且 PATH 要含 perl/bin，见工具箱 perl 条目
- --potfile-path 传绝对路径会 Permission denied，用默认或相对路径

### 下一步

hashcat → Strawberry Perl

---

<a id="perl"></a>

## Strawberry Perl · Strawberry Perl portable

**版本**：5.42.3.1  
**类型**：cli  
**位置**：`04-压缩包与文件修复/perl/perl/bin/perl.exe`

> 便携版 Perl，用于运行 john 的 7z2john.pl、pdf2john.pl 等 Perl 脚本。

### 什么时候用

遇到 7z 加密包想走 hashcat -m 11600，或需要跑任何 .pl 脚本时。

### 怎么用

**7z → 哈希（关键路径）**

```
$env:PATH = 'D:\杂项工具\04-压缩包与文件修复\perl\perl\bin;D:\杂项工具\04-压缩包与文件修复\perl\c\bin;' + $env:PATH
& 'D:\杂项工具\04-压缩包与文件修复\perl\perl\bin\perl.exe' 'D:\杂项工具\john\john-1.9.0-jumbo-1-win64\run\7z2john.pl' 'D:\work\secret.7z'
```

**验证环境**

```
perl -v
```

### 参数速查

| 参数 | 说明 |
| --- | --- |
| `portableshell.bat` | 进入已配置好 PATH 的 Perl 交互环境（推荐） |

### 踩坑提醒

- 必须把 perl/bin 和 c/bin 都加进 PATH，否则 XS 模块（Lzma.xs.dll）加载失败
- Perl 的 XS 模块对中文路径敏感，必要时用纯 ASCII 路径或目录联接
- 本机原无 Perl，此条目为 2026-10 补齐，解锁了 7z2john

### 下一步

John the Ripper → hashcat

---

<a id="zipfix"></a>

## ZIP 结构体检 · zipfix.py

**版本**：1.0  
**类型**：script  
**位置**：`04-压缩包与文件修复/scripts/zipfix.py`

> 逐条对账 ZIP 的中央目录/CRC/大小字段，能重建被删的中央目录。

### 什么时候用

解压报「压缩包已损坏」，或中央目录被截断、条目偏移错乱。

### 怎么用

**只体检**

```
python -X utf8 zipfix.py 坏包.zip
```

**重建中央目录**

```
python -X utf8 zipfix.py 坏包.zip --rebuild -o 重建.zip
```

### 参数速查

| 参数 | 说明 |
| --- | --- |
| `-o` | 修复后另存为这个文件 |
| `--rebuild` | 按本地文件头重建中央目录 |
| `--force` | 允许覆盖已存在的输出文件 |

### 界面里怎么跑

ZIP 结构体检：中央目录错位、CRC 损坏。

把文件拖进窗口，或点拖放区选文件，然后点「▶ 运行」。

接受：`.zip`

「运行方式」下拉里的预设：

| 运行方式 | 说明 |
| --- | --- |
| 只体检 | `{file}` |
| 修复并另存 | `{file} -o {outdir}/{stem}_fixed.zip` |
| 重建中央目录 | `{file} --rebuild -o {outdir}/{stem}_rebuild.zip` |

> 输出会实时刷在下方面板，跑出来的文件在 `_box\work\runs\<时间戳>_<工具id>\`，点「📂 输出目录」直接打开。

### 踩坑提醒

- 不处理 ZIP64（超过 4GB 的包）
- 数据区本身被破坏（压缩流残缺）无法还原，只能报告受影响条目
- 重建只能恢复结构，恢复不了被覆盖的数据

### 下一步

伪加密判定 → 7-Zip → 文件类型识别

---


← 返回 [工具箱总览](../README.md)
