# naruto-core

> **ACE Kernel 内核项目 · Telegram 频道：[@ACE3772](https://t.me/ACE3772)**

《火影忍者》手游（`com.tencent.KiHan`）核心数据结构与只读偏移参考（数据版本 5.2）。

## 目标环境

- 游戏版本：`1.80.80.8`（2026-12-18 实测）
- 运行时：Unity IL2CPP，`arm64-v8a`
- 参考系统：Android 14
- 仓库数据版本：`5.2`

## 仓库内容

| 路径 | 说明 |
|---|---|
| `data/core_profile_5.2.json` | 机器可读的偏移、指针链、结构定义 |
| `docs/core-offsets.md` | 字段级说明、校验条件与读取流程 |
| `data/class_names.txt` | 当前版本 IL2CPP 类名列表 |
| `data/classes_20261218_with_addresses.txt` | 一次运行的类地址快照（地址仅对应当次进程） |
| `data/reaction_sample_data.hpp` | 技能/密卷/通灵/Buff 名称与冷却表 |
| `core/probe.hpp`、`core/process.cpp`、`core/sampler.cpp` | IL2CPP 类表、类/字段解析、Actor 列表采样参考 |
| `core/telemetry.hpp`、`core/telemetry.cpp` | Actor/Transform/相机/技能/Buff/World→Screen 读取参考 |
| `core/module_mapping.hpp` | 模块映射解析参考 |

## 数据结构速查

### IL2CPP 布局

- 类表基址：`libil2cpp` 的 rw 映射基址 `+ 0x7A6948`，按 `21000` 项扫描。
- `Il2CppClass`：`+0x10` name、`+0x18` namespace、`+0x78` self、`+0x80` fields、`+0xB8` static_fields。
- `FieldInfo`（`0x20` 字节）：`+0x00` name、`+0x08` type、`+0x10` parent/declaring class、`+0x18` offset (u32)、`+0x1C` token (u32)。
  - 遍历 `class->fields`，筛选 `parent == 当前 class` 的字段项；实例字段地址 = `obj + field.offset`。
- `Il2CppString`：`+0x10` length (i32)，`+0x14` UTF-16LE 字符。
- `Il2CppArray`：`+0x18` length (i32)，`+0x20` 元素区。
- `List<T>`（当前游戏实测布局）：`+0x10` data 指针，`+0x18` count (i32)。

### 类名与 Actor 列表链

- 核心类名：`VEngine`、`KHPlayerActor`、`KHTransform`、`SkillModel`。
- `root = readPtr(VEngine.class + 0xB8)`。
- 在 `root + a3`（`a3 ∈ 0x00..0xF0`，步长 `8`）上依次解引用：

  ```text
  node = readPtr(root + a3)
  for off in {0x10, 0x68, 0xC8, 0x70}: node = readPtr(node + off)
  list = node
  ```

- `data = readPtr(list + 0x10)`，`count = i32(list + 0x18)`，`actors[i] = readPtr(data + 0x20 + i * 8)`。
- 校验：`actors[i]` 的 class 指针应等于 `KHPlayerActor`；采样前后重读 list header、data 指针与 actor class 以过滤并发变化。
- 本机玩家 Actor（`telemetry.hpp` 注释记录）：`readPtr(readPtr(root + a3) + 0x40)`。

### Actor / Transform / 世界坐标

- `Actor` 关键字段：
  - `+0x80` name（`Il2CppString*`）
  - `+0x50` transform（`KHTransform*`）
  - `+0x24` facing（`u32 / 2^32`，弧度）
  - `+0x158` roundId（`i32`）
  - `+0x278` health/model 指针
  - `+0x3B0` buff 容器指针
- `Transform` 校验：`transform + 0x10 == Actor*`，且 class 为 `KHTransform`。
- 位置读取：从 `transform + 0x80` 读 40 字节；三个 `int64` 分别位于 `+0x00`、`+0x10`、`+0x20`，按 Q32 解码为 x、y、z：

  ```text
  value = int64 / 4294967296.0
  // 特殊值：0x4000000000000000 -> 1.0，0xC000000000000000 -> -1.0
  ```

- 建议校验：三个分量均为有限值，且回指指针、class 指针在采样前后一致。

### 相机与矩阵

- 从 actor 出发的固定指针链：

  ```text
  {0x38, 0x18, 0x38, 0x20, 0x10, 0x98, 0x10} -> cameraObject
  ```

- 相机矩阵：`cameraObject + 0x2E4`，16 个 `float32`（64 字节）。
- 有效性检查：所有分量有限，`|m[0]| >= 1e-8` 且 `|m[5]| >= 1e-8`。
- 正交尺寸：`cameraObject + 0x438`（float，实测 1.0–12.0 范围可用）。
- 视口与投影函数见 `core/telemetry.cpp`（`viewport` / `project` / `traceProjection`）；参考纵向常数 `kReferenceVerticalK = 0.28048`、`kReferenceVerticalB = 0.02528`。

### 技能与冷却

- `healthModel = readPtr(actor + 0x278)`。
- `d = readPtr(healthModel + 0x338)`，`e = readPtr(d + 0x18)`，`cap = i32(e + 0x18)`（范围 `0..256`）。
- 条目指针位于 `e + 0x30 + i * 0x18`；每个 `skill` 的 class 应为 `SkillModel`。
- `id = i32(skill + 0x1C)`；槽位按 `id % 1000` 映射：
  - `101` 普攻、`201` 技能2、`301` 技能1、`401` 技能3
  - `501` 密卷、`601` 通灵、`801` 奥义、`901` 替身
- 冷却相关指针：`startWrapper = readPtr(skill + 0x1C0)`、`totalWrapper = readPtr(skill + 0x1C8)`、`clock = readPtr(skill + 0x108)`。
- 当前帧：`now = i32(clock + 0x44)`；总时长 = `totalFrames / 30.0`；剩余 = `max(0, totalFrames - (now - startFrames)) / 30.0`（包装值解码见 `core/telemetry.cpp` 的 `decodeWrapper`）。
- 也可遍历任一条目的 `clock` 读取共享帧时钟。

### Buff

- `container = readPtr(actor + 0x3B0)`，`list = readPtr(container + 0x38)`。
- `count = i32(list + 0x18)`，`data = readPtr(list + 0x10)`，`entry[i] = readPtr(data + 0x20 + i * 8)`。
- `entry + 0x1C` 读 8 字节：`id = i32(entry + 0x1C)`，`remain = i32(entry + 0x20)`；近似秒数 `remain / 11.0`。

## 偏移 JSON 说明

`data/core_profile_5.2.json` 按以下结构组织：

- `game`：包名、版本、ABI、运行时。
- `il2cpp`：类表偏移、类型数量、class/string/array/list 布局。
- `classes`：四个核心类名。
- `actor_list`：VEngine 静态偏移、`a3` 扫描范围、四跳链、list/data 布局。
- `actor` / `transform` / `camera`：对象内字段与相机矩阵。
- `skills` / `buffs`：技能/Buff 偏移、帧率、槽位映射。
- `projection`：参考投影常数。

使用建议：代码里不要写死示例类地址；以类名查表得到 class，再按 `FieldInfo.offset` 或 JSON 偏移读取。版本更新后优先重新生成 `class_names` 与字段偏移。

## 接入方式

- 读取后端由使用方自行实现（`/proc/<pid>/mem` 只读或自有驱动），本仓库不包含驱动、加载器、验证、UI 或成品。
- `core/` 为源码快照：`probe.hpp`、`process.cpp`、`sampler.cpp` 提供类表/Actor 链参考；`telemetry.hpp`、`telemetry.cpp` 提供字段读取与投影参考。
- `telemetry.cpp` 的 HitBox、反应采样等功能依赖未收录的头文件（如 `hitboxes.hpp`、`reaction_reader.hpp`、`match_identity.hpp`、`log_gate.hpp`、`embedded.hpp`），因此 `core/` 作为结构与偏移对照使用，不保证独立编译。
- 所有数据按游戏版本 `1.80.80.8` 记录；不同版本必须重新扫描验证。

## 取用方式

网页打开目标文件后点 **Raw** 复制或另存；或使用 GitHub CLI：

```powershell
gh api repos/yzhl3771/naruto-core/contents/data/core_profile_5.2.json -H "Accept: application/vnd.github.raw"
```

克隆仓库（需要 Git 与 GitHub 登录）：

```powershell
git clone https://github.com/yzhl3771/naruto-core.git
```

## 维护约定

- 每次游戏更新：更新 `data/class_names.txt`、`data/core_profile_5.2.json`、`docs/core-offsets.md` 与 `data/reaction_sample_data.hpp`。
- 新的带地址类名快照按日期命名保存；该地址只对应当次运行，跨进程使用价值有限。
- 保持 README、JSON、docs 三处字段名与数值一致。

## License

代码与文档整理采用 MIT License，详见 `LICENSE`。游戏相关名称与数据归原权利人，详见 `NOTICE.md`。
