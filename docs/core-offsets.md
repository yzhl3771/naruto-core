# 核心数据与偏移（手游 1.80.80.8，实测 2026-12-18）

> 仅记录当前游戏版本实测值；游戏更新后需重新扫描。除特别说明外，偏移均相对对象自身；类表偏移相对 `libil2cpp.so` 的 rw 映射基址。地址与类名来自一次运行的快照。

## 1. IL2CPP 基础

- 类表基址：`libil2cpp rw base + 0x7A6948`（`kClassTableOffset`），按 `21000` 项扫描。
- `Il2CppClass`：
  - `+0x10` name 指针
  - `+0x18` namespace 指针
  - `+0x78` self
  - `+0x80` fields 指针
  - `+0xB8` static_fields
- `FieldInfo`（`class+0x80` 指向，每项 `0x20`）：
  - `+0x00` name 指针；`+0x08` type 指针；`+0x10` parent/declaring class 指针；`+0x18` offset (u32)；`+0x1C` token (u32)
  - 取字段时筛选 `parent == 当前 class` 的条目；实例字段地址 = `obj + field.offset`
- `Il2CppString`：`+0x10` int32 长度；`+0x14` UTF-16LE 字符。
- `Il2CppArray`：`+0x18` int32 长度；`+0x20` 元素区。
- `List<T>`（当前游戏实测布局）：`+0x10` data 指针；`+0x18` int32 count。

## 2. 类名

`VEngine`、`KHPlayerActor`、`KHTransform`、`SkillModel`。

## 3. VEngine → Actor 列表

- `engineClass + 0xB8` → root。
- `root + a3`（a3 在 `0x00..0xF0`、步长 8 内扫描；工程里缓存上次成功值）→ 依次走 `0x10 → 0x68 → 0xC8 → 0x70` → list 对象。
- `list + 0x10` → data 指针；`list + 0x18` → int32 count。
- `data + 0x20 + i*8` → Actor*（i 从 0 到 count-1）。
- Actor 对象 `+0x00` 为 class 指针，应等于 `KHPlayerActor` 的 class。
- 本机玩家 Actor：`readPtr(readPtr(root + a3) + 0x40)`（见 `telemetry.hpp` 注释）。

## 4. Actor / Transform / 世界坐标

- Actor 字段：
  - `+0x80` name（Il2CppString*）
  - `+0x50` transform（KHTransform*）
  - `+0x24` facing（u32 / 2^32，弧度）
  - `+0x158` roundId（i32）
  - `+0x278` health/model 指针
  - `+0x3B0` buff 容器指针
- Transform 回指校验：`transform + 0x10 == Actor*`。
- 世界坐标：`transform + 0x80` 起读 40 字节，三个 int64 分别位于 `+0x00 / +0x10 / +0x20`，解码为 `int64 / 2^32`（x、y、z）；特殊值 `0x4000000000000000 = 1.0`，`0xC000000000000000 = -1.0`。

## 5. 相机与矩阵

- `actor` 起依次指针跳转：`0x38 → 0x18 → 0x38 → 0x20 → 0x10 → 0x98 → 0x10` → `cameraObject`。
- `cameraObject + 0x2E4`：16 个 float32 的相机矩阵（64 字节）。
- `cameraObject + 0x438`：正交相机尺寸（float，实测 1.0–12.0 可用）。
- 投影/视口辅助见 `core/telemetry.cpp`；参考纵向常数 `kReferenceVerticalK = 0.28048`、`kReferenceVerticalB = 0.02528`。

## 6. 技能与冷却

- `healthModel = [actor + 0x278]`。
- `d = [healthModel + 0x338]`；`e = [d + 0x18]`；`cap = i32[e + 0x18]`（0..256）。
- 技能条目起点 `e + 0x30`，步长 `0x18`；`s = ptr[e + 0x30 + i*0x18]`。
- `s` 的 class 应为 `SkillModel`；`id = i32[s + 0x1C]`；槽位按 `id % 1000`：101 普攻、201 技能2、301 技能1、401 技能3、501 密卷、601 通灵、801 奥义、901 替身。
- `startWrapper = [s + 0x1C0]`、`totalWrapper = [s + 0x1C8]`、`clock = [s + 0x108]`，当前帧 `i32[clock + 0x44]`；总时长 = 总帧 / 30.0，剩余 = `max(0, total - (now - start)) / 30`（包装值解码见 `core/telemetry.cpp`）。
- 共享 clock 可通过任一 SkillModel 条目的 `[s+0x108]` 获取。

## 7. Buff

- `container = [actor + 0x3B0]`；`list = [container + 0x38]`；`count = i32[list + 0x18]`；`data = [list + 0x10]`。
- `ptr_i = [data + 0x20 + i*8]`；`entry + 0x1C` 读 8 字节：前 4 字节为 id（i32），后 4 字节为 remain（i32）；近似秒数 `remain / 11.0`。

## 8. 数据表

- `data/reaction_sample_data.hpp`：技能/密卷/通灵/Buff 的名称与冷却表。
- `data/class_names.txt`：当前版本类名列表；`data/classes_20261218_with_addresses.txt` 为原始带地址快照（地址仅对应当次运行，进程重启会变化）。

## 9. 快照说明

- 数据对应游戏版本 1.80.80.8，更换版本后需重新扫描。
- 读取代码仅做只读访问；`core/` 为工程内核心源码快照，`telemetry.cpp` 的部分功能（HitBox、反应采样等）依赖未收录的工程头文件，注释用于对照数据结构与偏移。