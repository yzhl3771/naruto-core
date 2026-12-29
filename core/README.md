# core 源码快照

- `probe.hpp`、`process.cpp`、`sampler.cpp`、`module_mapping.hpp`：IL2CPP 类表、类/字段解析、Actor 列表采样、模块映射参考。
- `telemetry.hpp`、`telemetry.cpp`：Actor/Transform/相机/技能/Buff/坐标投影读取参考。
- 说明：这些是工程源码快照；`telemetry.cpp` 的 HitBox、反应采样等功能依赖未收录的头文件（如 `hitboxes.hpp`、`reaction_reader.hpp` 等），`core/` 主要以数据结构与偏移对照为主，不保证作为独立库直接编译。
- 当前游戏版本：1.80.80.8（2026-12-18 实测）；数据偏移见 `../data/core_profile_5.2.json` 与 `../docs/core-offsets.md`。