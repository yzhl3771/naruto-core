#pragma once
#include <atomic>
#include <mutex>
#include <cstdio>
#include "probe.hpp"
#include "match_identity.hpp"
#include <array>
#include <optional>
#include <unordered_map>
#include <unordered_set>

// 当前读取后端：0=proc，1=Paradise 驱动（供界面显示）
inline std::atomic<bool> g_needReaction{false},g_needReactionPrediction{false};
inline std::atomic<int> g_readerBackend{0};
inline std::atomic<int> g_renderBackend{0};   // 0=OpenGL ES，1=Vulkan
inline std::atomic<int> g_assetsMissing{0};   // 1=图标或数据表缺失
inline std::atomic<bool> g_needBoxes{false};
inline std::atomic<int> g_readerRequested{0};
inline std::atomic<int> g_procStatus{0};
inline char g_procError[96]={0};
inline std::atomic<int> g_driverStatus{0};   // 0=未尝试 1=已连接 2=连接失败（终止运行）
inline char g_driverError[96]={0};
// Worker publishes and UI reads status/error as one snapshot (including reconnects).
inline std::mutex g_driverStatusMutex;
struct DriverStatusSnapshot { int status; std::string error; };
inline void setDriverStatus(int status,const std::string& error={}){
    std::lock_guard<std::mutex> lock(g_driverStatusMutex);
    std::snprintf(g_driverError,sizeof(g_driverError),"%s",error.c_str());
    g_driverStatus.store(status);
}
inline DriverStatusSnapshot getDriverStatus(){
    std::lock_guard<std::mutex> lock(g_driverStatusMutex);
    return {g_driverStatus.load(),g_driverError};
}
inline void setProcStatus(int status,const std::string& error={}){
    std::lock_guard<std::mutex> lock(g_driverStatusMutex);
    std::snprintf(g_procError,sizeof(g_procError),"%s",error.c_str());
    g_procStatus.store(status);
}
inline DriverStatusSnapshot getProcStatus(){
    std::lock_guard<std::mutex> lock(g_driverStatusMutex);
    return {g_procStatus.load(),g_procError};
}
namespace display {
using probe::Address;
struct Vec3 { double x{},y{},z{}; };
using Matrix=std::array<float,16>;
struct SkillName {std::string name;std::optional<double> cooldown;};
struct Tables {
    std::unordered_map<int32_t,SkillName> skills;
    std::unordered_map<int32_t,std::string> buffs;
    std::unordered_set<int32_t> summons;
    size_t rejected{};
    void load(const std::string& directory);
};
struct Skill {
    int32_t id{};std::string name,slot,error;
    Address obj{};int reactionResource=0;   // SkillModel + verified resource string ID, never the generic slot ID
    std::optional<int64_t> rawStart,rawTotal;std::optional<int32_t> rawNow,rawNowBefore;   // 原始帧值
    std::optional<double> remaining,total;
    bool staticVerified=false;
};
struct Buff {int32_t id{};std::string name;double approximateSeconds{};};
// [工具内部结构] c/h 是本工具归一后的局部中心/半尺寸，不是目标字段布局。
struct HitBox{float c[3]{};float h[3]{};bool attack=false;Address source{};bool worldAligned=false;bool absoluteWorld=false;};
std::vector<HitBox> readHitBoxes(const probe::Reader&,Address actor);
Vec3 hitBoxWorldCenter(const HitBox&,Vec3 actorPosition,int mirrorSign,Vec3 animationOffset);

struct PredictedHitBox {HitBox box;int frame=0;};
struct Actor {
    int reactionAction=-1,actionLength=-1;Address actionToken=0;std::string actionName;
    bool reactionStateValid=false;int reactionSummonResource=0;std::vector<PredictedHitBox> predictedBoxes;
    Address address{},cls{},transform{};
    std::optional<int32_t> roundId;
    std::string name,error;
    std::optional<Vec3> position;
    std::optional<float> hp;
    std::optional<int64_t> hpCurrent,hpMax;
    std::optional<int32_t> actionFrame;
    std::optional<float> facing;   // 朝向角（弧度，actor+0x24）
  std::optional<int32_t> summonId;int summonOffset=-1;
  std::vector<int32_t> summonIds;   // 全部通灵槽（通常 1~3 个）
  std::vector<int32_t> summonLastFrame;   // 帧标记；不可单独作为未使用判据
  std::vector<int32_t> summonFree;   // 还没放过的通灵 id（按槽序）
  std::vector<HitBox> boxes;   // 碰撞箱（红=攻击 蓝=受击）
    int boxMirror=1;Vec3 boxOffset{};
    bool summonsValid=false;
    int32_t summonIndex=-1;
    bool summonNonLoop=false;
    std::vector<Skill> skills;
    std::vector<Buff> buffs;
    bool skillsValid=false,buffsValid=false;
};
int readReactionResource(const probe::Reader&,Address skillModel,int kind);
void readReactionTelemetry(const probe::Reader&,Actor&,bool prediction);
void resetReactionSamplingCache();
struct Frame {
    uint64_t sequence{},epoch{};int pid{};double sampledMs{};double sampledStartMs{};   // 采样开始时刻（预测基准）
    std::vector<Actor> actors;
    std::optional<Matrix> matrix;
    Address cameraActor{},cameraObject{},matrixAddress{};
  Address localActor{};   // 本机玩家 actor（GPT 链：R64(R64(root+a3)+0x40)）
    std::optional<PvpMatchIdentity> matchIdentity;
    std::optional<int32_t> gameFrame;
    bool valid=false,frameCounterChecked=false;
    std::string status;
};
struct Classes {Address engine{},actor{},transform{},skill{};};
double decodeQ32(uint64_t raw);
std::optional<int64_t> decodeWrapper(const probe::Reader&,Address wrapper);
int64_t cooldownRemainingFrames(int64_t start,int64_t total,int32_t now);
std::string skillSlot(int32_t id);
class Sampler {
    // 重数据低频缓存：技能/BUFF/通灵每 150ms 才重读一次，位置每帧都读
    struct HeavyCache{
        std::vector<Skill> skills;bool skillsValid=false;
        std::vector<Buff> buffs;bool buffsValid=false;
        std::vector<int32_t> summonIds;std::vector<int32_t> summonLastFrame;std::vector<int32_t> summonFree;
        std::vector<HitBox> boxes;   // 碰撞箱缓存
        bool summonsValid=false;int32_t summonIndex=-1;bool summonNonLoop=false;
        double stampMs=0;
    };
    mutable std::unordered_map<Address,HeavyCache> heavy_;
    // 通灵"本回合已用"记忆：字段 +0x24 会在 20 秒冷却结束后重置，
    // 所以必须自己锁存，否则图标会重新出现。
    struct SummonMemo{ int32_t round=-2147483647; std::vector<size_t> usedSlots; };
    mutable std::unordered_map<Address,SummonMemo> summonMemo_;
    mutable uint64_t cachedMatchId_=0;
    Frame sampleImpl() const; // commit latch state only for validated snapshots
    const probe::Reader& r_;Classes cls_;const Tables& tables_;
    std::optional<Matrix> camera(Address actor,Frame* provenance=nullptr) const;
    std::optional<Address> skillArray(Address actor,uint32_t& capacity) const;
    std::optional<Address> clockFromActors(const probe::ActorList&) const;
    void readSkills(Address actor,Actor& out) const;
    void readBuffs(Address actor,Actor& out) const;
public:
    Sampler(const probe::Reader& r,Classes c,const Tables& t):r_(r),cls_(c),tables_(t){}
    Frame sample() const;
};
struct Viewport {double x{},y{},width{},height{};};
struct Projection {double x{},y{},w{};bool inside=false;};
enum class ProjectionMode {Specification,Reference};
// 来源：用户本机 hy_esp/include/hy_w2s.h 与 src/hy_w2s.cpp，不由像素误差拟合。
inline constexpr double kReferenceVerticalK=0.28048;
inline constexpr double kReferenceVerticalB=0.02528;
struct Clip {double x{},y{},z{},w{};};
struct ProjectionTrace {
    Clip raw,effective;
    std::array<double,4> yTerms{};
    double correction{},rawNdcX{},rawNdcY{},ndcX{},ndcY{};
    bool divisible=false;
    std::optional<Projection> result;
    std::string reason;
};
std::optional<Viewport> viewport(const Matrix&,double screenW,double screenH);
ProjectionTrace traceProjection(const Matrix&,Vec3,const Viewport&,ProjectionMode);
std::optional<Projection> project(const Matrix&,Vec3,const Viewport&,ProjectionMode mode=ProjectionMode::Specification);
double distance(Vec3 a,Vec3 b);
double monotonicMs();
} // namespace display
