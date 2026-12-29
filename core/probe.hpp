#pragma once
#include <atomic>
#include <cstdint>
#include <cstddef>
#include <string>
#include <vector>
#include <stdexcept>

namespace probe {
using Address = uint64_t;
constexpr Address kMinimumAddress = 0x1000;
constexpr Address kClassTableOffset = 0x7A6948;
extern Address g_classTableOffset;
constexpr Address kClassNameOffset = 0x10;
constexpr Address kClassSelfOffset = 0x78;
constexpr Address kStaticFieldsOffset = 0xB8;
constexpr Address kRootScanLast = 0xF0;
constexpr Address kPointerStride = 8;
constexpr Address kEntityChain[] = {0x10, 0x68, 0xC8, 0x70};
constexpr uint32_t kDefaultTypeCount = 21000;
constexpr uint32_t kClassProbeSamples = 32;
constexpr uint32_t kMaxActors = 64;
constexpr size_t kMaxClassName = 48;
constexpr uint32_t kMaxTypeCount = 1048576;

struct Mapping {
    Address start{}, end{}, offset{};
    std::string permissions, path;
};
std::vector<Mapping> parseMaps(const std::string& text);
std::vector<Mapping> readMaps(int pid);
bool isModule(const Mapping& m, const std::string& module);
bool nameMatches(const std::string& package, const std::string& cmdline,
                 const std::string& comm, bool& exact);
int findProcess(const std::string& package, const std::string& module);
std::string processIdentity(int pid);
std::string hex(Address value);

class Reader {
public:
    virtual ~Reader() = default;
    virtual bool read(Address address, void* output, size_t size) const = 0;
    template<class T> bool value(Address address, T& output) const {
        T temporary{};
        if (!read(address, &temporary, sizeof temporary)) return false;
        output = temporary;
        return true;
    }
    bool pointer(Address base, Address offset, Address& output) const;
};
class ProcReader final : public Reader {
    int fd_ = -1;
public:
    static inline std::atomic<uint64_t> reads{0};   // 诊断：读取调用次数
private:
public:
    explicit ProcReader(int pid);
    ~ProcReader() override;
    ProcReader(const ProcReader&) = delete;
    ProcReader& operator=(const ProcReader&) = delete;
    bool read(Address address, void* output, size_t size) const override;
};
struct ClassInfo { uint32_t index{}; Address address{}; std::string name; };
bool inspectClass(const Reader& reader, Address cls, std::string& name);
struct ClassProbe {
    Address table{},offset{};
    uint32_t tested{}, valid{}, required{};
    bool accepted{};
    std::string reason;
};
Address scanClassTableOffset(const Reader& r, Address rw, Address hint, uint32_t count, Address& tableOut);
ClassProbe probeClassTable(const Reader& reader, Address rwStart, uint32_t count, bool allowScan=true);
std::vector<ClassInfo> enumerateClasses(const Reader& reader, Address rwStart,
                                      uint32_t count, Address& table);
Address uniqueClass(const std::vector<ClassInfo>& classes, const std::string& name);
struct Actor { Address address{}, cls{}; std::string className; };
struct ActorList { Address root{}, rootOffset{}, list{}, data{}; std::vector<Actor> actors; };
void resetActorSamplingCache();
ActorList sampleActors(const Reader& reader, Address engineClass, Address actorClass);
} // namespace probe
