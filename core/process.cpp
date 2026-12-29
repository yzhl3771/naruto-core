#include "probe.hpp"
#include <algorithm>
#include <cerrno>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <fstream>
#include <iomanip>
#include <limits>
#include <sstream>
#include <unistd.h>

namespace probe {
static std::string fileText(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    if (!f) throw std::runtime_error("cannot open " + path);
    std::ostringstream text; text << f.rdbuf();
    if (f.bad()) throw std::runtime_error("cannot read " + path);
    return text.str();
}
std::string hex(Address v) { std::ostringstream s; s << "0x" << std::hex << v; return s.str(); }
std::vector<Mapping> parseMaps(const std::string& text) {
    std::vector<Mapping> result;
    std::istringstream stream(text); std::string line;
    while (std::getline(stream, line)) {
        std::istringstream row(line); std::string range, offset, device, inode;
        Mapping m;
        if (!(row >> range >> m.permissions >> offset >> device >> inode)) continue;
        const auto dash = range.find('-');
        if (dash == std::string::npos) continue;
        try {
            m.start = std::stoull(range.substr(0, dash), nullptr, 16);
            m.end = std::stoull(range.substr(dash + 1), nullptr, 16);
            m.offset = std::stoull(offset, nullptr, 16);
        } catch (...) { continue; }
        std::getline(row, m.path);
        auto pos = m.path.find_first_not_of(" \t");
        m.path = pos == std::string::npos ? "" : m.path.substr(pos);
        if (m.start < m.end) result.push_back(m);
    }
    return result;
}
std::vector<Mapping> readMaps(int pid) {
    return parseMaps(fileText("/proc/" + std::to_string(pid) + "/maps"));
}
bool isModule(const Mapping& m, const std::string& module) {
    std::string path = m.path;
    const std::string deleted = " (deleted)";
    if (path.size() >= deleted.size() && path.compare(path.size()-deleted.size(), deleted.size(), deleted)==0)
        path.resize(path.size()-deleted.size());
    auto slash = path.find_last_of('/');
    return path.substr(slash == std::string::npos ? 0 : slash+1) == module;
}
static bool suffix(const std::string& text, const std::string& end) {
    return text.size() >= end.size() && text.compare(text.size()-end.size(), end.size(), end)==0;
}
bool nameMatches(const std::string& package, const std::string& raw,
                 const std::string& comm, bool& exact) {
    const std::string cmd = raw.substr(0, raw.find('\0'));
    exact = !package.empty() && cmd == package;
    if (exact) return true;
    // A visible service suffix is never treated as the main process.
    if (package.empty() || cmd.find(':') != std::string::npos || comm.find(':') != std::string::npos)
        return false;
    if (comm == package) return true;
    // Android may supply the last 15 bytes, Linux may retain the first 15.
    // Short arbitrary substring matches are deliberately not accepted.
    if (comm.size() == 15 && package.size() > 15 &&
        (suffix(package, comm) || package.compare(0, 15, comm)==0)) return true;
    return false;
}
int findProcess(const std::string& package, const std::string& module) {
    DIR* dir = opendir("/proc");
    if (!dir) throw std::runtime_error("cannot enumerate /proc");
    std::vector<int> exactPids, fallbackPids;
    while (dirent* entry = readdir(dir)) {
        const std::string name(entry->d_name);
        if (name.empty() || !std::all_of(name.begin(), name.end(), [](char c){return c>='0' && c<='9';})) continue;
        try {
            int pid = std::stoi(name);
            const std::string base = "/proc/" + name;
            std::string cmd, comm;
            try { cmd = fileText(base + "/cmdline"); } catch (...) {}
            try { comm = fileText(base + "/comm"); } catch (...) {}
            while (!comm.empty() && (comm.back()=='\n' || comm.back()=='\r')) comm.pop_back();
            bool exact = false;
            if (!nameMatches(package, cmd, comm, exact)) continue;
            const auto maps = readMaps(pid);
            if (std::none_of(maps.begin(), maps.end(), [&](const Mapping& m){return isModule(m,module);})) continue;
            (exact ? exactPids : fallbackPids).push_back(pid);
        } catch (...) { /* vanished / unreadable process: not a candidate */ }
    }
    closedir(dir);
    const auto& candidates = exactPids.empty() ? fallbackPids : exactPids;
    if (candidates.empty()) throw std::runtime_error("no matching process with " + module + "; check package, root and access permissions");
    if (candidates.size()!=1) {
        std::string message = "ambiguous process candidates:";
        for (int pid:candidates) message += " " + std::to_string(pid);
        throw std::runtime_error(message + "; use --pid explicitly");
    }
    return candidates.front();
}
std::string processIdentity(int pid) {
    const std::string stat = fileText("/proc/" + std::to_string(pid) + "/stat");
    auto end = stat.rfind(')');
    if (end==std::string::npos) throw std::runtime_error("invalid proc stat");
    std::istringstream fields(stat.substr(end+1)); std::string token;
    for (int field=3;field<=22;++field)
        if (!(fields>>token)) throw std::runtime_error("truncated proc stat");
    return token; // starttime distinguishes PID reuse
}
bool Reader::pointer(Address base, Address offset, Address& output) const {
    if (base < kMinimumAddress || offset > std::numeric_limits<Address>::max()-base) return false;
    Address temporary{};
    if (!value(base+offset, temporary) || temporary < kMinimumAddress || temporary%8!=0) return false;
    output = temporary; return true;
}
ProcReader::ProcReader(int pid) {
    std::string path = "/proc/" + std::to_string(pid) + "/mem";
    fd_ = open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd_<0) throw std::runtime_error("open " + path + ": " + std::strerror(errno));
}
ProcReader::~ProcReader() { if(fd_>=0) close(fd_); }
bool ProcReader::read(Address address, void* output, size_t size) const {
    const auto maxOffset = static_cast<Address>(std::numeric_limits<int64_t>::max());
    ++reads;
    if (!output || !size || address<kMinimumAddress || address>maxOffset || size>maxOffset-address) return false;
    ssize_t n;
    do { n = pread64(fd_, output, size, static_cast<off64_t>(address)); } while(n<0 && errno==EINTR);
    // Short reads are failures. Caller must discard the destination on false.
    return n>=0 && static_cast<size_t>(n)==size;
}
} // namespace probe
