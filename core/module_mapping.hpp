#pragma once
#include <cstdint>
#include <cstdlib>
#include <sys/types.h>
#include <cstdio>
#include <cstring>
#include <limits>
#include <string>
#include <vector>

namespace module_mapping {
struct Range { uintptr_t begin, end; };
struct Layout {
    std::vector<Range> executable;
    std::vector<uintptr_t> origins;
};
inline bool executable(const std::vector<Range>& ranges, uintptr_t address) {
    for (const auto& r : ranges)
        if (address >= r.begin && address < r.end && r.end - address >= sizeof(uint32_t)) return true;
    return false;
}
inline void add_line(Layout& layout, const char* line, const char* module = "libil2cpp.so") {
    unsigned long long begin=0,end=0,offset=0,inode=0;
    char perms[5]{},device[32]{};
    int path_pos=0;
    if (std::sscanf(line,"%llx-%llx %4s %llx %31s %llu %n",
                    &begin,&end,perms,&offset,device,&inode,&path_pos)!=6 || begin>=end) return;
    const char* path=line+path_pos;
    const char* name=std::strrchr(path,'/');
    if (!name) return;
    ++name;
    if (std::strncmp(name,module,std::strlen(module))) return;
    const char* tail=name+std::strlen(module);
    if (*tail && *tail!='\r' && *tail!='\n' && std::strncmp(tail," (deleted)",10)) return;
    if (perms[2]=='x') layout.executable.push_back({static_cast<uintptr_t>(begin),static_cast<uintptr_t>(end)});
    if (!offset) {
        auto origin=static_cast<uintptr_t>(begin);
        for (auto old:layout.origins) if(old==origin) return;
        layout.origins.push_back(origin);
    }
}
// A file can have a read-only mirror AND a distinct execution image. Never take
// the first pathname match as the execution origin. Resolve only a unique
// offset-zero origin whose target RVA actually lands in this module's RX maps.
inline uintptr_t resolve(const Layout& layout,uintptr_t target_rva) {
    uintptr_t selected=0;
    for(auto origin:layout.origins) {
        if(target_rva>std::numeric_limits<uintptr_t>::max()-origin) continue;
        if(!executable(layout.executable,origin+target_rva)) continue;
        if(selected && selected!=origin) return 0;
        selected=origin;
    }
    return selected;
}
inline Layout read(pid_t pid, const char* module = "libil2cpp.so") {
    Layout layout;
    char path[64];std::snprintf(path,sizeof(path),"/proc/%d/maps",pid);
    FILE* file=std::fopen(path,"r");
    if(!file) return layout;
    char* line=nullptr;size_t size=0;
    while(getline(&line,&size,file)>=0) add_line(layout,line,module);
    std::free(line);std::fclose(file);
    return layout;
}
} // namespace module_mapping
