#include "probe.hpp"
#include <array>
#include <algorithm>
#include <limits>
#include <cstring>

namespace probe {
Address g_classTableOffset = kClassTableOffset;   // 扫描成功后更新，供枚举复用
bool inspectClass(const Reader& r, Address cls, std::string& name) {
    if (cls<kMinimumAddress || cls%8!=0 || cls>std::numeric_limits<Address>::max()-kClassSelfOffset) return false;
    Address self{}, text{};
    // Character strings need not have pointer-sized alignment.
    if (!r.value(cls+kClassSelfOffset,self) || self!=cls ||
        !r.value(cls+kClassNameOffset,text) || text<kMinimumAddress) return false;
    std::array<char,kMaxClassName> buf{};
    if (!r.read(text,buf.data(),buf.size())) return false;
    auto end=std::find(buf.begin(),buf.end(),'\0');
    if (end==buf.begin() || end==buf.end()) return false;
    name.assign(buf.begin(),end); return true;
}
namespace {
ClassProbe validateTable(const Reader& r,Address table,Address offset,uint32_t count){
    ClassProbe out;out.table=table;out.offset=offset;
    if(table<kMinimumAddress||table%8||table>std::numeric_limits<Address>::max()-Address(count)*8){out.reason="invalid class table range";return out;}
    const auto samples=std::min(count,kClassProbeSamples);out.required=std::min(3u,samples);
    for(uint32_t i=0;i<samples;++i){
        const uint32_t index=samples==1?0:uint32_t(uint64_t(i)*(count-1)/(samples-1));
        Address cls{};std::string name;++out.tested;
        if(r.pointer(table,Address(index)*8,cls)&&inspectClass(r,cls,name))++out.valid;
    }
    out.accepted=out.valid>=out.required;
    out.reason=out.accepted?"sample self-check passed":"insufficient validated sample classes";return out;
}
}
Address scanClassTableOffset(const Reader& r,Address rw,Address hint,uint32_t count,Address& tableOut){
    tableOut=0;
    constexpr Address window=0x600000,page=4096;
    const auto max=std::numeric_limits<Address>::max();
    if(!count||count>kMaxTypeCount||hint>max-window-page||rw>max-hint-window-page)return 0;
    const Address lo=hint>window?hint-window:0,hi=hint+window;
    const Address first=lo&~(page-1),last=hi&~(page-1),center=hint&~(page-1);
    const Address radius=std::max(center-first,last-center)/page;
    std::array<unsigned char,page> bytes{};
    auto block=[&](Address base)->Address{
        if(!r.read(rw+base,bytes.data(),bytes.size()))return 0; // never walk unmapped holes one slot at a time
        for(Address pos=0;pos+8<=page;pos+=8){
            const Address off=base+pos;if(off<lo||off>hi)continue;
            Address table{};std::memcpy(&table,bytes.data()+pos,8);
            if(table<kMinimumAddress||table%8||table>uint64_t(INT64_MAX)-Address(count)*8)continue;
            bool plausible=true;const uint32_t probes=std::min(3u,count);
            for(uint32_t i=0;i<probes;++i){
                Address cls{};std::string name;const uint32_t index=uint32_t(uint64_t(i)*count/probes);
                if(!r.pointer(table,Address(index)*8,cls)||!inspectClass(r,cls,name)){plausible=false;break;}
            }
            if(!plausible)continue;
            const auto verdict=validateTable(r,table,off,count);Address after{};
            if(verdict.accepted&&r.pointer(rw,off,after)&&after==table){tableOut=table;return off;}
        }return 0;
    };
    // Search nearby pages first, rather than reading six megabytes before reaching the hint.
    for(Address n=0;n<=radius;++n){
        const Address delta=n*page;
        if(center+delta<=last){const Address found=block(center+delta);if(found)return found;}
        if(n&&delta<=center-first){const Address found=block(center-delta);if(found)return found;}
    }return 0;
}
ClassProbe probeClassTable(const Reader& r,Address rw,uint32_t count,bool allowScan){
    ClassProbe out;
    if(!count||count>kMaxTypeCount){out.reason="type count out of bounds";return out;}
    Address table{};
    if(r.pointer(rw,g_classTableOffset,table))out=validateTable(r,table,g_classTableOffset,count);
    if(out.accepted||!allowScan)return out;
    Address scanned{};const Address found=scanClassTableOffset(r,rw,kClassTableOffset,count,scanned);
    if(found){
        out=validateTable(r,scanned,found,count);
        if(out.accepted){g_classTableOffset=found;out.reason="scanned offset accepted";}
    }else out.reason="no validated class table near known offset";
    return out;
}
std::vector<ClassInfo> enumerateClasses(const Reader& r, Address rw, uint32_t count, Address& table) {
    if (!count || count>kMaxTypeCount) throw std::runtime_error("type count out of bounds");
    if (!r.pointer(rw,g_classTableOffset,table)) throw std::runtime_error("cannot read class table");
    if (table>std::numeric_limits<Address>::max()-static_cast<Address>(count)*8)
        throw std::runtime_error("class table address overflow");
    std::vector<ClassInfo> result;
    constexpr uint32_t batch=256;
    for(uint32_t begin=0;begin<count;begin+=batch) {
        const uint32_t n=std::min(batch,count-begin);
        std::array<Address,batch> pointers{};
        const bool blockOK=r.read(table+static_cast<Address>(begin)*8,pointers.data(),n*8);
        for(uint32_t i=0;i<n;++i) {
            Address cls=pointers[i];
            if (!blockOK && !r.value(table+static_cast<Address>(begin+i)*8,cls)) continue;
            std::string name;
            if(inspectClass(r,cls,name)) result.push_back({begin+i,cls,name});
        }
    }
    return result;
}
Address uniqueClass(const std::vector<ClassInfo>& classes,const std::string& name) {
    Address result=0;
    for(const auto& c:classes) if(c.name==name) {
        if(result && result!=c.address) throw std::runtime_error("ambiguous class name: "+name);
        result=c.address;
    }
    if(!result) throw std::runtime_error("class not found in scan range: "+name);
    return result;
}
namespace { thread_local Address cachedActorA3=Address(-1); }
void resetActorSamplingCache(){cachedActorA3=Address(-1);}
ActorList sampleActors(const Reader& r,Address engine,Address expected) {
    std::string engineName;
    if(!inspectClass(r,engine,engineName)) throw std::runtime_error("engine class invalid");
    Address root{};
    if(!r.pointer(engine,kStaticFieldsOffset,root)) throw std::runtime_error("engine class +0xB8 unavailable");
    ActorList out;out.root=root;
    std::array<unsigned char,16> header{};
    auto u64=[](const unsigned char* b){Address v=0;for(int i=0;i<8;++i)v|=Address(b[i])<<(8*i);return v;};
    auto u32=[](const unsigned char* b){uint32_t v=0;for(int i=0;i<4;++i)v|=uint32_t(b[i])<<(8*i);return v;};
    uint32_t count=0;bool found=false;int bestDepth=-1;std::string bestFailure;
    // Exactly the corrected acceptance algorithm: root+a3, then FOUR fixed hops.
    // Select the first structurally valid non-empty list, never a later distraction.
    // 缓存上次成功的 a3：每帧省掉最多 31 次指针链（这是采样只有 10Hz 的主因）
    Address& cachedA3=cachedActorA3;
    auto tryOffset=[&](Address a3)->bool{
        int depth=0;Address node{};
        auto reject=[&](Address base,Address off){
            if(depth>bestDepth){bestDepth=depth;bestFailure="a3="+hex(a3)+" unreadable or invalid at "+hex(base)+"+"+hex(off);}
            return false;
        };
        if(!r.pointer(root,a3,node))return reject(root,a3);
        ++depth;
        for(Address offset:kEntityChain){
            Address next{};
            if(!r.pointer(node,offset,next))return reject(node,offset);
            node=next;++depth;
        }
        if(node>std::numeric_limits<Address>::max()-0x20)return false;
        std::array<unsigned char,16> hdr{};
        if(!r.read(node+0x10,hdr.data(),hdr.size()))return false;
        const Address data=u64(hdr.data());const uint32_t n=u32(hdr.data()+8);
        if(n<1||n>kMaxActors)return false;
        if(data<kMinimumAddress||data%8||data>std::numeric_limits<Address>::max()-0x20-kMaxActors*8)return false;
        out.rootOffset=a3;out.list=node;out.data=data;count=n;header=hdr;
        return true;
    };
    if(cachedA3!=Address(-1)&&tryOffset(cachedA3))found=true;
    if(!found){
        for(Address a3=0;a3<=kRootScanLast;a3+=kPointerStride){
            if(tryOffset(a3)){cachedA3=a3;found=true;break;}
        }
    }
    if(!found) throw std::runtime_error("no actor chain in root+0x00..0xF0; deepest candidate: "+bestFailure);
    std::array<Address,kMaxActors> pointers{};
    if(!r.read(out.data+0x20,pointers.data(),count*8)) throw std::runtime_error("a3="+hex(out.rootOffset)+" actor array unreadable at "+hex(out.data)+"+0x20");
    for(uint32_t i=0;i<count;++i) {
        Address cls{}; std::string name;
        if(!r.pointer(pointers[i],0,cls) || (expected && cls!=expected) || !inspectClass(r,cls,name))
            throw std::runtime_error("a3="+hex(out.rootOffset)+" actor["+std::to_string(i)+"]="+hex(pointers[i])+" invalid or type mismatch; observedCls="+hex(cls)+" expectedCls="+hex(expected));
        out.actors.push_back({pointers[i],cls,name});
    }
    // Best-effort mutation detection, NOT an atomic game-process snapshot.
    std::array<unsigned char,16> after{};
    if(!r.read(out.list+0x10,after.data(),after.size()) || after!=header)
        throw std::runtime_error("list changed during sampling; discard sample");
    std::array<Address,kMaxActors> verify{};
    if(!r.read(out.data+0x20,verify.data(),count*8) || verify!=pointers)
        throw std::runtime_error("actor pointers changed during sampling; discard sample");
    for(const auto& actor:out.actors) {
        Address cls{};
        if(!r.pointer(actor.address,0,cls) || cls!=actor.cls) throw std::runtime_error("actor type changed during sampling");
    }
    Address checkRoot{},checkList{};
    if(!r.pointer(engine,kStaticFieldsOffset,checkRoot) || checkRoot!=out.root ||
       !r.pointer(checkRoot,out.rootOffset,checkList))
        throw std::runtime_error("root changed during sampling at engine+0xB8 or root+"+hex(out.rootOffset));
    for(Address offset:kEntityChain) {
        Address next{};
        if(!r.pointer(checkList,offset,next))throw std::runtime_error("actor chain changed during sampling at "+hex(checkList)+"+"+hex(offset));
        checkList=next;
    }
    if(checkList!=out.list)throw std::runtime_error("actor chain now points to a different list; discard sample");
    return out;
}
} // namespace probe
