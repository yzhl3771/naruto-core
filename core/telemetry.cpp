#include "telemetry.hpp"
#include "log_gate.hpp"
#include "embedded.hpp"
#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstring>
#include <fstream>
#include <limits>
#include <sstream>

namespace display {
namespace {
constexpr Address kTransform=0x50,kHealth=0x278,kSkills=0x338,kBuffs=0x3B0;
constexpr uint32_t kMaxSkills=256,kMaxBuffs=64;
template<class T>std::optional<T> at(const probe::Reader& r,Address base,Address off){
    if(base<probe::kMinimumAddress||off>UINT64_MAX-base)return {};
    T v{};if(!r.value(base+off,v))return {};return v;
}
template<class T>T field(const unsigned char* b,size_t off){T v;std::memcpy(&v,b+off,sizeof v);return v;}
bool typed(const probe::Reader& r,Address a,Address cls){Address actual{};return cls&&r.pointer(a,0,actual)&&actual==cls;}
std::optional<int32_t> integer(const std::string& s){try{size_t n;auto x=std::stoll(s,&n);if(n!=s.size()||x<0||x>INT32_MAX)return {};return static_cast<int32_t>(x);}catch(...){return {};}}
std::optional<double> seconds(const std::string& s){try{size_t n;double x=std::stod(s,&n);if(n!=s.size()||!std::isfinite(x)||x<0||x>1000000)return {};return x;}catch(...){return {};}}
void normalize(std::string& s){if(s.size()>=3&&s.compare(0,3,"\xEF\xBB\xBF")==0)s.erase(0,3);if(!s.empty()&&s.back()=='\r')s.pop_back();}
std::optional<std::string> managedName(const probe::Reader& r,Address actor){
    Address object{},cls{};std::string className;
    if(!r.pointer(actor,0x80,object)||!r.pointer(object,0,cls)||!probe::inspectClass(r,cls,className)||className!="String")return {};
    const auto count=at<int32_t>(r,object,0x10);if(!count||*count<1||*count>128)return {};
    std::vector<uint16_t> data(static_cast<size_t>(*count));if(!r.read(object+0x14,data.data(),data.size()*2))return {};
    std::string utf8;
    for(size_t i=0;i<data.size();++i){uint32_t c=data[i];
        if(c>=0xD800&&c<=0xDBFF){if(i+1==data.size()||data[i+1]<0xDC00||data[i+1]>0xDFFF)return {};c=0x10000+((c-0xD800)<<10)+(data[++i]-0xDC00);}
        else if(c>=0xDC00&&c<=0xDFFF)return {};
        if(c<32||c==127)return {};
        if(c<0x80)utf8+=char(c);else if(c<0x800){utf8+=char(0xC0|(c>>6));utf8+=char(0x80|(c&63));}
        else if(c<0x10000){utf8+=char(0xE0|(c>>12));utf8+=char(0x80|((c>>6)&63));utf8+=char(0x80|(c&63));}
        else{utf8+=char(0xF0|(c>>18));utf8+=char(0x80|((c>>12)&63));utf8+=char(0x80|((c>>6)&63));utf8+=char(0x80|(c&63));}
    }
    return utf8;
}
}
// ── 原始字节 dump（供逆向取证：证明装备过滤字段 / 槽序）────────────────
static void dumpHex(const probe::Reader& r,const char* label,probe::Address addr,size_t len){
    if(!addr){ HYDBG("  %s = 0（指针无效）\n",label); return; }
    std::vector<unsigned char> b(len,0);
    if(!r.read(addr,b.data(),len)){ HYDBG("  %s @%s 读取失败\n",label,probe::hex(addr).c_str()); return; }
    HYDBG("  %s @%s (%zu bytes):\n",label,probe::hex(addr).c_str(),len);
    for(size_t i=0;i<len;i+=16){
        HYDBG("    +0x%03zx:",i);
        for(size_t j=0;j<16&&i+j<len;++j)HYDBG(" %02x",b[i+j]);
        HYDBG("\n");
    }
}
// ── 装备栏搜索：找 count==3 且条目 id 落在 92xxxxxxx 的列表 ──────────
static int countSummonIds(const probe::Reader& r,probe::Address lst,int& cntOut,std::string& idsOut){
    cntOut=0;idsOut.clear();
    probe::Address data{};int32_t cnt{};
    if(!r.pointer(lst,0x10,data)||!data)return 0;
    if(!r.value(lst+0x18,cnt)||cnt<1||cnt>8)return 0;
    cntOut=cnt;int hit=0;
    for(int32_t i=0;i<cnt;++i){
        probe::Address e{};
        if(!r.pointer(data,0x20+size_t(i)*8,e)||!e){idsOut+=" -";continue;}
        int32_t id{};if(!r.value(e+0x18,id)){idsOut+=" -";continue;}
        if(id>=920000000&&id<930000000){++hit;idsOut+=" "+std::to_string(id);}
        else idsOut+=" "+std::to_string(id)+"(非通灵)";
    }
    return hit;
}
static void findSummonLoadout(const probe::Reader& r,const Actor& a){
    HYDBG("=== SLOTFIND actor=%s name=%s round=%s ===\n",
        probe::hex(a.address).c_str(),a.name.c_str(),a.roundId?std::to_string(*a.roundId).c_str():"-");
    const std::pair<probe::Address,const char*> roots[]={
        {a.address,"actor"},{probe::Address(0),"model"}};
    probe::Address mdl{};
    r.pointer(a.address,0x278,mdl);
    // 一级：actor+0x000..0x600，model+0x000..0x700
    for(int pass=0;pass<2;++pass){
        probe::Address base=pass==0?a.address:mdl;
        probe::Address lim=pass==0?0x600:0x700;
        if(!base)continue;
        const char* bn=pass==0?"actor":"model";
        for(probe::Address off=0;off<=lim;off+=8){
            probe::Address p{};if(!r.pointer(base,off,p)||!p)continue;
            int cnt{};std::string ids;int hit=countSummonIds(r,p,cnt,ids);
            if(hit>0)HYDBG("  [%s+0x%llx] cnt=%d 通灵%d项 ->%s\n",bn,(unsigned long long)off,cnt,hit,ids.c_str());
            // 二级：p 内部 0x00..0x140
            for(probe::Address o2=0;o2<=0x140;o2+=8){
                probe::Address q{};if(!r.pointer(p,o2,q)||!q)continue;
                int c2{};std::string i2;int h2=countSummonIds(r,q,c2,i2);
                if(h2>0)HYDBG("  [%s+0x%llx -> +0x%llx] cnt=%d 通灵%d项 ->%s\n",bn,(unsigned long long)off,(unsigned long long)o2,c2,h2,i2.c_str());
            }
        }
    }
}static void dumpSummonSlots(const probe::Reader& r,const Actor& a){
    HYDBG("=== DUMP actor=%s name=%s round=%s ===\n",
        probe::hex(a.address).c_str(),a.name.c_str(),
        a.roundId?std::to_string(*a.roundId).c_str():"-");
    Address mdl{};
    if(!r.pointer(a.address,0x278,mdl)||!mdl){ HYDBG("  model 读取失败\n"); return; }
    HYDBG("  model = %s\n",probe::hex(mdl).c_str());
    dumpHex(r,"model+0x5D0",mdl+0x5D0,0x40);
    // GPT 指定追加字段
    {
        unsigned char b1{};uint32_t v4{};uint64_t v8{};
        if(r.value(mdl+0x660,b1))HYDBG("  model+0x660 (u8)  = %u\n",unsigned(b1));
        else HYDBG("  model+0x660 读取失败\n");
        if(r.value(mdl+0x870,v4))HYDBG("  model+0x870 (u32) = %u (0x%x)\n",v4,v4);
        else HYDBG("  model+0x870 读取失败\n");
        if(r.value(mdl+0x940,v8))HYDBG("  model+0x940 (u64) = %llu (0x%llx)\n",(unsigned long long)v8,(unsigned long long)v8);
        else HYDBG("  model+0x940 读取失败\n");
    }
    Address lst{};
    if(!r.pointer(mdl,0x5E0,lst)||!lst){ HYDBG("  model+0x5E0 列表指针无效\n"); return; }
    HYDBG("  list = %s\n",probe::hex(lst).c_str());
    dumpHex(r,"list头",lst,0x20);
    Address data{};int32_t cnt{};
    if(!r.pointer(lst,0x10,data)||!data){ HYDBG("  list+0x10 data 无效\n"); return; }
    if(!r.value(lst+0x18,cnt)){ HYDBG("  list+0x18 count 读取失败\n"); return; }
    HYDBG("  data=%s  count=%d\n",probe::hex(data).c_str(),int(cnt));
    dumpHex(r,"data头",data,0x40);
    for(int32_t i=0;i<cnt&&i<8;++i){
        Address e{};
        if(!r.pointer(data,0x20+size_t(i)*8,e)||!e){ HYDBG("  entry[%d] 指针无效\n",int(i)); continue; }
        HYDBG("  --- entry[%d] = %s ---\n",int(i),probe::hex(e).c_str());
        dumpHex(r,(std::string("entry[")+std::to_string(i)+"]").c_str(),e,0x80);
        {
            std::vector<unsigned char> sl(0x2C,0);   // 0x18..0x43
            if(r.read(e+0x18,sl.data(),sl.size())){
                HYDBG("    entry[%d]+0x18..0x43:",int(i));
                for(unsigned char c:sl)HYDBG(" %02x",c);
                HYDBG("\n");
            }
        }
        Address cls{};std::string cn;
        if(r.pointer(e,0,cls)&&cls&&probe::inspectClass(r,cls,cn))
            HYDBG("    entry[%d] 类名 = %s\n",int(i),cn.c_str());
        else HYDBG("    entry[%d] 类名不可读\n",int(i));
        // 连续区块：记录前后各 0x100 字节，供还原记录真实边界
        if(e>0x200){
            dumpHex(r,(std::string("entry[")+std::to_string(i)+"] 连续区块 -0x100..+0x100").c_str(),e-0x100,0x200);
        }        Address sub{};
        if(r.pointer(e,0x38,sub)&&sub){
            dumpHex(r,(std::string("entry[")+std::to_string(i)+"]+0x38 对象").c_str(),sub,0x40);
        }else{
            HYDBG("    entry[%d]+0x38 无有效指针\n",int(i));
        }
    }
    // 技能冷却（用于判定该通灵是否已使用：通灵技进冷却 = 用过）
    HYDBG("  技能冷却状态:\n");
    for(const auto& k:a.skills){
        HYDBG("    id=%d slot=%s name=%s remaining=%s total=%s\n",
            int(k.id),k.slot.c_str(),k.name.c_str(),
            k.remaining?std::to_string(*k.remaining).c_str():"-",
            k.total?std::to_string(*k.total).c_str():"-");
        HYDBG("        obj=%s raw: start=%s total=%s now=%s nowBefore=%s\n",
            probe::hex(k.obj).c_str(),
            k.rawStart?std::to_string(*k.rawStart).c_str():"-",
            k.rawTotal?std::to_string(*k.rawTotal).c_str():"-",
            k.rawNow?std::to_string(*k.rawNow).c_str():"-",
            k.rawNowBefore?std::to_string(*k.rawNowBefore).c_str():"-");
    }
}
void Tables::load(const std::string& dir){
    skills.clear();buffs.clear();summons.clear();rejected=0;
    // 优先磁盘，缺失时用 ELF 内嵌的数据表
    auto slurp=[&](const std::string& name)->std::string{
        std::ifstream in(dir+"/"+name,std::ios::binary);
        if(in){std::stringstream ss;ss<<in.rdbuf();return ss.str();}
        std::vector<unsigned char> buf;
        if(display::embeddedReadFile("assets",name,buf))return std::string(buf.begin(),buf.end());
        return {};
    };
    std::istringstream fSource(slurp("hy_esp_skills.txt"));std::string line;
    std::istream& f=fSource;
    while(std::getline(f,line)){
        normalize(line);if(line.empty()||line[0]=='#')continue;
        auto a=line.find('\t'),b=line.rfind('\t');
        if(a==std::string::npos||b==std::string::npos){++rejected;continue;}
        auto id=integer(line.substr(0,a));auto name=line.substr(a+1,b-a-1);const auto cd=line.substr(b+1);
        const auto first=name.find_first_not_of("\t ");if(first!=std::string::npos)name.erase(0,first);else name.clear();
        if(!id||name.empty()){++rejected;continue;}
        auto time=seconds(cd);if(!cd.empty()&&!time)++rejected;
        // 空冷却列只表示没有静态时长，名称仍需保留。
        skills[*id]={name,time};
    }
    std::istringstream bSource(slurp("hy_esp_buffs.txt"));std::istream& b=bSource;
    while(std::getline(b,line)){normalize(line);auto t=line.find('\t');if(t==std::string::npos)continue;auto id=integer(line.substr(0,t));if(id)buffs[*id]=line.substr(t+1);}
    std::istringstream sSource(slurp("summon_ids.txt"));std::istream& s=sSource;
    while(std::getline(s,line)){normalize(line);auto id=integer(line);if(id&&*id%1000==601)summons.insert(*id);}
}
double monotonicMs(){return std::chrono::duration<double,std::milli>(std::chrono::steady_clock::now().time_since_epoch()).count();}
double decodeQ32(uint64_t raw){
    if(raw==0x4000000000000000ull)return 1.0;
    if(raw==0xC000000000000000ull)return -1.0;
    int64_t signedRaw{};std::memcpy(&signedRaw,&raw,8);return double(signedRaw)/4294967296.0;
}
std::optional<int64_t> decodeWrapper(const probe::Reader& r,Address wrapper){
    Address slot{},array{},cls{};std::string name;
    if(!r.pointer(wrapper,0x10,slot)||!r.pointer(slot,0,cls)||
       !probe::inspectClass(r,cls,name)||!r.pointer(slot,0x10,array))return {};
    const bool wide=name=="LongSlot"||name=="TssSdtLongSlot";
    if(!wide&&name!="IntSlot"&&name!="TssSdtIntSlot")return {}; // no trial decoding or fallback
    const auto n=at<int32_t>(r,array,0x18);
    const auto index=at<int32_t>(r,slot,wide?0x20:0x1C);
    if(!n||*n<1||*n>64||!index||*index<0||*index>=*n)return {};
    const Address element=0x20+uint64_t(*index)*(wide?8:4);
    int64_t result{};uint64_t keyBits{};
    if(wide){
        auto key=at<uint64_t>(r,slot,0x18),raw=at<uint64_t>(r,array,element);
        if(!key||!raw)return {};
        keyBits=*key;uint64_t bits=*raw^*key;std::memcpy(&result,&bits,8);
    }else{
        auto key=at<uint32_t>(r,slot,0x18),raw=at<uint32_t>(r,array,element);
        if(!key||!raw)return {};
        keyBits=*key;uint32_t bits=*raw^*key;int32_t value{};std::memcpy(&value,&bits,4);result=value;
    }
    // Conservative lifetime/ring checks. These do not create an atomic snapshot.
    Address slotAfter{},arrayAfter{},clsAfter{};
    const auto indexAfter=at<int32_t>(r,slot,wide?0x20:0x1C),nAfter=at<int32_t>(r,array,0x18);
    const auto keyAfter=wide?at<uint64_t>(r,slot,0x18):std::optional<uint64_t>(at<uint32_t>(r,slot,0x18));
    if(!r.pointer(wrapper,0x10,slotAfter)||slotAfter!=slot||!r.pointer(slot,0x10,arrayAfter)||arrayAfter!=array||
       !r.pointer(slot,0,clsAfter)||clsAfter!=cls||!indexAfter||*indexAfter!=*index||!nAfter||*nAfter!=*n||!keyAfter||*keyAfter!=keyBits)return {};
    return result;
}
int64_t cooldownRemainingFrames(int64_t start,int64_t total,int32_t now){
    if(total<=0||now<0)return 0; // callers reject negative duration/clock
    if(start>int64_t(now))return total;
    const uint64_t elapsed=uint64_t(int64_t(now))-uint64_t(start);
    return elapsed>=uint64_t(total)?0:total-int64_t(elapsed);
}
std::string skillSlot(int32_t id){switch(id%1000){case 101:return "普攻";case 201:return "技能2";case 301:return "技能1";case 401:return "技能3";case 501:return "密卷";case 601:return "通灵";case 801:return "奥义";case 901:return "替身";default:return "技能";}}
std::optional<Address> Sampler::skillArray(Address actor,uint32_t& cap)const{
    Address model{},d{},e{};
    if(!r_.pointer(actor,kHealth,model)||!r_.pointer(model,kSkills,d)||!r_.pointer(d,0x18,e))return {};
    const auto count=at<int32_t>(r_,e,0x18);if(!count||*count<0||*count>int(kMaxSkills))return {};
    cap=static_cast<uint32_t>(*count);return e;
}
std::optional<Address> Sampler::clockFromActors(const probe::ActorList& actors)const{
    for(const auto& a:actors.actors){
        uint32_t cap{};const auto e=skillArray(a.address,cap);if(!e)continue;
        for(uint32_t i=0;i<cap;++i){Address s{},clock{};if(r_.pointer(*e,0x30+i*0x18,s)&&typed(r_,s,cls_.skill)&&r_.pointer(s,0x108,clock))return clock;}
    }
    return {};
}
void Sampler::readSkills(Address actor,Actor& out)const{
    uint32_t cap{};const auto e=skillArray(actor,cap);if(!e)return;
    std::vector<unsigned char> entries(cap?0x30+(cap-1)*0x18+8:0);
    if(cap&&!r_.read(*e,entries.data(),entries.size()))return;
    out.skillsValid=true;
    for(uint32_t i=0;i<cap;++i){
        const Address s=field<Address>(entries.data(),0x30+i*0x18);if(!s||!typed(r_,s,cls_.skill))continue;
        Skill skill;skill.obj=s;auto id=at<int32_t>(r_,s,0x1C);if(!id||*id<0){out.skillsValid=false;continue;}skill.id=*id;skill.slot=skillSlot(*id);
        if(g_needReaction.load(std::memory_order_relaxed)&&(skill.slot=="通灵"||skill.slot=="密卷"))skill.reactionResource=readReactionResource(r_,s,skill.slot=="通灵"?5:4);
                // 通灵兽技槽位：从技能对象里找通灵兽 id(920~930M)，并记录偏移以便验证稳定性
                if(*id%10000==601&&!out.summonId){
                    for(Address so=0;so<0x400;so+=4){
                        const auto sv=at<int32_t>(r_,s,so);
                        if(sv&&*sv>=920000000&&*sv<930000000){out.summonId=*sv;out.summonOffset=int(so);break;}
                    }
                }
        auto known=tables_.skills.find(*id);skill.name=known==tables_.skills.end()?std::to_string(*id):known->second.name;
        Address start{},total{},clock{};
        const bool pointers=r_.pointer(s,0x1C0,start)&&r_.pointer(s,0x1C8,total)&&r_.pointer(s,0x108,clock);
        const auto nowBefore=pointers?at<int32_t>(r_,clock,0x44):std::optional<int32_t>{};
        const auto first=pointers?decodeWrapper(r_,start):std::optional<int64_t>{};
        const auto duration=pointers?decodeWrapper(r_,total):std::optional<int64_t>{};
        const auto now=pointers?at<int32_t>(r_,clock,0x44):std::optional<int32_t>{};
        if(!first||!duration||!now||!nowBefore||*now!=*nowBefore||*now<0||*duration<0)skill.error="包装值/帧号不可读";
        else if(*duration>0&&known!=tables_.skills.end()&&known->second.cooldown&&std::abs(double(*duration)/30.0-*known->second.cooldown)>2.0)
            skill.error="与静态冷却表不符";
        else{
            skill.rawStart=first;skill.rawTotal=duration;skill.rawNow=now;skill.rawNowBefore=nowBefore;
            skill.total=double(*duration)/30.0;
            skill.remaining=double(cooldownRemainingFrames(*first,*duration,*now))/30.0;
            skill.staticVerified=*duration>0&&known!=tables_.skills.end()&&known->second.cooldown.has_value();
        }
        if(!typed(r_,s,cls_.skill)){skill.total.reset();skill.remaining.reset();skill.error="技能对象已变化";}
        out.skills.push_back(std::move(skill));
    }
    const auto after=at<int32_t>(r_,*e,0x18);if(!after||uint32_t(*after)!=cap){out.skills.clear();out.skillsValid=false;}
}
void Sampler::readBuffs(Address actor,Actor& out)const{
    Address container{},list{},data{};
    if(!r_.pointer(actor,kBuffs,container)||!r_.pointer(container,0x38,list))return;
    const auto count=at<int32_t>(r_,list,0x18);if(!count||*count<0||*count>int(kMaxBuffs))return;
    if(*count==0){out.buffsValid=true;return;}
    if(!r_.pointer(list,0x10,data))return;
    std::array<Address,kMaxBuffs> ptrs{};if(!r_.read(data+0x20,ptrs.data(),size_t(*count)*8))return;
    for(int i=0;i<*count;++i){
        std::array<unsigned char,8> raw{};
        if(ptrs[i]<probe::kMinimumAddress||!r_.read(ptrs[i]+0x1C,raw.data(),raw.size())){out.buffs.clear();return;}
        const auto id=field<int32_t>(raw.data(),0),remain=field<int32_t>(raw.data(),4);if(remain<0){out.buffs.clear();return;}
        auto n=tables_.buffs.find(id);out.buffs.push_back({id,n==tables_.buffs.end()?std::to_string(id):n->second,double(remain)/11.0});
    }
    const auto after=at<int32_t>(r_,list,0x18);Address afterData{};
    if(!after||*after!=*count||!r_.pointer(list,0x10,afterData)||data!=afterData){out.buffs.clear();return;}
    std::sort(out.buffs.begin(),out.buffs.end(),[](const Buff& a,const Buff& b){return a.approximateSeconds<b.approximateSeconds;});out.buffsValid=true;
}
std::optional<Matrix> Sampler::camera(Address actor,Frame* provenance)const{
    Address p=actor;for(Address offset:{0x38,0x18,0x38,0x20,0x10,0x98,0x10}){Address next{};if(!r_.pointer(p,offset,next))return {};p=next;}
    Matrix m{};if(!r_.read(p+0x2E4,m.data(),64))return {};
    if(std::any_of(m.begin(),m.end(),[](float x){return !std::isfinite(x);})||std::abs(m[0])<1e-8||std::abs(m[5])<1e-8)return {};
    if(provenance){provenance->cameraActor=actor;provenance->cameraObject=p;provenance->matrixAddress=p+0x2E4;}
    return m;
}
Frame Sampler::sample()const{
    const auto savedMemo=summonMemo_;
    try{return sampleImpl();}
    catch(...){
        summonMemo_=savedMemo;
        heavy_.clear(); // discard partial caches from a rejected snapshot
        throw;
    }
}
Frame Sampler::sampleImpl()const{
    const double t0=monotonicMs();   // 数据实际读取时刻
    const uint64_t rl0=probe::ProcReader::reads.load();
    Frame frame;const auto list=probe::sampleActors(r_,cls_.engine,cls_.actor);
    const auto matchBefore=readPvpMatchIdentity(r_,list.root);
    if(matchBefore&&matchBefore->id!=cachedMatchId_){heavy_.clear();cachedMatchId_=matchBefore->id;}
    const auto clock=clockFromActors(list);const auto before=clock?at<int32_t>(r_,*clock,0x44):std::optional<int32_t>{};
    for(const auto& ref:list.actors){
        Actor a;a.address=ref.address;a.cls=ref.cls;a.name=ref.className;
        if(const auto name=managedName(r_,a.address))a.name=*name;
        const uint64_t rd0=probe::ProcReader::reads.load();
        auto& hc=heavy_[a.address];
        const double hNow=monotonicMs();
        const bool due=(hNow-hc.stampMs)>150.0;   // 重数据每 150ms 刷新一次
        a.roundId=at<int32_t>(r_,a.address,0x158);
        Address transform{};Address back{};
        if(r_.pointer(a.address,kTransform,transform)&&typed(r_,transform,cls_.transform)&&r_.pointer(transform,0x10,back)&&back==a.address){
            std::array<unsigned char,40> raw{};
            if(r_.read(transform+0x80,raw.data(),raw.size()))a.position=Vec3{decodeQ32(field<uint64_t>(raw.data(),0)),decodeQ32(field<uint64_t>(raw.data(),16)),decodeQ32(field<uint64_t>(raw.data(),32))};
            a.transform=transform;
        }
        if(!a.position)a.error="坐标读取/类型/回指校验失败";
        {const auto fw=at<uint32_t>(r_,a.address,0x24);if(fw)a.facing=float(double(*fw)/4294967296.0);}
        Address health{};
        if(r_.pointer(a.address,kHealth,health)){
            Address currentWrapper{},maxWrapper{};
            if(r_.pointer(health,0x50,currentWrapper)&&r_.pointer(health,0x58,maxWrapper)){
                auto current=decodeWrapper(r_,currentWrapper),maximum=decodeWrapper(r_,maxWrapper);
                Address currentAfter{},maxAfter{};
                if(current&&maximum&&*current>=0&&*maximum>0&&*current<=*maximum&&
                   r_.pointer(health,0x50,currentAfter)&&currentAfter==currentWrapper&&
                   r_.pointer(health,0x58,maxAfter)&&maxAfter==maxWrapper){
                    a.hp=float(double(*current)/double(*maximum));
                    a.hpCurrent=current;a.hpMax=maximum;
                }
            }
        }
        // 通灵兽 id：actor+0x278 -> +0x5E0 -> 列表(+0x10 数据/+0x18 数量) -> entry+0x18
        {
            Address model{},list{};
            if(due&&r_.pointer(a.address,0x278,model)&&r_.pointer(model,0x5E0,list)&&list){
                const auto data=at<uint64_t>(r_,list,0x10);
                const auto count=at<int32_t>(r_,list,0x18);
                if(data&&count&&*count>0&&*count<=3){
                    const auto ix=at<int32_t>(r_,model,0x5E8);
                    const auto loop=at<uint8_t>(r_,model,0x660);
                    bool complete=ix.has_value()&&loop.has_value();
                    if(ix)a.summonIndex=*ix;
                    if(loop)a.summonNonLoop=(*loop==0);
                    for(int32_t i=0;i<*count&&i<8;++i){
                        const auto entry=at<uint64_t>(r_,*data,0x20+size_t(i)*8);
                        if(!entry||!*entry){complete=false;continue;}
                        const auto id=at<int32_t>(r_,*entry,0x18);
                        if(id&&*id>=920000000&&*id<930000000){
                            a.summonIds.push_back(*id);
                            const auto lf=at<int32_t>(r_,*entry,0x24);
                            if(!lf)complete=false;
                            a.summonLastFrame.push_back(lf?*lf:0);
                        }else complete=false;
                    }
                    a.summonsValid=complete && a.summonIds.size()==size_t(*count);
                    // Only publish raw source data here. Runtime latches by validated side+ID.
                    a.summonFree=a.summonIds;
                    if(!a.summonIds.empty()){a.summonId=a.summonIds.front();a.summonOffset=0;}
                    hc.summonIds=a.summonIds;hc.summonLastFrame=a.summonLastFrame;
                    hc.summonFree=a.summonFree;hc.summonsValid=a.summonsValid;
                    hc.summonIndex=a.summonIndex;hc.summonNonLoop=a.summonNonLoop;
                }
            }
        }
        // 碰撞箱是逐帧短寿命数据，不走150ms重数据缓存，也不依赖诊断环境变量。
        if(g_needBoxes.load(std::memory_order_relaxed)||g_needReaction.load(std::memory_order_relaxed)) {
            a.boxes=readHitBoxes(r_,a.address);
            const auto sign=at<int32_t>(r_,a.transform,0x1A8);a.boxMirror=sign&&*sign<0?-1:1;
            std::array<unsigned char,40> offset{};
            if(r_.read(a.address+0xF0,offset.data(),offset.size())) {
                Vec3 v{decodeQ32(field<uint64_t>(offset.data(),0)),decodeQ32(field<uint64_t>(offset.data(),16)),decodeQ32(field<uint64_t>(offset.data(),32))};
                if(std::isfinite(v.x)&&std::isfinite(v.y)&&std::isfinite(v.z)&&std::abs(v.x)<=60&&std::abs(v.y)<=60&&std::abs(v.z)<=60)a.boxOffset=v;
            }
        }
        if(due&&!a.summonsValid){hc.summonsValid=false;hc.summonIds.clear();hc.summonLastFrame.clear();hc.summonFree.clear();}
        Address action{},c{};if(r_.pointer(a.address,0x298,action)&&r_.pointer(action,0x38,c))a.actionFrame=at<int32_t>(r_,c,0x3C);
        if(g_needReaction.load(std::memory_order_relaxed))readReactionTelemetry(r_,a,g_needReactionPrediction.load(std::memory_order_relaxed));
        if(getenv("HY_PROF"))HYDBG("[prof] summon=%llu",(unsigned long long)(probe::ProcReader::reads.load()-rd0));
        if(due){readSkills(a.address,a);readBuffs(a.address,a);hc.skills=a.skills;hc.skillsValid=a.skillsValid;hc.buffs=a.buffs;hc.buffsValid=a.buffsValid;hc.stampMs=hNow;}
        if(getenv("HY_PROF"))HYDBG(" skills+buffs=%llu\n",(unsigned long long)(probe::ProcReader::reads.load()-rd0));
        else{a.skills=hc.skills;a.skillsValid=hc.skillsValid;a.buffs=hc.buffs;a.buffsValid=hc.buffsValid;
             a.summonIds=hc.summonIds;a.summonLastFrame=hc.summonLastFrame;a.summonFree=hc.summonFree;a.summonsValid=hc.summonsValid;a.summonIndex=hc.summonIndex;a.summonNonLoop=hc.summonNonLoop;if(!a.summonIds.empty()){a.summonId=a.summonIds.front();a.summonOffset=0;}}

        if(health){Address current{};if(!r_.pointer(a.address,kHealth,current)||current!=health){a.hp.reset();a.hpCurrent.reset();a.hpMax.reset();a.skills.clear();a.skillsValid=false;}}
        if(!typed(r_,a.address,cls_.actor))throw std::runtime_error("actor type changed during telemetry sample");
        const auto afterId=at<int32_t>(r_,a.address,0x158);
        if(a.roundId&&(!afterId||*a.roundId!=*afterId))throw std::runtime_error("actor round ID changed during telemetry sample");
        if(a.position){Address now{},owner{};if(!r_.pointer(a.address,kTransform,now)||now!=a.transform||!r_.pointer(now,0x10,owner)||owner!=a.address)throw std::runtime_error("transform lifetime changed during sample");}
        if(!frame.matrix)frame.matrix=camera(a.address,&frame);
        frame.actors.push_back(std::move(a));
    }
    if(getenv("HY_SLOTFIND")){static bool once2=false;if(!once2&&!frame.actors.empty()){once2=true;for(const auto& da:frame.actors)findSummonLoadout(r_,da);}}
    if(getenv("HY_WATCH")){
        const double tnow=monotonicMs();
        for(const auto& wa:frame.actors){
            Address mdl{},lst{},dat{};int32_t cnt{};
            std::string rec;
            if(r_.pointer(wa.address,0x278,mdl)&&r_.pointer(mdl,0x5E0,lst)&&lst&&
               r_.pointer(lst,0x10,dat)&&dat&&r_.value(lst+0x18,cnt)&&cnt>0&&cnt<=4){
                for(int32_t k=0;k<cnt&&k<4;++k){
                    Address e{};if(!r_.pointer(dat,0x20+size_t(k)*8,e)||!e){rec+=" [?]";continue;}
                    int32_t id{},v24{};
                    r_.value(e+0x18,id);r_.value(e+0x24,v24);
                    char b[64];std::snprintf(b,sizeof b," [%d:%d]",int(id),int(v24));
                    rec+=b;
                }
            }else rec=" <list不可读>";
            std::string ts=" ssummon-";
            for(const auto& k:wa.skills)if(k.id%10000==601){
                char b[96];std::snprintf(b,sizeof b," ssummon now=%s start=%s total=%s rem=%s",
                    k.rawNow?std::to_string(*k.rawNow).c_str():"-",
                    k.rawStart?std::to_string(*k.rawStart).c_str():"-",
                    k.rawTotal?std::to_string(*k.rawTotal).c_str():"-",
                    k.remaining?std::to_string(*k.remaining).c_str():"-");
                ts=b;
            }
            HYDBG("[w] t=%.0f gf=%s %s%s%s\n",tnow,
                frame.gameFrame?std::to_string(*frame.gameFrame).c_str():"-",
                probe::hex(wa.address).c_str(),rec.c_str(),ts.c_str());
        }
    }    if(getenv("HY_SUMMONDUMP")){static bool once=false;if(!once&&!frame.actors.empty()){once=true;
        HYDBG("[dump] pid=%d actors=%zu\n",frame.pid,frame.actors.size());
        for(const auto& da:frame.actors)dumpSummonSlots(r_,da);}}
    // 本机玩家 actor：GPT 链 R64(R64(root+a3)+0x40)，命中当前 actor 列表才采纳
    {
        Address G{},cand{};
        if(r_.pointer(list.root,list.rootOffset,G)&&G){
            if(!r_.pointer(G,0x40,cand)||!cand){
                Address p1{},p2{},p3{};
                if(r_.pointer(G,0x10,p1)&&r_.pointer(p1,0x68,p2)&&r_.pointer(p2,0xC8,p3))r_.pointer(p3,0x80,cand);
            }
        }
        if(cand)for(const auto& ref:list.actors)if(ref.address==cand){frame.localActor=cand;break;}
    }
    if(getenv("HY_PROF"))HYDBG("[prof] actorTotal=%llu beforeVerify=%llu ",(unsigned long long)(probe::ProcReader::reads.load()-rl0),(unsigned long long)0);
    const auto afterList=probe::sampleActors(r_,cls_.engine,cls_.actor);
    if(afterList.root!=list.root||afterList.list!=list.list||afterList.data!=list.data||afterList.actors.size()!=list.actors.size())throw std::runtime_error("actor list changed during telemetry sample");
    for(size_t i=0;i<list.actors.size();++i)if(list.actors[i].address!=afterList.actors[i].address)throw std::runtime_error("actor array changed during telemetry sample");
    if(before){const auto after=at<int32_t>(r_,*clock,0x44);if(!after||*after!=*before)throw std::runtime_error("game frame changed during sample; discard snapshot");frame.gameFrame=before;frame.frameCounterChecked=true;}
    const auto matchAfter=readPvpMatchIdentity(r_,list.root);
    if(matchBefore&&matchAfter&&*matchBefore==*matchAfter)frame.matchIdentity=matchAfter;
    frame.sampledMs=monotonicMs();frame.sampledStartMs=t0;frame.valid=true;frame.status=frame.matrix?"采样正常":"采样正常；相机不可读";return frame;
}
double distance(Vec3 a,Vec3 b){return std::hypot(std::hypot(a.x-b.x,a.z-b.z),a.y-b.y);}
std::optional<Viewport> viewport(const Matrix& m,double sw,double sh){
    if(!std::isfinite(sw)||!std::isfinite(sh)||sw<=0||sh<=0||!std::isfinite(m[0])||!std::isfinite(m[5])||std::abs(m[0])<1e-8)return {};
    const double aspect=std::abs(double(m[5])/m[0]);if(aspect<0.1||aspect>10)return {};
    const double w=std::min(sw,sh*aspect),h=w/aspect;return Viewport{(sw-w)/2,(sh-h)/2,w,h};
}
ProjectionTrace traceProjection(const Matrix& m,Vec3 p,const Viewport& v,ProjectionMode mode){
    ProjectionTrace trace;
    trace.yTerms={m[1]*p.x,m[5]*p.y,m[9]*p.z,m[13]};
    trace.raw={m[0]*p.x+m[4]*p.y+m[8]*p.z+m[12],
               trace.yTerms[0]+trace.yTerms[1]+trace.yTerms[2]+trace.yTerms[3],
               m[2]*p.x+m[6]*p.y+m[10]*p.z+m[14],
               m[3]*p.x+m[7]*p.y+m[11]*p.z+m[15]};
    trace.correction=mode==ProjectionMode::Reference?kReferenceVerticalK*p.z+kReferenceVerticalB:0;
    trace.effective=trace.raw;
    // 兼容项发生在 clip 空间，必须先加再除 w；不是固定的屏幕像素平移。
    trace.effective.y+=trace.correction;
    const auto& c=trace.effective;
    if(!std::isfinite(c.x)||!std::isfinite(c.y)||!std::isfinite(c.z)||!std::isfinite(c.w)) {trace.reason="non-finite clip";return trace;}
    if(c.w<1e-4){trace.reason="behind camera or near w";return trace;}
    if(!std::isfinite(v.x)||!std::isfinite(v.y)||!std::isfinite(v.width)||!std::isfinite(v.height)||v.width<=0||v.height<=0){trace.reason="invalid viewport";return trace;}
    trace.divisible=true;
    trace.rawNdcX=trace.raw.x/c.w;trace.rawNdcY=trace.raw.y/c.w;
    trace.ndcX=c.x/c.w;trace.ndcY=c.y/c.w;
    const auto nx=trace.ndcX,ny=trace.ndcY;
    const double sx=v.x+(nx*.5+.5)*v.width,sy=v.y+(1-(ny*.5+.5))*v.height;
    if(!std::isfinite(sx)||!std::isfinite(sy)){trace.reason="non-finite projection";return trace;}
    trace.result=Projection{sx,sy,c.w,nx>=-1&&nx<=1&&ny>=-1&&ny<=1};return trace;
}
std::optional<Projection> project(const Matrix& m,Vec3 p,const Viewport& v,ProjectionMode mode){
    return traceProjection(m,p,v,mode).result;
}
} // namespace display
