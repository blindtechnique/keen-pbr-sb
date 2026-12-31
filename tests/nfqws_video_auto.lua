-- End-to-end playback decisions with the actual circular engine. No UI, API
-- calls, network traffic, wall-clock waits, or control mailbox.
local root=assert(os.getenv("WRITABLE"))
local learned=assert(os.getenv("KEEN_PBR_NFQWS_ROTATOR_LEARNED_PREFIX"))
local now,port=1800000000,40000
local function read(path)
    local f=assert(io.open(path,"rb"))
    local s=f:read("*a"); f:close(); return s
end
local function write(path,s)
    local f=assert(io.open(path,"wb")); assert(f:write(s)); f:close()
end
local open=io.open
io.open=function(path,mode)
    if path=="/var/run/keen-pbr-cdn-control" then return nil end
    return open(path=="/var/run/keen-pbr-video" and root.."/rx" or path,mode)
end
os.time=function() return now end
function timer_set() end
function DLOG() end
function DLOG_ERR(s) error(s) end
function ntop(x) return x end
function host_ip(d) return d.server end
function dissect_nld(host) return host:match("[^.]+%.[^.]+$") end
function orchestrate() end
function plan_instance_pop(d) return table.remove(d.plan,1) end
function plan_instance_execute(d,v,i)
    d.arg=i.arg
    d.slot=tonumber(i.arg.strategy)
    if i.func_instance then d.steps=(d.steps or "")..i.func_instance.." " end
    return v
end
VERDICT_PASS=0
TH_RST=4
function bitand(a,b) return a%(b*2)>=b and b or 0 end
function pos_get(d,kind) return kind=="s" and (d.outgoing and 1 or 50000) or 1 end
function is_retransmission() return false end
for i=0,1 do write(learned.."."..i,"") end
local function boot()
    autostate={}
    dofile(arg[1]); dofile(arg[2])
    keen_pbr_rotator_telemetry_timer()
end
boot()
-- A quiet network must be distinguishable from a missing/stale reporter.
keen_pbr_video_timer()
local idle=assert(read(root.."/cdn-v1"):match("^(%d+%-%d+ %d+) 0\n$"))
assert(idle:match(" "..now.."$") and read(root.."/video-history-v1")==idle.."\n")
local generation
local function tick(n,d,tx,rx)
    now=now+n
    if d then
        local id=assert(d.track.lua_state.kpbr_cdn_id,"not observed")
        if not generation then
            keen_pbr_video_timer()
            generation=assert(read(root.."/video-watch"):match("^%d+ ([%d%-]+)"))
        end
        write(root.."/rx",generation.." "..now.."\n"..id.." "..tx.." "..rx.."\n")
    end
    keen_pbr_video_timer()
end
-- Read the actual media plan. Counting distinct strategy IDs matters:
-- fake + legacy and fake + hostfakesplit are each one attempt, not two.
local profile=read(assert(arg[2]:match("^(.*)/nfqws%-lua/"))..
    "/nfqws-strategies/1.5.2 03 max/nfqws2.conf")
local media=assert(profile:match('NFQWS_ARGS_CUSTOM="(.-)%-%-new=yt_tcp'))
local media_rev=assert(media:match(":key=gv_tcp:kpbr_rev=(%x+):kpbr_watch=1"))
local function send(d,reply,edit)
    d.outgoing=not reply
    d.dis.ip=reply and {ip_dst="192.168.1.44"} or {ip_src="192.168.1.44"}
    d.dis.tcp={th_flags=d.flag or 16,th_seq=1,th_ack=d.ack or 1,
        th_sport=reply and 443 or d.port,th_dport=reply and d.port or 443}
    d.l7payload=reply and "unknown" or "tls_client_hello"
    d.arg={key=d.pool,kpbr_watch="1",nld="2",fails="2",time="300"}
    if d.pool=="quic_general" then
        d.dis.tcp=nil
        d.dis.udp={uh_sport=d.port,uh_dport=443}
        d.l7payload="quic_initial"
        d.arg.hostkey,d.arg.udp_in,d.arg.udp_out="host_ip","1","4"
    elseif d.pool=="gv_tcp" then
        d.arg.hostkey="host_ip"
        d.arg.reset,d.ifin="1","br0"
        d.arg.kpbr_tls_ms=assert(media:match(":kpbr_tls_ms=(%d+)"))
        if edit=="no_watchdog" then d.arg.kpbr_tls_ms=nil end
        d.arg.kpbr_rev=media_rev
        d.arg.success_detector="keen_pbr_tcp_success_detector"
    end
    d.plan={{func_instance="split_1",arg={strategy="1",pos=edit or "1"}},
            {func_instance="split_2",arg={strategy="2",pos="2"}}}
    if d.pool=="gv_tcp" then
        d.plan={}
        for action,slot in media:gmatch("%-%-lua%-desync=(%w[%w_]*):%S-:strategy=(%d+)") do
            d.plan[#d.plan+1]={func_instance=action.."_"..slot,arg={strategy=slot}}
        end
    end
    circular(d,d)
    return d.slot
end
local function start(ip,pool,name,edit)
    port=port+1
    local d={server=ip,pool=pool or "tcp_general",port=port,
        track={hostname=name or "r3.googlevideo.com",lua_state={}},dis={payload="hello"}}
    send(d,false,edit)
    return d
end
local function stall(d)
    for i=0,4 do tick(1,d,10+i,70000+31*i) end
end
local function growth(d)
    tick(1,d,3,2000); tick(1,d,6,80000); tick(1,d,9,175000)
end
local function logged(s) return read(root.."/activity"):find(s,1,true) end

local a,b,c="198.51.100.11","198.51.100.12","198.51.100.13"
local bad=start(a)
assert(bad.slot==1)
send(bad,true) -- stock TCP detector would already accept this one burst
assert(not automate_conn_record(bad).nocheck)
stall(bad)
assert(logged("tcp_general "..a.." tcp 1 2 small_replies"),read(root.."/activity"))
assert(start(b).slot==1,"one IP must not poison the whole second-level domain")
local unrelated=start(a,nil,"notgooglevideo.com")
assert(unrelated.slot==1 and not unrelated.track.lua_state.kpbr_video)
local retry=start(a)
assert(retry.slot==2)
growth(retry)
assert(logged("tcp_general "..a.." tcp 2 2 auto_recovered"))
assert(start(a).slot==2)
assert(start(a,nil,nil,"changed").slot==1,"incompatible plan inherited stale slot")

local dedicated=start(c,"gv_tcp")
assert(dedicated.slot==1)
for i=0,5 do tick(1,dedicated,10+i,9874) end
assert(not automate_conn_record(dedicated).nocheck,"small replies scored before six seconds")
tick(1,dedicated,16,9874)
local next_tcp=start(c,"gv_tcp")
assert(next_tcp.slot==2,"failed to handle small replies with continuous demand")
growth(next_tcp)
assert(start(c,"gv_tcp").slot==2)
assert(start(c).slot==1,"a different pool reused the same IP's choice")
local rebuilt="198.51.100.17"
for slot=1,3 do
    local flow=start(rebuilt,"gv_tcp")
    assert(flow.slot==slot)
    for i=0,6 do tick(1,flow,10+i,9874) end
end
local recovered=start(rebuilt,"gv_tcp")
assert(recovered.slot==4,"legacy slot skipped")
growth(recovered)
assert(start(rebuilt,"gv_tcp").slot==4 and start(c,"gv_tcp").slot==2)
local fallback="198.51.100.21"
for slot=1,8 do
    local flow=start(fallback,"gv_tcp")
    assert(flow.slot==slot)
    for i=0,6 do tick(1,flow,10+i,9874) end
end
local last=start(fallback,"gv_tcp")
assert(last.slot==9 and last.steps=="fake_9 hostfakesplit_9 ", "incorrect last media fallback")
growth(last)
assert(start(fallback,"gv_tcp").slot==9 and start(rebuilt,"gv_tcp").slot==4)
local tls=start("198.51.100.16")
send(tls);send(tls)
for i=1,2 do tick(1,tls,3,200) end
assert(not automate_conn_record(tls).nocheck,"TLS retries scored before three seconds")
tick(1,tls,3,200)
assert(start(tls.server).slot==2 and logged("1 2 tls_timeout"))
local single=start("198.51.100.17")
send(single)
for i=1,5 do tick(1,single,3,200) end
assert(start(single.server).slot==1,"one retransmission is not a timeout")
local gap=start("198.51.100.18")
tick(1,gap,1,70000); tick(1,gap,2,70001)
tick(3,gap,8,70101); tick(1,gap,9,70201)
assert(start(gap.server).slot==1,"missing counters counted as continuous demand")
-- Four seconds of slow, but steadily growing traffic previously scored as
-- success as soon as the first large chunks arrived (often 7-10s later).
for i,pool in ipairs({"gv_tcp","quic_general"}) do
    local slow=start("198.51.100."..(80+i),pool)
    for s=0,3 do tick(1,slow,10+s,2048+5000*s) end
    assert(not automate_conn_record(slow).nocheck,"slow start scored too early")
    tick(1,slow,14,22048)
    assert(logged(slow.server..(pool=="gv_tcp" and " tcp" or " udp").." 1 2 slow_start"),read(root.."/activity"))
    tick(4) -- the UI history is published every four seconds, not per event
    assert(read(root.."/video-history-v1"):find(" slow_start\n",1,true))
    local fresh=start(slow.server,pool)
    assert(fresh.slot==2,"slow transfer did not advance next connection")
    growth(slow)
    growth(fresh)
    assert(start(slow.server,pool).slot==2,"late growth overrode recovery")
end
local function no_penalty(ip,tx,rx,step)
    local d=start(ip,"gv_tcp")
    for s=0,4 do tick(step or 1,d,10+s*tx,rx+5000*s) end
    assert(start(ip,"gv_tcp").slot==1,"false slow start on "..ip)
end
no_penalty("198.51.100.83",0,2000) -- idle client
no_penalty("198.51.100.84",1,100000) -- data before sampling
no_penalty("198.51.100.85",1,12768) -- at the 32 KiB boundary
no_penalty("198.51.100.86",1,2000,2) -- missing samples
local idle=start(b)
for i=0,15 do tick(1,idle,3,70000) end
assert(start(b).slot==1,"idle buffer mistaken for a stalled connection")
local old,new=start(b),start(b)
growth(new)
stall(old)
assert(start(b).slot==1,"late failure overrode a newer good transfer")
local lost=start(b)
tick(1,lost,20,90000); tick(1,lost,3,100)
assert(start(b).slot==1,"reset counters caused false switching")
local udp=start(b,"quic_general")
assert(udp.slot==1)
stall(udp)
local next_udp=start(b,"quic_general")
assert(next_udp.slot==2 and start(b).slot==1,"QUIC changed the TCP choice")
growth(next_udp)
assert(logged("quic_general "..b.." udp 2 2 auto_recovered"))
local cycle="198.51.100.20"
stall(start(cycle))
stall(start(cycle))
assert(logged("2 1 auto_pause"))
local paused=start(cycle)
stall(paused)
assert(start(cycle).slot==1,"spinning after all choices failed")
tick(61)
local checked=start(cycle)
tick(1)
assert(logged("1 1 auto_recheck"),"no automatic recheck after cooldown")
stall(checked)
assert(start(cycle).slot==2)
tick(121)
keen_pbr_rotator_telemetry_timer()
assert(#read(learned..".1")>0,"missing durable learned selections")
boot()
assert(start(a).slot==2 and start(c,"gv_tcp").slot==2,"working selections lost on restart")
assert(start(b,"quic_general").slot==2,"QUIC choice lost on restart")
assert(start(rebuilt,"gv_tcp").slot==4,"successful legacy strategy lost after restart")
assert(start(fallback,"gv_tcp").slot==9,"successful host split lost after restart")
assert(start(cycle).slot==1,"unconfirmed candidate survived restart")
assert(start(a,nil,nil,"changed").slot==1)

-- The production path uses native one-shot timers. Deliver callbacks manually:
-- no packets leave this test. ACK without data is not a ServerHello.
local armed,resets,fail_send={},0,false
local function timer_name(d)
    return "keen_pbr_tls_"..d.track.lua_state.kpbr_cdn_id
end
function timer_set(name,func,ms,once,id)
    if name:match("^keen_pbr_tls_") then
        assert(once and ms==600 and type(id)=="number")
        armed[name]=function() _G[func](name,id) end
    end
end
function timer_del(name) armed[name]=nil end
function deepcopy(t)
    local result={}
    for k,v in pairs(t) do result[k]=v end
    return result
end
function dis_reverse(d)
    local tcp,ip=d.tcp,d.ip
    tcp.th_sport,tcp.th_dport=tcp.th_dport,tcp.th_sport
    tcp.th_seq,tcp.th_ack=tcp.th_ack,tcp.th_seq
    ip.ip_dst,ip.ip_src=ip.ip_src,ip.ip_dst
end
function rawsend_dissect(d,opts)
    assert(not d.payload and not d.tcp.options and d.tcp.th_flags==TH_RST)
    assert(d.ip.ip_dst=="192.168.1.44" and d.tcp.th_sport==443 and opts.ifout=="br0")
    if fail_send then return false end
    resets=resets+1
    return true
end
-- Run only after the ordinary selection, wrap and persistence checks.
local instant=0
local saved_open=io.open
io.open=function(path,mode)
    if path=="/proc/uptime" then
        return {read=function() return tostring(instant/1000).." 0" end, close=function() end}
    end
    return saved_open(path,mode)
end
local peer="198.51.100.70"
local silent=start(peer,"gv_tcp")
local name=timer_name(silent)
local retry_once=assert(armed[name])
silent.dis.payload=""
send(silent,true) -- ACK alone cannot finish a handshake
assert(armed[name]==retry_once)
instant=600
retry_once(); retry_once()
assert(resets==1,"one timeout must release exactly one connection")
local next_try=start(peer,"gv_tcp")
assert(next_try.slot==2 and next_try.steps=="fake_2 multidisorder_2 ")
assert(not armed[timer_name(next_try)],"looping quick resets")
tick(1)
assert(logged("gv_tcp "..peer.." tcp 1 2 tls_retry"))
growth(next_try)
assert(start(peer,"gv_tcp").slot==2)
local ok=start("198.51.100.71","gv_tcp")
local late=assert(armed[timer_name(ok)])
instant=1100
send(ok,true)
assert(not armed[timer_name(ok)])
instant=1200
late()
assert(resets==1 and start(ok.server,"gv_tcp").slot==1,"slow reply was reset")
local closing=start("198.51.100.72","gv_tcp")
local after_close=assert(armed[timer_name(closing)])
closing.flag,closing.dis.payload=1,""
send(closing,true)
assert(not armed[timer_name(closing)])
instant=1800
after_close()
assert(resets==1)
local unavailable=start("198.51.100.73","gv_tcp")
fail_send=true
instant=2400
assert(armed[timer_name(unavailable)])()
fail_send=false
assert(start(unavailable.server,"gv_tcp").slot==1,"failed send caused rotation")
local normal=start("198.51.100.74","tcp_general")
assert(not armed[timer_name(normal)],"armed outside the dedicated pool")
local old_conf=start("198.51.100.75","gv_tcp",nil,"no_watchdog")
assert(not armed[timer_name(old_conf)],"legacy video profile must opt in")
local acknowledged=start("198.51.100.76","gv_tcp")
local acked=assert(armed[timer_name(acknowledged)])
-- On a fast path only the client's ACK for received server data may be seen.
acknowledged.ack,acknowledged.dis.payload=2,""
send(acknowledged)
assert(not armed[timer_name(acknowledged)])
instant=3000
acked()
assert(resets==1,"client acknowledged server data")
local previous=start("198.51.100.77","gv_tcp")
local latest=start(previous.server,"gv_tcp")
instant=3600
assert(armed[timer_name(previous)])()
assert(resets==1,"outdated timer affected a parallel connection")
assert(armed[timer_name(latest)])()
assert(resets==2 and start(latest.server,"gv_tcp").slot==2)
local delayed=start("198.51.100.78","gv_tcp")
instant=5600
assert(armed[timer_name(delayed)])()
assert(resets==2,"delayed event loop dispatched a stale reset")
instant=10610
local expired=start(peer,"gv_tcp")
assert(armed[timer_name(expired)],"fast retry never rearmed after cooldown")
print("Video auto: TCP/QUIC, per-IP isolation, stalls, TLS, scoped fast retry, recheck, recovery and restart passed")
