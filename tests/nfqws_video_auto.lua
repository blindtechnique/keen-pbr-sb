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
function pos_get(d,kind) return kind=="s" and (d.outgoing and 1 or d.rxpos or 50000) or 1 end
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
    local client=d.client or "192.168.50.10"
    d.dis.ip=reply and {ip_dst=client} or {ip_src=client}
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
local function start(ip,pool,name,edit,client)
    port=port+1
    local d={server=ip,pool=pool or "tcp_general",port=port,client=client,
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
local armed,resets,fail_send,reset_ports={},0,false,{}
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
    assert(d.ip.ip_dst=="192.168.50.10" and d.tcp.th_sport==443 and opts.ifout=="br0")
    if fail_send then return false end
    resets=resets+1
    reset_ports[d.tcp.th_dport]=(reset_ports[d.tcp.th_dport] or 0)+1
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
instant=1200
assert(armed[timer_name(next_try)])()
assert(resets==1,"looping speculative resets")
tick(1)
assert(logged("gv_tcp "..peer.." tcp 1 2 tls_retry"))
growth(next_try)
assert(start(peer,"gv_tcp").slot==2)
local ok=start("198.51.100.71","gv_tcp")
local late=assert(armed[timer_name(ok)])
instant=instant+500
send(ok,true)
assert(not armed[timer_name(ok)])
instant=instant+100
late()
assert(resets==1 and start(ok.server,"gv_tcp").slot==1,"slow reply was reset")
local closing=start("198.51.100.72","gv_tcp")
local after_close=assert(armed[timer_name(closing)])
closing.flag,closing.dis.payload=1,""
send(closing,true)
assert(not armed[timer_name(closing)])
instant=instant+600
after_close()
assert(resets==1)
local unavailable=start("198.51.100.73","gv_tcp")
fail_send=true
instant=instant+600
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
instant=instant+600
acked()
assert(resets==1,"client acknowledged server data")
local previous=start("198.51.100.77","gv_tcp")
local latest=start(previous.server,"gv_tcp")
instant=instant+600
assert(armed[timer_name(previous)])()
assert(resets==1,"outdated timer affected a parallel connection")
assert(armed[timer_name(latest)])()
assert(resets==2 and start(latest.server,"gv_tcp").slot==2)
local delayed=start("198.51.100.78","gv_tcp")
instant=instant+2000
assert(armed[timer_name(delayed)])()
assert(resets==2,"delayed event loop dispatched a stale reset")
tick(1)
for _,entry in ipairs({
    {peer,"tls_cooldown"},{closing.server,"tls_closed"},
    {unavailable.server,"tls_send_failed"},{previous.server,"tls_newer"},
    {delayed.server,"tls_late"},
}) do
    assert(logged(entry[1].." tcp "..(entry[1]==peer and "2 2 " or "1 1 ")..entry[2]),
        "missing TLS decision: "..entry[2].."\n"..read(root.."/activity"))
end
instant=instant+5010
local expired=start(peer,"gv_tcp")
assert(armed[timer_name(expired)],"fast retry never rearmed after cooldown")

-- A single retransmission on each of two distinct TV sockets. The old
-- per-socket timeout requires two retries on *one* socket. Keep the samples
-- separate from the TLS timer: it may be unavailable on this connection.
local function pair(ip,bytes,edit)
    local a,b=start(ip,"gv_tcp",nil,edit),start(ip,"gv_tcp",nil,edit)
    assert(a.slot==b.slot,"a parallel open is not itself a failure")
    send(a);send(b)
    for i=1,2 do
        now=now+1
        write(root.."/rx",generation.." "..now.."\n"..
            a.track.lua_state.kpbr_cdn_id.." 3 "..bytes.."\n"..
            b.track.lua_state.kpbr_cdn_id.." 3 "..bytes.."\n")
        keen_pbr_video_timer()
    end
    return a,b
end
local tv="198.51.100.91"
local phone=start(tv,"gv_tcp",nil,nil,"192.168.50.11")
pair(tv,60)
local retried=start(tv,"gv_tcp")
assert(retried.slot==2,"two sampled, silent TV sockets left the same variant selected")
tick(1)
assert(logged(tv.." tcp 1 2 retry_series"),read(root.."/activity"))
assert(start(tv,"gv_tcp",nil,nil,"192.168.50.11").slot==phone.slot,
    "TV retries changed another client's current selection")
growth(retried)
local one_miss=start(tv,"gv_tcp")
instant=instant+600
local cb=armed[timer_name(one_miss)]
if cb then cb() end
assert(start(tv,"gv_tcp").slot==2 and resets==2,"one timeout displaced the working variant")
tick(1)
assert(logged(tv.." tcp 2 2 tls_held"))
tick(96)

-- Each attempt starts with ~5 KiB, then there is a single 52-byte
-- response. Replay the two starts five seconds apart with fresh samples
-- from BOTH sockets. This is not a pair of silent TLS handshakes.
local function small_pair(ip,slot)
    local a,b
    for i=0,9 do
        if i==0 then a=start(ip,"gv_tcp");assert(a.slot==slot) end
        if i==5 then b=start(ip,"gv_tcp");assert(b.slot==slot) end
        now=now+1
        local rows=generation.." "..now.."\n"
        for j,d in ipairs({a,b}) do
            rows=rows..d.track.lua_state.kpbr_cdn_id..
                (i==(j-1)*5 and " 4 5480\n" or " 5 5532\n")
        end
        write(root.."/rx",rows)
        keen_pbr_video_timer()
    end
end
local function rst(d)
    d.flag,d.rxpos,d.dis.payload=TH_RST,2,""
    send(d,true)
end
-- When stock circular handles the newest socket before its one-shot
-- callback, neither it nor the superseded socket may request a reset.
local race=start("198.51.100.93","gv_tcp")
local newer=start(race.server,"gv_tcp")
local before=resets
automate_conn_record(newer).nocheck=true
instant=instant+600
assert(armed[timer_name(race)])()
assert(armed[timer_name(newer)])()
tick(1)
assert(resets==before and logged(race.server.." tcp 1 1 tls_newer")
    and logged(race.server.." tcp 1 1 tls_decided"))
local replay="198.51.100.92"
stall(start(replay,"gv_tcp")); stall(start(replay,"gv_tcp"))
local third=start(replay,"gv_tcp")
assert(third.slot==3)
growth(third)
tick(5)
-- The stock detector, not our samples, moves the initial selection to #4.
rst(start(replay,"gv_tcp")); rst(start(replay,"gv_tcp"))
for _,v in ipairs({4,5,6,7,8,9,1}) do
    local flow=pair(replay,v==7 and 116 or 60)
    assert(flow.slot==v,"first pass expected #"..v..", got #"..flow.slot)
end
small_pair(replay,2)
local recovered_three=start(replay,"gv_tcp")
assert(recovered_three.slot==3)
growth(recovered_three)
tick(60)
growth(start(replay,"gv_tcp"))
tick(4)
local stamp=now
small_pair(replay,3)
local second=start(replay,"gv_tcp")
assert(second.slot==2 and now-stamp==10,"repeat pass revisited failed variants")
tick(1,second,3,5416);tick(1,second,266,777110)
tick(4)
assert(logged(replay.." tcp 3 2 retry_series"))
assert(read(root.."/video-history-v1"):find(" buffered\n",1,true))
local next_short=start(replay,"gv_tcp")
assert(next_short.slot==2)
instant=instant+600
assert(armed[timer_name(next_short)])()
assert(start(replay,"gv_tcp").slot==2 and resets==2,"one chunk was forgotten")
print("TV repeat: #3 -> #2 at the next open (+10s); skipped #4-9 and #1")
-- Prefer a formerly working slot once. If both favourites stop delivering
-- data, continue to untried slots instead of ping-ponging between them.
tick(96)
local saved="198.51.100.94"
growth(start(saved,"gv_tcp"))
tick(5)
small_pair(saved,1)
local alternate=start(saved,"gv_tcp")
assert(alternate.slot==2)
growth(alternate)
tick(5)
small_pair(saved,2)
small_pair(saved,1)
assert(start(saved,"gv_tcp").slot==3,"loop between two past favourites")

local missing="198.51.100.95"
local lost_a,lost_b=start(missing,"gv_tcp"),start(missing,"gv_tcp")
send(lost_a);send(lost_b);tick(3)
assert(start(missing,"gv_tcp").slot==1,"missing counters caused a switch")
local stale="198.51.100.96"
pair(stale,60);tick(4)
assert(start(stale,"gv_tcp").slot==1,"old samples counted as a new failure")
local active="198.51.100.97"
local playing=start(active,"gv_tcp")
pair(active,60)
tick(1,playing,100,777110)
tick(5)
assert(start(active,"gv_tcp").slot==1,"parallel sockets displaced a large download")
local alone="198.51.100.98"
local single_retry=start(alone,"gv_tcp")
send(single_retry)
tick(1,single_retry,2,60);tick(1,single_retry,2,60)
assert(start(alone,"gv_tcp").slot==1,"one socket counted as a series")
print("Video auto: per-client retry series and working selection passed")
-- TV 31 Dec: 5.4 KiB in the first sample, +32 KiB after 25/13 s.
-- Exact per-second demand is not in the snapshot. Model an idle wait:
-- traffic is real but it cannot validate this candidate as a fast winner.
tick(96)
local function delayed_start(ip,delay,initial)
    local flow=start(ip,"gv_tcp")
    for i=1,delay-1 do tick(1,flow,4,initial) end
    tick(1,flow,13,initial+55000)
    tick(1,flow,35,initial+130000)
    return flow
end
local delayed_ip="198.51.100.101"
delayed_start(delayed_ip,25,5416)
assert(logged(delayed_ip.." tcp 1 1 late_growth"),"25-second wait counted as a fast success")
tick(5)
assert(delayed_start(delayed_ip,13,5480).slot==1,"one late response displaced the slot")
tick(5)
assert(start(delayed_ip,"gv_tcp").slot==2,"two late starts did not change the next attempt")
local early="198.51.100.102"
delayed_start(early,39,866471)
assert(logged(early.." tcp 1 1 growth"),"large first sample mistaken for a late start")
local late_burst="198.51.100.103"
local burst=start(late_burst,"gv_tcp")
for i=1,7 do tick(1,burst,4,5532) end
tick(1,burst,123,530526)
tick(1,burst,844,2488227)
assert(logged(late_burst.." tcp 1 1 late_growth"),"late burst bypassed timing check")
assert(not logged(late_burst.." tcp 1 1 buffered"),"late burst promoted a candidate")
-- TV #49/50: use the very next socket seven seconds later. No keepalive
-- required. Do not penalise a parallel open or old speculative connection.
local function plateau(ip,spacing,gap)
    local a=start(ip,"gv_tcp")
    for i=1,spacing do tick(1,a,4,5480) end
    if gap then tick(gap) end
    return start(ip,"gv_tcp").slot
end
assert(plateau("198.51.100.104",7)==2,"first retry waited for a nonexistent keepalive")
assert(plateau("198.51.100.105",1)==1,"nearly parallel opens forced a switch")
assert(plateau("198.51.100.106",7,4)==1,"stale 5 KiB observations caused a switch")
do
    local ip="198.51.100.231"
    growth(start(ip,"gv_tcp"))
    tick(6)
    local first=start(ip,"gv_tcp")
    for _=1,3 do tick(1,first,4,5480) end
    local same=start(ip,"gv_tcp")
    assert(same.slot==1,"one flat response displaced the confirmed TCP variant")
    for _=1,3 do
        now=now+1
        write(root.."/rx",generation.." "..now.."\n"..
            first.track.lua_state.kpbr_cdn_id.." 4 5480\n"..
            same.track.lua_state.kpbr_cdn_id.." 4 5480\n")
        keen_pbr_video_timer()
    end
    assert(start(ip,"gv_tcp").slot==2,"two flat attempts did not try the next TCP variant")
end
local zero_rx=start("198.51.100.107","gv_tcp")
for _,tx in ipairs({4,5,5,6,6}) do tick(1,zero_rx,tx,5416) end
assert(start(zero_rx.server,"gv_tcp").slot==2,"no inbound bytes required another reply")
local early_retry=start("198.51.100.110","gv_tcp")
tick(1,early_retry,4,5416)
tick(1,early_retry,5,5416)
assert(not automate_conn_record(early_retry).nocheck)
tick(1,early_retry,6,5416)
assert(start(early_retry.server,"gv_tcp").slot==2,"waited after two zero-growth intervals")
local spare=start("198.51.100.108","gv_tcp")
for i=1,10 do tick(1,spare,4,5416) end
assert(start(spare.server,"gv_tcp").slot==1,"idle preconnect penalised")
local cancelled="198.51.100.109"
delayed_start(cancelled,8,5416);tick(5)
growth(start(cancelled,"gv_tcp"));tick(5)
delayed_start(cancelled,8,5416);tick(5)
assert(start(cancelled,"gv_tcp").slot==1,"fast start did not clear delayed evidence")
-- Two parallel phone sockets, one retransmission each, 60 bytes forever.
-- No third connection or extra payload should be needed to make a decision.
do
    tick(96)
    local function step(a,b,extra)
        now=now+1
        write(root.."/rx",generation.." "..now.."\n"..
            a.track.lua_state.kpbr_cdn_id.." 3 60\n"..
            b.track.lua_state.kpbr_cdn_id.." 3 60\n"..(extra or ""))
        keen_pbr_video_timer()
    end
    local ip="198.51.100.112"
    local a,b=pair(ip,60,"no_watchdog")
    step(a,b)
    assert(logged(ip.." tcp 1 2 retry_series"),read(root.."/activity"):sub(1,370))
    step(a,b)
    assert(start(ip,"gv_tcp").slot==2,"one series rotated twice")
    tick(4)
    assert(read(root.."/video-history-v1"):find("60 60 0 1 -1 retry_series",1,true))
    local live="198.51.100.111"
    local parallel=start(live,"gv_tcp")
    a,b=pair(live,60,"no_watchdog")
    step(a,b,parallel.track.lua_state.kpbr_cdn_id.." 8 91000\n")
    assert(start(live,"gv_tcp").slot==1,"same-tick growth ignored")

    -- Ultra 17:57:17: the packet learner already advanced before
    -- the third unchanged sample. Clear both old watches, not the new slot.
    tick(96)
    local prior="198.51.100.113"
    a,b=start(prior,"gv_tcp"),start(prior,"gv_tcp")
    local h=a.track.lua_state.kpbr_video.host
    -- Feed two detector failures through the stock counter and the
    -- real pool, including both nocheck flags, before any RX sample.
    local detector=standard_failure_detector
    standard_failure_detector=function(d) return d.server==prior end
    send(a); send(b)
    standard_failure_detector=detector
    assert(h.nstrategy==2 and automate_conn_record(a).nocheck and automate_conn_record(b).nocheck)
    local epoch=h.kpbr_epoch
    step(a,b)
    step(a,b)
    step(a,b)
    assert(h.nstrategy==2 and h.kpbr_epoch==epoch,"retired TCP pair scored twice")
    assert(not logged(prior.." tcp 1 2 retry_series"),"duplicate switch")
    tick(4)
    local _,n=read(root.."/video-history-v1"):gsub(prior:gsub("%.","%%.")..
        " tcp gv_tcp 1 [^\n]-60 60 0 1 %-1 retry_series", "")
    assert(n==2,"two inactive TCP attempts still sampling")
end
print("Video auto: TCP/QUIC, per-IP isolation, stalls, TLS, scoped fast retry, recheck, recovery and restart passed")

-- A dedicated TCP video connection and an unrelated TLS stream may
-- share a server. New clients only advertise "tcp video" after T 1.
do
    tick(96)
    local ip="198.51.100.119"
    local d=start(ip,"gv_tcp",nil,"no_watchdog")
    local other=start(ip,"tcp_general",nil,"no_watchdog")
    local unrelated=start(ip,"gv_tcp","notgooglevideo.com","no_watchdog")
    assert(not unrelated.track.lua_state.kpbr_cdn_id)
    local id=assert(d.track.lua_state.kpbr_cdn_id)
    local oid=assert(other.track.lua_state.kpbr_cdn_id)
    local function step(rx,flags,delay)
        now=now+(delay or 1)
        write(root.."/rx",generation.." "..now.."\n"..id.." "..(now-1799999900).." "..rx.."\n"..
              oid.." 8 30000\nM "..now*1000 .."\n"..(flags or "T 1\n"))
        keen_pbr_video_timer()
        local f=open(root.."/video-watch")
        if not f then return "" end
        local s=f:read("*a"); f:close()
        assert(not s:find(" "..other.port.." "..ip.." tcp video",1,true))
        return s
    end
    local needle=" "..d.port.." "..ip.." tcp video\n"
    assert(not step(10000,"J 1\n"):find(needle,1,true),"old collector cannot parse tcp video")
    assert(step(56000):find(needle,1,true),"no TCP lease")
    assert(step(142000):find(needle,1,true),"growth ended the TCP watch")
    assert(step(165000,"T 1\nA "..id.." 1\nK "..id.." 2\n"):find(needle,1,true))
    assert(logged("gv_tcp "..ip.." tcp 1 1 priority_requested"))
    assert(logged("gv_tcp "..ip.." tcp 1 1 priority_rule_active"))
    for i=1,101 do
        assert(step(165000+8192*i):find(needle,1,true),"lost TCP priority on long playback")
    end
    assert(read(root.."/video-history-v1"):find(ip.." tcp gv_tcp",1,true))
    assert(read(root.."/video-history-v1"):find(" growth T\n",1,true))
    assert(not step(999000,"T 0\n"):find(needle,1,true),"TCP priority survived disable")
    assert(start(ip,"gv_tcp",nil,"no_watchdog").slot==1,"priority changed the TCP learner")
    local quiet=start("198.51.100.120","gv_tcp",nil,"no_watchdog")
    id=quiet.track.lua_state.kpbr_cdn_id
    step(12000); step(70000)
    assert(step(180000):find(" "..quiet.port.." ",1,true))
    assert(not step(180000,nil,90):find(" "..quiet.port.." ",1,true),"idle TCP watch retained")
end
print("YouTube TCP priority: negotiation, HTTPS isolation, receipts, continuation, disable and idle passed")

-- Ultra 19:59:48: two distinct stalled opens. The browser has retried
-- both. Retiring a slot or pausing the learner must not strand either.
do
    tick(96)
    local ip="198.51.100.121"
    local x,y=start(ip,"gv_tcp"),start(ip,"gv_tcp")
    local h=x.track.lua_state.kpbr_video.host
    local cx,cy=assert(armed[timer_name(x)]),assert(armed[timer_name(y)])
    send(x);send(y)
    h.kpbr_pause=now+60
    local z=start(ip,"gv_tcp")
    send(z)
    local cz=assert(armed[timer_name(z)],"TLS watchdog asleep during strategy pause")
    instant=instant+600
    cy();cx();cz();cx();cy()
    assert(reset_ports[x.port]==1 and reset_ports[y.port]==1 and reset_ports[z.port]==1,
        "each stalled connection needs exactly one retry")
    assert(h.nstrategy==1 and h.kpbr_pause==now+60,"recovery broke the strategy pause")
end

-- A paused learner accepts real evidence even after the initial timer.
-- Replays, an answered flow, a reused port and another viewer are separate.
do
    tick(96)
    local ip="198.51.100.123"
    local a=start(ip,"gv_tcp")
    local h=a.track.lua_state.kpbr_video.host
    h.kpbr_pause=now+60
    local b=start(ip,"gv_tcp")
    local reply=start(ip,"gv_tcp")
    local another=start(ip,"gv_tcp",nil,nil,"192.168.50.11")
    local pc=another.track.lua_state.kpbr_video.host
    local old=start(ip,"gv_tcp")
    local stale_cb=assert(armed[timer_name(old)])
    port=old.port-1
    local fresh=start(ip,"gv_tcp")
    assert(old.port==fresh.port)
    send(fresh,true);send(another,true)
    local ca,cb=assert(armed[timer_name(a)]),assert(armed[timer_name(b)])
    local later=assert(armed[timer_name(reply)])
    instant=instant+600
    local before=resets
    stale_cb();ca();cb();later()
    assert(resets==before,"no retries yet")
    a.replay=true;send(a);a.replay=nil
    assert(resets==before,"packet replay was treated as a browser retry")
    send(reply,true);send(reply)
    send(a);send(b);send(a);send(b);ca();cb();later()
    assert(reset_ports[a.port]==1 and reset_ports[b.port]==1 and resets==before+2)
    assert(not reset_ports[reply.port] and not reset_ports[fresh.port])
    assert(pc~=h and not pc.kpbr_pause and pc.nstrategy==1)
    assert(h.kpbr_pause==now+60 and h.nstrategy==1)

    -- Counters-only feedback must also cancel a deferred retry.
    local seen=start(ip,"gv_tcp")
    instant=instant+600
    assert(armed[timer_name(seen)])()
    tick(1,seen,3,60);tick(1,seen,4,144)
    send(seen)
    assert(not reset_ports[seen.port],"sampled response reset")
    tick(61)
    local again=start(ip,"gv_tcp")
    assert(not h.kpbr_pause,"learner stayed paused")
    send(again)
    instant=instant+600
    assert(armed[timer_name(again)])()
    assert(reset_ports[again.port]==1 and h.nstrategy==2,"no recovery after pause")
end

-- A PC received only 144 bytes initially. At :16 the same socket crossed
-- 100 KB, then 3.68 MB. Its neighbour reached 6510 bytes and stalled.
-- Reconstruct the one-second samples between the recorded checkpoints.
do
    tick(96)
    local ip="198.51.100.122"
    stall(start(ip,"gv_tcp"))
    local video=start(ip,"gv_tcp")
    local id=video.track.lua_state.kpbr_cdn_id
    local h=video.track.lua_state.kpbr_video.host
    local needle=id.." 192.168.50.10 "..video.port.." "..ip.." tcp"
    local function step(rows,delta,flags)
        now=now+(delta or 1)
        write(root.."/rx",generation.." "..now.."\n"..rows.."M "..now*1000 .."\n"..(flags or "T 1\n"))
        keen_pbr_video_timer()
        local f=open(root.."/video-watch")
        if not f then return "" end
        local v=f:read("*a");f:close();return v
    end
    assert(video.slot==2)
    for i=1,5 do step(id.." 8 144\n") end
    local side=start(ip,"gv_tcp")
    local sid=side.track.lua_state.kpbr_cdn_id
    assert(side.slot==2)
    step(id.." 8 144\n"..sid.." 8 196\n")
    step(id.." 46 105753\n"..sid.." 8 196\n")
    local line=id.." 651 3683360\n"
    local watch=step(line..sid.." 8 196\n")
    assert(watch:find(needle.." video\n",1,true),"late TCP growth lost its watch")
    -- One previous miss on this IP: even a weak new failure used to
    -- cross the threshold while the other socket was still delivering.
    h.failure_counter=1
    for i=1,4 do step(line..sid.." 12 6510\n") end
    assert(h.nstrategy==2,"weak neighbour displaced the late transfer")
    assert(logged(ip.." tcp 2 2 late_growth") and h.kpbr_good~=2,"late start learned as fast")
    local other
    for i=1,100 do
        if i==12 then
            other=start(ip,"gv_tcp")
            send(other);send(other)
        end
        local side_row=other and other.track.lua_state.kpbr_cdn_id.." 10 52\n" or ""
        watch=step(id.." "..(651+i).." "..(3683360+i*8192).."\n"..side_row)
        assert(h.nstrategy==2,"neighbour displaced active TCP at "..i)
    end
    assert(watch:find(needle,1,true) and read(root.."/video-history-v1"):find(" growth T\n",1,true),
        "long TCP history incompatible with the collector")
    assert(h.nstrategy==2 and h.kpbr_good~=2)
    local passive=step(id.." 800 5200000\n",1,"T 0\n")
    assert(passive:find(needle.."\n",1,true),"observation needs no priority rules")
    assert(not step("",90):find(needle,1,true),"stopped socket kept indefinitely")
    pair(ip,60,"no_watchdog");tick(1)
    assert(start(ip,"gv_tcp").slot~=2,"a stopped transfer pinned the strategy")
end
print("YouTube TCP: independent retries, pause, port reuse, late transfer, neighbour and expiry passed")
