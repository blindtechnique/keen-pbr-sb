-- Test the real circular/telemetry path with a deterministic clock and no sockets.
local root = assert(os.getenv("WRITABLE"))
local now, port = 1800000000, 8000
local open = io.open
local function read(name)
    local f = assert(open(root.."/"..name))
    local s = f:read("*a"); f:close(); return s
end
io.open = function(path, mode)
    return open(path == "/var/run/keen-pbr-video" and root.."/reply" or path, mode)
end
os.time = function() return now end
function timer_set() end
function DLOG() end
function DLOG_ERR(e) error(e) end
function ntop(x) return x end
function host_ip(d) return d.target.ip end
function orchestrate() end
function plan_instance_pop(d) return table.remove(d.plan,1) end
function plan_instance_execute(d,v,i)
    d.arg = i.arg -- The real engine replaces the pool arguments.
    selected = tonumber(i.arg.strategy)
    return v
end
VERDICT_PASS = 0
local learned=assert(os.getenv("KEEN_PBR_NFQWS_ROTATOR_LEARNED_PREFIX"))
for i=0,1 do assert(open(learned.."."..i,"w")):close() end
dofile(arg[1])
dofile(arg[2])
keen_pbr_rotator_telemetry_timer()

local function packet(w, reply)
    local d = w.d
    d.outgoing = not reply
    d.l7payload = reply and "unknown" or "quic_initial"
    d.dis.ip = reply and {ip_dst=w.client} or {ip_src=w.client}
    d.dis.udp = reply and {uh_sport=443,uh_dport=w.port} or {uh_sport=w.port,uh_dport=443}
    d.plan = {{arg={strategy="1"}},{arg={strategy="2"}}}
    selected = nil
    local args = d.arg
    circular({},d)
    d.arg = args
    return selected
end
local function start(server, client, source)
    port = port + 1
    local w = {client=client or "10.23.0.2",port=source or port,
        d={track={lua_state={},hostname="r1.googlevideo.com"},target={ip=server},dis={},
           arg={key="yt_quic",kpbr_watch="1",hostkey="host_ip",fails="2",time="300",
                kpbr_rev="1234567890abcdef",failure_detector="keen_pbr_video_retry",
                success_detector="keen_pbr_video_progress"}}}
    w.slot = packet(w,false)
    w.c, w.h = automate_conn_record(w.d), autostate.yt_quic[server]
    w.id = assert(w.d.track.lua_state.kpbr_cdn_id)
    return w
end
local gen
local function tick(seconds,rows,point)
    now = now + seconds
    if not gen then
        keen_pbr_video_timer()
        gen = assert(read("video-watch"):match("^%d+ ([%d%-]+)"))
    end
    local f = assert(open(root.."/reply","w"))
    f:write(gen," ",now,"\n")
    for _,r in ipairs(rows or {}) do f:write(r[1].id," ",r[2]," ",r[3],"\n") end
    if point then
        f:write("M ",point.ms or now*1000,"\n")
        if point.quality then f:write("Q 1\n") end
        if point.live~=nil then f:write("J ",point.live,"\n") end
        if point.receipt then f:write("A ",point.receipt.id," 1\n") end
        if point.report then f:write(point.report) end
        for _,r in ipairs(rows or {}) do
            if r[4] then f:write("U ",r[1].id," ",r[4],"\n") end
            if r[5] then f:write("P ",r[1].id," ",r[5]," ",r[6],"\n") end
        end
        if point.flow then
            f:write("P ",point.flow.id," ",(now-1)*1000+point.delay," ",point.bytes,"\n")
        end
    end
    f:close()
    keen_pbr_video_timer()
end
local function sample(w,tx,rx,step) tick(step or 1,{{w,tx,rx}}) end
if arg[3] then
    -- Optional offline trace. Keep the fixture clock, real Lua entry points
    -- and publication protocol identical to the regression tests below.
    dofile("tests/bench/replay_video.lua")(arg[3], start, tick, read, now,
        function(t) now=t end, tonumber(arg[4]), arg[5], arg[6])
    return
end

-- Dec 5 trace, seconds relative to 23:42:30 MSK, addresses anonymized.
-- Only RX was recorded. Hold TX flat: a retry must be visible as a NEW
-- Initial, not inferred from invented requests. The second port first
-- appears at +10. The same phone also downloads from another CDN in parallel.
local server,other = "198.51.100.48","198.51.100.13"
local a,b = start(server),start(other)
packet(a,true); packet(b,true)
local rx = {79249,79616,79991,80316,80514}
for i,n in ipairs(rx) do tick(1,{{a,0,n},{b,0,i==5 and 16036 or 15820}}) end
assert(not a.c.failure,"a slow start alone is inconclusive")
packet(a,false) -- same connection retransmitting its Initial
start(server,"10.23.0.3")
assert(not a.c.failure,"retransmit or another client counted as retry")
local retry = start(server)
assert(a.c.failure and a.h.failure_counter==1 and retry.slot==1,
    "slow first transfer followed by a fresh connection was missed")
packet(retry,true)
tick(1,{{a,0,80584},{retry,0,61159},{b,0,597676}})
tick(1,{{a,0,80584},{retry,0,1283546},{b,0,1084331}})
assert(b.c.nocheck and not b.c.failure,"lost parallel CDN growth")
assert(not retry.c.nocheck,"one burst is not sustained playback")
assert(read("activity"):find("1 1 small_replies 80514",1,true))
sample(retry,0,1283546)
assert(a.h.failure_counter==1,"one socket counted twice")

-- A separate second failure within Max's window rotates BEFORE selecting
-- the next Initial. No queued reply is needed when conntrack has the bytes.
local function trickle(w,base)
    for i=0,4 do sample(w,0,(base or 80000)+i*300) end
end
local again=start(server)
trickle(again)
local rotated=start(server)
assert(again.c.failure and rotated.slot==2 and b.h.nstrategy==1,"late or cross-server rotation")
tick(1)
assert(read("activity"):find("1 2 small_replies 81200",1,true))

-- Staying on the same socket is only a failure if there is continuing
-- demand. One group of initial requests plus an idle buffer is insufficient.
local sustained=start("198.51.100.50")
for i=0,3 do sample(sustained,20+i,80000+i*40) end
assert(not sustained.c.failure)
sample(sustained,24,80160)
assert(sustained.c.failure and not sustained.h.failure_counter and sustained.h.nstrategy==2,
    "four seconds of continuing demand with no progress must select the next slot")
tick(4)
assert(read("cdn-v1"):find("80160 5 stalled 1 0",1,true))
local next_video=start("198.51.100.50")
assert(next_video.slot==2 and next_video.h==sustained.h)
sample(next_video,1,1000)
sample(next_video,2,45000)
sample(next_video,3,100000)
assert(read("activity"):find("2 2 auto_recovered 100000",1,true))
assert(start("198.51.100.50").slot==2,"successful retry must stick")
local function untouched(w)
    start(w.d.target.ip)
    assert(not w.c.failure and not w.h.failure_counter and w.h.nstrategy==1,w.d.target.ip)
end
local idle=start("198.51.100.51")
for i=0,15 do sample(idle,i==0 and 1 or 11,80000) end
untouched(idle)
local buffered=start("198.51.100.52")
trickle(buffered,3825815)
untouched(buffered)
local recovering=start("198.51.100.53")
trickle(recovering)
sample(recovering,6,154000)
sample(recovering,8,280000)
assert(recovering.c.nocheck and not recovering.c.failure)
untouched(recovering)
local stale=start("198.51.100.54")
trickle(stale)
tick(3)
untouched(stale)
local reset=start("198.51.100.55")
trickle(reset)
sample(reset,0,512)
untouched(reset)
local gap=start("198.51.100.56")
for i=0,4 do sample(gap,1,80000+i,i==3 and 3 or 1) end
untouched(gap)
local moving=start("198.51.100.57")
for i=0,10 do sample(moving,i,80000+2048*i) end
untouched(moving)
local reused=start("198.51.100.58")
trickle(reused)
start(reused.d.target.ip,reused.client,reused.port)
assert(not reused.c.failure,"same source port is not proof of another socket")
local after_burst=start("198.51.100.59")
sample(after_burst,0,23000)
trickle(after_burst)
start(after_burst.d.target.ip)
assert(after_burst.c.failure,"measure recent growth, not lifetime average")
local old=start("198.51.100.60")
local healthy=start(old.d.target.ip,"10.23.0.3")
sample(healthy,1,2000)
sample(healthy,4,85000)
sample(healthy,6,150000)
trickle(old)
untouched(old)
local history=read("video-history-v1")
assert(history:find("79249 80514 0 0 -1 stalled",1,true),"lost slow attempt")
assert(history:find("15820 1084331 0 0 6 growth",1,true),"lost parallel growth")
assert(history:find("10.23.0.3 198.51.100.48 udp yt_quic",1,true),"lost second client")
assert(history:find("80000 81200 0 0 -1 unknown",1,true),"counter reset reported as failure")
local gradual=start("198.51.100.61")
for i=0,3 do sample(gradual,12+i,3000+i*6000) end
assert(not gradual.c.failure,"premature slow-start rotation")
sample(gradual,16,27000)
assert(gradual.c.failure and start(gradual.d.target.ip).slot==2)
assert(read("activity"):find("1 2 slow_start 27000",1,true))
local late=start("198.51.100.62")
tick(3)
for i=0,4 do sample(late,12+i,3000+i*6000) end
untouched(late)
local previous=start("198.51.100.63")
sample(previous,1,3000)
local newer=start(previous.d.target.ip)
for i=1,4 do tick(1,{{previous,1+i,3000+i*6000},{newer,1,50000}}) end
untouched(previous)
local silent=start("198.51.100.64")
sample(silent,1,0)
sample(silent,2,0)
assert(not silent.c.failure,"one packet is not a series")
sample(silent,3,0)
assert(silent.c.failure and silent.h.nstrategy==2,"two unanswered repeats ignored")
tick(4)
assert(read("video-history-v1"):find("0 0 2 0 -1 no_rx",1,true))
local other=start("198.51.100.65")
local playing=start("198.51.100.65","10.23.0.4")
sample(other,1,0)
sample(other,2,0)
tick(1,{{other,3,0},{playing,8,90000}})
assert(not other.c.failure and playing.h.nstrategy==1,"active QUIC transfer displaced")
local delayed=start("198.51.100.66")
sample(delayed,1,0)
sample(delayed,3,0,3)
assert(not delayed.c.failure,"gap misclassified as zero progress")
-- Phone trace: the two QUIC sockets crossed the outgoing threshold
-- after an idle prefix. Use synthetic intermediate samples, not a
-- reconstructed playback timeline. A later burst is on the SAME port.
for i,row in ipairs({{13,10251,33,15424,17205576},{24,10211,28,12613,19892165}}) do
    local flow=start("198.51.100."..(70+i))
    for _=1,row[1]-1 do sample(flow,1,row[2]) end
    sample(flow,1+row[3],row[4])
    assert(not flow.c.nocheck and not flow.c.failure,"idle prefix ended QUIC watch")
    sample(flow,100,150000)
    sample(flow,2600,row[5])
    assert(flow.c.nocheck and not flow.c.failure and not flow.h.failure_counter)
    tick(4)
    local matches=0
    for line in read("video-history-v1"):gmatch("[^\n]+") do
        if line:match("^"..flow.id.." ") then
            matches=matches+1
            assert(line:find(" "..row[5].." ",1,true) and line:match(" growth$"),line)
        end
    end
    assert(matches==1,"one QUIC socket must have one history row")
end
local burst=start("198.51.100.73")
sample(burst,158,2299229)
tick(4)
assert(read("video-history-v1"):find("2299229 2299229 0 0 -1 buffered",1,true))
assert(not burst.c.nocheck,"single large sample is not durable evidence")
print("QUIC stall: recorded RX, retry before slot selection, demand, idle, recovery and isolation passed")

-- Phone capture, 22:19:40. Endpoints anonymised. No fabricated seconds
-- between the later, coarser conntrack snapshots.
tick(91)
local a1,c1=start("198.51.100.81"),start("198.51.100.82")
tick(0,{{a1,74,56482}})
tick(1,{{a1,278,2350383},{c1,28,10321}})
tick(1,{{a1,358,3156223},{c1,218,2171806}})
tick(1,{{c1,223,2175195},{a1,378,3302105}})
for i=4,5 do tick(1,{{c1,223,2175195}}) end
tick(1,{{c1,579,4990010}})
assert(a1.c.nocheck and c1.c.nocheck,"startup must remain successful")
local function watched(w)
    local file=open(root.."/video-watch")
    if not file then return false end
    local data=file:read("*a")
    file:close()
    return data:find("\n"..w.id.." "..w.client.." "..w.port.." ",1,true)
end
assert(watched(a1) and watched(c1),"growth must keep both counter leases")
for _,row in ipairs({
    {7,531,4250193,579,4990010},{11,532,4250208,579,4990010},
    {15,532,4250208,579,4990010},{19,778,7971735,1117,9694245},
    {23,779,7971752,1117,9694245},{28,980,10622088,1117,9694245},
    {32,1062,12243950,1348,10603786},{36,1656,17546570,1652,11937124},
    {40,1707,17693760,1809,12532409},{44,2483,24788726,1860,12722399},
    {48,4042,32743261,1995,13011560},{52,4042,32743261,2307,14140038},
    {56,4042,32743261,2886,19075842},{60,4233,34131952,3021,19514850},
    {64,4291,34499382,3466,20976553},{69,4439,35236605,3949,23679209},
    {73,4538,35692959,3949,23679209},
}) do
    tick(row[1]-(a1.offset or 6),{{a1,row[2],row[3]},{c1,row[4],row[5]}})
    a1.offset=row[1]
end
local played=read("video-history-v1")
assert(played:find(" 35692959 ",1,true) and played:find(" 23679209 ",1,true),played)
assert(a1.h.nstrategy==1 and c1.h.nstrategy==1 and not read("activity"):find("resume_retry"))
tick(20)
local function ready(i)
    local w=start("203.0.113."..i)
    sample(w,2,1000)
    sample(w,50,100000)
    sample(w,200,600000)
    assert(watched(w))
    w.tx,w.rx=200,600000
    return w
end
local function update(w,out,gain,extra,other)
    w.tx,w.rx=w.tx+out,w.rx+gain
    tick(1,{{w,w.tx,w.rx},other},extra or {})
end
local function pause(w)
    update(w,0,0)
    for i=1,3 do update(w,2,80) end
end
local function again(w,client,source)
    return start(w.d.target.ip,client,source)
end
local once=ready(40)
pause(once)
for i=1,6 do update(once,1,1) end
assert(again(once).slot==1,"one long hold counted many times")
local twice=ready(41)
pause(twice)
pause(twice)
assert(twice.h.nstrategy==1 and not twice.c.failure,"in-flight slot changed")
assert(again(twice,"10.23.0.3").slot==1,"other viewer inherited resume strikes")
local switched=again(twice)
assert(switched.slot==2 and twice.h.nstrategy==1,"did not isolate the next attempt")
assert(again(twice).slot==1,"unconfirmed candidate leaked to simultaneous connections")
assert(packet(twice,false)==1,"old socket moved to new candidate")
sample(switched,2,1000)
sample(switched,30,80000)
sample(switched,200,700000)
assert(again(twice).slot==2 and again(twice,"10.23.0.3").slot==1)
assert(read("activity"):find("1 2 resume_retry",1,true))
local same=ready(42)
pause(same)
pause(same)
assert(again(same,same.client,same.port).slot==1,"tuple reuse is not an independent open")
local back=ready(43)
pause(back)
pause(back)
update(back,4,500000)
assert(again(back).slot==1,"healthy transfer must cancel pending change")
local quick=ready(44)
update(quick,0,0)
update(quick,2,0)
update(quick,2,120000,{flow=quick,delay=351,bytes=quick.rx+64000})
for i=1,5 do update(quick,0,0) end
assert(read("video-history-v1"):find(" growth R 1 351 0",1,true),"lost intermediate sample")
for i=1,4 do update(quick,1,0) update(quick,0,0) end
assert(again(quick).slot==1,"isolated keepalives are not sustained demand")
print("QUIC reuse: phone counters, timed bursts, isolated next trial, pause and recovery passed")
local bad=ready(45)
pause(bad)
pause(bad)
local failed=again(bad)
assert(failed.slot==2)
sample(failed,1,0)
sample(failed,2,0)
sample(failed,3,0)
assert(again(bad).slot==1,"failed replacement erased proven choice")
local unconfirmed=ready(46)
pause(unconfirmed)
pause(unconfirmed)
assert(again(unconfirmed).slot==2)
local returns=ready(47)
pause(returns)
pause(returns)
local pending=again(returns)
assert(pending.slot==2)
update(returns,4,150000,nil,{pending,1,1000})
sample(pending,30,95000)
sample(pending,90,200000)
assert(again(returns).slot==1,"late probe replaced a recovered socket")
local reset_after=ready(48)
pause(reset_after)
pause(reset_after)
sample(reset_after,2,100)
assert(again(reset_after).slot==1,"reused counters accepted as evidence")
tick(121)
keen_pbr_rotator_telemetry_timer()
tick(901)
assert(again(twice).slot==2,"expiry of diagnostics erased the learned slot")
autostate={}
dofile(arg[1])
dofile(arg[2])
keen_pbr_rotator_telemetry_timer()
assert(again(twice).slot==2,"confirmed change lost on reboot")
assert(again(bad).slot==1 and again(unconfirmed).slot==1,"unproven choice survived reboot")
print("QUIC memory: failed replacement, provisional and confirmed reboot passed")

-- 23:17:24..56 MSK, phone stream S2. Actual counter values, including
-- missing 23:17:43 and :47 samples. Two bursts of 3 packets and <60 B back
-- were each followed by three quiet samples then a large transfer.
-- There was no new Initial in this capture; the last step is synthetic.
local function phone_trace(precise,ip)
    local w=start(ip)
    local stamp=23
    for _,point in ipairs({
        {24,1711,14411264},{25,1825,15140730},{26,2212,18620649},
        {27},{28},{29},{30},{31,2215,18620688},{32},{33},{34},
        {35,2422,19654954},{36,2855,23432043},{37,3345,27776681},
        {38,3348,27776732},{39},{40},{41},{42,3735,31490792},
        {44,3980,33803946},{45},{46},{48,3983,33803992},{49},{50},{51},
        {52,4088,35323062},{53,4205,36951441},{54},{55},{56},
    }) do
        w.tx,w.rx=point[2] or w.tx,point[3] or w.rx
        tick(point[1]-stamp,{{w,w.tx,w.rx}},precise and {} or nil)
        stamp=point[1]
    end
    assert(w.h.nstrategy==1 and not w.c.failure,"late data is not a failed socket")
    -- With only three small answered packets the observed gap can be
    -- client think time. Do not penalise the later large request.
    assert(not read("activity"):find(ip.." udp 1 1 resume_",1,true),"answered control traffic scored")
    assert(again(w,"10.23.0.4").slot==1,"another client inherited a late series")
    assert(again(w).slot==1,"tiny answered exchanges armed a trial")
end
phone_trace(false,"203.0.113.51")
phone_trace(true,"203.0.113.52")

local function quiet(w,n)
    for _=1,n do update(w,0,0) end
end
local function pulse(w,packets)
    update(w,packets or 4,50)
    quiet(w,2)
end
local function late_return(w)
    pulse(w)
    update(w,80,90000)
end
local function first_late(i)
    local w=ready(i)
    quiet(w,1)
    late_return(w)
    return w
end
local single=first_late(54)
quiet(single,4)
assert(again(single).slot==1,"one wait was counted twice")
local early=first_late(55)
pulse(early)
assert(again(early).slot==2,"waiting for bytes despite a new Initial during a second hold")
local tail=ready(56)
late_return(tail)
late_return(tail)
quiet(tail,4)
assert(again(tail).slot==1,"two possible ACK tails must not arm a trial")
local keepalive=first_late(57)
quiet(keepalive,2)
pulse(keepalive,1)
update(keepalive,120,500000)
quiet(keepalive,4)
assert(again(keepalive).slot==1,"keepalive treated as demand")
local missing=first_late(58)
update(missing,3,50)
sample(missing,missing.tx,missing.rx,2)
update(missing,80,90000)
quiet(missing,4)
assert(again(missing).slot==1,"missed tick invented a late return")
local fast=first_late(59)
late_return(fast)
quiet(fast,1)
update(fast,3,50)
update(fast,80,90000)
quiet(fast,4)
assert(again(fast).slot==1,"fast measured return did not clear the hint")
local instant=first_late(66)
late_return(instant)
quiet(instant,2)
update(instant,80,90000)
quiet(instant,4)
assert(again(instant).slot==1,"same-sample growth after idle did not clear the hint")
local expired=first_late(60)
late_return(expired)
quiet(expired,16)
assert(again(expired).slot==1,"late series outlived its 15 s window")
local ongoing=first_late(61)
late_return(ongoing)
update(ongoing,80,90000)
assert(again(ongoing).slot==1,"active download lost priority")
local failed_late=first_late(62)
late_return(failed_late)
quiet(failed_late,3)
local provisional=again(failed_late)
assert(provisional.slot==2)
sample(provisional,1,0)
sample(provisional,2,0)
sample(provisional,3,0)
assert(again(failed_late).slot==1,"failure changed the learned choice")
local function trial(i)
    local w=first_late(i)
    late_return(w)
    quiet(w,3)
    local probe=again(w)
    assert(probe.slot==2)
    sample(probe,2,1000)
    return w,probe
end
local slow,slow_trial=trial(63)
sample(slow_trial,2,1000)
sample(slow_trial,30,95000)
sample(slow_trial,90,200000)
assert(again(slow).slot==1,"another late start replaced a proven choice")
local improved,fast_trial=trial(64)
-- Existing viewers keep their selection. A client with no history
-- starts from the last confirmed IP hint, never a pending trial.
local viewer=again(improved,"10.23.0.4")
assert(viewer.slot==1,"an unconfirmed trial leaked to another client")
sample(fast_trial,30,95000)
sample(fast_trial,90,200000)
assert(again(improved).slot==2,"quick confirmed replacement lost")
assert(again(improved,viewer.client).slot==1,"an existing viewer lost its choice")
assert(again(improved,"10.23.0.5").slot==2,"fresh client missed the confirmed IP hint")
local collision,late_trial=trial(65)
update(collision,90,120000,nil,{late_trial,2,1000})
sample(late_trial,30,95000)
sample(late_trial,90,200000)
assert(again(collision).slot==1,"a late reply replaced a recovered socket")
print("QUIC late returns: phone trace, early retry, idle, gaps, recovery and expiry passed")

-- A single confirmed connection, not a series of fresh startups. The
-- export for pre-M readers must fit the old 95 s row limit, even on close.
local function history_row(w)
    local found
    for line in read("video-history-v1"):gmatch("[^\n]+") do
        if line:match("^(%d+) ")==tostring(w.id) then
            assert(not found,"duplicate observation")
            found={}
            for value in line:gmatch("%S+") do found[#found+1]=tonumber(value) or value end
        end
    end
    return assert(found,"missing observation")
end
do
    local function warm(i)
        tick(901)
        local w=ready(i)
        local tx,up,rx=w.tx,50000,w.rx
        local function step(n,u,b,dt)
            tx,up,rx=tx+n,up+u,rx+b
            tick(dt or 1,{{w,tx,rx,up}},{quality=true,live=1})
        end
        step(0,0,0)
        step(0,0,0)
        return w,step
    end
    -- Jan 2, 02:09:38. A 10649-byte request on a proven socket got
    -- 461 bytes. The two subsequent ports in this test are synthetic.
    local function held(i)
        local w,step=warm(i)
        step(97,6439,933176)
        for _=1,5 do step(0,0,0) end
        step(11,10649,461)
        step(0,0,0)
        return w,step
    end
    do
        local w=held(231)
        local retry=again(w)
        assert(retry.slot==1,"first reconnect discarded the working variant")
        tick(1,{{retry,33,10450,32000}},{quality=true})
        tick(1,{{retry,45,10911,42649}},{quality=true})
        tick(1,{{retry,45,10911,42649}},{quality=true})
        assert(again(w,"10.23.0.4").slot==1)
        local alternative=again(w)
        assert(alternative.slot==2,"failed same-slot reconnect did not open a trial")
        assert(w.h.nstrategy==1 and packet(w,false)==1 and packet(retry,false)==1)
        sample(alternative,3,1000)
        sample(alternative,60,214000)
        sample(alternative,140,1100000)
        assert(again(w).slot==2 and again(w,"10.23.0.4").slot==1)
    end
    do
        local w=held(232)
        local retry=again(w)
        assert(retry.c.kpbr_redial and retry.slot==1)
        sample(retry,37,12967)
        sample(retry,85,204260)
        sample(retry,119,752608)
        assert(read("activity"):find("203.0.113.232 udp 1 1 resume_restored",1,true))
        assert(again(w).slot==1 and not w.c.failure,"successful reconnect left a pending trial")
    end
    do
        local w,step=warm(239)
        -- 02:04:45 and 02:05:20: both requests eventually got data
        -- on this same port. Don't try a different slot on stale demand.
        step(11,10920,302)
        for _=1,10 do step(0,0,0) end
        step(16,2024,161880)
        for _=1,23 do step(0,0,0) end
        step(14,11260,340)
        for _=1,4 do step(0,0,0) end
        step(15,1776,109118)
        step(0,0,0)
        local fresh=again(w)
        assert(fresh.slot==1 and not fresh.c.kpbr_redial,"stale wait after same-port recovery")
    end
    do
        local w,step=warm(240)
        -- Missing :37. Start timing at :38; :39 is a fresh confirmation.
        step(11,10649,461,2)
        step(0,0,0)
        local retry=again(w)
        assert(retry.slot==1 and retry.c.kpbr_redial,"no fresh check after missed tick")
    end
    for i,scenario in ipairs({"closed","expired","same","old","recovered","reset","later"}) do
        local w=held(232+i)
        local retry=again(w)
        assert(retry.c.kpbr_redial and retry.slot==1)
        sample(retry,1,0)
        sample(retry,2,0)
        if scenario=="reset" then sample(retry,1,0)
        else sample(retry,3,0) end
        if scenario=="expired" then tick(16) end
        if scenario=="recovered" or scenario=="later" then sample(w,320,2900000) end
        if scenario=="later" then tick(4) end
        local port=scenario=="same" and retry.port or scenario=="old" and w.port or nil
        local candidate=again(w,nil,port)
        assert(candidate.slot==(scenario=="closed" and 2 or 1),scenario..": "..candidate.slot)
        assert(w.h.nstrategy==1 and not w.c.failure,scenario)
    end
    -- Jan 2, 01:41:30–01:42:00. The first request straddles a missing
    -- snapshot. Lifetime RX (1,533,176) belongs to an earlier download.
    do
        local w,step=warm(153)
        step(97,6439,933176)
        for _=1,75 do step(0,0,0) end
        step(4,2895,202,2)
        for _=1,6 do step(0,0,0) end
        step(3,200,107)
        step(4,2865,354)
        for _=1,5 do step(0,0,0) end
        local row=history_row(w)
        assert(row[16]=="small_replies" and row[12]-row[11]==663,table.concat(row," "))
        assert(row[13]==11 and row[15]==-1 and row[9]-row[8]<=95 and #row==16)
        assert(read("cdn-v1"):match(" 663 %d+ small_replies 0 0 "),read("cdn-v1"))
        assert(w.h.nstrategy==1 and not w.c.failure)
        step(0,0,0)
        step(0,0,0)
        step(2,130,58)
        step(0,0,0)
        step(4,2868,202)
        for _=1,7 do step(0,0,0) end
        step(2,130,58)
        step(32,4740,32148)
        step(309,6979,2229276)
        for _=1,4 do step(0,0,0) end
        row=history_row(w)
        assert(row[16]=="growth" and row[12]==3795581 and row[15]==2,table.concat(row," "))
        assert(read("cdn-v1"):match(" 3795581 %d+ growth 0 0 "))
        assert(w.h.nstrategy==1 and not w.c.failure)
    end
    do
        local w,step=warm(154)
        -- No new request: neither idle nor control traffic is a stall.
        for _=1,5 do step(4,240,94) end
        assert(history_row(w)[16]=="growth" and
               not read("activity"):match("203%.0%.113%.154 udp %d+ %d+ upload_wait "))
        step(4,2865,0)
        for _=1,4 do step(0,0,0) end
        assert(history_row(w)[16]=="no_rx")
        step(0,0,4095)
        for _=1,4 do step(0,0,0) end
        assert(history_row(w)[16]=="small_replies")
        step(0,0,1)
        for _=1,4 do step(0,0,0) end
        assert(history_row(w)[16]=="sampling")
        step(0,0,28671)
        for _=1,4 do step(0,0,0) end
        assert(history_row(w)[16]=="sampling")
        step(0,0,1)
        for _=1,4 do step(0,0,0) end
        assert(history_row(w)[16]=="growth" and w.h.nstrategy==1 and not w.c.failure)
    end
    do
        local w,step=warm(155)
        local peer=start("198.51.100.155")
        for i=1,6 do
            tick(1,{{w,204,600202,52895},{peer,i*75,i*120000,i*8100}},{quality=true,live=1})
        end
        step(4,2895,202) -- match the last totals above; no new request
        for _=1,5 do step(0,0,0) end
        assert(history_row(w)[16]=="unknown" and history_row(peer)[16]=="growth")
        assert(w.h.nstrategy==1 and not w.c.failure)
    end
    do
        local w,step=warm(156)
        for _=3,78 do step(0,0,0) end
        step(4,2895,202)
        for _=80,100 do step(0,0,0) end
        local row=history_row(w)
        assert(not watched(w) and row[16]=="small_replies" and row[12]-row[11]==202)
        assert(row[15]==-1 and #row==16 and w.h.nstrategy==1 and not w.c.failure)
    end
    -- Ultra 20:31:00. One post-idle upload, then only 25 more bytes
    -- before another upload and 46,366 bytes arrive in the same poll.
    -- A new port in the other cases below is deliberately hypothetical.
    local function swipe(id,up)
        local w,step=warm(id)
        step(191,6439,1686932)
        step(0,0,0)
        step(0,0,0)
        step(14,up or 10464,107)
        return w,step
    end
    do
        local w,step=swipe(182)
        step(1,10,9)
        assert(read("activity"):find(" upload_wait ",1,true),"no warning while the port was silent")
        for i=2,22 do
            if i==4 then step(1,19,16) else step(0,0,0) end
        end
        step(31,12549,46366)
        step(101,1881,824439)
        for _=1,4 do step(0,0,0) end
        local row=history_row(w)
        assert(row[19]==23000 and row[20]==1,table.concat(row," "))
        assert(w.h.nstrategy==1 and not w.c.failure and again(w).slot==1)
    end
    for i,edge in ipairs({"retry","half","early","weak","partial","gap","expired","other","same"}) do
        local w,step=swipe(182+i,edge=="weak" and 3500 or nil)
        if edge=="half" or edge=="early" then
            local f=assert(open(root.."/reply","a"))
            f:write("F ",w.id," ",now*1000+(edge=="early" and 499 or 500)," ",w.rx+1686932+107,"\n")
            f:close()
        else
            step(1,10,edge=="partial" and 3989 or 9,edge=="gap" and 2 or 1)
            if edge=="expired" then for _=1,15 do step(0,0,0) end end
        end
        local other=again(w,edge=="other" and "10.23.0.4" or nil,edge=="same" and w.port or nil)
        assert(other.slot==1 and (not not other.c.kpbr_redial)==(edge=="retry" or edge=="half"),
               edge..": unexpected recovery decision")
        assert(w.h.nstrategy==1 and not w.c.failure and packet(w,false)==1,edge)
    end
    -- Ultra 18:31:05. The decision expires after 15 s, the same
    -- socket eventually delivers 32 KiB. Keep only the display clock.
    do
        local w,step=warm(170)
        step(11,10921,351)
        for i=1,22 do
            if i==4 then step(1,66,112) else step(0,0,0) end
        end
        step(36,13230,14966)
        step(59,11809,1035696)
        for _=1,4 do step(0,0,0) end
        local row=history_row(w)
        assert(row[19]==24000 and row[20]==1,table.concat(row," "))
        assert(w.h.nstrategy==1 and not w.c.failure and again(w).slot==1)
    end
    -- Ultra 18:31:00: the upload followed bulk data without an idle
    -- baseline. A missed tick must break timing, not erase the wait.
    do
        local w,step=warm(171)
        step(136,6182,2105258)
        step(14,11146,157)
        for _=1,5 do step(0,0,0) end
        step(1,19,16)
        step(0,0,0,2)
        step(35,4952,105361)
        for _=1,4 do step(0,0,0) end
        local row=history_row(w)
        assert(row[19]==-1 and row[20]==1,table.concat(row," "))
        assert(w.h.nstrategy==1 and not w.c.failure)
    end
    for i,scenario in ipairs({"control","progress","gap","retry"}) do
        local w,step=warm(171+i)
        step(11,scenario=="control" and 706 or 10921,351)
        step(0,0,scenario=="progress" and 4096 or 0,scenario=="gap" and 2 or 1)
        for _=1,4 do step(0,0,0) end
        if scenario=="retry" then step(14,11146,157) end
        for _=1,4 do step(0,0,0) end
        step(35,4952,105361)
        for _=1,4 do step(0,0,0) end
        local row=history_row(w)
        assert((row[20] or 0)==(scenario=="retry" and 1 or 0),scenario.." "..table.concat(row," "))
        assert(w.h.nstrategy==1 and not w.c.failure)
    end
    -- Ultra S5: last bulk at 19:03:47, requests at :05:07 and :05:16.
    -- A short final observation is not permission to learn or to renew
    -- forever from TX alone. warm() already sampled two idle seconds.
    for i,scenario in ipairs({"answer","no_answer","control","gap","reset"}) do
        local w,step=warm(175+i)
        for _=3,79 do step(0,0,0) end
        if i<=2 then step(19,14868,928) else step(0,0,0) end
        for _=81,87 do step(0,0,0) end
        if scenario~="gap" then step(2,134,59) end
        step(4,scenario=="control" and 250 or 2850,204,scenario=="gap" and 2 or 1)
        step(0,0,0)
        if i<=2 then
            assert(watched(w),"S5: dropped a pending request at the idle boundary")
            for _=91,103 do step(0,0,0) end
            if scenario=="answer" then
                step(32,5344,50859)
                for _=1,5 do step(0,0,0) end
                assert(watched(w),"late data did not renew observation")
            else
                for _=104,106 do step(4,2850,204) end
                assert(not watched(w),"repeats retained a silent connection indefinitely")
            end
        elseif scenario=="reset" then
            sample(w,1,20)
            assert(not watched(w),"counter reset retained the old port")
        else
            assert(not watched(w),"control messages or a gap extended the watch")
        end
        assert(w.h.nstrategy==1 and not w.c.failure,"a timer changed the working strategy")
    end
    -- S4 19:04:52: 4 packets / 2833 bytes out, only 203 in.
    -- Report the wait while it is happening, without scoring the
    -- control prefix, the 11 s return or the same retry a second time.
    do
        local w,step=warm(181)
        step(53,5080,752039)
        for _=1,4 do step(0,0,0) end
        step(2,133,59)
        step(4,2833,203)
        for _=1,7 do step(0,0,0) end
        -- R is legal only on the recovered growth row below. During
        -- the wait the v1 row must describe the 203-byte answer itself.
        local pending=history_row(w)
        assert(pending[16]=="small_replies" and pending[12]-pending[11]==203 and #pending==16,
               "S4: quiet compact request was missed")
        step(2,133,59)
        step(0,0,0)
        step(0,0,0)
        step(81,6512,1241056)
        for _=1,4 do step(0,0,0) end
        local row=history_row(w)
        assert(row[19]==11000 and row[20]==1,table.concat(row," "))
        assert(w.h.nstrategy==1 and not w.c.failure and again(w).slot==1)
    end
    -- One already active phone socket, not three independent starts.
    -- Preserve the first demand through two retries but not a lost sample.
    for i=1,2 do
        local w,step=warm(160+i)
        step(4,2638,86)
        for j=1,6 do step(0,0,0,i==2 and j==4 and 2 or 1) end
        step(3,208,106)
        step(5,3649,247)
        for _=1,7 do step(0,0,0) end
        step(3,205,112)
        step(0,0,0)
        step(20,13672,3012)
        step(169,10915,521702)
        for _=1,4 do step(0,0,0) end
        local row=history_row(w)
        assert(row[19]==(i==1 and 19000 or 11000) and row[20]==1,table.concat(row," "))
        assert(w.h.nstrategy==1 and not w.c.failure,"timer changed a live socket")
    end
    for i,bytes in ipairs({1125,3012,4096}) do
        local w,step=warm(162+i)
        for _=1,2 do
            step(20,11217,bytes)
            step(0,0,0)
            step(0,0,0)
        end
        assert(w.h.nstrategy==1 and not w.c.failure)
        local retry=again(w)
        assert(retry.slot==1 and (not not retry.c.kpbr_redial)==(bytes<4096),
               "tiny reply boundary "..bytes)
    end
end
-- Delivery speed is independent of reachability and the 32 KiB detector.
-- A provisional slot is tried only on another socket; all sockets below
-- this point are synthetic, not fabricated retries in a phone recording.
do
    local q={quality=true}
    local function fill(w)
        update(w,0,0,q)
        for _=1,4 do update(w,16,180*1024,q) end
        update(w,0,0,q)
    end
    local function settle(w)
        for _=1,4 do update(w,0,0,q) end
    end
    local function two(i)
        tick(901)
        local w=ready(i)
        fill(w)
        fill(w)
        settle(w)
        local row=history_row(w)
        assert(table.concat(row," "):find(" Q 1000 2000 3000 2 2",1,true),table.concat(row," "))
        assert(not w.c.failure and w.h.nstrategy==1,"slow fill failed a live socket")
        return w
    end
    local fast=two(130)
    assert(again(fast,"10.23.0.3").slot==1,"another viewer inherited a fill trial")
    local probe=again(fast)
    assert(probe.slot==2 and fast.h.nstrategy==1,"no isolated trial on a new socket")
    sample(probe,2,1000)
    sample(probe,60,701000)
    sample(probe,80,900000)
    assert(again(probe).slot==2,"fast fill not confirmed")
    assert(read("activity"):find(" fill_retry ",1,true))
    local slow=two(131)
    probe=again(slow)
    assert(probe.slot==2)
    sample(probe,2,1000)
    sample(probe,20,80000)
    sample(probe,34,170000)
    assert(again(probe).slot==1,"reachability alone displaced a proven choice")
    local clear=two(132)
    update(clear,50,700000,q)
    settle(clear)
    assert(again(clear).slot==2,"one fast response erased a repeated problem")
    local recovered=two(141)
    for i=1,2 do
        update(recovered,50,700000,q)
        settle(recovered)
    end
    assert(again(recovered).slot==1,"two distinct fast fills did not cancel the trial")
    local one=ready(133)
    fill(one)
    settle(one)
    assert(again(one).slot==1,"one slow fill started a trial")
    local gap=two(134)
    tick(1,{},q)
    settle(gap)
    assert(again(gap).slot==2,"one missed tick erased completed measurements")
    -- S2 had slow fills 39 s apart, a missing publication between them,
    -- and later a 6 s sampling hole. Never time the unsampled bytes.
    local function spaced(i)
        tick(901)
        local w=ready(i)
        fill(w)
        for _=1,31 do update(w,0,0,q) end
        tick(1,{},q)
        update(w,0,0,q)
        fill(w)
        return w
    end
    local spaced_out=spaced(151)
    assert(again(spaced_out).slot==2,"the second sampled fill lost the first after 39 seconds")
    local frozen=spaced(152)
    tick(6,{{frozen,frozen.tx+95,frozen.rx+861595}},q)
    assert(again(frozen).slot==1,"the first sample after a 6 second hole triggered a trial")
    local cleared=two(153)
    update(cleared,50,700000,q)
    settle(cleared)
    for _=1,2 do update(cleared,35,300000,q) end
    settle(cleared)
    update(cleared,50,700000,q)
    assert(again(cleared).slot==2,"non-consecutive fast fills canceled the trial")
    local missing=two(142)
    tick(1,{},q)
    assert(again(missing).slot==1,"started a trial on a missing counter")
    local expired=two(135)
    for _=1,61 do update(expired,0,0,q) end
    assert(again(expired).slot==1,"expired hint was used")
    local function sequence(i,packets,answer,txbytes)
        tick(901)
        local w=ready(i)
        local bytes=40000
        local function row(out,rx,sent)
            bytes=bytes+sent
            w.tx,w.rx=w.tx+out,w.rx+rx
            tick(1,{{w,w.tx,w.rx,bytes}},q)
        end
        row(0,0,0)
        for _=1,2 do
            row(packets,answer,txbytes)
            row(0,0,0)
            row(0,0,0)
            row(20,92000,2800)
            row(0,0,0)
        end
        for _=1,3 do row(0,0,0) end
        return w
    end
    local tiny=sequence(136,6,40,430)
    assert(again(tiny).slot==1,"small answered keepalives were mistaken for requests")
    local unanswered=sequence(137,3,0,440)
    assert(again(unanswered).slot==2,"no RX was discounted as an answered message")
    local asked=sequence(138,3,40,3200)
    assert(again(asked).slot==2,"large outgoing burst was ignored solely by packet count")
    local legacy=ready(139)
    for _=1,3 do update(legacy,20,180*1024) end
    quiet(legacy,4)
    assert(not table.concat(history_row(legacy)," "):find(" Q "),"old reader got new fields")
    local long=ready(140)
    update(long,0,0,q)
    for _=1,135 do update(long,3,4096,q) end
    settle(long)
    assert(table.concat(history_row(long)," "):find(" Q 32000 64000 -1 1 0",1,true))
    assert(again(long).slot==1,"steady stream split into multiple slow trials")
    print("QUIC fills: isolated trial, slow vs fast, expiry, recovery and gaps passed")
end
do
    -- First two large uploads on the phone's S2 socket, before its
    -- first 32 KiB. No encrypted contents or player state are assumed.
    local function startup(i,mode)
        tick(901)
        local w=start("203.0.113."..i)
        local tx,up,rx=0,0,0
        local function point(n,u,b,other)
            tx,up,rx=tx+n,up+u,rx+b
            tick(1,{{w,tx,rx,mode~="legacy" and up or nil},other},{quality=true})
        end
        point(53,43702,10816)
        for _=1,4 do point(0,0,0) end
        point(5,mode=="tiny" and 320 or 3038,115)
        for _=1,6 do point(0,0,0) end
        point(3,198,109)
        if mode~="single" then
            point(5,mode=="tiny" and 320 or 4027,295)
            point(0,0,mode=="answered" and 100000 or 0)
        end
        assert(not w.c.failure and w.h.nstrategy==1,"observation changed the incumbent")
        return w,point
    end
    local w,point=startup(143)
    assert(read("activity"):find(" upload_queued ",1,true),"waiting for growth before scoring demand")
    assert(again(w,"10.23.0.3").slot==1,"upload trial changed another device")
    local probe=again(w)
    assert(probe.slot==2 and not w.c.failure,"no provisional choice before first media bytes")
    point(20,2660,200000,{probe,2,1000})
    point(20,2660,200000,{probe,60,701000})
    point(0,0,0,{probe,80,900000})
    assert(again(w).slot==2,"ordinary growth on the incumbent canceled a fast alternative")
    w=startup(144)
    probe=again(w)
    assert(probe.slot==2)
    sample(probe,2,1000)
    sample(probe,2,1000)
    sample(probe,60,701000)
    sample(probe,80,900000)
    assert(again(w).slot==1,"late catch-up displaced the incumbent")
    for i,mode in ipairs({"legacy","tiny","single","answered"}) do
        w,point=startup(144+i,mode)
        for _=1,3 do point(0,0,0) end
        assert(again(w).slot==1,"false upload trial: "..mode)
    end
    w=startup(149)
    assert(again(w,w.client,w.port).slot==1,"source tuple reuse started a trial")
    w=startup(150)
    tick(1,{{w,2,100,50}},{quality=true})
    assert(again(w).slot==1,"counter reset inherited an upload trial")
    print("QUIC startup: repeated waits, concurrent growth, slow candidate and controls passed")
end
do
    -- Ultra 22:52:19, :28. A separate port delivered the tail of a
    -- download just as each request left. Neither port was reopened.
    for i,kind in ipairs({"tails","continuous","answered","gap","reset"}) do
        tick(901)
        local w=start("203.0.113."..(160+i))
        local peer=start("198.51.100."..(160+i))
        local tx,up,rx,bulk=33,26920,12221,500000
        local function row(n,u,b,more,skip)
            tx,up,rx,bulk=tx+n,up+u,rx+b,bulk+more
            tick(1,{{peer,math.floor(bulk/1024),bulk,bulk},not skip and {w,tx,rx,up} or nil},
                {quality=true,live=1})
        end
        for _=1,3 do row(0,0,0,0) end
        for j=1,2 do
            row(j+3,j==1 and 2831 or 2891,j==1 and 248 or 383,283169)
            if kind=="reset" then up=100 end
            for k=1,6 do
                row(0,0,k==1 and kind=="answered" and 64000 or 0,
                    kind=="continuous" and k<=4 and 250000 or 0,kind=="gap" and k==1)
            end
        end
        local pending=read("activity"):find(w.d.target.ip.." udp 1 1 upload_queued",1,true)
        assert((pending~=nil)==(kind=="tails"),kind)
        assert(watched(w) and not w.c.failure and w.h.nstrategy==1,kind)
    end
    print("QUIC parallel tail: own tiny replies survive sibling bursts, controls ignored")
end
do
    tick(901)
    local w=ready(155)
    assert(not read("video-watch"):find(" udp live",1,true),"assumed priority support")
    local mode={quality=true,live=1}
    update(w,3,200,mode)
    assert(read("video-watch"):find(" udp live",1,true),"no live lease")
    update(w,15,160000,mode)
    update(w,15,160000,mode)
    assert(read("video-watch"):find(" udp slow",1,true),"missing slow-fill request")
    update(w,20,800000,{quality=true,live=1,receipt=w})
    assert(read("activity"):find(" 1 1 priority_requested",1,true),"no priority receipt")
    assert(not read("activity"):find("priority_rule_active",1,true),"requested is not marked")
    for i,reason in ipairs({"idle","unmarked","rule_active","unknown",
                           "classified","cpu_request","cpu_failed","partial"}) do
        update(w,1,100,{quality=true,live=1,
            report="K 99999 1\nK "..w.id.." "..(i-1).."\n"})
        assert(read("activity"):find(" 1 1 priority_"..reason,1,true),"no report: "..reason)
    end
    assert(watched(w) and w.h.nstrategy==1 and not w.c.failure,"lease changed the active choice")
    update(w,0,0,{quality=true,live=0})
    assert(read("activity"):find(" 1 1 priority_unavailable",1,true))
    assert(not read("video-watch"):find(" udp live",1,true),"missing capability ignored")
    print("QUIC live priority: negotiation, limited lease, receipt and unchanged slot passed")
end
do
    tick(901)
    local w=ready(70)
    -- Synthetic lead-in, then the phone's S3 counters at ages 88, 92
    -- and 96 seconds (Dec 31, 23:59:30, :34, :38 MSK). No M marker.
    for i=4,84 do sample(w,200+10*i,600000+400000*i) end
    sample(w,1861,42855549,4)
    sample(w,1936,43718048,4)
    sample(w,2012,44497199,4)
    local row=history_row(w)
    assert(row[12]==44497199 and row[10]==now,"live phone transfer lost after 90 s")
    assert(watched(w) and #row==16 and row[9]-row[8]<=95 and row[15]==-1 and row[16]=="growth")
    assert(row[11]==42855549 and row[13]==2012-1861,"legacy counter baseline drifted")
    tick(91)
    assert(not open(root.."/video-watch"),"stale counter lease")
    row=history_row(w)
    assert(row[10]<=row[9] and row[9]-row[8]<=95 and row[12]==44497199)
end
do
    tick(901)
    local since=now
    local w=ready(71)
    for i=1,320 do
        update(w,0,0)
        update(w,3,100)
        update(w,60,65000)
    end
    quiet(w,4)
    local row=history_row(w)
    assert(watched(w) and row[8]==since and row[9]-since>900 and row[12]==w.rx)
    assert(read("cdn-v1"):find(" "..w.rx.." 963 growth ",1,true),"stale endpoint summary")
    assert(row[15]==2 and row[16]=="growth" and row[17]=="R" and row[18]==320 and row[20]==0)
    assert(not w.c.failure and not w.h.failure_counter and w.h.nstrategy==1)
    pause(w)
    pause(w)
    assert(again(w).slot==2,"long-running socket lost evidence of later stalls")
end
do
    tick(901)
    local w=ready(72)
    for i=1,89 do update(w,1,80) end
    assert(watched(w))
    update(w,1,80)
    assert(not open(root.."/video-watch") and not w.c.failure,"keepalives renewed an idle lease")
    local edge=ready(74)
    quiet(edge,89)
    update(edge,2,65536)
    assert(watched(edge),"missed data on the idle boundary")
    tick(91)
    assert(not open(root.."/video-watch"),"lost connection kept alive")
    local slow=ready(73)
    for i=1,100 do update(slow,1,1024) end
    assert(watched(slow),"gradual transfer lost")
    sample(slow,1,20)
    assert(not open(root.."/video-watch") and not slow.c.failure,"reset counters retained")
end
print("QUIC continuation: legacy phone trace, long playback, later stalls, idle and reset passed")

-- Saved phone counters, Jan 1, 01:12:30..46 MSK (S2). All seconds
-- present. A short outbound burst after idle, then six quiet snapshots.
-- Reuse the same values with a synthetic millisecond clock as well.
local function phone_resume(ip,points,last,precise)
    tick(901)
    local w=start(ip)
    for i=0,last do
        local p=points[i]
        if p then w.tx,w.rx=p[1],p[2] end
        tick(1,{{w,w.tx,w.rx}},precise and {} or nil)
    end
    return w
end
for i=1,2 do
    local ip="203.0.113."..(82+i)
    local w=phone_resume(ip,{
        [0]={2951,30699830},[1]={2999,31523372},[2]={3056,32324513},
        [3]={3073,32562036},[8]={3077,32562333},[15]={3130,32981142},
        [16]={3181,33804690},
    },16,i==2)
    for _=1,4 do tick(1,{{w,w.tx,w.rx}},i==2 and {} or nil) end
    local row=history_row(w)
    if i==2 then assert(row[18]==1 and row[19]==7000 and row[20]==0,table.concat(row," "))
    else assert(#row==16,"legacy reader cannot parse an extended row") end
    assert(watched(w) and not w.c.failure,"one wait failed a working socket")
    if i==1 then
        -- Only this follow-up and the new port are simulated.
        late_return(w)
        quiet(w,3)
        assert(again(w).slot==2,"seven-second wait missing from the pair")
    else
        assert(read("activity"):find(ip.." udp 1 1 resume_late ",1,true))
        assert(again(w).slot==1,"one wait displaced a working choice")
    end
end

do
    -- S3, 01:10:56..01:11:40 MSK, all seconds present. At :13/:14
    -- and :31/:32 a small prefix precedes the burst. The two packets
    -- at :21 do not reset the clock. Only the final Initial is simulated.
    local ip="203.0.113.85"
    local w=phone_resume(ip,{
        [0]={37,6773},[1]={81,116472},[2]={133,940566},[3]={181,1606930},
        [5]={186,1606983},[9]={348,5745191},[12]={350,5745202},
        [17]={352,5745212},[18]={356,5745318},[25]={358,5745376},
        [31]={381,5800562},[32]={393,5913185},[33]={450,6552229},
        [34]={531,7452497},[35]={532,7452514},[36]={535,7452558},
        [41]={678,9265652},[42]={691,9463328},[43]={711,9677233},[44]={719,9683777},
    },44,true)
    local row=history_row(w)
    -- The waits at +9 and +31 are both after idle. +41 follows
    -- only three answered packets (+44 bytes), not a third stall.
    assert(row[19]==13000 and row[20]==2,table.concat(row," "))
    assert(read("activity"):find(ip.." udp 1 1 resume_delayed ",1,true))
    assert(w.h.nstrategy==1 and not w.c.failure,"late data changed the live slot")
    quiet(w,3)
    -- At +41 the first substantial outbound sample gets bulk data in
    -- the same tick. This recovery supersedes the older pair of waits.
    assert(again(w).slot==1,"a fast recovery left an obsolete trial armed")
end

do
    -- One quiet sample between an unambiguous post-idle burst and a
    -- response two seconds later. The second wait has no reply yet.
    tick(901)
    local w=ready(86)
    quiet(w,1)
    update(w,4,91)
    quiet(w,1)
    update(w,45,95000)
    quiet(w,1)
    pulse(w)
    assert(again(w).slot==2,"waiting for another response after two seconds of silence")

    -- A partial reply at +4, ACKs and then bulk data. No synthetic
    -- replacement request at +4 and no trial mid-download.
    local partial=first_late(87)
    quiet(partial,1)
    pulse(partial)
    quiet(partial,1)
    update(partial,21,25289)
    quiet(partial,3)
    assert(again(partial).slot==1,"partial transfer still treated as silence")
    local chunks=ready(88)
    quiet(chunks,1)
    pulse(chunks)
    quiet(chunks,1)
    update(chunks,21,25289)
    update(chunks,30,95000)
    quiet(chunks,4)
    local row=history_row(chunks)
    assert(row[18]==1 and row[19]==5000 and row[20]==0,"partial reply reset the wait")

    local rested=ready(89)
    quiet(rested,1)
    pulse(rested)
    quiet(rested,13)
    update(rested,80,90000)
    quiet(rested,1)
    late_return(rested)
    quiet(rested,4)
    assert(again(rested).slot==1,"unrelated download after long idle armed a trial")

    local mixed=ready(90)
    for i=1,2 do
        quiet(mixed,1)
        update(mixed,2,70)
        update(mixed,4,125)
        update(mixed,1,80)
    end
    assert(again(mixed).slot==2,"stronger second tick postponed sustained demand")

    local mid=first_late(91)
    quiet(mid,1)
    update(mid,4,70)
    quiet(mid,1)
    update(mid,90,120000,{flow=mid,delay=100,bytes=mid.rx+70000})
    quiet(mid,3)
    assert(again(mid).slot==1,"fast intermediate return counted as delayed")
end
print("QUIC swipes: phone traces, early retry, partial data and bounded attribution passed")

do
    tick(901)
    -- Phone S3: the first two late replies were 28 s apart. This
    -- following request and its new source port are simulated.
    local w=first_late(92)
    quiet(w,24)
    late_return(w)
    quiet(w,3)
    assert(again(w).slot==2,"missed repeated waits 28 seconds apart")
    local old=first_late(93)
    quiet(old,61)
    late_return(old)
    quiet(old,3)
    assert(again(old).slot==1,"one old wait affected a later clip")
    local fallback=first_late(94)
    quiet(fallback,1)
    update(fallback,4,91)
    quiet(fallback,1)
    assert(again(fallback).slot==2,"one fresh second of waiting was missed")
end

do
    -- Same primary publication, atomically annotated between two timer
    -- ticks. There is no timer call between the F point and the new port.
    local function mid_retry(i,delay,bytes,mode)
        local w=mode=="first" and ready(i) or first_late(i)
        quiet(w,1)
        if mode=="unseen" then
            now=now+1
            w.tx,w.rx=w.tx+4,w.rx+50
            local f=assert(open(root.."/reply","w"))
            f:write(gen," ",now,"\n",w.id," ",w.tx," ",w.rx,"\nM ",now*1000,"\n")
            f:close()
        else update(w,mode=="weak" and 2 or 4,50) end
        local f=assert(open(root.."/reply","a"))
        f:write("F ",mode=="other" and w.id+1 or w.id," ",now*1000+delay," ",w.rx+bytes,"\n")
        f:close()
        if mode=="stale" then now=now+2 end
        local slot=again(w,mode=="client" and "10.23.0.3" or nil,
                         mode=="same" and w.port or nil).slot
        assert(w.h.nstrategy==1 and not w.c.failure,"midpoint changed the learned choice")
        return slot
    end
    assert(mid_retry(95,500,0)==2,"missed a second wait at 500 ms")
    assert(mid_retry(96,499,0)==1,"trial before 500 ms")
    assert(mid_retry(97,751,0)==1,"late intermediate sample")
    assert(mid_retry(98,500,4096)==1,"ongoing data")
    assert(mid_retry(99,500,90000)==1,"response before retry")
    assert(mid_retry(101,500,-1)==1,"counter reset")
    assert(mid_retry(102,500,0,"first")==1,"one wait was enough")
    assert(mid_retry(103,500,0,"other")==1,"mixed two watches")
    assert(mid_retry(104,500,0,"client")==1,"mixed clients")
    assert(mid_retry(105,500,0,"same")==1,"reused a source port")
    assert(mid_retry(106,500,0,"weak")==1,"weak demand")
    assert(mid_retry(107,500,0,"stale")==1,"reused frozen point")
    assert(mid_retry(108,501,23,"unseen")==2,"missed observation before the next timer tick")

    -- An entire half-second sample can pass between Lua timer calls.
    -- Reuse it once for timing, not for successful or failed attempts.
    local function measured(w,amount)
        quiet(w,1)
        update(w,4,50)
        update(w,70,90000,{flow=w,delay=500,bytes=w.rx+amount})
    end
    local tagged=ready(109)
    measured(tagged,0)
    quiet(tagged,3) -- The v1 diagnostics file is published every 4 s.
    local snapshot=history_row(tagged)
    assert(snapshot[20]==0 and not tagged.c.failure,"scored an isolated midpoint: "..table.concat(snapshot," "))
    measured(tagged,70)
    quiet(tagged,3)
    assert(history_row(tagged)[20]==2 and history_row(tagged)[19]==1000,
           "missing or duplicated measured delays")
    assert(again(tagged).slot==2,"missed two sub-second holds")
    local partial=ready(110)
    measured(partial,16384)
    measured(partial,0)
    quiet(partial,3)
    assert(again(partial).slot==1,"positive midpoint counted as silence")
    local active=first_late(111)
    quiet(active,1)
    update(active,4,10)
    update(active,1,80)
    assert(again(active).slot==2,"one-second retry lost with active demand")
    local legacy=first_late(112)
    sample(legacy,legacy.tx,legacy.rx)
    sample(legacy,legacy.tx+4,legacy.rx+60)
    sample(legacy,legacy.tx+4,legacy.rx+60)
    assert(again(legacy).slot==2,"no fallback for a seconds-only publisher")

    -- A prior pair is not permission to ignore more recent observations.
    for i,edge in ipairs({"progress","reset","other generation","missing"}) do
        local w=first_late(112+i)
        late_return(w)
        quiet(w,3)
        now=now+1
        local f=assert(open(root.."/reply","w"))
        f:write(edge=="other generation" and "555-66" or gen," ",now,"\n")
        if edge~="missing" then
            f:write(w.id," ",w.tx+4," ",edge=="reset" and 3 or w.rx+50,"\nM ",now*1000,"\n")
            f:write("F ",w.id," ",now*1000+505," ",w.rx+(edge=="progress" and 64000 or 50),"\n")
        end
        f:close()
        assert(again(w).slot==1,"used an outdated trial after "..edge)
    end
    local strong=ready(117)
    for _=1,2 do
        quiet(strong,1)
        update(strong,4,50)
        update(strong,1,80)
    end
    assert(again(strong).slot==2,"two active one-second stalls went unnoticed")
    -- The regular sample may complete a few ms sooner than the preceding
    -- one. Do not lose a whole second for a 999 ms clock delta.
    for i,dt in ipairs({999,499}) do
        local w=first_late(117+i)
        quiet(w,1)
        update(w,4,50)
        local ms=now*1000+dt
        now=now+1
        local f=assert(open(root.."/reply","w"))
        f:write(gen," ",now,"\n",w.id," ",w.tx," ",w.rx,"\nM ",ms,"\n")
        f:close()
        keen_pbr_video_timer()
        assert(again(w).slot==(dt>=500 and 2 or 1),"regular sample jitter: "..dt)
    end
end
print("QUIC repeated waits: one-second fallback, half-second point, progress and isolation passed")

-- A stalled sampler leaves the same timestamp on disk; after 3 s the
-- reader ignores that file. Keep ticking the real timer, not the sampler.
local function frozen(seconds)
    for _=1,seconds do now=now+1; keen_pbr_video_timer() end
end
do
    tick(901)
    -- Phone, Jan 1, 00:37:43..00:38:22 MSK. Only changes are listed.
    -- The next publication was at 00:38:30. Both IDs were gone by then,
    -- so the counter values *after* the interruption are synthetic.
    local a,b=start("203.0.113.75"),start("203.0.113.76")
    local left={
        [-39]={a,38,11565},[-38]={a,40,11732},[-26]={a,49,11948},
        [-25]={a,130,268794},[-24]={a,176,593416},[-23]={a,215,940683},
        [-22]={a,259,1262847},[-21]={a,279,1368632},
    }
    local right={
        [-38]={b,37,10329},[-25]={b,42,10646},[-16]={b,267,1057211},
        [-15]={b,612,3429166},[-14]={b,619,3429283},[-10]={b,634,3483662},
        [-5]={b,636,3483671},[-4]={b,641,3483775},
    }
    local x,y
    for t=-39,0 do
        x,y=left[t] or x,right[t] or y
        tick(1,{x,y})
    end
    local last=now
    frozen(7)
    assert(watched(a) and watched(b),"lost a live watch on frozen snapshot")
    assert(history_row(a)[10]==last and history_row(b)[10]==last,"fabricated a fresh sample")
    for i=1,5 do tick(1,{{a,279+i,1368632+i*64000},{b,641+i,3483775+i*64000}}) end
    for _,w in ipairs({a,b}) do
        local row=history_row(w)
        assert(watched(w) and row[10]>=last+8 and row[16]=="growth" and #row==16)
        assert(w.h.nstrategy==1 and not w.c.failure,"missing snapshot affected a learned choice")
    end
end

do
    tick(901)
    local w=ready(77)
    quiet(w,1)
    update(w,3,20)
    frozen(7)
    update(w,40,64000)
    assert(watched(w) and w.h.kpbr_live==now,"missed progress on first fresh snapshot")
    quiet(w,4)
    local row=history_row(w)
    assert(row[19]==-1 and row[20]==0,"unobserved time was reported as delay")
    pause(w)
    pause(w)
    assert(again(w).slot==2,"stalls after recovery went unnoticed")

    local hard=ready(78)
    pause(hard)
    pause(hard)
    frozen(4)
    assert(again(hard).slot==1,"used pre-gap stalls during a counter outage")

    local late=first_late(79)
    late_return(late)
    frozen(7)
    update(late,0,0)
    assert(watched(late) and again(late).slot==1,"used stale delays after recovery")
end
do
    tick(901)
    local a,b=ready(80),ready(81)
    for i=1,12 do update(b,45,95000) end
    assert(watched(a) and watched(b),"one omitted ID ended a live transfer")
    update(a,40,65536)
    assert(watched(a) and a.h.kpbr_live==now)
    frozen(7)
    sample(a,1,1)
    assert(not watched(a) and watched(b) and not a.c.failure,"counter reset crossed a gap")
    tick(901)
    local idle=ready(82)
    frozen(89)
    assert(watched(idle))
    frozen(1)
    assert(not watched(idle) and not idle.c.failure,"a frozen file kept an idle watch indefinitely")
end
print("QUIC counter gaps: frozen phone snapshot, missing ID, real stalls, reset and idle expiry passed")

-- Ultra 20:57:38..53: the sampler stopped after a few small replies.
-- These are counters on the SAME watch, not a second Initial. The 15 s
-- interval is unmeasured, so the catch-up must not score a start.
do
    tick(901)
    local w=start("203.0.113.83")
    local function step(tx,up,rx)
        tick(1,{{w,tx,rx,up}},{quality=true,live=1})
    end
    step(31,32924,10223)
    step(49,43048,11220)
    frozen(14)
    step(173,50658,797296)
    assert(watched(w),"S3: first real transfer discarded after sampler gap")
    assert(not w.c.nocheck and not w.c.failure,"scored an unmeasured interval")
    for _=1,5 do step(173,50658,797296) end
    local row=history_row(w)
    assert(row[12]==797296 and row[16]=="buffered" and row[15]==-1)
    assert(read("video-watch"):find(" udp live",1,true))
    step(187,54001,1100000)
    assert(watched(w) and not w.c.failure and not w.h.failure_counter)
    step(1,200,270)
    assert(not watched(w),"recycled port kept the pre-gap counters")
end

do
    tick(901)
    local w=start("203.0.113.84")
    local function step(tx,up,rx)
        tick(1,{{w,tx,rx,up}},{quality=true,live=1})
    end
    -- S11: the first publication already included the 2.36 MB response.
    step(236,40397,2359987)
    for _=2,75 do step(238,40513,2360014) end
    step(243,44271,2360263)
    step(251,44774,2538014)
    for _=78,90 do step(251,44774,2538014) end
    assert(watched(w),"S11: 90 s from open is not 90 s of inactivity")
    -- Deliberately harsher than the trace: assume the tuple still exists
    -- but no bytes at all between the end of video-watch and the extra log.
    for _=91,229 do step(251,44774,2538014) end
    assert(watched(w) and not w.c.nocheck and not w.c.failure)
    local row=history_row(w)
    assert(row[16]=="buffered" and row[9]-row[8]<=95 and row[12]==2538014)
    -- Real byte totals, synthetic packet counts (not present in extra log).
    step(300,68412,3981889)
    step(340,73994,4522304)
    for _=1,4 do step(340,73994,4522304) end
    row=history_row(w)
    assert(row[12]==4522304 and row[16]=="growth" and w.h.nstrategy==1)
    assert(watched(w) and not w.c.failure and not w.c.nocheck,"relearned after startup timeout")
    for _=5,180 do step(340,73994,4522304) end
    assert(not watched(w),"empty snapshots renewed a parked watch indefinitely")
end
do
    for i,scenario in ipairs({"missing","regressed","handover","stale","newer"}) do
        tick(901)
        local w=ready(84+i)
        local function step(tx,up,rx)
            tick(1,{{w,tx,rx,up}},{quality=true,live=1})
        end
        step(220,56000,1650000)
        for _=1,89 do step(220,56000,1650000) end
        if scenario=="stale" then
            frozen(1)
        else
            if scenario=="newer" then again(w) end
            step(220,56000,1650000)
            if scenario~="newer" then assert(watched(w)) end
            if scenario=="missing" then frozen(5)
            elseif scenario=="regressed" then step(221,200,1650400)
            elseif scenario=="handover" then
                local next_port=again(w,w.client,w.port)
                sample(next_port,1,1000)
                assert(watched(next_port))
            end
        end
        assert(not watched(w) and not w.c.failure,"stale extension: "..scenario)
    end
end
print("QUIC Ultra: S3 after a sampler gap, S11 with preloaded data and expiry passed")

-- Pre-open #68, rounded counters and synthetic ports. Neither the 90 s
-- startup timeout nor the gap before an actual upload is a playback wait.
do
    tick(901)
    local w=start("192.0.2.68")
    local tx,up,rx=35,35335,10381
    local function step(n,u,b)
        tx,up,rx=tx+(n or 0),up+(u or 0),rx+(b or 0)
        tick(1,{{w,tx,rx,up}},{quality=true,live=1})
    end
    for i=1,201 do
        if i%24==0 then step(4,2800,245) else step() end
    end
    assert(watched(w),"lost an answered pre-open before media arrived")
    local row=history_row(w)
    assert(row[16]=="sampling" and row[9]-row[8]<=95)
    step(50,7200,711692)
    for _=1,8 do step() end
    assert(history_row(w)[16]=="buffered","single late response classified as playback")
    step(42,6100,678279)
    for _=1,48 do step() end
    row=history_row(w)
    assert(row[16]=="growth" and row[12]==rx and row[15]==-1 and row[17]~="R",table.concat(row," "))
    step(4,3642,247)
    for _=1,8 do step() end
    step(4,3558,256)
    for _=1,6 do step() end
    step(42,5600,210684)
    for _=1,4 do step() end
    row=history_row(w)
    assert(row[17]=="R" and row[19]==16000 and row[20]==1,table.concat(row," "))
    assert(not w.c.nocheck and not w.c.failure and w.h.nstrategy==1,"retrained the expired startup")
end

-- A real download on a second CDN can explain quiet prefetches on this
-- device. A different viewer must not suppress the next local trial.
do
    for i,other in ipairs({false,true}) do
        tick(901)
        local w=start("192.0.2."..(70+i))
        local b=start("192.0.2."..(72+i),other and "10.23.0.3" or nil)
        local tx,up,rx=53,43702,10816
        for t=1,16 do
            if t==6 or t==14 then tx,up,rx=tx+5,up+3438,rx+115 end
            tick(1,{{w,tx,rx,up},{b,t*16,t*64000,t*1600}},{quality=true,live=1})
        end
        assert(again(w).slot==(other and 2 or 1),"parallel delivery not isolated by device")
        assert(not w.c.failure and w.h.nstrategy==1)
    end
end

do
    for i,scenario in ipairs({"keepalive","no-reply","reset","missing","reused","legacy"}) do
        tick(901)
        local w=start("192.0.2."..(74+i))
        local tx,up,rx=22,35000,12000
        local function step()
            tick(1,{{w,tx,rx,scenario~="legacy" and up or nil}},{quality=true,live=1})
        end
        for _=1,91 do step() end
        if scenario~="legacy" then assert(watched(w)) end
        if scenario=="missing" then frozen(5)
        elseif scenario=="reset" then up=100; step()
        elseif scenario=="reused" then
            local fresh=again(w,w.client,w.port)
            sample(fresh,1,1000)
            assert(watched(fresh))
        elseif scenario~="legacy" then
            for t=92,181 do
                if t%12==0 then
                    if scenario=="keepalive" then tx,up,rx=tx+1,up+80,rx+129
                    else tx,up=tx+5,up+3500 end
                end
                step()
            end
        end
        assert(not watched(w) and not w.c.failure,"pre-open outlived its evidence: "..scenario)
        if scenario=="keepalive" then
            tick(4)
            assert(history_row(w)[16]=="unknown","expired pre-open still shown as active")
        end
    end
end
print("QUIC pre-open: late playback, repeated demand, peer isolation and expiry passed")

-- When space runs out preserve even a temporarily idle, proven transfer
-- in preference to a newer socket which has only exchanged small replies.
do
    tick(901)
    local cold=start("192.0.2.90")
    local rows={{cold,22,10381,33000}}
    for i=2,64 do rows[i]={start("192.0.2."..(90+i)),2,1200,900} end
    for t=1,91 do
        tick(1,rows,{quality=true,live=1})
        for i=2,64 do
            local r=rows[i]
            if t<=4 then r[2],r[3],r[4]=r[2]+10,r[3]+64000,r[4]+1600 end
        end
    end
    assert(watched(cold) and watched(rows[2][1]))
    local fresh=start("192.0.2.160")
    sample(fresh,2,1000)
    assert(watched(fresh) and not watched(cold),"pre-open displaced a proven transfer")
    for i=2,64 do assert(watched(rows[i][1])) end
end

-- A long-lived transfer should not crowd a new Initial out of the 64
-- leases. All these clients use distinct endpoints and a synthetic clock.
tick(901)
local rows={}
for i=1,64 do rows[i]={start("203.0.113."..(100+i)),2,1200} end
local before=os.clock()
for i=1,120 do
    tick(1,rows,{})
    for j,row in ipairs(rows) do
        if j~=17 or i<80 then row[2],row[3]=row[2]+10,row[3]+64000 end
    end
end
local fresh=start("203.0.113.200")
sample(fresh,2,1000)
local _,leases=read("video-watch"):gsub("\n","")
assert(leases==65 and watched(fresh) and #read("video-history-v1")<=65536)
assert(not watched(rows[17][1]),"evicted a live stream before an idle one")
tick(91)
assert(not open(root.."/video-watch"),"expired observers still requesting scans")
print(("QUIC load: 64 leases x 120 ticks, new startup admitted, CPU %.2f ms"):format((os.clock()-before)*1000))
