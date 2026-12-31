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
dofile(arg[1])
dofile(arg[2])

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
local function tick(seconds,rows)
    now = now + seconds
    if not gen then
        keen_pbr_video_timer()
        gen = assert(read("video-watch"):match("^%d+ ([%d%-]+)"))
    end
    local f = assert(open(root.."/reply","w"))
    f:write(gen," ",now,"\n")
    for _,r in ipairs(rows or {}) do f:write(r[1].id," ",r[2]," ",r[3],"\n") end
    f:close()
    keen_pbr_video_timer()
end
local function sample(w,tx,rx,step) tick(step or 1,{{w,tx,rx}}) end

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
print("QUIC stall: recorded RX, retry before slot selection, demand, idle, recovery and isolation passed")
