-- Recorded end totals, synthetic intermediate samples. No sockets or live state.
local root = assert(os.getenv("WRITABLE"))
local now = 1800000000
local opening = io.open
os.time = function() return now end
io.open = function(path, mode)
    return opening(path == "/var/run/keen-pbr-video" and root.."/reply" or path, mode)
end
function timer_set() end
function DLOG() end
function DLOG_ERR(e) error(e) end
function ntop(x) return x end
function host_ip(d) return d.target.ip end
function orchestrate() end
function plan_instance_pop() end
dofile(arg[1])
dofile(arg[2])
local function read(name)
    local f = assert(io.open(root.."/"..name))
    local result = f:read("*a")
    f:close()
    return result
end
local port=1000
local function start(server)
    port=port+1
    local d = {arg={key="yt_quic",kpbr_watch="1",kpbr_rev="1234567890abcdef",
        hostkey="host_ip",fails="2",time="300",success_detector="keen_pbr_video_progress",
        failure_detector="keen_pbr_video_retry"}, track={lua_state={}},outgoing=false,
        plan={{arg={strategy="1"}},{arg={strategy="2"}}},target={ip=server},
        dis={ip={ip_dst="192.0.2.1"},udp={uh_sport=443,uh_dport=port}}}
    circular({},d)
    circular({},d)
    local c=automate_conn_record(d)
    assert(not c.nocheck and c.video_id,"two replies must not be success")
    keen_pbr_video_timer()
    local gen=assert(read("video-watch"):match("^%d+ ([%d%-]+)"))
    return {id=c.video_id,gen=gen,c=c,h=autostate.yt_quic[server]}
end
local function sample(w,tx,rx)
    now=now+1
    local f=assert(io.open(root.."/reply","w"))
    f:write(w.gen," ",now,"\n",w.id," ",tx," ",rx,"\n")
    f:close()
    keen_pbr_video_timer()
end
local a=start("192.0.2.12")
for i=0,12 do sample(a,5+i,9874-12+i) end
assert(a.c.failure and a.h.failure_counter==1 and a.h.nstrategy==1)
local b=start("192.0.2.13")
for i=0,12 do sample(b,5,10988) end
assert(not b.c.nocheck,"idle/small is not failure")
local c=start("192.0.2.48")
sample(c,12,1200)
sample(c,20,1600000)
assert(not c.c.nocheck,"one burst is insufficient")
sample(c,45,1734949)
assert(c.c.nocheck and not c.c.failure and a.h.failure_counter==1)
local retry=start("192.0.2.12")
for i=0,12 do sample(retry,5+i,9874) end
assert(retry.h.nstrategy==2 and c.h.nstrategy==1)
local reset=start("192.0.2.50")
sample(reset,3,1024)
sample(reset,2,200)
assert(not reset.c.nocheck)
-- A successful transfer supersedes an older observation for that endpoint.
-- Late counters from the old connection must not undo the success.
local old=start("192.0.2.51")
sample(old,3,100)
local fresh=start("192.0.2.51")
sample(fresh,3,100)
sample(fresh,5,32900)
sample(fresh,20,66000)
assert(fresh.c.nocheck and not fresh.c.failure)
for i=0,13 do sample(old,8+i,101) end
assert(not old.c.failure and old.h.nstrategy==1)
-- Counters from another daemon generation are never evidence.
local stale=start("192.0.2.52")
stale.gen="1-1"
sample(stale,3,100)
sample(stale,9,65536)
sample(stale,12,131072)
assert(not stale.c.nocheck)
now=now+91
keen_pbr_video_timer()
assert(not io.open(root.."/video-watch","r"),"watch file must disappear after expiry")
local events=read("activity")
assert(events:find("1 2 small_replies 9874",1,true))
assert(events:find("growth 1734949",1,true))
assert(events:find("unknown",1,true))
print("video progress: independent servers, two small replies, idle, growth, retry, reset passed")
