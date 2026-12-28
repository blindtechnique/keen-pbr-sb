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
local function send(d,reply,edit)
    d.outgoing=not reply
    d.dis.ip=reply and {ip_dst="192.168.1.44"} or {ip_src="192.168.1.44"}
    d.dis.tcp={th_flags=16,th_seq=1,th_ack=1,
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
        d.arg.kpbr_rev="4b9e6ce0a92975fd"
        d.arg.success_detector="keen_pbr_tcp_success_detector"
    end
    d.plan={{func_instance="split_1",arg={strategy="1",pos=edit or "1"}},
            {func_instance="split_2",arg={strategy="2",pos="2"}}}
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
assert(start(cycle).slot==1,"unconfirmed candidate survived restart")
assert(start(a,nil,nil,"changed").slot==1)
print("Video auto: TCP/QUIC, per-IP isolation, stalls, TLS, recheck, recovery and restart passed")
