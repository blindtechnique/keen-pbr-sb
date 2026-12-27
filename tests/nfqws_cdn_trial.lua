-- Local replay: real upstream circular, deterministic clocks, packet and
-- conntrack fixtures. No network, firewall, router or real credentials.
local root=assert(os.getenv("WRITABLE"))
local now,ms=1800000000,100000
local open=io.open
local function put(name,v)
    local f=assert(open(root.."/"..name,"w"))
    assert(f:write(v)); assert(f:close())
end
local function read(name)
    local f=assert(open(root.."/"..name))
    local s=f:read("*a");f:close();return s
end
io.open=function(path,mode)
    local names={["/proc/uptime"]="clock",["/var/run/keen-pbr-video"]="sample",
        ["/var/run/keen-pbr-cdn-control"]="mail"}
    return open(names[path] and root.."/"..names[path] or path,mode)
end
os.time=function() return now end
function timer_set() end
function DLOG() end
function DLOG_ERR(e) error(e) end
function host_ip(d) return d.target.ip end
function ntop(ip) return ip end
function orchestrate() end
function plan_instance_pop(d) return table.remove(d.plan,1) end
function plan_clear(d) d.plan={} end
local action
function plan_instance_execute(_,v,i) action=tonumber(i.arg.strategy);return v end
function never() return false end
VERDICT_PASS,VERDICT_MODIFY,VERDICT_DROP=0,1,2
TH_SYN,TH_ACK=2,16
function bitand(a,b) return a%(2*b)>=b and b or 0 end
function wsize_rewrite(d,a)
    assert(a.wsize=="1" and a.scale=="1")
    d.tcp.th_win=1;return true
end
function multidisorder(_,d) assert(d.arg.pos=="midsld");action=0;return 2 end
function verdict_aggregate(a,b) return math.max(a,b) end
dofile(arg[1])
dofile(arg[2])
local phone,tv,server="192.168.1.44","192.168.1.152","84.47.178.12"
local port=9000
local function flow(client,dst,host)
    port=port+1
    return {track={lua_state={},hostname=host or "r1.googlevideo.com"},target={ip=dst or server},
        outgoing=true,dis={ip={ip_src=client or phone},tcp={th_sport=port,th_dport=443,th_seq=1,th_ack=1}}}
end
local function packet(d,kind)
    action=nil
    local syn=kind=="syn"
    d.dis.tcp.th_flags=syn and 2 or 16
    d.dis.payload=syn and "" or "hello"
    d.l7payload=syn and "empty" or "tls_client_hello"
    d.arg={key=syn and "tcp_general" or "gv_tcp",kpbr_watch="1",hostkey="host_ip",
        failure_detector="never",success_detector="never"}
    d.plan={{arg={strategy="1"}},{arg={strategy="2"}}}
    return circular({},d)
end
local gen
local function tick(s,d,tx,rx)
    now,ms=now+s,ms+1000*s
    put("clock",(ms/1000).." 100\n")
    if d then
        local id=assert(d.track.lua_state.kpbr_cdn_id)
        put("sample",gen.." "..now.."\n"..id.." "..tx.." "..rx.."\n")
    end
    keen_pbr_video_timer()
end
local function snap(pattern)
    local text=read("cdn-v1")
    return assert(text:match(pattern),pattern.." missing from "..text)
end
local function command(text)
    put("mail",gen.." "..ms.." "..text.."\n")
    tick(1)
end
local key=phone.." "..server.." tcp gv_tcp"
local function small()
    local d=flow()
    packet(d);assert(action==1)
    tick(1)
    gen=gen or snap("^([%d%-]+)")
    for i=0,12 do tick(1,d,5+i,9862+i) end
    tick(4)
end
small()
snap("9874 14 small_replies 1 0")
small()
snap("9874 14 small_replies 2 [1-9]")
local _,fails=read("video-history-v1"):gsub("small_replies","")
assert(fails==2,"passive history must keep both TCP sockets")
local session=ms
command("start "..key.." window")
command("play "..session.." 1")
local other=flow(tv)
packet(other,"syn");assert(other.dis.tcp.th_win==nil)
packet(other);assert(action==1)
local different=flow(phone,"85.249.244.46")
packet(different,"syn");assert(different.dis.tcp.th_win==nil)
local wrong=flow(phone,server,"notgooglevideo.com")
packet(wrong,"syn");assert(wrong.dis.tcp.th_win==nil)
packet(wrong);assert(not wrong.track.lua_state.kpbr_cdn_id)
local missed=flow()
packet(missed);assert(action==1,"never claim window without SYN")
local w=flow()
assert(packet(w,"syn")==1 and w.dis.tcp.th_win==1)
assert(packet(w)==2 and action==0)
assert(autostate.gv_tcp[server].nstrategy==1)
tick(1,w,1,900)
tick(1,w,3,50000)
tick(1,w,6,120000)
command("stable "..session.." 1")
snap("window 0 starting %d+ %-1 120000 2 %-1")
assert(not read("video-history-v1"):find("120000",1,true),"trial became an ordinary observation")
command("frame "..session.." 1")
command("stable "..session.." 1")
snap("window 0 frame")
tick(11)
command("stable "..session.." 1")
snap("R 0 1 0 0")
command("stop "..session.." 1") -- even a previous round can stop the same session
snap("stopped 0")
assert(packet(flow(),"syn")==0)
session=ms
command("start "..key.." auto")
for i=1,4 do
    command("play "..session.." "..i)
    local d=flow()
    packet(d,"syn");packet(d)
    local v=({1,0,2,2})[i]
    assert(action==v,"round "..i.." got "..tostring(action).." expected "..v.."\n"..read("cdn-v1"))
    if v==2 then
        tick(1,d,1,1000)
        command("frame "..session.." "..i)
        tick(1,d,3,44000)
        tick(1,d,8,120000)
        tick(9)
        command("stable "..session.." "..i)
    else
        command("stall "..session.." "..i)
    end
end
snap("auto 2 winner")
snap("R 2 2 0 0")
packet(flow());assert(action==2)
packet(flow(tv));assert(action==1)
-- Even without a timer callback or a browser, the packet path checks uptime.
ms=session+300000
put("clock",(ms/1000).." 0\n")
packet(flow());assert(action==1)
tick(1)
snap("expired 0")
assert(autostate.gv_tcp[server].nstrategy==1)
tick(901)
assert(not read("cdn-v1"):find("\nE ",1,true),"stale CDN retained")
assert(not read("video-history-v1"):match("\n%d+ "),"passive history retained after expiry")
-- A stale mailbox must not re-arm after expiry. A different protocol on
-- the identical address pair is a different choice and has no window slot.
local function quic(client)
    local d=flow(client)
    d.dis.udp={uh_sport=d.dis.tcp.th_sport,uh_dport=443}
    d.dis.tcp=nil
    d.l7payload="quic_initial"
    d.arg={key="yt_quic",kpbr_watch="1",hostkey="host_ip",
        success_detector="keen_pbr_video_progress",failure_detector="never"}
    d.plan={{arg={strategy="1"}},{arg={strategy="2"}}}
    circular({},d)
    return d
end
local q=quic(phone)
tick(4)
local qkey=phone.." "..server.." udp yt_quic"
snap("E "..qkey)
-- Inbound reply attaches the original QUIC learner to the same sampler,
-- rather than issuing an ambiguous second request for the same socket.
q.outgoing=false
q.dis.ip={ip_dst=phone}
q.dis.udp={uh_sport=443,uh_dport=q.dis.udp.uh_sport}
q.arg={key="yt_quic",kpbr_watch="1",hostkey="host_ip",
    success_detector="keen_pbr_video_progress",failure_detector="never"}
q.plan={{arg={strategy="1"}},{arg={strategy="2"}}}
circular({},q)
assert(automate_conn_record(q).video_id==q.track.lua_state.kpbr_cdn_id)
tick(1,q,5,9874)
tick(1,q,6,90000)
tick(1,q,7,200000)
assert(automate_conn_record(q).nocheck,"lost QUIC progress on shared sample")
session=ms
command("start "..qkey.." auto")
command("play "..session.." 1")
packet(flow());assert(action==1)
command("stall "..session.." 1")
snap("R 1 0 0 1")
command("play "..session.." 2")
quic(phone);assert(action==2)
quic(tv);assert(action==1)
command("frame "..session.." 1")
snap("2 auto 2 starting")
tick(46)
snap("R 2 0 0 1")
command("stop "..session.." 3")
quic(phone);assert(action==1)

-- A fast initial transfer followed by active retries without further
-- progress is a failure. Silence alone (e.g. enough buffer) is not.
session=ms
command("start "..qkey.." auto")
command("play "..session.." 1")
local stalled=quic(phone)
tick(1,stalled,1,1000)
command("frame "..session.." 1")
tick(1,stalled,2,90000)
tick(1,stalled,3,180000)
for i=1,12 do tick(1,stalled,3+i,180000+i) end
snap("R 1 0 1 0")
snap("2 auto 2 ready")
command("play "..session.." 2")
command("frame "..session.." 2") -- no new flow: do not credit a later request
snap("R 2 0 0 1")
command("stop "..session.." 3")
local nat=flow("100.64.1.1")
packet(nat)
assert(not nat.track.lua_state.kpbr_cdn_id)
-- The file we were sent counted three weak timeouts. Here a missing sample,
-- a client ACK proving data arrival or a close must not flag an address.
for _,kind in ipairs({"none","ack","closed","strong","strong"}) do
    local d=flow(phone,"85.249.244.46")
    packet(d);packet(d);packet(d)
    if kind=="ack" then d.dis.tcp.th_ack=128;packet(d) end
    if kind=="closed" then
        d.dis.tcp.th_flags=4
        d.l7payload="empty"
        d.arg={key="gv_tcp",kpbr_watch="1",hostkey="host_ip",success_detector="never",failure_detector="never"}
        d.plan={{arg={strategy="1"}}}
        circular({},d)
    end
    for i=1,7 do
        if kind=="none" then tick(1) else tick(1,d,3,180) end
    end
    if kind~="strong" then
        assert(not read("cdn-v1"):match("85%.249%.244%.46 tcp [^\n]*tls_timeout"))
    end
end
tick(4)
snap("85%.249%.244%.46 tcp gv_tcp 1 2 180 6 tls_timeout 2 [1-9]")

-- Two IPv6 clients on one prefix must not share a trial. The early window
-- variant is IPv4-only, so the second candidate here must be slot two.
local v6server="2001:db8:1::12"
local function v6(client)
    local d=flow(nil,v6server)
    d.dis.ip,d.dis.ip6=nil,{ip6_src=client}
    packet(d)
    return d
end
local v6phone,v6tv="fd00::44","fd00::152"
local v6key=v6phone.." "..v6server.." tcp gv_tcp"
assert(v6(v6phone).track.lua_state.kpbr_cdn_id)
tick(4)
snap("E "..v6key)
session=ms
command("start "..v6key.." auto")
command("play "..session.." 1")
v6(v6phone)
command("stall "..session.." 1")
command("play "..session.." 2")
v6(v6phone);assert(action==2)
v6(v6tv);assert(action==1)
command("stop "..session.." 2")
v6(v6phone);assert(action==1)
assert(not v6("fe80::44").track.lua_state.kpbr_cdn_id)
tick(4)
assert(read("video-history-v1"):find(v6key,1,true))
local bad=flow(phone,server,"x..googlevideo.com")
packet(bad)
local quiet=flow()
packet(quiet)
for i=0,12 do tick(1,quiet,1+i,50000+i) end
assert(not read("video-history-v1"):find("x..googlevideo.com",1,true))
assert(read("video-history-v1"):match(" trickle\n"),"passive TCP plateau not displayed")
for i=1,5 do tick(1,quiet,13,50012) end
assert(not read("video-history-v1"):match(" trickle\n"),"idle TCP called a stall")
for i=1,6 do tick(1,quiet,13+i,50012+i*50000) end
assert(read("video-history-v1"):match(" growth\n"),"TCP recovery lost")
local blank=flow()
packet(blank)
for i=0,12 do tick(1,blank,1+i,0) end
tick(4)
assert(read("video-history-v1"):match(" no_rx\n"),"zero RX confused with missing counters")
-- More than a full ring of completed connections while the panel is closed.
-- Let outstanding IPv6 watches finish before counting the next 67 sockets.
tick(91)
-- Different ports on one server must not grow the RAM file indefinitely.
for i=1,67 do
    local d=flow(phone,server,"r"..i..".googlevideo.com")
    packet(d)
    tick(1,d,1,1000)
    tick(1,d,2,50000)
    tick(1,d,3,100000)
end
tick(4)
local bounded=read("video-history-v1")
local _,completed=bounded:gsub(" growth\n","")
assert(completed==64 and #bounded<=65536,"passive history cap not enforced")
assert(not bounded:find(" r3.googlevideo.com ",1,true))
assert(bounded:find(" r4.googlevideo.com ",1,true))
assert(bounded:find(" r67.googlevideo.com ",1,true))
print("CDN lab: small replies, source isolation, SYN gate, frame proof, automatic ranking, rollback and expiry passed")
