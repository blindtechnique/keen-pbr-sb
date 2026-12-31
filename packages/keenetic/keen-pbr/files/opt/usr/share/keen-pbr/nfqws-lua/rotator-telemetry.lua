-- Telemetry and bounded learned-selection companion for zapret2 circular().
--
-- zapret-auto.lua keeps the authoritative state in
-- autostate[pool_key][host_key]. Recognised video in a general pool uses
-- a separate per-server record, never the global googlevideo.com bucket.
-- Only a confirmed transfer can seed a future selection. The companion
-- also periodically publishes bounded aggregate histograms to
-- WRITABLE so keen-pbr can expose them through its API.
--
-- Snapshot format (tab-separated, double buffered):
--   V1  sequence  pid  process_start_ticks  observed_unix  truncated
--   P   hex(pool_key) tracked slot_hist slot_count_hist pending_failure_hist
--   END sequence pool_count tracked_total
--
-- Histograms are comma-separated integer=count pairs.  Aggregate snapshots do
-- not contain host keys.  The separate bounded learned-state files contain
-- encoded host keys plus only their confirmed slot, slot count, and revision.

local SNAPSHOT_PERIOD_MS = 10000
-- Sending a large request is not proof that it reached the server. In
-- particular, a 16-20 KiB stall must not become success just because the
-- client attempted to send past maxseq. Use server data or a server ACK of
-- bytes actually observed in the client stream. No synthetic ACKs or resets.
function keen_pbr_tcp_success_detector(desync, connection)
    local tcp = desync.dis and desync.dis.tcp
    if not tcp then return standard_success_detector(desync, connection) end
    if desync.outgoing then return false end
    if bitand(tcp.th_flags or 0, 2 + 4 + 1) ~= 0 then return false end -- SYN/RST/FIN
    local inseq = tonumber(desync.arg.inseq) or 4096
    if inseq > 0 and #(desync.dis.payload or "") > 0
        and pos_get(desync, "s") > inseq then return true end
    local maxseq = tonumber(desync.arg.maxseq) or 32768
    local client = desync.track and desync.track.pos and desync.track.pos.client
    client = client and client.tcp
    if maxseq <= 0 or not client or client.rseq_over_2G
        or type(client.seq0) ~= "number" or type(client.uppos) ~= "number"
        or type(tcp.th_ack) ~= "number" or bitand(tcp.th_flags or 0, 16) == 0 then
        return false
    end
    local acknowledged = (tcp.th_ack - client.seq0) % 4294967296
    return acknowledged > maxseq and acknowledged < 2147483648
        and acknowledged <= client.uppos
end

-- Max's last TCP slot has an optional zero-phase SYN action. This adapter is
-- packet-local, not a timer, firewall hook or service watchdog. Stock circular
-- owns all strategy selection and failure counters. No other pool calls it.
local function plain_client_syn(desync)
    local tcp = desync.dis and desync.dis.tcp
    return desync.track and desync.outgoing and tcp
        and tcp.th_dport == 443
        and bitand(tcp.th_flags, TH_SYN) ~= 0
        and bitand(tcp.th_flags, TH_ACK) == 0
        and #(desync.dis.payload or "") == 0
end

function keen_pbr_syndata(ctx, desync)
    if not plain_client_syn(desync) then return VERDICT_PASS end
    local connection = automate_conn_record(desync)
    if not connection or connection.keen_pbr_syn_sent then return VERDICT_PASS end
    local verdict = syndata(ctx, desync)
    if verdict == VERDICT_DROP then connection.keen_pbr_syn_sent = true end
    return verdict
end

-- Recognize only the first server record rejecting an observed ClientHello.
-- Do not scan encrypted data or treat ordinary close_notify/certificate alerts
-- as a reason to change strategies. At most seven byte positions are retained
-- in the existing conntrack; there is no host cache, timer or packet mutation.
local TLS_DECODE_ERROR_RECORD = {21, 3, 0, 0, 2, 2, 50}
local function early_tls_decode_error(desync, connection)
    local tcp = desync.dis and desync.dis.tcp
    if not connection or not desync.track or not tcp
        or not desync.arg or desync.arg.key ~= "tcp_general" then return false end
    local positions = desync.track.pos
    local client = positions and positions.client and positions.client.tcp
    local server = positions and positions.server and positions.server.tcp
    if client and client.rseq_over_2G or server and server.rseq_over_2G then return false end
    local seq = pos_get(desync, "s")
    if desync.outgoing then
        if desync.l7payload == "tls_client_hello" and seq == 1
            and connection.keen_pbr_tls_alert == nil then
            connection.keen_pbr_tls_alert = {}
        end
        return false
    end
    local bytes = connection.keen_pbr_tls_alert
    local payload = desync.dis.payload or ""
    if type(bytes) ~= "table" or #payload == 0
        or bitand(tcp.th_flags or 0, 2 + 4) ~= 0 -- SYN/RST stay stock-owned
        or type(seq) ~= "number" or seq < 1 or seq > 7 or seq % 1 ~= 0 then
        return false
    end
    -- TLS Alert, record version 3.1..3.3, length=2, fatal(2), decode_error(50).
    -- TCP may split, repeat or reorder these seven bytes. Conflicting overlap
    -- or any other first record permanently disarms this classifier.
    for index = seq, math.min(7, seq + #payload - 1) do
        local byte = payload:byte(index - seq + 1)
        local valid = index == 3 and byte >= 1 and byte <= 3
            or index ~= 3 and byte == TLS_DECODE_ERROR_RECORD[index]
        if not valid or bytes[index] and bytes[index] ~= byte then
            connection.keen_pbr_tls_alert = false
            return false
        end
        bytes[index] = byte
    end
    for index = 1, 7 do if bytes[index] == nil then return false end end
    connection.keen_pbr_tls_alert = false
    DLOG("keen_pbr_syn_failure_detector: early TLS fatal decode_error")
    return true
end

-- A peer may reject ClientHello with an empty FIN rather than RST or an alert.
-- Count only a server-initiated close before ANY server data, acknowledging
-- observed client bytes. A client abort, missing history, a reordered FIN after
-- server data, or a close after an ordinary reply must not rotate the pool.
-- One scalar per conntrack (nil / expected ACK / disarmed=false); no new cache,
-- timer, packet injection or independent failure counter.
local function early_tls_empty_fin(desync, connection)
    local tcp = desync.dis and desync.dis.tcp
    if not connection or not desync.track or not tcp
        or not desync.arg or desync.arg.key ~= "tcp_general" then return false end
    local positions = desync.track.pos
    local client = positions and positions.client and positions.client.tcp
    local server = positions and positions.server and positions.server.tcp
    if not client or not server or client.rseq_over_2G or server.rseq_over_2G
        or type(client.seq0) ~= "number" or type(client.uppos) ~= "number"
        or type(server.uppos) ~= "number" or server.uppos > 1 then
        connection.keen_pbr_tls_fin_end = false
        return false
    end
    local seq, flags = pos_get(desync, "s"), tcp.th_flags or 0
    local payload = desync.dis.payload or ""
    if desync.outgoing then
        if bitand(flags, 1 + 4) ~= 0 then -- client FIN/RST, including a half-close
            connection.keen_pbr_tls_fin_end = false
        elseif connection.keen_pbr_tls_fin_end ~= false
            and desync.l7payload == "tls_client_hello" and seq == 1
            and #payload > 0 and bitand(flags, 2) == 0
            and 1 + #payload <= client.uppos then
            connection.keen_pbr_tls_fin_end = math.max(
                connection.keen_pbr_tls_fin_end or 0, 1 + #payload)
        end
        return false
    end
    if #payload > 0 or type(seq) == "number" and seq > 1 then
        connection.keen_pbr_tls_fin_end = false
        return false
    end
    local expected = connection.keen_pbr_tls_fin_end
    if type(expected) ~= "number" or seq ~= 1
        or bitand(flags, 1 + 2 + 4 + 16) ~= 1 + 16 -- only FIN|ACK, not SYN/RST
        or type(tcp.th_ack) ~= "number" then return false end
    local acknowledged = (tcp.th_ack - client.seq0) % 4294967296
    if acknowledged < expected or acknowledged >= 2147483648
        or acknowledged > client.uppos then return false end
    connection.keen_pbr_tls_fin_end = false
    DLOG("keen_pbr_syn_failure_detector: server closed before TLS response")
    return true
end

function keen_pbr_syn_failure_detector(desync, connection)
    if early_tls_decode_error(desync, connection)
        or early_tls_empty_fin(desync, connection) then return true end
    if connection and connection.keen_pbr_syn_sent and plain_client_syn(desync) then
        connection.keen_pbr_syn_retries = (connection.keen_pbr_syn_retries or 0) + 1
        return connection.keen_pbr_syn_retries >= (tonumber(desync.arg.retrans) or 3)
    end
    return standard_failure_detector(desync, connection)
end

function keen_pbr_tcp_endpoint(desync)
    local address = host_ip(desync)
    local tcp = desync.dis and desync.dis.tcp
    if not address or not tcp then return nil end
    -- The service port, unlike SNI, is already known on SYN. Do not let an
    -- alternate TLS port at the same address select SYN handling for HTTPS.
    return address .. "|" .. tostring(desync.outgoing and tcp.th_dport or tcp.th_sport)
end

local MAX_POOLS = 64
-- This also caps the worst-case serialized histogram below the backend's
-- 128 KiB read limit, even if every target occupies a distinct bucket in all
-- three histograms.
-- zapret-auto retains host records for the process lifetime. Keep this equal
-- to the backend's bounded aggregate limit so a busy office does not become
-- permanently partial earlier than the reader contract requires.
local MAX_TARGETS = 4096
local MAX_POOL_KEY_BYTES = 128
local MAX_SLOT = 4096
local MAX_PENDING_FAILURES = 65535
local TIMER_NAME = "keen_pbr_rotator_telemetry"

-- Learned selections are advisory.  They never block nfqws2 startup and are
-- deliberately much narrower than live telemetry: only the three dedicated
-- YouTube pools participate.  The two fixed files are pre-created by the
-- package so the unprivileged nfqws2 process never needs write access to their
-- parent directory.  Tests may redirect the prefix to a temporary directory.
local PERSISTENT_PREFIX = os.getenv(
    "KEEN_PBR_NFQWS_ROTATOR_LEARNED_PREFIX")
    or "/opt/var/lib/keen-pbr/nfqws-rotator-learned-v1"
local PERSISTENT_MAGIC = "KPRS1"
local PERSISTENT_MAX_BYTES = 128 * 1024
local PERSISTENT_MAX_RECORDS = 64
local PERSISTENT_MAX_HOST_KEY_BYTES = 253
local PERSISTENT_REVISION_BYTES = 16
local PERSISTENT_EXPIRY_SECONDS = 30 * 24 * 60 * 60
local PERSISTENT_DIRTY_DEBOUNCE_SECONDS = 120
local PERSISTENT_WRITE_INTERVAL_SECONDS = 6 * 60 * 60
local PERSISTENT_SAME_SLOT_REFRESH_SECONDS = 7 * 24 * 60 * 60
local PERSISTENT_FUTURE_SKEW_SECONDS = 300
-- Keenetic may start nfqws2 before NTP with a small Unix timestamp.  A broad
-- 2020 floor distinguishes that boot clock without requiring another worker.
local PERSISTENT_MIN_CREDIBLE_UNIX = 1577836800
local ELIGIBLE_PERSISTENT_POOLS = {
    gv_tcp = true,
    yt_tcp = true,
    yt_quic = true,
}

local state = {
    disabled = false,
    directory = nil,
    sequence = 0,
    persistent_disabled = false,
    persistent_sequence = 0,
    persistent_last_write_unix = nil,
    persistent_first_dirty_unix = nil,
    persistent_time_ready = false,
}

-- learned[pool_key][revision][host_key] = {
--     slot = N, slot_count = N, confirmed_at = unix_time
-- }
-- Only a success reported by the selected success detector enters this
-- table.  In particular, failure counters and an unproven rotated slot are
-- never durable.
local learned = {}
local pending_persistent_snapshot = nil

local function log_error(message)
    if type(DLOG_ERR) == "function" then
        pcall(DLOG_ERR, "keen-pbr rotator telemetry: " .. tostring(message))
    end
end

local function integer_in_range(value, minimum, maximum)
    return type(value) == "number"
        and value == math.floor(value)
        and value >= minimum
        and value <= maximum
end

local function disable_persistence(message)
    if state.persistent_disabled then
        return
    end
    state.persistent_disabled = true
    if message then
        log_error("learned-state disabled: " .. tostring(message))
    end
end

local function split_exact(value, delimiter)
    local result = {}
    local start = 1
    while true do
        local found = string.find(value, delimiter, start, true)
        if not found then
            result[#result + 1] = string.sub(value, start)
            return result
        end
        result[#result + 1] = string.sub(value, start, found - 1)
        start = found + #delimiter
    end
end

local function parse_decimal(value, minimum, maximum)
    if type(value) ~= "string" or not string.match(value, "^%d+$") then
        return nil
    end
    local parsed = tonumber(value)
    if not integer_in_range(parsed, minimum, maximum) then
        return nil
    end
    return parsed
end

local function valid_revision(value)
    return type(value) == "string"
        and #value == PERSISTENT_REVISION_BYTES
        and string.match(value, "^[0-9a-f]+$") ~= nil
end

local function valid_host_key(value)
    if type(value) ~= "string"
        or #value == 0
        or #value > PERSISTENT_MAX_HOST_KEY_BYTES then
        return false
    end
    for index = 1, #value do
        local byte = string.byte(value, index)
        if byte < 0x21 or byte > 0x7e then
            return false
        end
    end
    return true
end

local function hex_decode(value, maximum_bytes)
    if type(value) ~= "string"
        or #value == 0
        or (#value % 2) ~= 0
        or #value > maximum_bytes * 2
        or string.match(value, "^[0-9a-f]+$") == nil then
        return nil
    end
    local decoded = {}
    for index = 1, #value, 2 do
        decoded[#decoded + 1] = string.char(
            tonumber(string.sub(value, index, index + 1), 16))
    end
    return table.concat(decoded)
end

local function current_unix()
    local value = os.time()
    if not integer_in_range(value, 1, 9007199254740991) then
        return nil
    end
    return value
end

local function credible_unix()
    local value = current_unix()
    if not value or value < PERSISTENT_MIN_CREDIBLE_UNIX then
        return nil
    end
    return value
end

local function persistent_path(slot)
    return string.format("%s.%d", PERSISTENT_PREFIX, slot)
end

-- Match the durable snapshot's preference without allocating a second host
-- inventory. The same-second tie-break keeps retention deterministic.
local function learned_precedes(at, pool, revision, host,
        other_at, other_pool, other_revision, other_host)
    if at ~= other_at then return at > other_at end
    if pool ~= other_pool then return pool < other_pool end
    if revision ~= other_revision then return revision < other_revision end
    return host < other_host
end

local function put_learned(entry)
    local by_revision = learned[entry.pool]
    local by_host = by_revision and by_revision[entry.revision]
    if not by_host or not by_host[entry.host] then
        -- Disk writes are deliberately infrequent and their timer may stop
        -- after an unrelated telemetry I/O failure. Bound live RAM here,
        -- before admitting a new key, independently of either mechanism.
        local count, oldest_at = 0, nil
        local oldest_pool, oldest_revision, oldest_host
        for pool, revisions in pairs(learned) do
            for revision, hosts in pairs(revisions) do
                for host, value in pairs(hosts) do
                    count = count + 1
                    if not oldest_at or learned_precedes(
                            oldest_at, oldest_pool, oldest_revision, oldest_host,
                            value.confirmed_at, pool, revision, host) then
                        oldest_at = value.confirmed_at
                        oldest_pool, oldest_revision, oldest_host = pool, revision, host
                    end
                end
            end
        end
        if count >= PERSISTENT_MAX_RECORDS then
            if not learned_precedes(
                    entry.confirmed_at, entry.pool, entry.revision, entry.host,
                    oldest_at, oldest_pool, oldest_revision, oldest_host) then
                return false
            end
            local revisions = learned[oldest_pool]
            local hosts = revisions[oldest_revision]
            hosts[oldest_host] = nil
            if next(hosts) == nil then revisions[oldest_revision] = nil end
            if next(revisions) == nil then learned[oldest_pool] = nil end
            -- Eviction may have removed this new key's last sibling.
            by_revision = learned[entry.pool]
            by_host = by_revision and by_revision[entry.revision]
        end
    end
    if not by_revision then
        by_revision = {}
        learned[entry.pool] = by_revision
    end
    if not by_host then
        by_host = {}
        by_revision[entry.revision] = by_host
    end
    by_host[entry.host] = {
        slot = entry.slot,
        slot_count = entry.slot_count,
        confirmed_at = entry.confirmed_at,
    }
    return true
end

local function find_learned(pool, revision, host)
    local by_revision = learned[pool]
    local by_host = by_revision and by_revision[revision]
    return by_host and by_host[host] or nil
end

local function parse_persistent_snapshot(content)
    if type(content) ~= "string"
        or #content == 0
        or #content > PERSISTENT_MAX_BYTES
        or string.sub(content, -1) ~= "\n" then
        return nil
    end

    local lines = {}
    for line in string.gmatch(content, "([^\n]*)\n") do
        lines[#lines + 1] = line
    end
    if #lines < 2 then
        return nil
    end

    local header = split_exact(lines[1], "\t")
    if #header ~= 4 or header[1] ~= PERSISTENT_MAGIC then
        return nil
    end
    local sequence = parse_decimal(header[2], 0, 9007199254740991)
    local written_at = parse_decimal(header[3], 1, 9007199254740991)
    local declared_count =
        parse_decimal(header[4], 0, PERSISTENT_MAX_RECORDS)
    if not sequence or not written_at or not declared_count then
        return nil
    end

    local entries = {}
    local seen = {}
    local row_count = 0
    for index = 2, #lines - 1 do
        local fields = split_exact(lines[index], "\t")
        if #fields ~= 7 or fields[1] ~= "S" then
            return nil
        end
        local pool = hex_decode(fields[2], MAX_POOL_KEY_BYTES)
        local revision = fields[3]
        local host = hex_decode(fields[4], PERSISTENT_MAX_HOST_KEY_BYTES)
        local slot = parse_decimal(fields[5], 1, MAX_SLOT)
        local slot_count = parse_decimal(fields[6], 1, MAX_SLOT)
        local confirmed_at =
            parse_decimal(fields[7], 1, 9007199254740991)
        if not pool or not ELIGIBLE_PERSISTENT_POOLS[pool]
            or not valid_revision(revision)
            or not host or not valid_host_key(host)
            or not slot or not slot_count or slot > slot_count
            or not confirmed_at then
            return nil
        end
        row_count = row_count + 1
        local unique = pool .. "\0" .. revision .. "\0" .. host
        if seen[unique] then
            return nil
        end
        seen[unique] = true
        entries[#entries + 1] = {
            pool = pool,
            revision = revision,
            host = host,
            slot = slot,
            slot_count = slot_count,
            confirmed_at = confirmed_at,
        }
    end

    local ending = split_exact(lines[#lines], "\t")
    local end_sequence = #ending == 3
        and parse_decimal(ending[2], 0, 9007199254740991) or nil
    local end_count = #ending == 3
        and parse_decimal(ending[3], 0, PERSISTENT_MAX_RECORDS) or nil
    if #ending ~= 3 or ending[1] ~= "END"
        or end_sequence ~= sequence
        or end_count ~= declared_count
        or row_count ~= declared_count then
        return nil
    end
    return {
        sequence = sequence,
        written_at = written_at,
        entries = entries,
    }
end

local function read_persistent_slot(slot)
    local handle = io.open(persistent_path(slot), "rb")
    if not handle then
        return false, nil
    end
    local content = handle:read(PERSISTENT_MAX_BYTES + 1)
    handle:close()
    if type(content) ~= "string" or #content > PERSISTENT_MAX_BYTES then
        return true, nil
    end
    return true, parse_persistent_snapshot(content)
end

local function activate_persistent_time_if_ready()
    if state.persistent_disabled or state.persistent_time_ready then
        return state.persistent_time_ready
    end
    local now = credible_unix()
    if not now then
        return false
    end

    local selected = pending_persistent_snapshot
    if selected and selected.written_at
            > now + PERSISTENT_FUTURE_SKEW_SECONDS then
        return false
    end

    state.persistent_time_ready = true
    pending_persistent_snapshot = nil
    if selected then
        state.persistent_last_write_unix = selected.written_at
        learned = {}
        for _, entry in ipairs(selected.entries) do
            if entry.confirmed_at
                    <= now + PERSISTENT_FUTURE_SKEW_SECONDS
                and now <= entry.confirmed_at
                    + PERSISTENT_EXPIRY_SECONDS then
                put_learned(entry)
            end
        end
    end
    return true
end

local function load_persistent_state()
    if state.persistent_disabled then
        return
    end
    local zero_exists, zero = read_persistent_slot(0)
    local one_exists, one = read_persistent_slot(1)
    if not zero_exists or not one_exists then
        disable_persistence(nil)
        return
    end
    local selected = zero
    if one and (not selected or one.sequence > selected.sequence) then
        selected = one
    end
    if not selected then
        activate_persistent_time_if_ready()
        return
    end
    -- Preserve the highest structurally valid sequence even before NTP.  This
    -- prevents a pre-sync write from restarting at sequence 1 and leaving an
    -- older, numerically newer buffer to win on the next process start.
    state.persistent_sequence = selected.sequence
    pending_persistent_snapshot = selected
    -- Until the wall clock is trustworthy, exact revision and slot-count
    -- matches may use the structurally valid snapshot as an advisory seed.
    for _, entry in ipairs(selected.entries) do
        put_learned(entry)
    end
    activate_persistent_time_if_ready()
end

local function read_process_generation()
    local handle = io.open("/proc/self/stat", "r")
    if not handle then
        return nil, nil
    end
    local line = handle:read("*l")
    handle:close()
    if type(line) ~= "string" then
        return nil, nil
    end

    -- /proc/PID/stat uses "pid (comm) field3 ... field22".  %b() handles
    -- parentheses inside comm; after the closing parenthesis starttime is the
    -- twentieth whitespace-delimited field.
    local pid_text, rest = string.match(line, "^(%d+)%s+%b()%s+(.+)$")
    if not pid_text or not rest then
        return nil, nil
    end
    local fields = {}
    for field in string.gmatch(rest, "%S+") do
        fields[#fields + 1] = field
        if #fields >= 20 then
            break
        end
    end
    local pid = tonumber(pid_text)
    local start_ticks = tonumber(fields[20])
    if not integer_in_range(pid, 1, 2147483647)
        or not integer_in_range(start_ticks, 1, 9007199254740991) then
        return nil, nil
    end
    return pid, start_ticks
end

local function hex_encode(value)
    return (string.gsub(value, ".", function(character)
        return string.format("%02x", string.byte(character))
    end))
end

local function valid_pool_key(value)
    if type(value) ~= "string"
        or #value == 0
        or #value > MAX_POOL_KEY_BYTES then
        return false
    end
    for index = 1, #value do
        local byte = string.byte(value, index)
        if byte < 0x21 or byte > 0x7e then
            return false
        end
    end
    return true
end

local function histogram_add(histogram, value)
    histogram[value] = (histogram[value] or 0) + 1
end

local function render_histogram(histogram)
    local keys = {}
    for value in pairs(histogram) do
        keys[#keys + 1] = value
    end
    table.sort(keys)
    local fields = {}
    for _, value in ipairs(keys) do
        fields[#fields + 1] = string.format(
            "%.0f=%.0f", value, histogram[value])
    end
    return table.concat(fields, ",")
end

local function plan_strategy_count(desync)
    if type(desync) ~= "table" or type(desync.plan) ~= "table" then
        return nil
    end
    local unique = {}
    local count = 0
    local maximum = 0
    for _, instance in pairs(desync.plan) do
        local value = type(instance) == "table"
            and type(instance.arg) == "table"
            and instance.arg.strategy or nil
        if value ~= nil then
            local slot = tonumber(value)
            if not integer_in_range(slot, 1, MAX_SLOT) then
                return nil
            end
            if not unique[slot] then
                unique[slot] = true
                count = count + 1
                if slot > maximum then
                    maximum = slot
                end
            end
        end
    end
    if count == 0 or count ~= maximum then
        return nil
    end
    return count
end

local function rotator_identity(desync)
    if type(desync) ~= "table" or type(desync.arg) ~= "table" then
        return nil
    end
    local pool = desync.arg.key
    if type(pool) ~= "string" or #pool == 0 then
        pool = desync.func_instance
    end
    local revision = desync.arg.kpbr_rev
    if not ELIGIBLE_PERSISTENT_POOLS[pool]
        or not valid_revision(revision) then
        return nil
    end

    local generator = standard_hostkey
    if desync.arg.hostkey ~= nil then
        generator = _G[desync.arg.hostkey]
    end
    if type(generator) ~= "function" then
        return nil
    end
    local ok, host = pcall(generator, desync)
    if not ok or not valid_host_key(host) then
        return nil
    end
    return pool, revision, host
end

local upstream_automate_host_record = nil
local upstream_standard_success_detector = nil

local function learned_slot(pool, revision, host, slot_count)
    if not valid_revision(revision) then return end
    local entry = find_learned(pool, revision, host)
    local now = credible_unix()
    if not entry or not slot_count
        or entry.slot_count ~= slot_count
        or not integer_in_range(entry.slot, 1, slot_count) then
        return
    end
    if state.persistent_time_ready
        and (not now
            or now > entry.confirmed_at + PERSISTENT_EXPIRY_SECONDS
            or entry.confirmed_at
                > now + PERSISTENT_FUTURE_SKEW_SECONDS) then
        return
    end
    return entry.slot
end

local function restore_learned_selection(desync, host_record)
    if type(host_record) ~= "table" or host_record.nstrategy ~= nil then return end
    local pool, revision, host = rotator_identity(desync)
    if pool then
        host_record.nstrategy = learned_slot(pool, revision, host, plan_strategy_count(desync))
    end
end

local function remember_success(pool, revision, host, slot_count, host_record)
    if state.persistent_disabled
        or not state.persistent_time_ready
        or not ELIGIBLE_PERSISTENT_POOLS[pool]
        or not valid_revision(revision) or not valid_host_key(host) then
        return
    end
    if not slot_count then return end
    local slot = type(host_record) == "table" and host_record.nstrategy or nil
    if not integer_in_range(slot, 1, slot_count) then
        return
    end
    local now = credible_unix()
    if not now then
        return
    end

    local existing = find_learned(pool, revision, host)
    local changed = not existing
        or existing.slot ~= slot
        or existing.slot_count ~= slot_count
    local refresh = existing
        and now >= existing.confirmed_at
            + PERSISTENT_SAME_SLOT_REFRESH_SECONDS
    if not changed and not refresh then
        return
    end
    if not put_learned({
        pool = pool,
        revision = revision,
        host = host,
        slot = slot,
        slot_count = slot_count,
        confirmed_at = now,
    }) then return end
    if not state.persistent_first_dirty_unix then
        state.persistent_first_dirty_unix = now
    end
end

local function mark_learned_success(desync)
    local pool, revision, host = rotator_identity(desync)
    if pool and upstream_automate_host_record then
        remember_success(pool, revision, host, plan_strategy_count(desync),
            upstream_automate_host_record(desync))
    end
end

local function install_persistence_hooks()
    if type(automate_host_record) ~= "function"
        or type(standard_success_detector) ~= "function" then
        disable_persistence(nil)
        return
    end
    upstream_automate_host_record = automate_host_record
    upstream_standard_success_detector = standard_success_detector

    automate_host_record = function(desync)
        local ls = desync.track and desync.track.lua_state
        local video = ls and ls.kpbr_video
        if video and video.key == desync.arg.key then return video.host end
        local host_record = upstream_automate_host_record(desync)
        pcall(restore_learned_selection, desync, host_record)
        return host_record
    end

    standard_success_detector = function(desync, connection_record)
        -- TLS acknowledgements / a few QUIC replies are not a video transfer.
        if connection_record and connection_record.kpbr_measured then return false end
        local succeeded =
            upstream_standard_success_detector(desync, connection_record)
        if succeeded then
            pcall(mark_learned_success, desync)
        end
        return succeeded
    end
    local confirmed_tcp_success = keen_pbr_tcp_success_detector
    keen_pbr_tcp_success_detector = function(desync, connection_record)
        if connection_record and connection_record.kpbr_measured then return false end
        local succeeded = confirmed_tcp_success(desync, connection_record)
        if succeeded then pcall(mark_learned_success, desync) end
        return succeeded
    end
end

local function collect_snapshot()
    local pools = {}
    local visited_pools = 0
    local visited_targets = 0
    local tracked_total = 0
    local truncated = false
    local stop = false

    if autostate ~= nil and type(autostate) ~= "table" then
        return pools, tracked_total, true
    end

    for pool_key, host_table in pairs(autostate or {}) do
        visited_pools = visited_pools + 1
        if visited_pools > MAX_POOLS then
            truncated = true
            break
        end

        if valid_pool_key(pool_key) and type(host_table) == "table" then
            local pool = {
                key = pool_key,
                tracked = 0,
                slots = {},
                slot_counts = {},
                failures = {},
            }
            for _, host_record in pairs(host_table) do
                visited_targets = visited_targets + 1
                if visited_targets > MAX_TARGETS then
                    truncated = true
                    stop = true
                    break
                end

                if type(host_record) == "table" then
                    local active_slot = host_record.nstrategy
                    local slot_count = host_record.ctstrategy
                    local pending_failures = host_record.failure_counter or 0
                    if integer_in_range(active_slot, 1, MAX_SLOT)
                        and integer_in_range(slot_count, 1, MAX_SLOT)
                        and active_slot <= slot_count
                        and integer_in_range(
                            pending_failures, 0, MAX_PENDING_FAILURES) then
                        histogram_add(pool.slots, active_slot)
                        histogram_add(pool.slot_counts, slot_count)
                        histogram_add(pool.failures, pending_failures)
                        pool.tracked = pool.tracked + 1
                        tracked_total = tracked_total + 1
                    else
                        truncated = true
                    end
                else
                    truncated = true
                end
            end
            if pool.tracked > 0 then
                pools[#pools + 1] = pool
            end
        else
            truncated = true
        end

        if stop then
            break
        end
    end

    table.sort(pools, function(left, right)
        return left.key < right.key
    end)
    return pools, tracked_total, truncated
end

local function write_checked(handle, text)
    local ok, error_message = handle:write(text)
    if not ok then
        error(error_message or "snapshot write failed")
    end
end

local function write_snapshot()
    -- nfqws2 initializes Lua before daemonizing. Re-read the generation for
    -- every publication so the first timer run after fork is fenced to the
    -- long-lived child rather than the short-lived parent.
    local pid, start_ticks = read_process_generation()
    if not pid or not start_ticks then
        error("cannot read /proc/self/stat")
    end
    local pools, tracked_total, truncated = collect_snapshot()
    state.sequence = state.sequence + 1
    local sequence = state.sequence
    local path = string.format(
        "%s/rotator-state.%d", state.directory, sequence % 2)
    local handle, open_error = io.open(path, "w")
    if not handle then
        error(open_error or "cannot open snapshot")
    end

    local ok, write_error = pcall(function()
        write_checked(handle, string.format(
            "V1\t%.0f\t%.0f\t%.0f\t%.0f\t%d\n",
            sequence,
            pid,
            start_ticks,
            os.time(),
            truncated and 1 or 0))
        for _, pool in ipairs(pools) do
            write_checked(handle, string.format(
                "P\t%s\t%.0f\t%s\t%s\t%s\n",
                hex_encode(pool.key),
                pool.tracked,
                render_histogram(pool.slots),
                render_histogram(pool.slot_counts),
                render_histogram(pool.failures)))
        end
        write_checked(handle, string.format(
            "END\t%.0f\t%.0f\t%.0f\n",
            sequence,
            #pools,
            tracked_total))
        local flushed, flush_error = handle:flush()
        if not flushed then
            error(flush_error or "snapshot flush failed")
        end
    end)
    local closed, close_error = handle:close()
    if not ok then
        error(write_error)
    end
    if not closed then
        error(close_error or "snapshot close failed")
    end
end

local function collect_persistent_entries(now)
    local entries = {}
    for pool, by_revision in pairs(learned) do
        if ELIGIBLE_PERSISTENT_POOLS[pool]
            and type(by_revision) == "table" then
            for revision, by_host in pairs(by_revision) do
                if valid_revision(revision) and type(by_host) == "table" then
                    for host, entry in pairs(by_host) do
                        if valid_host_key(host)
                            and type(entry) == "table"
                            and integer_in_range(entry.slot, 1, MAX_SLOT)
                            and integer_in_range(
                                entry.slot_count, 1, MAX_SLOT)
                            and entry.slot <= entry.slot_count
                            and integer_in_range(
                                entry.confirmed_at, 1, 9007199254740991)
                            and now <= entry.confirmed_at
                                + PERSISTENT_EXPIRY_SECONDS then
                            entries[#entries + 1] = {
                                pool = pool,
                                revision = revision,
                                host = host,
                                slot = entry.slot,
                                slot_count = entry.slot_count,
                                confirmed_at = entry.confirmed_at,
                            }
                        end
                    end
                end
            end
        end
    end

    -- Keep the most recently confirmed records if the fixed bound is reached.
    table.sort(entries, function(left, right)
        return learned_precedes(
            left.confirmed_at, left.pool, left.revision, left.host,
            right.confirmed_at, right.pool, right.revision, right.host)
    end)
    while #entries > PERSISTENT_MAX_RECORDS do
        table.remove(entries)
    end

    -- Stable ordering prevents logically identical batches from producing
    -- different bytes.
    table.sort(entries, function(left, right)
        if left.pool ~= right.pool then
            return left.pool < right.pool
        end
        if left.revision ~= right.revision then
            return left.revision < right.revision
        end
        return left.host < right.host
    end)
    return entries
end

local function replace_learned(entries)
    learned = {}
    for _, entry in ipairs(entries) do
        put_learned(entry)
    end
end

local function render_persistent_snapshot(sequence, now, entries)
    local lines = {
        string.format(
            "%s\t%.0f\t%.0f\t%d",
            PERSISTENT_MAGIC, sequence, now, #entries),
    }
    for _, entry in ipairs(entries) do
        lines[#lines + 1] = string.format(
            "S\t%s\t%s\t%s\t%.0f\t%.0f\t%.0f",
            hex_encode(entry.pool),
            entry.revision,
            hex_encode(entry.host),
            entry.slot,
            entry.slot_count,
            entry.confirmed_at)
    end
    lines[#lines + 1] =
        string.format("END\t%.0f\t%d", sequence, #entries)
    return table.concat(lines, "\n") .. "\n"
end

local function write_persistent_if_due()
    if state.persistent_disabled
        or not state.persistent_time_ready
        or not state.persistent_first_dirty_unix then
        return
    end
    local now = credible_unix()
    if not now then
        return
    end
    if now < state.persistent_first_dirty_unix then
        state.persistent_first_dirty_unix = now
        return
    end
    if now - state.persistent_first_dirty_unix
        < PERSISTENT_DIRTY_DEBOUNCE_SECONDS then
        return
    end
    if state.persistent_last_write_unix
        and now < state.persistent_last_write_unix
            + PERSISTENT_WRITE_INTERVAL_SECONDS then
        return
    end

    local sequence = state.persistent_sequence + 1
    if sequence > 9007199254740991 then
        sequence = 1
    end
    local entries = collect_persistent_entries(now)
    local path = persistent_path(sequence % 2)

    -- The package pre-creates both leaves. Refuse to create a new path: the
    -- parent remains non-writable to the nfqws2 user by design.
    local existing = io.open(path, "rb")
    if not existing then
        error("learned-state slot is unavailable")
    end
    existing:close()

    local handle, open_error = io.open(path, "w")
    if not handle then
        error(open_error or "cannot open learned-state slot")
    end
    local ok, write_error = pcall(function()
        write_checked(
            handle,
            render_persistent_snapshot(sequence, now, entries))
        local flushed, flush_error = handle:flush()
        if not flushed then
            error(flush_error or "learned-state flush failed")
        end
    end)
    local closed, close_error = handle:close()
    if not ok then
        error(write_error)
    end
    if not closed then
        error(close_error or "learned-state close failed")
    end

    state.persistent_sequence = sequence
    state.persistent_last_write_unix = now
    state.persistent_first_dirty_unix = nil
    replace_learned(entries)
end

local function disable_telemetry(message)
    if state.disabled then
        return
    end
    state.disabled = true
    log_error(message)
    if type(timer_del) == "function" then
        pcall(timer_del, TIMER_NAME)
    end
end

-- keen-pbr:idle-video-v1
local start_activity
function keen_pbr_rotator_telemetry_timer()
    if state.disabled then
        return
    end
    local ok, error_message = pcall(write_snapshot)
    if not ok then
        disable_telemetry(error_message)
        return
    end
    -- This callback runs after daemonisation. Even on a quiet LAN the panel
    -- needs snapshots stamped with the child PID, not the pre-fork parent.
    pcall(start_activity)
    if not state.persistent_disabled then
        local persisted, persistence_error = pcall(function()
            activate_persistent_time_if_ready()
            write_persistent_if_due()
        end)
        if not persisted then
            disable_persistence(persistence_error)
        end
    end
end

-- A QUIC reply proves reachability, not video delivery. Match the LAN tuple
-- on the Initial or the post-DNAT reply. The daemon samples kernel counters
-- off the packet path; neither process changes accounting or queue ranges.
local watches, recent, serial, timer_started, dirty = {}, {}, 0, false, false
local generation
local function event(pool, server, protocol, slot, next_slot, reason, bytes)
    if type(server) ~= "string" or not server:match("^[%x:.]+$") then return end
    if type(pool) ~= "string" or not pool:match("^[%w_%-]+$") then return end
    table.insert(recent, 1, table.concat({os.time(), pool, server, protocol,
        slot, next_slot, reason, bytes or 0}, " "))
    recent[33], dirty = nil, true
end

start_activity = function()
    if timer_started or not state.directory then return end
    local pid, ticks = read_process_generation()
    if not pid then return end
    generation = string.format("%.0f-%.0f", pid, ticks)
    timer_set("keen_pbr_video", "keen_pbr_video_timer", 1000, false, nil)
    timer_started = true
end

-- Per-device YouTube lab. The root-owned mailbox is a short lease, not a
-- configuration file. No firewall or shared circular state is changed by a
-- candidate. Only plain, bounded observations cross the process boundary.
local function current_slot(w)
    local h,c=w.host,w.connection
    return c and not c.nocheck and not h.retired and h.nstrategy==w.slot and (h.kpbr_epoch or 0)==w.epoch
end

local function bind_video(w,h,c,revision)
    c.video_id=w.id
    w.host,w.connection,w.slot,w.epoch,w.revision=h,c,c.kpbr_slot,c.kpbr_epoch,revision
end

local finish_video

local cdn = {}
do
    local endpoints, trial, ack, last_report = {}, nil, 0, 0
    local function uptime()
        local f = io.open("/proc/uptime", "r")
        if not f then return end
        local seconds = tonumber(f:read(32):match("^([%d.]+)"))
        f:close()
        if seconds then return math.floor(seconds * 1000) end
    end
    local function google(host)
        return type(host) == "string" and #host <= 253 and
            (host == "googlevideo.com" or host:match("^[%w%.%-]+%.googlevideo%.com$"))
    end
    local function alive(t, ms)
        return t and ms and ms >= t.id and ms < t.deadline and not t.ended
    end
    local function finish(t, stage)
        t.stage, t.ended = stage, true
    end
    local function best(t)
        local winner, delay = -1, math.huge
        for v, s in pairs(t.scores) do
            if s.good >= 2 and s.bad == 0 then
                local avg = s.delay / s.good
                if avg < delay or (avg == delay and v < winner) then
                    winner, delay = v, avg
                end
            end
        end
        return winner
    end
    local function advance(t, outcome)
        local s = t.scores[t.variant]
        s[outcome] = s[outcome] + 1
        if outcome == "good" then s.delay = s.delay + t.delay end
        t.winner = best(t)
        if t.mode == "window" or (outcome=="good" and s.good==1 and s.bad==0) then
            -- Recheck a promising variant immediately: a five-minute lease
            -- may not be long enough for two passes through a large pool.
            t.stage = "ready"
        else
            t.index = t.index % #t.order + 1
            t.variant = t.order[t.index]
            t.stage = "ready"
            -- Compare repeated attempts. Never install the winner globally.
            if t.index == 1 and t.winner >= 0 then
                t.stage, t.variant = "winner", t.winner
            end
        end
        t.round = t.round + 1
        t.delay, t.bytes, t.growth, t.flow, t.tap, t.notice, t.failed = -1, 0, 0, nil, nil, nil,nil
    end
    local function begin(e, mode, id)
        local order = {e.base}
        if e.proto == "tcp" and not e.server:find(":",1,true) then
            order[#order+1] = 0 -- wssize + multidisorder
        elseif mode == "window" then return end
        for i=1,e.count do if i ~= e.base then order[#order+1] = i end end
        local scores = {}
        for _,v in ipairs(order) do scores[v] = {good=0,bad=0,skipped=0,delay=0} end
        trial = {id=id, deadline=id+300000, key=e.key, mode=mode, round=1,
            index=1, order=order, scores=scores, variant=mode=="window" and 0 or order[1],
            stage="ready", delay=-1, bytes=0, growth=0, winner=-1}
    end
    local function mailbox(ms)
        local f = io.open("/var/run/keen-pbr-cdn-control", "r")
        if not f then return end
        local raw = f:read(256) or ""
        f:close()
        local gen, seq, op, args = raw:match("^([%d%-]+) (%d+) (%a+) (.-)\n$")
        seq = tonumber(seq)
        if gen ~= generation or not ms or not seq or seq <= ack or seq > ms+20 then return end
        ack = seq
        if ms-seq > 5000 and op ~= "stop" then return end
        local t = trial
        if op == "start" and not alive(t,ms) then
            local key, mode = args:match("^(.+) (%a+)$")
            if endpoints[key] and (mode=="window" or mode=="auto") then begin(endpoints[key],mode,seq) end
            return
        end
        local id, round = args:match("^(%d+) (%d+)$")
        if not alive(t,ms) or tonumber(id) ~= t.id then return end
        if op=="stop" then finish(t,"stopped"); return end
        if tonumber(round) ~= t.round then return end
        if op=="play" and t.stage=="ready" then
            t.stage, t.tap = "starting", seq
        elseif op=="frame" and t.stage=="starting" then
            -- A later connection must never get credit for a frame that
            -- appeared on a different CDN or on an already open stream.
            if not t.flow or t.flow>seq then advance(t,"skipped")
            else t.delay, t.stage = seq-t.tap, "frame" end
        elseif op=="stable" and t.stage=="frame" and seq-t.tap-t.delay>=10000 and t.growth==2 then
            advance(t,"good")
        elseif op=="stall" and t.tap then
            advance(t,t.flow and "bad" or "skipped")
        end
    end

    local function count(map)
        local n=0
        for _ in pairs(map) do n=n+1 end
        return n
    end
    -- General pools (notably ver8 TCP) otherwise key every CDN by the
    -- same second-level domain. Keep their video state out of normal traffic.
    -- The bounded table is shared by clients, never across IPs or transports.
    local video_hosts = {}
    -- Older ver8 profiles do not carry kpbr_rev on tcp_general. Fingerprint
    -- their ordered plan, not just its length. This is a cache discriminator,
    -- not a signature. Never persist an opaque/unknown plan across restarts.
    local function plan_revision(d)
        if valid_revision(d.arg.kpbr_rev) then return d.arg.kpbr_rev end
        local x,y=17,31
        local function mix(s)
            for i=1,#s do
                local b=s:byte(i)
                x=(x*131+b)%2147483647
                y=(y*257+b)%2147483629
            end
        end
        mix(d.arg.key)
        if #d.plan==0 or #d.plan>128 then return end
        for _,instance in ipairs(d.plan) do
            local name=instance.func_instance or instance.func
            if type(name)~="string" or type(instance.arg)~="table" then return end
            mix("\0"..name)
            local fields={}
            for key,v in pairs(instance.arg) do
                local kind=type(v)
                if type(key)~="string" or (kind~="string" and kind~="number" and kind~="boolean") then
                    return
                end
                fields[#fields+1]=key.."="..tostring(v)
            end
            table.sort(fields)
            mix("\0"..table.concat(fields,"\0"))
        end
        return string.format("%08x%08x",x,y)
    end

    local function video_policy(d,e,now)
        local a,ls=d.arg,d.track.lua_state
        if ls.kpbr_video or ls.kpbr_cdn_seen or ls.kpbr_lab or
            not upstream_automate_host_record or e.count<2 then return end
        if a.key=="yt_quic" then return end -- already has a per-IP learner
        if a.success_detector and a.success_detector~="keen_pbr_tcp_success_detector"
            and a.success_detector~="standard_success_detector" then return end
        for _,item in pairs(d.plan) do
            if item.arg and item.arg.final then return end
        end
        local pool=e.proto=="tcp" and "gv_tcp" or "yt_quic"
        local rev=plan_revision(d)
        local id=table.concat({a.key,rev or "-",e.count,e.server}," ")
        local h=video_hosts[id]
        if not h then
            if count(video_hosts)>=64 then
                local victim,oldest
                for key,item in pairs(video_hosts) do
                    if not oldest or item.seen<oldest then victim,oldest=key,item.seen end
                end
                video_hosts[victim].retired=true
                video_hosts[victim]=nil
            end
            local slot=learned_slot(pool,rev,e.server,e.count)
            h={nstrategy=slot or 1,kpbr_good=slot}
            video_hosts[id]=h
        end
        h.seen=now
        ls.kpbr_video={key=a.key,host=h,pool=pool,revision=rev}
        -- A SYN may have gone through another pool before SNI was known.
        -- Never transfer that slot or its failure counter to the video host.
        local c=automate_conn_record(d)
        c.kpbr_slot,c.kpbr_epoch=nil,nil
    end

    local function expire(e,now)
        if now < e.seen or now-e.seen >= 900 then return true end
        if now >= e.until_time then e.until_time=0 end
        if now-e.first_failure > 120 then e.failures=0 end
        return false
    end
    -- Passive startup history is deliberately separate from trials and from
    -- circular's decisions. Never retain the connection/packet or a URL.
    local history, cursor = {}, 0
    -- Do not let a malformed SNI invalidate every other row in the snapshot.
    -- This filter is confined to the optional observer, not strategy selection.
    local function trace_host(name)
        if not name or #name>253 or name:find("..",1,true) or name:sub(1,1)=="." then return end
        for label in name:gmatch("[^.]+") do
            if #label>63 or label:sub(1,1)=="-" or label:sub(-1)=="-" then return end
        end
        return name
    end
    local function trace_line(w, reason, now)
        local age=now-w.since
        if age<0 or age>95 then return end
        local rx=w.bytes or 0
        local tx=(w.packets or 0)-(w.sent or 0)
        local status=reason or (w.last and "sampling" or "waiting")
        if status=="small_replies" and rx==0 then status="no_rx" end
        if not reason and w.last and now-w.last>4 then status="unknown" end
        if status=="sampling" and w.quiet then status="trickle" end
        return table.concat({w.id,w.endpoint.key,w.variant,w.name,w.since,now,
            w.last or 0,w.base or 0,rx,tx,w.retries,w.first32 or -1,status}," ")
    end
    local function record(w,reason,now)
        if not w.name then return end
        local line=trace_line(w,reason,now)
        if line then
            cursor=cursor%64+1
            history[cursor]={time=now,line=line}
        end
    end
    local function history_tick(now,publish)
        local lines={generation.." "..now}
        for i,row in pairs(history) do
            if now<row.time or now-row.time>=900 then history[i]=nil
            else lines[#lines+1]=row.line end
        end
        for _,w in pairs(watches) do
            if w.endpoint and not w.session and w.name then
                lines[#lines+1]=trace_line(w,nil,now)
            end
        end
        publish("video-history-v1",table.concat(lines,"\n").."\n")
    end
    function cdn.tick(now,publish)
        local ms=uptime()
        for k,e in pairs(endpoints) do
            if expire(e,now) then endpoints[k]=nil end
        end
        local previous=ack
        mailbox(ms)
        local t=trial
        if t and not t.ended then
            if not alive(t,ms) then finish(t,"expired")
            elseif t.tap and ms-t.tap>=45000 then
                advance(t,t.failed and t.growth==0 and "bad" or "skipped")
            end
        end
        if t and t.ended and (not ms or ms-t.id>1200000) then trial,t=nil,nil end
        if not t and ack==previous and now>=last_report and now-last_report<4 then return end
        last_report=now
        local rows={generation.." "..now.." "..ack}
        for _,e in pairs(endpoints) do
            rows[#rows+1]=table.concat({"E",e.key,e.variant,e.count,e.bytes,e.elapsed,
                e.reason,e.failures,math.max(0,e.until_time-now),e.seen}," ")
        end
        if t then
            local left=alive(t,ms) and math.ceil((t.deadline-ms)/1000) or 0
            local proof=t.flow and "observed" or t.notice or "waiting"
            local ready=t.stage=="frame" and t.growth==2 and ms-t.tap-t.delay>=10000
            rows[#rows+1]=table.concat({"T",t.key,t.id,t.round,t.mode,t.variant,
                t.stage,left,t.delay,t.bytes,t.growth,t.winner,proof,ready and 1 or 0}," ")
            for v,s in pairs(t.scores) do
                rows[#rows+1]=table.concat({"R",v,s.good,s.bad,s.skipped,s.delay}," ")
            end
        end
        publish("cdn-v1",table.concat(rows,"\n").."\n")
        pcall(history_tick,now,publish)
    end

    -- Never turn a missing sample into a failure. Independent attempts must
    -- agree; an older delayed timeout cannot undo later positive evidence.
    function cdn.result(w,reason,now)
        local e=w.endpoint
        if not e or endpoints[e.key]~=e or now<w.since or now-w.since>95 then return end
        local bytes=w.bytes or 0
        if reason and not w.session then pcall(record,w,reason,now) end
        if w.id>=e.latest then
            e.bytes,e.elapsed,e.seen,e.variant=bytes,math.max(0,now-w.since),now,w.variant
            e.reason=reason or (w.last and "sampling" or "waiting")
        end
        local t=trial
        if t and t.tap and w.session==t.id and w.round==t.round and not t.ended then
            t.bytes=math.max(t.bytes,bytes)
            t.growth=math.max(t.growth,reason=="growth" and 2 or w.checkpoint and 1 or 0)
            if reason=="tls_timeout" or reason=="small_replies" or reason=="stalled" then t.failed=true end
        end
        if w.session or w.id<e.success then return end
        if reason=="growth" then
            e.failures,e.until_time,e.success=0,0,w.id
        elseif reason=="small_replies" or reason=="tls_timeout" or reason=="stalled" or reason=="slow_start" then
            if e.failures==0 or now-e.first_failure>120 then
                e.first_failure,e.failures=now,0
            end
            e.failures=e.failures+1
            if e.failures>=2 then e.until_time=now+900 end
        end
    end
    local function lan4(ip)
        local a,b=ip:match("^(%d+)%.(%d+)%.")
        a,b=tonumber(a),tonumber(b)
        return a==10 or (a==172 and b>=16 and b<=31) or (a==192 and b==168)
    end
    local function distinct_peer(client,server)
        -- Never offer a public NAT source as if it identified a single
        -- household device. IPv6 tests use the full unicast address, no /64.
        if client:find(":",1,true) then
            return (client:match("^[23]") or client:match("^f[cd]")) and server:match("^[23]")
        end
        local a,b=server:match("^(%d+)%.(%d+)%.")
        a,b=tonumber(a),tonumber(b)
        return lan4(client) and a and a>0 and a<224 and a~=127 and not lan4(server)
            and not (a==169 and b==254) and not (a==100 and b>=64 and b<=127)
    end
    local function peer(d)
        local ip=d.dis.ip or d.dis.ip6
        if not ip or not d.outgoing or not d.track or not d.track.lua_state then return end
        local tcp,udp=d.dis.tcp,d.dis.udp
        if not ((tcp and tcp.th_dport==443) or (udp and udp.uh_dport==443)) then return end
        local client,server=ntop(ip.ip_src or ip.ip6_src),host_ip(d)
        if not client or not server or client==server or not distinct_peer(client,server) then return end
        local proto=tcp and "tcp" or "udp"
        local pool=d.arg.key=="quic_general" and "yt_quic" or d.arg.key
        return client,server,proto,client.." "..server.." "..proto.." "..(pool or "")
    end

    -- Only the dedicated, reset-enabled Googlevideo TCP pool opts in.
    -- The timer holds a numeric id, not a connection or a ClientHello.
    local function disarm(w)
        if not w.retry then return end
        w.retry=nil
        pcall(timer_del,"keen_pbr_tls_"..w.id)
    end

    local function arm(w,d,a)
        if not w.connection or w.pool~="gv_tcp" or a.reset~="1" or not a.kpbr_tls_ms
            or not w.seq or not w.ack or w.host.kpbr_pause or w.host.ctstrategy<2
            or not current_slot(w) or d.l7payload~="tls_client_hello"
            or (d.replay and d.replay_piece~=1) or pos_get(d,"s")~=1
            or bitand(d.dis.tcp.th_flags or 0,16)==0
            or bitand(d.dis.tcp.th_flags,1)~=0 or bitand(d.dis.tcp.th_flags,4)~=0
            or type(rawsend_dissect)~="function" or type(timer_del)~="function" then return end
        local delay=tonumber(a.kpbr_tls_ms)
        if not delay or delay<400 or delay>2000 or delay%1~=0 then return end
        local now=uptime()
        if not now or now<(w.host.kpbr_retry_after or 0) then return end

        -- Match the stock reset direction, without copying TLS data/options.
        local reset={tcp=deepcopy(d.dis.tcp)}
        if d.dis.ip then
            reset.ip=deepcopy(d.dis.ip)
            reset.ip.ip_ttl=64
        else
            reset.ip6=deepcopy(d.dis.ip6)
            reset.ip6.ip6_flow=0x60000000
        end
        dis_reverse(reset)
        reset.tcp.th_flags,reset.tcp.th_win,reset.tcp.options=TH_RST,0,nil
        timer_set("keen_pbr_tls_"..w.id,"keen_pbr_tls_retry",delay,true,w.id)
        w.retry={dis=reset,ifout=d.ifin,deadline=now+delay}
    end

    function keen_pbr_tls_retry(name,id)
        local w=watches[id]
        local r=w and w.retry
        if not r or name~="keen_pbr_tls_"..id then return end
        w.retry=nil
        local now=uptime()
        if not now or now>r.deadline+250 or w.closed or w.reply or (w.bytes or 0)>=2048
            or w.endpoint.latest~=id or w.host.kpbr_pause or not current_slot(w)
            or now<(w.host.kpbr_retry_after or 0) then return end
        local ok,sent=pcall(rawsend_dissect,r.dis,{ifout=r.ifout})
        if not ok or not sent then return end
        -- One quick retry, then allow the next handshake its normal window.
        -- This is a local decision, NOT evidence for the IP registry.
        w.host.kpbr_retry_after=now+10000
        watches[id]=nil
        cdn.result(w,"tls_retry",os.time())
        finish_video(w,"tls_retry")
    end

    local function watch(d,e,v,t,pool_args)
        local ls=d.track.lua_state
        if ls.kpbr_cdn_seen then return end
        ls.kpbr_cdn_seen=true
        local tcp=d.dis.tcp
        local port=tcp and tcp.th_sport or d.dis.udp.uh_sport
        if not port or count(watches)>=64 then return end
        serial=serial+1
        local w={id=serial,endpoint=e,variant=v,since=os.time(),server=e.server,
            name=trace_host(d.track.hostname),
            tuple=e.client.." "..port.." "..e.server..(tcp and " tcp" or ""),
            seq=tcp and tcp.th_seq,ack=tcp and tcp.th_ack,retries=0}
        if t then
            w.session,w.round=t.id,t.round
            t.flow=t.flow or uptime()
        end
        watches[serial],ls.kpbr_cdn_id,e.latest=w,serial,serial
        -- The reply may never hit NFQUEUE. Bind the same ordinary learner
        -- while its actual slot is known; only sampled counters can score it.
        local policy=ls.kpbr_video
        if not t and policy and policy.key==pool_args.key then
            local c=automate_conn_record(d)
            if c and not c.nocheck and c.kpbr_slot==v then
                w.pool,w.persist=policy.key,policy.pool
                c.kpbr_measured=true
                bind_video(w,policy.host,c,policy.revision)
                arm(w,d,pool_args)
            end
        elseif not t and e.proto=="udp" and pool_args.hostkey=="host_ip" and
            pool_args.success_detector=="keen_pbr_video_progress" then
            local c,h=automate_conn_record(d),autostate.yt_quic[e.server]
            if h and c and not c.video_id and c.kpbr_slot==v then
                bind_video(w,h,c,pool_args.kpbr_rev)
            end
        end
        cdn.result(w,nil,w.since)
    end

    -- A second Initial is corroboration, not proof by itself. Only use a
    -- fresh trickle on the preceding socket of this exact client/CDN/pool.
    -- Score before circular picks the new slot, never twice for one socket.
    local function retry(e,d,now)
        local w=watches[e.latest]
        if not w or w.endpoint~=e or w.session or not w.trickle or
            now<w.trickle or now-w.trickle>2 or not current_slot(w) or
            w.id<e.success or w.revision~=d.arg.kpbr_rev or
            d.arg.success_detector~="keen_pbr_video_progress" or
            w.tuple==e.client.." "..d.dis.udp.uh_sport.." "..e.server then return end
        watches[w.id]=nil
        cdn.result(w,"stalled",now)
        finish_video(w,"stalled")
    end

    local function retransmit(d,ls)
        local w=watches[ls.kpbr_cdn_id]
        local tcp=d.dis.tcp
        if not w or not tcp then return end
        if tcp.th_flags and (bitand(tcp.th_flags,1)~=0 or bitand(tcp.th_flags,4)~=0) then
            w.closed=true
        end
        if not d.outgoing then
            if #(d.dis.payload or "")>0 then w.reply=true end
        elseif w.ack and tcp.th_ack then
            local delta=(tcp.th_ack-w.ack)%4294967296
            if delta>0 and delta<2147483648 then w.reply=true end
            if tcp.th_seq==w.seq and d.l7payload=="tls_client_hello" and not d.replay then
                w.retries=w.retries+1
            end
        end
        if w.closed or w.reply then disarm(w) end
    end
    function cdn.timeout(w,now)
        -- An ACK or even a small amount of reply payload rules out "no TLS
        -- reply", but is not proof that a video started.
        if w.seq and not w.reply and not w.closed and now-w.since>=3 and w.retries>=2 and
            w.last and w.bytes<2048 and w.last>=now-2 then return "tls_timeout" end
    end

    -- A burst during startup is not sustained playback. Continue watching
    -- a trial after both checkpoints. An idle, buffered player is fine;
    -- repeated requests with almost no additional bytes are not.
    function cdn.follow(w,reason)
        local t=trial
        if not w.session or not t or t.ended or w.session~=t.id or w.round~=t.round or not t.tap then
            return reason
        end
        if reason~="growth" then return reason end
        if not w.progress_at or w.bytes-w.progress_bytes>=16384 then
            w.progress_at,w.progress_bytes,w.progress_tx=w.last,w.bytes,w.packets
        elseif w.last-w.progress_at>=12 and w.packets-w.progress_tx>=4 then
            w.endpoint.reason="stalled"
            advance(t,"bad")
            return "stalled"
        end
        return nil
    end
    local function run_slot(ctx,d,v)
        orchestrate(ctx,d)
        local verdict,matched=VERDICT_PASS,false
        while true do
            local instance=plan_instance_pop(d)
            if not instance then break end
            if tonumber(instance.arg.strategy)==v then
                if (not payload_match_filter or payload_match_filter(d.l7payload,instance.payload_filter))
                    and (not pos_check_range or pos_check_range(d,instance.range)) then matched=true end
                verdict=plan_instance_execute(d,verdict,instance)
            end
        end
        return verdict,matched
    end

    local function window(ctx,d,hello)
        -- Stock wssize uses this same primitive. Do not call cutoff on
        -- circular itself: the next packet still needs the normal dispatcher.
        orchestrate(ctx,d)
        plan_clear(d)
        local changed=wsize_rewrite(d.dis,{wsize="1",scale="1"})
        local verdict=changed and VERDICT_MODIFY or VERDICT_PASS
        if not hello then return verdict end
        d.arg={pos="midsld"}
        d.func_instance="keen_pbr_cdn_multidisorder"
        return verdict_aggregate(verdict,multidisorder(nil,d))
    end

    local function eligible(t,client,server,proto)
        if not t or t.ended or t.key:sub(1,#client+#server+#proto+3) ~=
            client.." "..server.." "..proto.." " then return false end
        local ms=uptime()
        if not alive(t,ms) then return false end
        -- The tap may have arrived between timer ticks. Check only at a
        -- matching new connection, not for other devices or normal traffic.
        if t.stage=="ready" then mailbox(ms) end
        return not t.ended and (t.tap or t.stage=="winner")
    end

    local original=circular
    -- Used only by presets which otherwise have no profile on SYN. This
    -- callback is the entire early plan, so it must not cancel the later TLS
    -- plan. Never arm a pre-hostname change from passive observations alone.
    function keen_pbr_cdn_syn(_,d)
        local t=trial
        if not t or t.variant~=0 or type(wsize_rewrite)~="function" or
            type(multidisorder)~="function" then return end
        local client,server,proto=peer(d)
        if not client or not eligible(t,client,server,proto) or
            (d.track.hostname and not google(d.track.hostname)) then return end
        local ls=d.track.lua_state
        if plain_client_syn(d) then ls.kpbr_syn={id=t.id,round=t.round} end
        local syn=ls.kpbr_syn
        if syn and syn.id==t.id and syn.round==t.round and
            wsize_rewrite(d.dis,{wsize="1",scale="1"}) then return VERDICT_MODIFY end
    end

    local function dispatch(ctx,d)
        local ls=d.track and d.track.lua_state
        if not ls then return false end
        if ls.kpbr_cdn_id then retransmit(d,ls) end
        local t=trial
        local pin=ls.kpbr_lab
        if not d.outgoing then
            -- Trial replies never feed the shared circular failure counter.
            if pin and t and pin.id==t.id and alive(t,uptime()) then
                orchestrate(ctx,d)
                plan_clear(d)
                return true,VERDICT_PASS
            end
            return false
        end
        local hello=d.l7payload=="tls_client_hello" or d.l7payload=="quic_initial"
        if not hello and not t then return false end
        local client,server,proto,key=peer(d)
        if not client then return false end
        local testing=eligible(t,client,server,proto)
        local host=d.track.hostname
        if pin and t and pin.id==t.id and pin.key==key and alive(t,uptime()) then
            -- Replays and follow-up packets belong to the original attempt,
            -- even if the browser has already moved to another candidate.
            if pin.variant~=0 then return true,run_slot(ctx,d,pin.variant) end
            if hello and google(host) then return true,window(ctx,d,true) end
            orchestrate(ctx,d)
            plan_clear(d)
            return true,VERDICT_PASS
        end
        if testing and t.variant==0 and d.dis.tcp and type(wsize_rewrite)=="function" and
            type(multidisorder)=="function" and (not host or google(host)) then
            if plain_client_syn(d) then
                ls.kpbr_syn={id=t.id,round=t.round}
            end
            local syn=ls.kpbr_syn
            if syn and syn.id==t.id and syn.round==t.round and not hello and
                not ls.kpbr_cdn_seen and #(d.dis.payload or "")==0 then
                return true,window(ctx,d,false)
            end
        end
        if not hello or not google(host) or
            (proto=="udp")~=(d.arg.key=="yt_quic" or d.arg.key=="quic_general") then return false end
        start_activity()
        if not generation then return false end
        local now=os.time()
        local pool=d.arg.key
        orchestrate(ctx,d)
        local n=plan_strategy_count(d)
        if not n or n>64 then return false end
        local e=endpoints[key]
        if not e then
            if count(endpoints)>=64 then return false end
            e={key=key,client=client,server=server,proto=proto,count=n,base=1,latest=0,
                variant=1,reason="waiting",bytes=0,elapsed=0,seen=now,first_failure=0,
                failures=0,until_time=0,success=0}
            endpoints[key]=e
        end
        if testing and key==t.key and not ls.kpbr_cdn_seen and not pin then
            local v=t.variant
            local syn=ls.kpbr_syn
            if v==0 and not (syn and syn.id==t.id and syn.round==t.round) then
                e.reason,e.seen,t.notice="no_syn",now,"no_syn"
                return false
            end
            if v<=n then
                ls.kpbr_lab={id=t.id,round=t.round,key=key,variant=v}
                local verdict
                if v==0 then
                    verdict=window(ctx,d,true)
                    if bitand(verdict,VERDICT_DROP)~=VERDICT_DROP then
                        e.reason,e.seen,t.notice="no_split",now,"no_split"
                        return true,verdict
                    end
                else
                    local matched
                    verdict,matched=run_slot(ctx,d,v)
                    if not matched then return true,verdict end
                end
                watch(d,e,v,t)
                return true,verdict
            end
        end
        if proto=="udp" and d.l7payload=="quic_initial" and not testing and
            not pin and not ls.kpbr_cdn_seen and d.dis.udp.uh_sport then
            retry(e,d,now)
        end
        if not testing and not pin then video_policy(d,e,now) end
        -- Let circular run the original plan. Record its actual slot, never a guess.
        return false,nil,e
    end

    local function wrapped(ctx,d)
        local key=d.arg and d.arg.key
        if d.arg and d.arg.kpbr_watch=="1" and
            (key=="gv_tcp" or key=="yt_tcp" or key=="tcp_general" or key=="yt_quic" or key=="quic_general") then
            local ok,handled,verdict,e=pcall(dispatch,ctx,d)
            if ok and handled then return verdict end
            if ok and e then
                -- Real plan_instance_execute replaces d.arg with the selected
                -- action's arguments. Save the pool identity before dispatch.
                local pool_args=d.arg
                local result=original(ctx,d)
                local v=d.track.lua_state.kpbr_cdn_slot
                if v and v>=1 and v<=e.count then
                    e.base=v
                    pcall(watch,d,e,v,nil,pool_args)
                end
                return result
            end
        end
        return original(ctx,d)
    end
    if type(original)=="function" then circular=wrapped end
end

local function watch_reply(d, c)
    if c.video_id or d.outgoing or not d.dis.udp or not generation then return end
    local ip = d.dis.ip or d.dis.ip6
    local port = d.dis.udp.uh_dport
    if not ip or not port or d.dis.udp.uh_sport ~= 443 then return end
    local server, client = host_ip(d), ntop(ip.ip_dst or ip.ip6_dst)
    local h = autostate.yt_quic[server]
    if not h or not client then return end
    local id = d.track and d.track.lua_state and d.track.lua_state.kpbr_cdn_id
    local existing = watches[id]
    if existing and existing.tuple == client.." "..port.." "..server then
        bind_video(existing,h,c,d.arg.kpbr_rev)
        return
    end
    local count = 0
    for _ in pairs(watches) do count = count + 1 end
    if count >= 64 then
        -- Original QUIC learning takes precedence over diagnostic watches.
        local oldest
        for id,w in pairs(watches) do
            if w.endpoint and not w.connection and not w.session and (not oldest or id<oldest) then
                oldest=id
            end
        end
        if not oldest then return end
        watches[oldest]=nil
    end
    serial = serial + 1
    -- Retain only plain values and the two upstream Lua records, never
    -- packet pointers, plans or userdata past the callback.
    watches[serial] = {id=serial, tuple=client.." "..port.." "..server,
        server=server, since=os.time()}
    bind_video(watches[serial],h,c,d.arg.kpbr_rev)
end

function keen_pbr_video_progress(d, c)
    pcall(watch_reply, d, c)
    return false
end

function keen_pbr_video_retry(d, c)
    -- Preserve detection of completely unanswered Initial retries. A small
    -- reply must go through the measured path, never the packet-count test.
    if not d.outgoing or d.l7payload ~= "quic_initial" then return false end
    local p = d.track and d.track.pos
    if not p or not p.reverse or p.reverse.pcounter ~= 0 then return false end
    return standard_failure_detector(d, c)
end

-- A short startup burst can exceed the tiny-reply limit and then stop.
-- Keep at most five one-second samples per watched video socket, not per
-- server. Never treat mere silence or an already substantial buffer as
-- failed startup. The original two growth checkpoints still take priority.
local stall_seconds, small_reply_seconds = 4, 6
local function slow_start(w, now, packets, bytes)
    w.trickle=nil
    if (w.seq and not w.connection) or bytes>=256*1024 then
        w.window=nil
        return
    end
    local samples=w.window or {}
    if #samples>0 and now-samples[#samples].time>2 then samples={} end
    while samples[1] and now-samples[1].time>stall_seconds do table.remove(samples,1) end
    samples[#samples+1]={time=now,tx=packets,rx=bytes}
    w.window=samples
    local first=samples[1]
    local replies,requests=0,0
    for i=2,#samples do
        local a,b=samples[i-1],samples[i]
        if b.rx>a.rx then replies=replies+1 end
        if b.tx>a.tx then requests=requests+1 end
    end
    -- A few tiny replies are only a hint until the same phone opens a
    -- different QUIC socket. A delayed snapshot must not bridge a gap.
    local slow=now-first.time>=stall_seconds and bytes-first.rx<4096
    if bytes>=16384 and slow and replies>=3 then w.trickle=now end
    -- Require demand in every interval. A missed sample or a paused player
    -- cannot establish a continuous stall on a single socket.
    local active=now-first.time>=stall_seconds and requests>=stall_seconds
    w.demand=slow and active
    if bytes>=16384 and w.demand then return "stalled" end
    -- A trickle of several KiB/s can escape both the stall and tiny-reply
    -- tests, then look like a win when the buffer finally fills. Only score
    -- an observed media startup with demand in every one-second interval.
    -- Use total RX here: a large first sample is already a useful buffer.
    -- Do not reset the socket or teach the IP registry about a slow link.
    if active and not slow and bytes<32768 and w.endpoint and w.name and
        w.connection and not w.session and not w.closed and w.endpoint.latest==w.id and
        w.first>=w.since and w.first-w.since<=2 and now-w.first==stall_seconds and current_slot(w) then
        return "slow_start"
    end
end

local function observe(w, now, packets, bytes)
    if w.last and (now <= w.last or now - w.last > 4 or
        bytes < w.bytes or packets < w.packets) then return "unknown" end
    if not w.last then
        w.first, w.base, w.sent = now, bytes, packets
    end
    -- For display only: small continued requests on a partially loaded TCP
    -- stream. Do not feed this provisional signal into either learner.
    if w.seq and w.name and not w.session then
        if not w.anchor or now-w.last>2 or bytes-w.anchor_rx>=4096 or
                now-w.active_tx>2 or bytes<16384 then
            w.anchor,w.anchor_rx,w.active_tx,w.tx_samples=now,bytes,now,0
        elseif packets>w.packets then
            w.active_tx,w.tx_samples=now,w.tx_samples+1
        end
        w.quiet=now-w.anchor>=stall_seconds and w.tx_samples>=stall_seconds and now-w.active_tx<=1
    end
    w.last, w.packets, w.bytes = now, packets, bytes
    -- Two separate 32 KiB advances; one big sample plus keepalives is not enough.
    if not w.checkpoint and bytes - w.base >= 32768 then
        w.checkpoint = bytes
        if w.endpoint and not w.session then w.first32=now-w.since end
    elseif w.checkpoint and bytes - w.checkpoint >= 32768 then
        return "growth"
    end
    local stalled=slow_start(w,now,packets,bytes)
    if now - w.first >= small_reply_seconds and packets - w.sent >= 4 and bytes < 16384 then
        return "small_replies"
    end
    return stalled
end

finish_video = function(w, reason)
    local h, c = w.host, w.connection
    if not current_slot(w) then return end
    local pool,proto=w.pool or "yt_quic",w.seq and "tcp" or "udp"
    local now=os.time()
    if reason == "growth" then
        c.nocheck = true
        automate_failure_counter_reset(h)
        remember_success(w.persist or "yt_quic", w.revision, w.server, h.ctstrategy, h)
        if h.kpbr_testing then reason="auto_recovered" end
        h.kpbr_good,h.kpbr_testing,h.kpbr_pause,h.kpbr_steps=w.slot,nil,nil,nil
        h.kpbr_epoch = w.epoch + 1
    elseif reason == "small_replies" or reason == "stalled" or reason=="slow_start" or reason=="tls_timeout" or reason=="tls_retry" then
        c.nocheck = true
        -- A sustained stall with fresh demand or repeated unanswered TLS
        -- hellos is sufficient. Keep two strikes for weaker evidence.
        local strong=w.endpoint and (w.demand or reason=="slow_start" or reason=="tls_timeout" or reason=="tls_retry")
        if not h.kpbr_pause and h.ctstrategy>1 and
            automate_failure_counter(h,c,strong and 1 or 2,300) then
            h.kpbr_steps=(h.kpbr_steps or 0)+1
            h.kpbr_testing=true
            h.nstrategy = w.slot % h.ctstrategy + 1
            h.kpbr_epoch = w.epoch + 1
            if h.kpbr_steps>=h.ctstrategy then
                -- No usable variant yet. Avoid spinning on a broken CDN.
                -- A real new connection will reopen the search after 60s.
                h.kpbr_pause=now+60
                h.nstrategy=h.kpbr_good or h.nstrategy
                reason="auto_pause"
            end
        end
    end
    event(pool, w.server, proto, w.slot, h.nstrategy,
        reason=="stalled" and "small_replies" or reason, w.bytes)
end

local function publish(name, value)
    local path = state.directory.."/"..name
    local f = assert(io.open(path..".tmp", "w"))
    local wrote = f:write(value)
    local closed = f:close()
    if wrote and closed then return os.rename(path..".tmp", path) end
end

local function video_tick()
    local now = os.time()
    local replies = {}
    if next(watches) then
        local f = io.open("/var/run/keen-pbr-video", "r")
        if f then
            local raw = f:read(8192) or ""
            f:close()
            local gen, stamp = raw:match("^([%d%-]+) (%d+)\n")
            stamp = tonumber(stamp)
            if gen == generation and stamp <= now and now - stamp <= 3 then
                for id, tx, rx in raw:gmatch("\n(%d+) (%d+) (%d+)") do
                    replies[tonumber(id)] = {stamp, tonumber(tx), tonumber(rx)}
                end
            end
        end
        local requests = {now.." "..generation}
        for id,w in pairs(watches) do
            local sample = replies[id]
            local verdict
            if sample and sample[1] ~= w.last and sample[1] >= w.since then
                verdict = observe(w, sample[1], sample[2], sample[3])
            end
            if now < w.since or now - w.since >= 90 then verdict = verdict or "unknown" end
            if w.endpoint then
                verdict = verdict or cdn.timeout(w,now)
                cdn.result(w,verdict,now)
                verdict = cdn.follow(w,verdict)
            end
            local invalid = w.connection and not current_slot(w)
            if verdict or (invalid and not w.endpoint) then
                watches[id] = nil
                if verdict and w.connection then finish_video(w, verdict) end
            else
                requests[#requests+1] = id.." "..w.tuple
            end
        end
        if #requests > 1 then
            publish("video-watch", table.concat(requests, "\n").."\n")
        else
            os.remove(state.directory.."/video-watch")
        end
    end
    if dirty and publish("activity", generation.."\n"..table.concat(recent, "\n").."\n") then
        dirty = false
    end
    cdn.tick(now,publish)
end

function keen_pbr_video_timer()
    pcall(video_tick)
end

local function record_result(d, h, c, rotate)
    local slot = h.nstrategy
    local next_slot = rotate and slot % h.ctstrategy + 1 or slot
    if rotate then h.kpbr_epoch = (h.kpbr_epoch or 0) + 1 end
    local reason = c.nocheck and (c.failure and "failure" or "detector_success") or "attempt"
    if reason == "attempt" and c.kpbr_reported then return end
    c.kpbr_reported = true
    event(d.arg.key, host_ip(d), d.dis.tcp and "tcp" or "udp", slot, next_slot, reason)
end

local check = automate_failure_check
if type(check) == "function" then
    automate_failure_check = function(d, h, c)
        -- A late packet from a trial must not teach a shared pool, including
        -- after expiry when the default plan has resumed.
        if d.track and d.track.lua_state and d.track.lua_state.kpbr_lab then return false end
        if d.track and d.track.lua_state then d.track.lua_state.kpbr_cdn_slot = h.nstrategy end
        if c.nocheck or d.arg.kpbr_watch ~= "1" then return check(d, h, c) end
        pcall(start_activity)
        if c.kpbr_slot and (c.video_id or c.kpbr_measured) and
            (h.retired or c.kpbr_slot~=h.nstrategy or c.kpbr_epoch~=(h.kpbr_epoch or 0)) then
            return false -- late TLS/QUIC retries must not penalise a newer choice
        end
        if not c.kpbr_slot then
            if h.kpbr_pause and os.time()>=h.kpbr_pause then
                h.kpbr_pause,h.kpbr_steps=nil,nil
                h.kpbr_epoch=(h.kpbr_epoch or 0)+1
                event(d.arg.key,host_ip(d),d.dis.tcp and "tcp" or "udp",
                    h.nstrategy,h.nstrategy,"auto_recheck")
            end
            c.kpbr_slot, c.kpbr_epoch = h.nstrategy, h.kpbr_epoch or 0
        end
        if h.kpbr_pause then return false end
        local rotate = check(d, h, c)
        if rotate and (c.video_id or (d.track and d.track.lua_state and d.track.lua_state.kpbr_video)) then
            h.kpbr_testing=true
        end
        pcall(record_result, d, h, c, rotate)
        return rotate
    end
end

local function setup()
    if type(io) ~= "table" or type(io.open) ~= "function" then
        log_error("file I/O is unavailable; telemetry disabled")
        return
    end
    load_persistent_state()
    if type(timer_set) ~= "function" then
        log_error("timer_set is unavailable; telemetry disabled")
        return
    end
    state.directory = os.getenv("WRITABLE")
    if type(state.directory) ~= "string" or #state.directory == 0 then
        log_error("WRITABLE is unavailable; telemetry disabled")
        return
    end

    -- --writable may have been reassigned to a different USER since the last
    -- service start. The new owner can safely unlink fixed leaves from its own
    -- directory even when their previous inode owner can no longer write them.
    for _, slot in ipairs({0, 1}) do
        pcall(os.remove, string.format(
            "%s/rotator-state.%d", state.directory, slot))
    end

    -- Publish a current-generation snapshot immediately. The backend fences
    -- this pre-daemon snapshot by PID/startticks until the child timer writes.
    local written, write_error = pcall(write_snapshot)
    if not written then
        disable_telemetry(write_error)
        return
    end
    timer_set(
        TIMER_NAME,
        "keen_pbr_rotator_telemetry_timer",
        SNAPSHOT_PERIOD_MS,
        false,
        nil)
end

local hooks_installed, hooks_error = pcall(install_persistence_hooks)
if not hooks_installed then
    disable_persistence(hooks_error)
end

local initialized, initialization_error = pcall(setup)
if not initialized then
    disable_telemetry(initialization_error)
end
