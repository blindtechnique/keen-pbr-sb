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
        if pool=="yt_quic" and host_record.nstrategy then
            host_record.kpbr_good=host_record.nstrategy
        end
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
-- Keep scoring a start and observing an established socket separate. A
-- continuation can never repeat growth, re-learn a slot or retain a packet.
local resume = {}
-- Correlate a burst with its reply for at most one evidence window.
-- This bounds attribution, not a timer that holds up a new connection.
local resume_window = 15
-- A viewer can swipe less often than once per 15 s. Remember a real
-- post-idle wait longer than a trial decision, never the decision itself.
local resume_history = 60

-- A small *answered* exchange followed by silence may be a control
-- message. Three packets alone do not prove a pending download. In
-- older snapshots we only have packet counts. Never treat zero RX as
-- an answered exchange, even when the request itself was tiny.
local function small_exchange(sent,gain,upload)
    if gain<=0 or gain>=1024 or sent<=0 then return false end
    if upload then return upload<1024 end
    return sent<=3
end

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
    -- Dedicated video TCP retries belong to the LAN client, not every
    -- viewer of this IP. Only a confirmed seed can cross that boundary.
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

    -- Short-lived, in-memory evidence only. Keep the ordinary pool order
    -- if every other option was quiet: the CDN itself may have recovered.
    local function next_slot(h,now)
        local first=h.nstrategy%h.ctstrategy+1
        local s=h.kpbr_series
        if s then
            s.tried[h.nstrategy]=true
            local function available(v)
                local bad=s.quiet[v]
                return not s.tried[v] and (not bad or now<bad or now-bad>=180)
            end
            -- Prefer a previous *confirmed* transfer once, not on every
            -- miss: two failing favourites must not trap us in a loop.
            local previous=s.previous
            s.previous=nil
            if previous and h.nstrategy==h.kpbr_good and available(previous) then
                return previous
            end
            local fallback
            for step=1,h.ctstrategy-1 do
                local v=(h.nstrategy+step-1)%h.ctstrategy+1
                if available(v) then return v end
                if not s.tried[v] and not fallback then fallback=v end
            end
            if fallback then return fallback end
            s.tried={}
        end
        return first
    end
    function cdn.advance(h,now,reason)
        h.kpbr_steps=(h.kpbr_steps or 0)+1
        h.kpbr_testing=true
        h.nstrategy=next_slot(h,now)
        h.kpbr_epoch=(h.kpbr_epoch or 0)+1
        if h.kpbr_steps>=h.ctstrategy then
            h.kpbr_pause=now+60
            h.nstrategy=h.kpbr_good or h.nstrategy
            return "auto_pause"
        end
        return reason
    end
    function cdn.receiving(h,now)
        local s=h.kpbr_series
        if h.kpbr_live and now>=h.kpbr_live and now-h.kpbr_live<3 then return true end
        -- Cover a neighbour's small-reply decision (six sampled seconds),
        -- not the whole idle lease. New evidence is required to renew it.
        if s and s.media and now>=s.media and now-s.media<6 then return true end
        return s and s.progress and now>=s.progress and now-s.progress<4
    end
    function cdn.proven(h,now)
        local s=h.kpbr_series
        if not s then return h.kpbr_good~=nil and h.nstrategy==h.kpbr_good end
        return s and h.nstrategy==h.kpbr_good and s.confirmed and
            now>=s.confirmed and now-s.confirmed<900
    end
    -- One large video chunk is enough to keep the live choice. Continue
    -- sampling: durable learning still requires two separate advances.
    function cdn.prefer(h,w,now)
        local s=h.kpbr_series
        s.late,s.try_next=nil,nil
        if h.kpbr_good~=w.slot then s.previous=h.kpbr_good end
        s.floor,s.confirmed,s.progress=serial,now,now
        s.tried,s.quiet[w.slot]={},nil
        h.kpbr_good,h.kpbr_steps,h.kpbr_pause=w.slot,nil,nil
        automate_failure_counter_reset(h)
    end
    local function silent_tls(w)
        return not w.reply and not w.closed and w.retries>=1 and w.bytes<2048 and w.bytes==w.base
    end
    local function retry_series(h,server,now)
        local slot=h.nstrategy
        automate_failure_counter_reset(h)
        local why=cdn.advance(h,now,"retry_series")
        event("gv_tcp",server,"tcp",slot,h.nstrategy,why)
    end
    -- Some players open two sockets at once and then wait. There may be
    -- no third ClientHello to trigger new_attempt. Require two real retries
    -- on distinct tuples and a fresh, flat sample on both in the same tick.
    function cdn.silent_pairs(replies,now)
        local pending,retired={},{}
        for id,sample in pairs(replies) do
            local w=watches[id]
            local h=w and w.host
            local s=h and h.kpbr_series
            -- The packet learner can switch before either counter is read.
            -- Retire that pair as a historical retry, not as 90 s of live
            -- traffic or as another failure against the replacement slot.
            local past=s and w.live_tcp and w.epoch and h.kpbr_epoch and
                w.epoch<h.kpbr_epoch and w.slot~=h.nstrategy
            if s and w.pool=="gv_tcp" and not w.session and id>s.floor and
                not h.kpbr_pause and h.ctstrategy and h.ctstrategy>1 and (past or current_slot(w)) and
                w.last and w.last>w.first and not w.gapped and w.first-w.since<=3 and
                sample[1]-w.last==1 and now-sample[1]<=1 and now-w.since<=24 and
                sample[2]>=w.packets and sample[3]==w.bytes and silent_tls(w) and
                not cdn.receiving(h,now) then
                local pairs_by_host=past and retired or pending
                local other=pairs_by_host[h]
                if other and other.endpoint==w.endpoint and other.tuple~=w.tuple and
                    other.epoch==w.epoch and other.slot==w.slot then
                    w.silent_series,other.silent_series=true,true
                    if not past then
                        s.quiet[w.slot]=now
                        retry_series(h,w.server,now)
                    end
                else
                    pairs_by_host[h]=w
                end
            end
        end
    end
    local function new_attempt(h,e,d,now)
        local s=h.kpbr_series
        if not s or not h.ctstrategy or h.kpbr_pause or not d.dis.tcp.th_sport
            or count(watches)>=64 or (d.replay and d.replay_piece~=1) then return end
        local tuple=e.client.." "..d.dis.tcp.th_sport.." "..e.server.." tcp"
        -- Never interrupt the video which finally started. Only act on a
        -- later connection after progress has stopped, within this epoch.
        if s.try_next then
            local pending=s.try_next
            s.try_next=nil
            if pending.epoch==h.kpbr_epoch and pending.tuple~=tuple and
                now>=pending.at and now-pending.at<=90 and not cdn.receiving(h,now) then
                local slot=h.nstrategy
                automate_failure_counter_reset(h)
                local why=cdn.advance(h,now,"late_series")
                event("gv_tcp",e.server,"tcp",slot,h.nstrategy,why)
                return
            end
        end
        local silent,earliest,latest={},nil,nil
        local failed=false
        -- Only on a fresh socket, never per packet. At most 64 watches.
        -- Stock circular may have moved on before counters arrived: keep
        -- evidence about those slots, but never score the new epoch twice.
        for _,w in pairs(watches) do
            if w.host==h and w.endpoint==e and not w.session and w.tuple~=tuple
                and w.id>s.floor and w.last and w.last>w.first and w.last<=now
                and now-w.last<=2 and now-w.since<=24 and not w.checkpoint then
                if silent_tls(w) then
                    local other=silent[w.epoch]
                    if other and other~=w.tuple then
                        s.quiet[w.slot]=now
                        if w.epoch==h.kpbr_epoch then failed=true end
                    end
                    silent[w.epoch]=w.tuple
                elseif w.epoch==h.kpbr_epoch and not w.closed and not w.gapped and
                    w.base>=2048 and w.bytes<8192 and w.bytes-w.base<=512 and
                    w.last-w.first>=2 and w.first-w.since<=3 then
                    -- A single flat start is enough for cold selection.
                    -- A confirmed choice needs two distinct sockets below.
                    if w.id==e.latest and w.bytes==w.base and not cdn.proven(h,now) and
                        now-w.last<=1 and now-w.since<=8 then failed=true end
                    if not earliest or w.since<earliest.since then earliest=w end
                    if not latest or w.since>latest.since then latest=w end
                end
            end
        end
        if earliest and earliest.tuple~=latest.tuple and latest.since-earliest.since>=2
            and now-latest.since>=2 then
            failed=true
        end
        if failed and not cdn.receiving(h,now) then
            retry_series(h,e.server,now)
        end
    end

    -- A late transfer is still a real response, never an IP-probe failure.
    -- A single pre-opened socket is ambiguous. Only two independently
    -- delayed starts can influence the next choice on this device.
    function cdn.late(w,now)
        local h=w.host
        local s=h.kpbr_series
        w.connection.nocheck=true
        local prior=s.late
        if prior and prior.epoch==w.epoch and prior.tuple~=w.tuple and
            w.since>=prior.at and now-prior.at<=90 then
            s.try_next={epoch=w.epoch,tuple=w.tuple,at=now}
        end
        s.late={epoch=w.epoch,tuple=w.tuple,at=now}
        event(w.pool,w.server,"tcp",w.slot,w.slot,"late_growth",w.bytes)
    end

    -- The regular yt_quic pool is shared by server IP. A follow-up test
    -- must never displace another client's working choice. Pin a temporary
    -- record to this endpoint only. The shared disk hint changes only on
    -- confirmed growth, never on a trial, timeout, or idle connection.
    function resume.cancel(e)
        local probe=e.probe
        if not probe then return end
        probe.retired=true
        e.probe,e.rejected=nil,probe.nstrategy
        event("yt_quic",e.server,"udp",probe.nstrategy,probe.kpbr_good,"resume_return")
    end
    function resume.select(d,e,now)
        local a,ls=d.arg,d.track.lua_state
        if a.key~="yt_quic" or a.hostkey~="host_ip" or not d.dis.udp or
            a.success_detector~="keen_pbr_video_progress" or ls.kpbr_cdn_seen or
            ls.kpbr_video or (d.replay and d.replay_piece~=1) or not valid_revision(a.kpbr_rev) then return end
        -- A late transfer clears hard stalls, but it does not make two
        -- measured slow returns fast. This hint belongs to one live watch.
        local current=watches[e.latest]
        local h=e.local_choice
        -- A new Initial may arrive before the next timer tick. Neither kind
        -- of trial may use evidence from a stalled counter publisher.
        local p=current and current.revision==a.kpbr_rev and current.last and
            now>=current.last and now-current.last<=2
            and resume.suggest(current,now)
        -- A failed retry can finish before the next Initial arrives.
        -- Its ticket belongs to one endpoint and one subsequent open.
        if not current and e.failed_redial and e.failed_redial.id==e.latest then
            p=e.failed_redial
        end
        -- The 15-minute diagnostics cache may expire before the IP hint.
        -- Recreate a newer confirmed choice without changing a different
        -- viewer's existing host record or resetting an in-progress search.
        if e.latest==0 and not h then
            local shared=autostate and autostate.yt_quic and autostate.yt_quic[e.server]
            local slot=shared and learned_slot(a.key,a.kpbr_rev,e.server,e.count)
            if slot and shared.nstrategy~=slot and shared.nstrategy==shared.kpbr_good and
                not shared.kpbr_testing and not shared.kpbr_pause then
                h={nstrategy=slot,ctstrategy=e.count,kpbr_good=slot,kpbr_epoch=0,seen=now}
                e.local_choice,e.revision=h,a.kpbr_rev
            end
        end
        if not p and not h and not e.probe then return end
        -- Before the first two RX advances the watch owns the revision.
        -- Never transfer a pending quality trial to a different profile.
        local revision=e.revision or (p and p.fill and current.revision)
        if revision~=a.kpbr_rev or plan_strategy_count(d)~=e.count then
            if h then h.retired=true end
            resume.cancel(e)
            e.pending,e.local_choice,e.rejected=nil,nil,nil
            return
        end
        if h and (now<h.seen or now-h.seen>=900) then
            h.retired=true
            h,e.local_choice,e.pending,p=nil,nil,nil,nil
        end
        if p and (p.count>=2 or p.retry) and not e.probe then
            local source=h or (autostate and autostate.yt_quic and autostate.yt_quic[e.server])
            e.pending=nil
            if source and source==p.host and not source.retired and not source.kpbr_pause and
                source.nstrategy==p.slot and (source.kpbr_epoch or 0)==p.epoch and
                now>=p.at and now-p.at<=(p.fill and resume_history or resume_window) and
                e.latest==p.id and e.count>1 and
                p.tuple~=e.client.." "..d.dis.udp.uh_sport.." "..e.server and
                p.original~=e.client.." "..d.dis.udp.uh_sport.." "..e.server and
                (p.fill or not e.progress or now-e.progress>=3 or
                 (p.waiting and e.progress<p.waiting)) then
                if p.redial then
                    -- Preserve the confirmed slot for one *different*
                    -- client port. No host epoch, learned hint or shared
                    -- failure counter changes on this attempt.
                    ls.kpbr_video={key=a.key,host=source,pool=a.key,revision=a.kpbr_rev,redial=p.tuple}
                    event("yt_quic",e.server,"udp",p.slot,p.slot,"resume_same")
                    return
                end
                -- One provisional socket only. Concurrent opens keep the
                -- last confirmed record until this specific socket succeeds.
                local slot=(e.rejected or p.slot)%e.count+1
                if slot==p.slot then slot=slot%e.count+1 end
                h={nstrategy=slot,ctstrategy=e.count,kpbr_good=p.slot,
                   kpbr_epoch=0,kpbr_testing=true,kpbr_latency_trial=p.delayed,
                   kpbr_fill_trial=p.fill}
                if p.fill then
                    current.delivery.hint=nil
                    e.revision=a.kpbr_rev
                end
                e.probe=h
                event("yt_quic",e.server,"udp",p.slot,slot,p.fill and "fill_retry" or "resume_retry")
            end
        end
        if h then
            h.seen=now
            ls.kpbr_video={key=a.key,host=h,pool=a.key,revision=a.kpbr_rev}
        end
    end
    local function video_policy(d,e,now)
        local a,ls=d.arg,d.track.lua_state
        if ls.kpbr_video or ls.kpbr_cdn_seen or ls.kpbr_lab or
            not upstream_automate_host_record or e.count<2 then return end
        if a.key=="yt_quic" then return resume.select(d,e,now) end
        if a.success_detector and a.success_detector~="keen_pbr_tcp_success_detector"
            and a.success_detector~="standard_success_detector" then return end
        for _,item in pairs(d.plan) do
            if item.arg and item.arg.final then return end
        end
        local pool=e.proto=="tcp" and "gv_tcp" or "yt_quic"
        local rev=plan_revision(d)
        local id=table.concat({a.key,rev or "-",e.count,e.server}," ")
        if a.key=="gv_tcp" then id=id.." "..e.client end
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
            h={nstrategy=slot or 1,kpbr_good=slot,kpbr_epoch=0}
            if a.key=="gv_tcp" then
                h.kpbr_series={quiet={},tried={},floor=0,confirmed=slot and now}
            end
            video_hosts[id]=h
        end
        h.seen=now
        new_attempt(h,e,d,now)
        ls.kpbr_video={key=a.key,host=h,pool=pool,revision=rev}
        -- A SYN may have gone through another pool before SNI was known.
        -- Never transfer that slot or its failure counter to the video host.
        local c=automate_conn_record(d)
        c.kpbr_slot,c.kpbr_epoch=nil,nil
    end

    local function expire(e,now)
        local retry=e.failed_redial
        if retry and (now<retry.at or now-retry.at>resume_window) then e.failed_redial=nil end
        if e.probe and (now<e.probe.seen or now-e.probe.seen>=15) then resume.cancel(e) end
        local last=math.max(e.seen,e.active or 0)
        if now < last or now-last >= 900 then return true end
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
        local r=w.resume
        if r then now=w.last end
        -- A previous download on this tuple is not the answer to the
        -- current request. Non-growth v1 rows need their own short window,
        -- without the old first32 or the growth-only R/Q extensions.
        local reply=r and r.reply
        local window=reply or (r and (not r.precise or r.short_history) and r.legacy)
        local since=window and window.since or w.since
        if now<since or (now-since>95 and not (r and r.precise)) then return end
        local rx=w.bytes or 0
        local tx=(w.packets or 0)-(window and window.sent or w.sent or 0)
        local status=r and r.buffering and "buffered" or reason or (w.last and "sampling" or "waiting")
        -- Extended TCP rows are always "growth T" on the v1 wire.
        -- first32 still records the original wait; learning uses w.late.
        if status=="growth" and w.late and now-since<=95 then status="late_growth" end
        if status=="small_replies" and rx==0 then status="no_rx" end
        if not reason and w.last and now-w.last>4 then status="unknown" end
        if status=="sampling" and w.quiet then status="trickle" end
        if status=="unknown" and w.pending_small and rx<16384 then status="small_replies" end
        if w.buffered and (status=="unknown" or status=="sampling") then status="buffered" end
        if reply then status=reply.reason end
        local line=table.concat({w.id,w.endpoint.key,w.variant,w.name,since,now,
            w.last or 0,window and window.base or w.base or 0,rx,tx,w.retries,
            window and -1 or w.first32 or -1,status}," ")
        -- Only a daemon advertising precise counters understands this
        -- optional suffix. Old daemon + new Lua still yields valid v1 rows.
        if r and r.tcp and now-since>95 then
            line=line.." T"
        elseif r and r.precise and status=="growth" and r.bursts>0 and
               r.bursts<=math.max(90,now-since) and r.stalls<=r.bursts then
            line=line.." R "..r.bursts.." "..r.longest.." "..r.stalls
        end
        local d=w.delivery
        if r and r.precise and d and d.publish and d.last and status=="growth" and
           d.slow<=now-since and d.cycles<=now-since then
            local b=d.last
            line=table.concat({line,"Q",b.k128-b.at,b.k256 and b.k256-b.at or -1,
                b.k512 and b.k512-b.at or -1,d.slow,d.cycles}," ")
        end
        return line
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
                lines[#lines+1]=trace_line(w,w.resume and not w.resume.cold and "growth" or nil,now)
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
        if reason and not w.session and not w.resume then
            pcall(record,w,reason,now)
            -- Routine replies should not flood the 32-event activity ring.
            if w.tls_answered and reason~="growth" and bytes<32768 then
                event(w.pool,w.server,"tcp",w.slot,w.slot,"tls_answered",bytes)
            end
        end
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
    -- Keep skip reasons in activity, never in the evidence used by IP probes.
    local function skipped(w,why)
        event(w.pool,w.server,"tcp",w.slot,w.slot,why,w.bytes)
    end
    local function disarm(w)
        if not w.retry then return end
        w.retry=nil
        pcall(timer_del,"keen_pbr_tls_"..w.id)
        if w.closed then skipped(w,"tls_closed")
        else w.tls_answered=true end
    end

    local function arm(w,d,a)
        if not w.connection or w.pool~="gv_tcp" or a.reset~="1" or not a.kpbr_tls_ms then return end
        if not current_slot(w) then return skipped(w,"tls_decided") end
        if not w.seq or not w.ack or w.host.ctstrategy<2 or d.l7payload~="tls_client_hello"
            or (d.replay and d.replay_piece~=1) or pos_get(d,"s")~=1
            or bitand(d.dis.tcp.th_flags or 0,16)==0
            or bitand(d.dis.tcp.th_flags,1)~=0 or bitand(d.dis.tcp.th_flags,4)~=0 then
            return skipped(w,"tls_not_initial")
        end
        local delay=tonumber(a.kpbr_tls_ms)
        local now=uptime()
        if not delay or delay<400 or delay>2000 or delay%1~=0 or not now
            or type(rawsend_dissect)~="function" or type(timer_del)~="function" then
            return skipped(w,"tls_unavailable")
        end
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

    -- The learner owns a slot; the watchdog owns exactly one TCP open.
    -- A concurrent open, a new slot or a paused learner isn't a reply.
    local function retry_tls(w,r)
        local id=w.id
        w.retry=nil
        local now=uptime()
        if not now or now<r.deadline-10 or (not r.waiting and now>r.deadline+250) then
            return skipped(w,"tls_late")
        end
        if w.closed then return skipped(w,"tls_closed") end
        if w.reply or w.started_data or (w.bytes or 0)>=2048 or (w.base and w.bytes>w.base) then
            w.tls_answered=true
            return
        end
        local h,c=w.host,w.connection
        if not c or c.nocheck or c.video_id~=id or h.retired or endpoints[w.endpoint.key]~=w.endpoint then
            return skipped(w,"tls_decided")
        end
        if w.retries==0 then
            -- One speculative quick retry at most. When the evidence is
            -- ambiguous, wait for this socket's own retransmission instead
            -- of resetting a preconnect or a slow but working download.
            local stamp=os.time()
            local hold
            if w.endpoint.latest~=id then hold="tls_newer"
            elseif now<(h.kpbr_retry_after or 0) then hold="tls_cooldown"
            elseif h.kpbr_pause or not current_slot(w) or cdn.proven(h,stamp) or
                cdn.receiving(h,stamp) or (w.bytes or 0)>0 then hold="tls_held" end
            if hold then
                w.retry,r.waiting=r,true
                return skipped(w,hold)
            end
        end
        local ok,sent=pcall(rawsend_dissect,r.dis,{ifout=r.ifout})
        if not ok or not sent then return skipped(w,"tls_send_failed") end
        -- The cooldown only limits speculative retries, never proven ones.
        -- This is a local decision, NOT evidence for the IP registry.
        w.host.kpbr_retry_after=now+10000
        watches[id]=nil
        cdn.result(w,"tls_retry",os.time())
        finish_video(w,"tls_retry")
        c.nocheck=true
    end
    function keen_pbr_tls_retry(name,id)
        local w=watches[id]
        local r=w and w.retry
        if not r or r.waiting or name~="keen_pbr_tls_"..id then return end
        retry_tls(w,r)
    end

    function resume.clear_pending(w)
        if w.endpoint.pending and w.endpoint.pending.id==w.id then w.endpoint.pending=nil end
    end
    function resume.release(w,now)
        watches[w.id]=nil
        resume.clear_pending(w)
        if now>=w.last then record(w,w.resume.cold and "unknown" or "growth",w.last) end
    end
    -- Passive pre-opens share the existing budget. They must be cheaper
    -- to evict than a download, even if its last burst was a while ago.
    local function evict_before(w,other)
        if not other then return true end
        if w.resume.cold~=other.resume.cold then return w.resume.cold end
        return w.resume.active<other.resume.active
    end
    function resume.reserve(tuple)
        local oldest
        for _,w in pairs(watches) do
            if w.tuple==tuple and w.pool=="gv_tcp" and not w.resume then
                -- A reused client port is a new open, not a second
                -- observation of this one. Its counters cannot be shared.
                watches[w.id]=nil
                if w.retry then pcall(timer_del,"keen_pbr_tls_"..w.id) end
                return
            elseif w.resume then
                if w.tuple==tuple then
                    resume.release(w,os.time())
                    return
                end
                if evict_before(w,oldest) then oldest=w end
            end
        end
        if oldest and count(watches)>=64 then resume.release(oldest,os.time()) end
    end
    -- If all 64 endpoint slots are occupied, retire an old result before
    -- sacrificing a continuation. Do not evict startups or manual trials.
    local function admit_endpoint(now)
        if count(endpoints)<64 then return true end
        local used={}
        for _,w in pairs(watches) do
            if w.endpoint then
                -- A startup protects the endpoint. Otherwise consider its
                -- most recent transfer, not the most recent counter poll.
                local prior=used[w.endpoint]
                if not w.resume then used[w.endpoint]=true
                elseif not prior or (prior~=true and evict_before(prior,w)) then
                    used[w.endpoint]=w
                end
            end
        end
        local quiet,tail
        for _,e in pairs(endpoints) do
            if not e.probe and not (trial and not trial.ended and trial.key==e.key) then
                if not used[e] and (not quiet or e.seen<quiet.seen) then quiet=e end
                if type(used[e])=="table" and evict_before(used[e],tail) then
                    tail=used[e]
                end
            end
        end
        if quiet then endpoints[quiet.key]=nil return true end
        if not tail then return false end
        for _,w in pairs(watches) do
            if w.endpoint==tail.endpoint then resume.release(w,now) end
        end
        endpoints[tail.endpoint.key]=nil
        return true
    end
    local function watch(d,e,v,t,pool_args)
        local ls=d.track.lua_state
        if ls.kpbr_cdn_seen then return end
        ls.kpbr_cdn_seen=true
        local tcp=d.dis.tcp
        local port=tcp and tcp.th_sport or d.dis.udp.uh_sport
        if not port then return end
        local tuple=e.client.." "..port.." "..e.server..(tcp and " tcp" or "")
        resume.reserve(tuple)
        if count(watches)>=64 then return end
        serial=serial+1
        local w={id=serial,endpoint=e,variant=v,since=os.time(),server=e.server,
            name=trace_host(d.track.hostname),
            live_video=not t and e.proto=="udp" and pool_args.key=="yt_quic" and
                pool_args.success_detector=="keen_pbr_video_progress" and google(d.track.hostname)
                and not e.server:find(":",1,true),
            tuple=tuple,
            seq=tcp and tcp.th_seq,ack=tcp and tcp.th_ack,retries=0}
        if t then
            w.session,w.round=t.id,t.round
            t.flow=t.flow or uptime()
        end
        watches[serial],ls.kpbr_cdn_id,e.latest=w,serial,serial
        e.failed_redial=nil
        -- The reply may never hit NFQUEUE. Bind the same ordinary learner
        -- while its actual slot is known; only sampled counters can score it.
        local policy=ls.kpbr_video
        if not t and policy and policy.key==pool_args.key then
            local c=automate_conn_record(d)
            if c and not c.nocheck and c.kpbr_slot==v then
                w.pool,w.persist=policy.key,policy.pool
                -- A generic HTTPS watch (even on the same IP) cannot
                -- opt in. Only the dedicated, named video pool can.
                w.live_tcp=tcp and e.proto=="tcp" and w.pool=="gv_tcp" and
                    google(d.track.hostname) and w.name and not e.server:find(":",1,true)
                c.kpbr_measured=true
                w.redial,c.kpbr_redial=policy.redial,policy.redial~=nil
                bind_video(w,policy.host,c,policy.revision)
                if not pcall(arm,w,d,pool_args) then skipped(w,"tls_unavailable") end
            elseif pool_args.key=="gv_tcp" and pool_args.kpbr_tls_ms then
                event("gv_tcp",w.server,"tcp",v,v,"tls_decided")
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
        if not w or w.endpoint~=e or w.session or w.redial or not w.trickle or
            now<w.trickle or now-w.trickle>2 or not current_slot(w) or
            (w.delivery and w.delivery.hint and now-w.delivery.hint<=resume_history) or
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
            if not w.reply and not w.closed and tcp.th_seq==w.seq and tcp.th_ack==w.ack
                and d.l7payload=="tls_client_hello" and not d.replay then
                w.retries=w.retries+1
                if w.retry and w.retry.waiting then retry_tls(w,w.retry) end
            end
        end
        if w.closed or w.reply then disarm(w) end
    end
    function cdn.timeout(w,now)
        -- A counter may be the only indication that replies are flowing.
        -- Release the waiting one-shot even if no inbound packet hit Lua.
        if w.retry and w.bytes and (w.bytes>=2048 or w.bytes>w.base) then
            w.reply=true
            disarm(w)
        end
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
            if not admit_endpoint(now) then return false end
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
    resume.reserve(client.." "..port.." "..server)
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
-- first32 is a delta above the initial sample, not the time of the
-- first frame. Do not penalise a large baseline or missed measurements.
local function late_start(w,stamp,bytes)
    return w.pool=="gv_tcp" and w.endpoint and not w.session and w.base and
        w.base<32768 and not w.gapped and w.first-w.since<=3 and
        not w.started_data and stamp-w.since>=small_reply_seconds and bytes>=32768
end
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
    -- Zero progress is not a trickle. Score on the second distinct
    -- outbound interval, including spaced retries, not after a fixed wait.
    if w.pool=="gv_tcp" and not w.session and not w.closed and w.endpoint and
        w.endpoint.latest==w.id and bytes>=2048 and bytes<8192 and
        requests>=2 and bytes==first.rx and #samples==now-first.time+1 and
        current_slot(w) then
        w.demand=true
        return "stalled"
    end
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
    if w.last and (now <= w.last or bytes < w.bytes or packets < w.packets) then return "unknown" end
    if w.last and now-w.last>4 then
        -- A missing publication is not a failed open. Keep a genuine
        -- catch-up on the same live tuple, but never time or learn it.
        if not w.live_video or not w.name or not current_slot(w) or w.endpoint.probe or
           now-w.since>90 or bytes<256*1024 or bytes-w.bytes<32768 then return "unknown" end
        w.gapped,w.buffered,w.catchup=true,true,true
        w.checkpoint,w.first32,w.trickle,w.pending_small=nil,nil,nil,nil
    end
    if not w.last then
        w.first, w.base, w.sent = now, bytes, packets
    end
    if w.last and now-w.last>2 then w.gapped=true end
    if not w.started_data and bytes>=32768 then
        w.late=late_start(w,now,bytes)
        w.started_data=true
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
    local sent_more=w.packets and packets>w.packets
    w.last, w.packets, w.bytes = now, packets, bytes
    -- Two separate 32 KiB advances; one big sample plus keepalives is not enough.
    if not w.checkpoint and bytes - w.base >= 32768 then
        w.checkpoint = bytes
        if w.endpoint and not w.session and not w.catchup then w.first32=now-w.since end
        if w.live_video then w.advance=now end
    elseif w.checkpoint and bytes - w.checkpoint >= 32768 then
        return "growth"
    end
    local stalled=slow_start(w,now,packets,bytes)
    -- A dedicated video Initial with two more outgoing packets and zero
    -- response is stronger evidence than a slow stream of small replies.
    if w.endpoint and w.endpoint.proto=="udp" and not w.session and not w.gapped and
        w.first-w.since<=2 and now-w.first>=2 and bytes==0 and packets-w.sent>=2 and
        current_slot(w) and (not w.host.kpbr_rx or now-w.host.kpbr_rx>=4) then
        w.demand=true
        return "small_replies"
    end
    if now - w.first >= small_reply_seconds and packets - w.sent >= 4 and bytes < 16384 then
        -- QUIC frequently reuses a pre-opened socket. Its first request
        -- burst after an idle period is not a sustained stall. Keep the
        -- counter lease: another Initial can corroborate a recent request,
        -- or two positive advances can confirm this very same socket.
        if w.endpoint and w.endpoint.proto=="udp" and not w.session and bytes>0 and
            not w.demand and not stalled then
            w.pending_small=true
            if sent_more and not w.gapped then w.trickle=now end
            return
        end
        return "small_replies"
    end
    return stalled
end

finish_video = function(w, reason)
    local h, c = w.host, w.connection
    if not current_slot(w) then return end
    local pool,proto=w.pool or "yt_quic",w.seq and "tcp" or "udp"
    local now=os.time()
    if w.redial and reason~="growth" then
        c.nocheck=true
        local e=w.endpoint
        if e.latest==w.id and not w.gapped and w.last and now-w.last<=1 and
           (not e.progress or e.progress<w.since) and
           now-w.since<=resume_window and not w.checkpoint and w.bytes<32768 and
           (reason=="stalled" or reason=="small_replies" or reason=="slow_start") then
            e.failed_redial={host=h,id=w.id,at=now,slot=w.slot,epoch=w.epoch,
                tuple=w.tuple,original=w.redial,count=2,delayed=true,waiting=w.since}
            event("yt_quic",w.server,"udp",w.slot,w.slot,"resume_failed",w.bytes)
        end
        return
    end
    if reason=="growth" and w.late then return cdn.late(w,now) end
    if reason == "growth" then
        c.nocheck = true
        automate_failure_counter_reset(h)
        remember_success(w.persist or "yt_quic", w.revision, w.server, h.ctstrategy, h)
        if h.kpbr_testing then reason="auto_recovered" end
        h.kpbr_epoch = w.epoch + 1
        if h.kpbr_series then cdn.prefer(h,w,now) end
        h.kpbr_good,h.kpbr_testing,h.kpbr_pause,h.kpbr_steps=w.slot,nil,nil,nil
    elseif reason == "small_replies" or reason == "stalled" or reason=="slow_start" or reason=="tls_timeout" or reason=="tls_retry" then
        c.nocheck = true
        -- A sustained stall with fresh demand or repeated unanswered TLS
        -- hellos is sufficient. Keep two strikes for weaker evidence.
        local strong=w.endpoint and (w.demand or reason=="slow_start" or reason=="tls_timeout" or reason=="tls_retry")
        if cdn.proven(h,now) then strong=false end
        if w.endpoint and w.endpoint.probe==h then return resume.cancel(w.endpoint) end
        if not h.kpbr_pause and not cdn.receiving(h,now) and h.ctstrategy>1 and
            automate_failure_counter(h,c,strong and 1 or 2,300) then
            reason=cdn.advance(h,now,reason)
        end
    end
    if reason=="unknown" and (w.buffered or w.tls_answered) then return end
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

-- A socket can carry several clips. Measure outgoing edges and recent
-- changes in RX, never the number of bytes over the socket's lifetime.
-- One interval can include both request and data (not a measured 0 ms).
function resume.begin(w,ms,tcp_mode,unscored)
    if w.live_tcp and current_slot(w) then
        -- Reuse the bounded lease and history, never QUIC trials or
        -- learning. A delayed transfer is real, not a fast success.
        -- Priority capability controls publication, not observation.
        w.resume={tcp=true,bursts=0,stalls=0,precise=tcp_mode=="1" and ms~=nil,ms=ms,
                  active=w.last,anchor=w.last,base=w.bytes}
        w.window=nil
        return
    end
    if not w.endpoint or w.endpoint.proto~="udp" or not w.name or w.session or
        not current_slot(w) or w.endpoint.count<2 then return end
    local e=w.endpoint
    if e.probe==w.host then
        if w.host.kpbr_fill_trial then
            local b=w.delivery and w.delivery.last
            -- A late reply can itself arrive at high speed. Measure the
            -- candidate from its first sample, not the last burst boundary.
            if w.gapped or w.first-w.since>1 or not b or not b.k512 or
                not w.delivery.start or b.k512-w.delivery.start>1500 then return resume.cancel(e) end
            w.host.kpbr_fill_trial=nil
        end
        -- A reachable but just as slow alternative does not justify
        -- replacing a working choice. Do this before finish_video learns it.
        if w.host.kpbr_latency_trial then
            local start=w.base>=32768 and w.first-w.since or w.first32
            if w.gapped or not start or start>=3 then return resume.cancel(e) end
            w.host.kpbr_latency_trial=nil
        end
        e.local_choice,e.probe,e.rejected=w.host,nil,nil
    elseif e.probe and not e.probe.kpbr_fill_trial then resume.cancel(e) end
    local active=unscored and w.advance or w.last
    e.pending,e.revision,e.progress=nil,w.revision,math.max(e.progress or 0,active)
    if w.redial and not unscored then
        event("yt_quic",w.server,"udp",w.slot,w.slot,"resume_restored",w.bytes)
        w.redial=nil
    end
    w.resume={bursts=0,longest=-1,stalls=0,ms=ms,precise=ms~=nil,bulk=true,
              active=active,anchor=w.last,base=w.bytes}
    if unscored then
        -- Until the second advance, only the legacy "buffered" row
        -- can represent this observation. Do not retain the learner.
        local r=w.resume
        r.buffering,r.short_history,r.bulk=true,true,nil
        w.connection,r.epoch=nil,w.host.kpbr_epoch
    end
    w.window,w.trickle,w.pending_small=nil,nil,nil
end

-- Keep a measured post-idle wait distinct from the short-lived decision.
-- An intervening ACK tail cannot mask it or extend the longer window.
function resume.prior(r,now,idle)
    local p=r.delayed
    if p and now>=p.at and now-p.at<=resume_window and (p.idle or idle) then return p end
    p=r.history
    if idle and p and now>=p.at and now-p.at<=resume_history then return p end
end

-- One short outbound burst may be followed by silence, then a late
-- response on the same socket. It can also be the ACK tail of a previous
-- download. Only a repeated pattern, including a start after idle, may
-- suggest a *new* socket trial. Never feed this into the failure counter.
function resume.delayed(w,q,stamp)
    local r,e,h=w.resume,w.endpoint,w.host
    if e.latest~=w.id or h.nstrategy~=w.slot or h.kpbr_epoch~=r.epoch or
        e.probe or h.kpbr_pause then return end
    local prior=resume.prior(r,stamp,q.idle)
    local twice=prior and q.at>prior.at
    r.delayed={at=stamp,idle=q.idle,twice=twice,counted=q.trace and q.trace.scored}
    if q.idle then r.history=r.delayed end
    if twice then
        -- Do not mark an isolated ACK tail as a failure in diagnostics.
        r.stalls=r.stalls+(prior.counted and 0 or 1)+(r.delayed.counted and 0 or 1)
        prior.counted,r.delayed.counted=true,true
        if not prior.twice or stamp-prior.at>resume_window then
            event("yt_quic",w.server,"udp",w.slot,w.slot,"resume_delayed")
        end
    elseif q.idle then
        -- Visible even to a legacy reader without the R suffix. No strike.
        event("yt_quic",w.server,"udp",w.slot,w.slot,"resume_late")
    end
end

local function video_snapshot(now)
    local f=io.open("/var/run/keen-pbr-video","r")
    if not f then return end
    local raw=f:read(8192) or ""
    f:close()
    local gen,stamp=raw:match("^([%d%-]+) (%d+)\n")
    stamp=tonumber(stamp)
    if gen==generation and stamp<=now and now-stamp<=3 then return raw,stamp end
end

-- A matching new Initial can arrive between Lua timer ticks. Consult
-- only the bounded local publication, never conntrack or the network.
-- Do not advance the primary clock, score a failure, or wait for a reply.
-- Return whether earlier evidence is still usable and, optionally, a wait.
function resume.waiting(w,now,quality,retry)
    local r=w.resume
    local raw,stamp=video_snapshot(now)
    if not raw or now-stamp>1 or stamp<w.last or stamp-w.last>1 then return end
    local tx,rx=raw:match("\n"..w.id.." (%d+) (%d+)\n")
    tx,rx=tonumber(tx),tonumber(rx)
    if not tx or tx<w.packets or rx<w.bytes then return end
    local ms=tonumber(raw:match("\nM (%d+)\n"))
    -- A quality trial compares two transfers. Bytes on the incumbent
    -- are expected, unlike a retry after silence. Still require a fresh,
    -- consistent publication from this very socket.
    if quality then
        local prev=w.delivery.ms
        local total=tonumber(raw:match("\nU "..w.id.." (%d+)\n"))
        if total and w.upload and total<w.upload then return end
        if stamp==w.last then
            return tx==w.packets and rx==w.bytes and (not ms or ms==prev)
        end
        return not ms or (ms>prev and ms-prev<=1500)
    end
    if rx-w.bytes>=4096 then return end
    local q=r and r.request
    local prev=(r or w.delivery).ms
    if stamp>w.last then
        if ms and prev and (ms<=prev or ms-prev>1500) then return end
        local total=tonumber(raw:match("\nU "..w.id.." (%d+)\n"))
        if total and w.upload and total<w.upload then return end
        local upload=total and w.upload and total-w.upload
        if small_exchange(tx-w.packets,rx-w.bytes,upload) then return end
        if r and (r.idle or r.prefix=="idle") and tx-w.packets>=3 then
            q={at=stamp,ms=ms,base=w.bytes,idle=true,pulse=true}
        end
    elseif ms~=prev or tx~=w.packets or rx~=w.bytes then return end
    local at,bytes=raw:match("\nF "..w.id.." (%d+) (%d+)\n")
    if at then
        at,bytes=tonumber(at),tonumber(bytes)
        if not ms or at<=ms or at-ms>750 or bytes<rx or bytes-rx>=4096 then return end
    end
    -- This is called only on a real Initial. Require a second, current
    -- observation of the original request, including its initial reply.
    -- Never treat an old display clock or a missing counter as silence.
    if retry and ms and (at or ms)-retry.ms>=500 and (bytes or rx)-retry.base<4096 then
        local total=tonumber(raw:match("\nU "..w.id.." (%d+)\n"))
        if total and w.upload and (stamp>w.last or total==w.upload) then return true,retry end
    end
    if not q then return true end
    if q.partial or (bytes or rx)-q.base>=4096 then return end
    if not (q.pulse or q.continued) then return true end
    if at and q.idle and q.ms==ms and at-ms>=500 then return true,q end
    -- One fresh regular sample after idle. Possible ACK tails still
    -- need two intervals. A repeated/stale stamp is not new evidence.
    -- A regular tick can finish at +999 ms. Apply the same lower bound
    -- as a midpoint instead of rounding that wait up to two full ticks.
    local delay=q.idle and 1 or 2
    local minimum_ms=q.idle and 500 or 2000
    if stamp-q.at>=delay and (not q.ms or not ms or ms-q.ms>=minimum_ms) then return true,q end
    return true
end

local function sibling_busy(w,now)
    return w.parallel and now>=w.parallel and now-w.parallel<=1
end
function resume.suggest(w,now)
    local r=w.resume
    local d=w.delivery
    -- Simultaneous media from another server on this phone is not a
    -- success for this port, but a quiet prefetch isn't a reason to probe.
    if sibling_busy(w,now) then return end
    -- A successful transfer followed by tiny replies is not two failed
    -- sockets. Try the incumbent once, then require evidence from THAT
    -- retry before testing the alternative. Never extend this by polling.
    local request=d and d.fresh and d.request
    if w.live_video and w.host.kpbr_good==w.slot and
       (w.redial or (r and not r.cold and not r.buffering and r.reply)) then
        -- A missed tick before the request cannot time the delay. The
        -- next fresh reading can corroborate it from the first observed
        -- burst onwards. Only preserve the slot, never switch on a gap.
        if not request and not w.redial and d and d.fresh and
           (r.reply.reason=="small_replies" or r.reply.reason=="no_rx") then
            request=r.reply
        end
        if request and now>=request.at and now-request.at<=resume_window and
           (not w.redial or (now-w.since<=resume_window and not w.gapped and w.bytes<32768)) and
           (not w.endpoint.progress or w.endpoint.progress<request.at) then
            local fresh,held=resume.waiting(w,now,false,request)
            if fresh and held==request then
                return {host=w.host,id=w.id,at=request.at,slot=w.slot,epoch=r and r.epoch or w.epoch,
                        tuple=w.tuple,original=w.redial,count=1,retry=true,redial=not w.redial,
                        delayed=true,waiting=request.at}
            end
        end
        return
    end
    if d and d.hint and d.fresh and now>=d.hint and now-d.hint<=resume_history and
        (r or current_slot(w)) and resume.waiting(w,now,true) then
        return {host=w.host,id=w.id,at=d.hint,slot=w.slot,epoch=r and r.epoch or w.epoch,
                tuple=w.tuple,count=2,fill=true}
    end
    if not r then return end
    local pending=w.endpoint.pending
    local hard=pending and pending.count>=2 and pending
    local retry=request and request.strong and now>=request.at and now-request.at<=resume_window and
        (not w.endpoint.progress or w.endpoint.progress<request.at) and request
    if not hard and not retry and not resume.prior(r,now,true) then return end
    local fresh,q=resume.waiting(w,now,false,retry)
    if not fresh then return end
    if retry and q==retry then
        -- One unanswered upload plus a different port, not two failures.
        -- select() verifies the tuple, client, revision and original slot.
        return {host=w.host,id=w.id,at=q.at,slot=w.slot,epoch=r.epoch,tuple=w.tuple,
                count=1,retry=true,delayed=true,waiting=q.at}
    end
    local at,waiting
    local p=q and resume.prior(r,now,q.idle)
    if p and q.at>p.at then
        at,waiting=q.at,q.idle and q.at
    elseif r.delayed and r.delayed.twice and now-r.delayed.at<=resume_window then
        at=r.delayed.at
    else
        return hard
    end
    return {host=w.host,id=w.id,at=at,slot=w.slot,epoch=r.epoch,tuple=w.tuple,
            count=2,delayed=true,waiting=waiting}
end

-- Wall time to 32 KiB is diagnostic, not permission to change a slot.
-- Keep one clock per warm socket even after the decision expires. Only
-- uninterrupted samples with <4 KiB total can confirm a silent wait.
-- Do not publish a duration until data actually returns.
function resume.measure_wait(r,clean,ms,rx,mid,previous_rx)
    local t=r.silence
    if not t then return end
    if not clean or not ms or ms<=t.ms or ms-t.ms>95000 then
        r.silence=nil
    elseif rx-t.rx>=32768 then
        local early=mid and r.ms and mid[1]>r.ms and mid[1]<ms and
            mid[2]>=previous_rx and mid[2]<=rx and mid[2]-t.rx>=32768
        r.longest=math.max(r.longest,(early and mid[1] or ms)-t.ms)
        r.silence=nil
    elseif not t.scored and rx-t.rx>=4096 then
        r.silence=nil
    elseif not t.scored and ms-t.ms>=3000 then
        r.stalls=r.stalls+1
        t.scored=true
    end
end
local resume_idle=90
local function watch_deadline(r)
    return math.max(r.parked or r.wait_until or r.active+resume_idle,r.demand_until or 0)
end
-- End the startup decision at 90 s, NOT the visibility of an answered
-- Googlevideo pre-open. Keep its exact tuple and counter baseline, not
-- a connection record, a strategy decision or a second history entry.
function resume.standby(w,s,now)
    if not w.live_video or not w.name or w.session or not current_slot(w) or
       w.endpoint.latest~=w.id or w.endpoint.probe or
       not s or not s[4] or not s[6] or not w.upload or s[6]<w.upload or
       not w.delivery or not w.delivery.fresh or now-w.since>91 or
       w.last~=s[1] or now-w.last>1 or w.bytes<=0 then return end
    w.resume={cold=true,short_history=true,precise=true,ms=s[4],epoch=w.epoch,
              initial_rx=w.bytes,
              bursts=0,longest=-1,stalls=0,active=w.last,anchor=w.last,base=w.bytes,
              legacy={since=w.last,base=w.bytes,sent=w.packets}}
    w.connection,w.window,w.trickle,w.pending_small=nil,nil,nil,nil
    w.delivery={ms=s[4],cycles=0,slow=0}
    return true
end
-- Verify a passive observer before its delta can influence another port.
local function stale_passive(w,s)
    local r=w.resume
    return (r.parked or r.cold) and
           (s[1]-w.last>4 or not s[6] or not w.upload or s[6]<w.upload or
            (r.cold and (not s[4] or s[4]<=r.ms)))
end
local function media_request(sent,upload)
    return upload and sent>=3 and upload>=2048+128*sent
end

-- Track a new response independently of the connection's learned slot.
-- A missed poll can still give us a byte baseline, never a timed failure.
-- A retry while waiting for the same data must not erase the first bytes.
local function current_reply(w,s)
    local r=w.resume
    if not w.live_video or r.cold then return end
    local stamp,tx,rx,ms=s[1],s[2],s[3],s[4]
    local q=r.reply
    local sent=tx-w.packets
    local upload=s[6] and w.upload and s[6]-w.upload
    local elapsed=ms and r.ms and ms-r.ms
    local valid=elapsed and elapsed>0 and elapsed<=2500 and stamp-w.last<=2 and upload and upload>=0
    if q and rx-q.base>=32768 then
        r.reply=nil
        -- A completed response invalidates the upload-only ticket. Keep
        -- independent throughput measurements separate from silence.
        local d=w.delivery
        if d and d.hint and d.hint==d.wait_at then d.hint,d.wait_at=nil,nil end
    elseif valid and media_request(sent,upload) and rx-w.bytes<4096 and
           (not q or q.reason=="unknown" or w.bytes-q.base>=4096) then
        r.reply={since=w.last,at=stamp,sent=w.packets,base=w.bytes,ms=ms,reason="sampling"}
    elseif q then
        if stamp-q.since>90 then
            -- The passive lease can outlast the v1 window. Roll only the
            -- displayed counters, never invent a fresh client request.
            r.reply={since=stamp,sent=tx,base=rx,reason="unknown"}
        elseif rx-q.base>=4096 then
            q.reason="sampling" -- partial progress is not a full response
        elseif q.reason=="sampling" then
            -- As in demand(), allow a short overlap with a sibling, not
            -- a negative verdict minutes after a quiet parallel prefetch.
            if not valid or ms-q.ms>3250 then
                q.reason="unknown"
            elseif stamp-w.last==1 and elapsed<=1500 and ms-q.ms>=500 and not sibling_busy(w,stamp) then
                q.reason=rx>q.base and "small_replies" or "no_rx"
            end
        elseif q.reason=="no_rx" and rx>q.base then
            q.reason="small_replies"
        end
    end
    local e=w.endpoint
    if (q or r.reply) and e.latest==w.id and stamp>=e.seen then
        local p=r.reply
        if not p or q~=p or rx~=w.bytes or e.reason~=p.reason then
            e.bytes,e.elapsed,e.seen=rx-(p and p.base or 0),stamp-(p and p.since or w.since),stamp
            e.reason=p and p.reason or (r.buffering and "buffered" or "growth")
        end
    end
end

function resume.sample(w,sample,now)
    local r,e,h=w.resume,w.endpoint,w.host
    if now<w.last or h.retired then
        return resume.release(w,now)
    end
    -- Only real data renews the 90 s lease. On a proven QUIC stream
    -- a fresh request close to expiry gets its normal response window.
    -- Never move the activity stamp, evict another viewer or prolong
    -- that grace period with retries during the grace period itself.
    local idle_end=r.active+resume_idle
    local expires=watch_deadline(r)
    if not sample or sample[1]<=w.last then
        if now>=expires or ((r.parked or r.cold) and now-w.last>4) then resume.release(w,now) end
        return
    end
    local stamp,tx,rx,ms=sample[1],sample[2],sample[3],sample[4]
    if tx<w.packets or rx<w.bytes or stamp>expires or stale_passive(w,sample) then
        return resume.release(w,now)
    end
    if not r.tcp and not r.parked and stamp<=idle_end and stamp+resume_window>idle_end and
       w.bytes>=128*1024 and e.latest==w.id and ms and r.ms then
        -- delivery() accepted this burst with consecutive, monotone
        -- upload and reply counters, not a stale or synthetic sample.
        local d=w.delivery
        if d and d.fresh and d.request and d.request.at==stamp then
            expires=stamp+resume_window
            r.wait_until=expires
        end
    end
    local gap=stamp-w.last>2 or (ms and r.ms and (ms<=r.ms or ms-r.ms>2500))
    if gap then
        -- Preserve the slot, totals and last real counters. The first
        -- delta can prove transfer, but cannot time an individual request.
        r.delayed,r.history=nil,nil
        r.anchor,r.base=stamp,w.bytes
    end
    if rx-r.base>=4096 then
        r.active,r.anchor,r.base,r.wait_until=stamp,stamp,rx,nil
        r.parked=nil
        if r.cold and rx-r.initial_rx>=32768 then
            r.cold,r.initial_rx,r.demand_until=nil,nil,nil
            r.buffering,w.checkpoint=true,rx
            -- Do not carry prefetch guesses into a real download.
            local d=w.delivery
            d.hint,d.wait_at,d.fill_at,d.request=nil,nil,nil,nil
        elseif r.buffering and rx-w.checkpoint>=32768 then
            r.buffering=nil
            r.short_history=not w.first32 or w.first32>90
        end
        -- An older parallel transfer keeps the endpoint alive, but it
        -- must not refresh the published result of a different attempt.
        e.active=stamp
        if e.latest==w.id and stamp>=e.seen then
            e.bytes,e.elapsed,e.seen=rx,stamp-w.since,stamp
        end
        if e.local_choice==h then h.seen=math.max(h.seen,stamp) end
    elseif not r.parked and stamp>=idle_end and w.last<idle_end and
           w.live_video and e.latest==w.id and w.bytes>=1024*1024 and not gap and
           ms and r.ms and w.upload and sample[6] and sample[6]>=w.upload then
        -- A large prebuffer can last longer than the ordinary idle lease.
        -- Keep looking at this exact, still present tuple for one extra
        -- idle interval. A shorter pending-request grace must not cancel
        -- this lease. Anchor it to the last download, never to a retry.
        r.parked=idle_end+resume_idle
    elseif stamp>=expires then
        return resume.release(w,now)
    elseif stamp-r.anchor>=6 then
        r.anchor,r.base=stamp,rx
    end
    current_reply(w,sample)
    -- Legacy readers reject the whole snapshot for a row over 95 s.
    -- Roll only their display baseline, never the watch, slot or learner.
    if (not ms or r.short_history or (r.tcp and not r.precise)) and stamp-(r.legacy and r.legacy.since or w.since)>=90 then
        r.legacy={since=w.last,base=w.bytes,sent=w.packets}
    end
    if r.tcp or r.cold or (r.short_history and r.buffering) then
        w.last,w.packets,w.bytes,r.ms=stamp,tx,rx,ms
        return
    end
    local sent,gain=tx-w.packets,rx-w.bytes
    local upload=sample[6] and w.upload and sample[6]-w.upload
    local out=sent>0
    local clean=stamp-w.last==1 and (not upload or upload>=0) and
        (not ms or not r.ms or (ms>r.ms and ms-r.ms<=1500))
    local pulse=sent>=3 and gain<4096 and not small_exchange(sent,gain,upload)
    resume.measure_wait(r,clean,ms,rx,sample[5],w.bytes)
    local control=upload and small_exchange(sent,gain,upload)
    local prev=r.request
    if prev and stamp-prev.at>(prev.pulse and resume_window or 6) then
        prev,r.request=nil,nil
    end
    -- One or two tiny packets sometimes precede a distinct request by
    -- one tick. Only the stronger burst qualifies, never the prefix alone.
    local split=clean and pulse and r.prefix
    r.prefix=clean and out and not control and sent<3 and gain<4096 and not (prev and prev.pulse) and
        (r.idle and "idle" or r.bulk and "tail" or nil)
    if not clean then
        r.request,r.idle=nil,nil
        resume.clear_pending(w)
        -- A burst spanning a missed tick cannot prove either a delay
        -- or an instant response at the next large sample.
        r.uncertain=pulse and stamp or nil
    elseif not out or control then
        r.idle=gain<4096
        -- No ongoing demand after a short answered exchange. Do not
        -- time the next transfer from this old control message.
        if prev and not prev.pulse and not prev.continued and rx>prev.base and
            rx-prev.base<1024 and not prev.demand then r.request=nil end
    elseif r.idle or (r.bulk and pulse) or split then
        -- Sending ACKs on receipt, even for a partial first chunk, is
        -- not another clip. Nor are isolated small packets while waiting.
        -- A fresh strong outbound burst after silence starts a new wait.
        if not (prev and prev.pulse) or (pulse and rx-prev.base<32768) then
            -- A weak prefix after idle already started the continuous
            -- demand clock. Time a silent wait from the stronger edge,
            -- without restarting that clock or counting a second burst.
            local lead=split=="idle" and prev
            local idle=r.idle or split=="idle"
            local base=lead and lead.base or w.bytes
            r.request={at=stamp,ms=ms,base=base,demand_at=lead and lead.at or stamp,
                       demand=pulse,
                       pulse=pulse and rx-base<4096,
                       idle=idle,scored=not idle}
            -- Keep the first unanswered upload for the display clock only.
            -- Each retry still has its own freshness/decision timestamp.
            -- ACKs alone cannot start it; a gap or useful data breaks it.
            -- A compact request on a recently flowing idle socket can
            -- time out too. This is display evidence only. Keep the
            -- stronger threshold for concurrent transfers and cold ports.
            local compact=idle and upload and upload>=512*sent and gain<1024 and
                          w.bytes>=1024*1024 and stamp-r.active<=12
            local strong=compact or (upload and upload>=8192 and w.bytes>=128*1024)
            if (idle or strong) and pulse and ms and media_request(sent,upload) then
                local trace=r.silence or (prev and prev.pulse and prev.trace)
                if trace and (trace==r.silence or (prev and stamp-prev.at>=2)) and rx-trace.rx<4096 and
                    ms>trace.ms and ms-trace.ms<=95000 then
                    trace.repeated=true
                    r.request.trace=trace
                else
                    r.request.trace={ms=ms,rx=w.bytes}
                end
                -- Two separated, unanswered requests can still be small
                -- after a long prebuffer. Time the pair once, from the
                -- first request, never from the previous download.
                if (strong or r.request.trace.repeated) and not r.silence and not sibling_busy(w,stamp) then
                    r.silence=r.request.trace
                end
            end
            if not lead then r.bursts=r.bursts+1 end
        end
        r.idle=false
    end
    r.bulk=not gap and gain>=32768
    local q=r.request
    -- A possible ACK tail needs one more quiet sample than a post-idle burst.
    local waited=q and stamp-q.at>=(q.idle and 2 or 3)
    if q and rx-q.base>=32768 then
        local elapsed=stamp-q.at
        local silent_mid,series=false,nil
        if q.ms and ms and ms>q.ms then
            -- Bound both ends of a delayed return even when no new
            -- Initial arrived between timer ticks. Never count F and P
            -- as two events; neither is an independent success or failure.
            local mid=sample[5]
            local valid=mid and r.ms and mid[1]>r.ms and mid[1]<ms and
                mid[2]>=w.bytes and mid[2]<=rx
            silent_mid=valid and q.idle and q.ms==r.ms and mid[1]-q.ms>=500 and
                mid[1]-q.ms<=750 and mid[2]-q.base<4096
            local stop=valid and mid[2]-q.base>=32768 and mid[1] or ms
            if stop-q.ms<=95000 then r.longest=math.max(r.longest,stop-q.ms) end
            local trace=q.trace
            if trace and trace.repeated and stop-trace.ms<=95000 then
                r.longest=math.max(r.longest,stop-trace.ms)
                series=trace
            end
            elapsed=(stop-q.ms)/1000
        end
        local late=q.pulse and (silent_mid or (waited and elapsed>=2))
        -- Count the whole sequence once. Leave late returns to the
        -- normal detector; a short final retry must not hide a long wait.
        if series and not series.scored and not late then r.stalls=r.stalls+1 end
        if late then
            resume.delayed(w,q,stamp)
        elseif q.idle and elapsed<2 and
            (stamp>q.at or not r.uncertain or stamp-r.uncertain>resume_window) then
            -- A fresh fast burst cancels the hint even when TX and RX
            -- share a sample. It still has no measurable delay in ms.
            r.delayed=nil
        end
        r.request,e.pending=nil,nil
    elseif q and (not out or control) then
        -- Allow a delayed response to complete the timing, but never
        -- accumulate strikes while idle or carry the clock across clips.
        q.scored=true
    elseif q and stamp>q.at and not q.scored then
        if rx-q.base>=4096 then
            q.scored=true -- gradual progress is not a stall
        elseif stamp-q.demand_at>=2 or (q.pulse and q.idle and
            (not ms or not q.ms or ms-q.ms>=500)) then
            q.scored=true
            if e.latest==w.id and h.nstrategy==w.slot and h.kpbr_epoch==r.epoch and not e.probe and
                stamp>=(e.progress or w.since)+3 and not h.kpbr_pause then
                if not (q.trace and q.trace.scored) then r.stalls=r.stalls+1 end
                if q.trace then q.trace.scored=true end
                local prior=e.pending
                local twice=prior and prior.id==w.id and q.at>prior.at and stamp-prior.at<=resume_window
                e.pending={host=h,id=w.id,at=stamp,slot=w.slot,epoch=r.epoch,
                           tuple=w.tuple,count=twice and 2 or 1}
            end
        end
    end
    -- A quiet wait can end in several chunks. Once useful bytes arrive
    -- there is no early retry, but keep timing to the original 32 KiB.
    -- Early progress or continuous sending belongs to the other detector.
    if q and q.pulse and stamp>q.at and r.request==q then
        if not waited and (out or rx-q.base>=4096) then
            q.continued=q.idle and rx-q.base<4096
            q.pulse=false
        elseif rx-q.base>=4096 then q.partial=true end
    end
    if r.bulk then r.uncertain=nil end
    w.last,w.packets,w.bytes,r.ms=stamp,tx,rx,ms
    r.precise=ms~=nil
end

local function startup_sample(w,sample,now,tcp_mode)
    local verdict
    if sample and sample[1] ~= w.last and sample[1] >= w.since then
        verdict = observe(w, sample[1], sample[2], sample[3])
    end
    -- S11 had 2.36 MB in the first poll, then another 178 KB at +77 s.
    -- Its second advance is still outstanding. Stop scoring the open
    -- at +90, not observing the socket. A catch-up across a long gap
    -- uses the same path immediately; neither case can train a slot.
    if not verdict and w.live_video and w.buffered and w.advance and
       (w.catchup or now-w.since>=90) and now>=w.advance and now-w.advance<resume_idle and
       not w.endpoint.probe and w.endpoint.latest==w.id and current_slot(w) then
        resume.begin(w,sample and sample[4],tcp_mode,true)
        if w.resume then return end
    end
    if not verdict and now-w.since>=90 and resume.standby(w,sample,now) then return end
    if now < w.since or now - w.since >= 90 then verdict = verdict or "unknown" end
    if w.endpoint then
        verdict = verdict or (w.silent_series and "retry_series") or cdn.timeout(w,now)
        if verdict=="growth" then resume.begin(w,sample[4],tcp_mode) end
        cdn.result(w,verdict,now)
        verdict = cdn.follow(w,verdict)
    end
    local invalid = w.connection and not current_slot(w)
    if verdict or (invalid and not w.endpoint) then
        if verdict and w.connection then finish_video(w, verdict) end
        if w.resume then
            w.retry=nil
            w.connection,w.resume.epoch=nil,w.host.kpbr_epoch
        else watches[w.id]=nil end
    end
end

-- Delivery speed and reachability are different observations. Keep one
-- bounded measurement per socket, never pool concurrent servers or viewers.
-- Start at the last clean baseline before the data, not at a previous ACK.
-- Times are sample bounds (including up to one tick), not player timestamps.
do
    local KB=1024
    local function hit(prev,now,mid,bytes,base,limit)
        if prev or bytes-base<limit then return prev end
        return mid and mid[2]-base>=limit and mid[1] or now
    end

    -- Completed observations outlive a missing sample, never a counter
    -- reset. Keep waits and slow fills separate: one request followed by
    -- slow data must not supply both strikes for the same decision.
    local function signal(w,d,kind,stamp)
        local e=w.endpoint
        if e.latest~=w.id or e.count<2 or e.probe or w.host.retired or w.host.kpbr_pause or
            w.host.nstrategy~=w.slot or
            (w.host.kpbr_epoch or 0)~=(w.resume and w.resume.epoch or w.epoch) then return end
        local previous=d[kind]
        d[kind],d.fast=stamp,0
        if previous and stamp>previous and stamp-previous<=resume_history then
            if not d.hint then
                event("yt_quic",w.server,"udp",w.slot,w.slot,
                      kind=="wait_at" and "upload_queued" or "fill_queued")
            end
            d.hint=stamp
        elseif kind=="wait_at" then
            event("yt_quic",w.server,"udp",w.slot,w.slot,"upload_wait")
        end
    end

    local function demand(w,d,stamp,ms,sent,upload,base,rx)
        local q=d.request
        if q and (rx-q.base>=4096 or stamp-q.last>resume_window) then q=nil end
        if q and not q.counted and ms-q.ms>=500 then
            -- A sibling burst can end in the same poll as this request.
            -- Defer scoring, don't permanently excuse this port. Keep a
            -- short bound: a prefetch beside sustained playback is not a
            -- failure when the other stream eventually stops.
            if ms-q.ms>3250 then
                q.counted=true
            elseif not sibling_busy(w,stamp) then
                q.counted=true
                signal(w,d,"wait_at",stamp)
            end
        end
        -- A substantial outbound burst with only a tiny reply, followed
        -- by a fresh sample still without data. Do not time a pre-opened
        -- socket from its Initial, or count every second of one wait.
        -- A proven stream can return a few small packets with a large
        -- request (1,125..3,012 bytes on the phone). Keep the stricter
        -- startup threshold; 4 KiB total at the next sample cancels both.
        local tiny=w.resume and upload and upload>=8192 and 4096 or 1024
        if media_request(sent,upload) and rx-base<tiny then
            -- A substantial client request renews observation, not the
            -- media-progress clock. Keepalives, ACKs and empty polls don't.
            local r=w.resume
            if r and r.cold and rx>base and stamp<=watch_deadline(r) and w.endpoint.latest==w.id then
                r.demand_until=stamp+resume_idle
            end
            if not q or stamp-q.last>1 then
                q={at=stamp,ms=ms,base=base,strong=r and r.idle and r.precise and
                    stamp-r.active<=12 and base>=1024*1024 and upload>=8192 and rx-base<1024}
            end
            q.last=stamp
        end
        d.request=q
    end

    local function assess(w,d,b,stamp,ms)
        if b.assessed then return end
        local elapsed=ms-b.at
        -- A single tick may straddle a burst boundary. Require three
        -- consecutive useful samples for a poor fill, not a player pause.
        if not b.k512 and (elapsed<2500 or not b.k128) then return end
        local slow=b.points>=3 and (not b.k512 or b.k512-b.at>=2500)
        if slow then
            d.slow=d.slow+1
            signal(w,d,"fill_at",stamp)
        elseif b.clean_start and b.k512 and b.k512-b.at<=1500 then
            d.fast=(d.fast or 0)+1
            if d.fast>=2 then
                if d.hint and w.endpoint.latest==w.id then
                    event("yt_quic",w.server,"udp",w.slot,w.slot,"fill_recovered")
                end
                d.fill_at,d.wait_at,d.hint=nil,nil,nil
            end
        else
            d.fast=0
        end
        b.assessed=true
    end

    -- A ~4 s run of paced data ending at a new request, quiet interval or
    -- sharp acceleration is a cadence, not evidence that the IP is blocked.
    local function close_run(d,b,ms)
        local span=ms-b.at
        if b.points>=3 and b.k256 and span>=3000 and span<=5000 and
            (not b.k512 or b.k512-b.at>1500) then
            d.cycles=d.cycles+1
        end
    end
    function resume.delivery(w,s)
        -- Ordinary UDP watches have no pool override; only trials set one.
        if not s or not w.name or w.session or not w.host or not w.endpoint or
            w.endpoint.proto~="udp" or (w.pool and w.pool~="yt_quic") then return end
        local stamp,tx,rx,ms,mid,total=s[1],s[2],s[3],s[4],s[5],s[6]
        if w.last and stamp<=w.last then return end
        local d=w.delivery
        if not d then
            d={cycles=0,slow=0}
            w.delivery=d
        end
        d.publish=s[7]
        ms=ms or stamp*1000
        local prior=d.ms
        d.ms=ms
        if not prior then
            -- A large initial baseline proves bytes, not a timed start.
            if w.host.kpbr_fill_trial then d.start=ms end
            return
        end
        local base=w.bytes
        local sent,received=tx-w.packets,rx-base
        local upload=total and w.upload and total-w.upload
        if d.hint and stamp-d.hint>resume_history then d.hint=nil end
        local reset=ms<=prior or sent<0 or received<0 or (upload and upload<0)
        if reset or stamp-w.last~=1 or ms-prior>1500 then
            d.run,d.request,d.fresh,d.start,d.fast=nil,nil,false,nil,0
            if reset then
                d.fill_at,d.wait_at,d.hint=nil,nil,nil
            end
            return
        end
        d.fresh=true
        local delayed=d.request and d.request.counted
        demand(w,d,stamp,ms,sent,upload,base,rx)
        local b=d.run
        local data=received>=4096
        -- An upload above a generous ACK budget can expose a new request
        -- while a previous transfer on the same connection is still active.
        local fresh=upload and upload>=4096+128*sent
        local faster=b and received>=512*KB and received>=3*b.last
        local clean_start=not delayed and (not b or fresh)
        if b and (not data or faster or (fresh and prior-b.at>=2000)) then
            close_run(d,b,prior)
            b=nil
            d.run=nil
        end
        -- Bound timestamps to the history format even on a very long
        -- trickle. It remains a single transfer until its next boundary.
        if b and ms-b.at>95000 then
            b.last=received
            return
        end
        if not data or (not b and sent==0) then return end
        if not b then
            b={at=prior,base=base,points=0,clean_start=clean_start}
            d.run=b
        end
        b.last,b.points=received,b.points+1
        if b.k512 then return end
        if mid and (mid[1]<=prior or mid[1]>=ms or mid[2]<base or mid[2]>rx) then mid=nil end
        b.k128=hit(b.k128,ms,mid,rx,b.base,128*KB)
        b.k256=hit(b.k256,ms,mid,rx,b.base,256*KB)
        b.k512=hit(b.k512,ms,mid,rx,b.base,512*KB)
        if b.k128 then d.last=b end
        assess(w,d,b,stamp,ms)
    end
end

-- Do not advertise the extended lease to an old collector: it rejects
-- unknown fields for the entire snapshot. Receipts never score a slot.
local function priority_event(w,reason)
    event(w.live_tcp and "gv_tcp" or "yt_quic",w.server,w.live_tcp and "tcp" or "udp",
          w.slot,w.slot,reason)
end
local function priority_suffix(w,mode,now,tcp_mode)
    if w.live_tcp then
        -- w.tuple already ends in " tcp". Old collectors must receive
        -- exactly that until they advertise the TCP-specific capability.
        if w.last and now>=w.last and now-w.last<=1 and not w.host.retired and
            (w.resume or current_slot(w)) and w.bytes>=8192 then
            if tcp_mode=="1" then return " video" end
            if tcp_mode=="0" and not w.priority_missing then
                w.priority_missing=true
                priority_event(w,"priority_unavailable")
            end
        end
        return ""
    end
    if w.live_video and w.name and w.host and not w.host.retired and
        w.endpoint.latest==w.id and w.last and now>=w.last and now-w.last<=1 then
        if mode=="1" then
            local d=w.delivery
            local b=d and d.fresh and d.run
            if b and b.k128 and not b.k512 and d.ms-b.at>=1500 then return " udp slow" end
            return " udp live"
        elseif mode=="0" and not w.priority_missing then
            w.priority_missing=true
            priority_event(w,"priority_unavailable")
        end
    end
    return w.resume and " udp" or ""
end

-- Evaluate this before any neighbouring timeout can change the slot.
-- A continuation can protect its current choice but never learn it again.
local function transfer_sample(w,sample)
    if not w then return false end
    local stamp,tx,rx=sample[1],sample[2],sample[3]
    if stamp<w.since or stamp<=(w.last or 0) or tx<(w.packets or 0) or rx<(w.bytes or 0) then
        return false
    end
    local r=w.resume
    if r then
        if w.host.retired or stamp>watch_deadline(r) or stale_passive(w,sample) then return false end
        if r.tcp then return w.slot==w.host.nstrategy and rx-r.base>=4096 end
    elseif not current_slot(w) or (w.last and stamp-w.last>4) then return false end
    return rx-(w.bytes or 0)>=32768
end

local function video_tick()
    local now = os.time()
    local replies = {}
    if next(watches) then
        local raw,stamp=video_snapshot(now)
        local mode=raw and raw:match("\nJ ([01])\n")
        local tcp_mode=raw and raw:match("\nT ([01])\n")
        if raw then
            local function accepts(w)
                return w and w.slot and ((w.live_video and mode=="1") or (w.live_tcp and tcp_mode=="1"))
            end
            if mode=="1" or tcp_mode=="1" then
                for id,result in raw:gmatch("\nA (%d+) ([01])") do
                    local w=watches[tonumber(id)]
                    if accepts(w) and w.receipt~=stamp then
                        w.receipt=stamp
                        priority_event(w,result=="1" and "priority_requested" or "priority_unavailable")
                    end
                end
                -- K is an observation of the shared firewall rule, not
                -- a verdict on this strategy or the player's first frame.
                for id,result in raw:gmatch("\nK (%d+) ([0-7])%f[\n]") do
                    local w=watches[tonumber(id)]
                    if accepts(w) and w.priority_report~=stamp then
                        w.priority_report=stamp
                        priority_event(w,
                              result=="0" and "priority_idle" or
                              result=="1" and "priority_unmarked" or
                              result=="2" and "priority_rule_active" or
                              result=="4" and "priority_classified" or
                              result=="5" and "priority_cpu_request" or
                              result=="7" and "priority_partial" or
                              result=="6" and "priority_cpu_failed" or "priority_unknown")
                    end
                end
            end
            local ms=tonumber(raw:match("\nM (%d+)\n"))
            for id, tx, rx in raw:gmatch("\n(%d+) (%d+) (%d+)") do
                replies[tonumber(id)] = {stamp, tonumber(tx), tonumber(rx), ms}
            end
            for id, at, rx in raw:gmatch("\nP (%d+) (%d+) (%d+)") do
                local s=replies[tonumber(id)]
                if s then s[5]={tonumber(at),tonumber(rx)} end
            end
            if raw:find("\nQ 1\n",1,true) then
                for id, tx in raw:gmatch("\nU (%d+) (%d+)") do
                    local s=replies[tonumber(id)]
                    if s then s[6]=tonumber(tx) end
                end
                for _,s in pairs(replies) do s[7]=true end
            end
        end
        -- Protect a parallel transfer before scoring any failure in this
        -- tick. Lua does not guarantee the iteration order of watches.
        local serving={}
        for id,sample in pairs(replies) do
            local w=watches[id]
            local s=w and w.host and w.host.kpbr_series
            if transfer_sample(w,sample) then
                if (w.live_video or w.live_tcp) and w.name and not w.session and
                   sample[3]-(w.bytes or 0)>=32768 and w.last then
                    local client=w.endpoint.client
                    local prior=serving[client]
                    serving[client]=prior and prior~=w.server and "*" or w.server
                end
                if s then
                    local tcp=w.resume and w.resume.tcp
                    s.progress=sample[1]
                    s.quiet[w.slot]=nil
                    if w.live_tcp and (tcp or w.checkpoint) and sample[3]>=256*1024 then
                        s.media=sample[1]
                    end
                    if not tcp and not w.buffered and sample[3]>=256*1024 and not w.late and
                        not late_start(w,sample[1],sample[3]) then
                        w.buffered=true
                        cdn.prefer(w.host,w,sample[1])
                        event(w.pool,w.server,"tcp",w.slot,w.slot,"buffered",sample[3])
                    end
                elseif w.endpoint and w.endpoint.proto=="udp" then
                    -- A failed redial is no longer evidence once the
                    -- incumbent resumes, even after the 3 s busy guard.
                    w.endpoint.progress,w.endpoint.pending,w.endpoint.failed_redial=sample[1],nil,nil
                    if w.resume and w.host.nstrategy==w.slot then w.host.kpbr_live=sample[1] end
                    w.host.kpbr_rx=sample[1]
                    -- A large initial sample is data, not two advances.
                    -- Show it even when a short transfer has already ended.
                    if sample[3]>=256*1024 then w.buffered=true end
                end
            end
        end
        cdn.silent_pairs(replies,now)
        -- Both sockets may receive bytes in the same sampling interval.
        -- Only abandon an unproductive probe, independent of table order.
        for id,sample in pairs(replies) do
            local w=watches[id]
            local e=w and w.resume and w.endpoint
            if e and e.probe and not e.probe.kpbr_fill_trial and
                e.progress==sample[1] and e.probe.kpbr_rx~=sample[1] and
                w.slot==e.probe.kpbr_good and sample[3]-w.bytes>=32768 then
                resume.cancel(e)
            end
        end
        for id,w in pairs(watches) do
            local peer=w.live_video and serving[w.endpoint.client]
            if peer and peer~=w.server then w.parallel=stamp end
            resume.delivery(w,replies[id])
            if w.resume then
                if w.resume.tcp and raw then w.resume.precise=tcp_mode=="1" end
                resume.sample(w,replies[id],now)
            else startup_sample(w,replies[id],now,tcp_mode) end
            local sample=replies[id]
            if sample and sample[1]==w.last then w.upload=sample[6] end
        end
        local requests = {now.." "..generation}
        for id,w in pairs(watches) do
            requests[#requests+1] = id.." "..w.tuple..priority_suffix(w,mode,now,tcp_mode)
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
        if h.kpbr_pause or c.kpbr_redial then return false end
        local rotate = check(d, h, c)
        if rotate and d.arg.key=="yt_quic" and cdn.receiving(h,os.time()) then return false end
        if rotate and h.kpbr_series then
            if cdn.receiving(h,os.time()) then return false end
            local slot=h.nstrategy
            local why=cdn.advance(h,os.time(),"failure")
            event(d.arg.key,host_ip(d),"tcp",slot,h.nstrategy,why)
            return false -- already selected; circular must not advance twice
        end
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
