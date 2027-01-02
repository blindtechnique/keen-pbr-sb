export const enTranslation = {
  learning: {
    staleHint:
      "Live updates are not connected. These are the last received readings; their current state is unconfirmed.",
    title: "DNS and connection-name learning (experimental)",
    dnsLabel: "Learn from DNS replies",
    l7Label: "Learn from TLS / HTTP / QUIC",
    dnsHint:
      "Read plain DNS replies to add matching addresses to routing lists. Uses NFQUEUE with a bounded 30 ms hold; ordinary dnsmasq DNS continues to work if this mode is unavailable.",
    l7Hint:
      "Read visible host names from connections, including when the client uses encrypted DNS. Does not decrypt ECH.",
    scopeHint:
      "Off by default. Uses active rules' domain lists on selected incoming interfaces and for enabled native-VPN clients with verified ingress. Excluded VPN clients are skipped. IPv6 is covered only when enabled in the service. If a learned name changes the route, matching connections from that client may be cleared and need to reconnect. Save and Apply are required; DNS enforcement is separate.",
    observationHint:
      "This is the learner's state, not VPN availability. Viewing it sends no test traffic. It does not prove that a particular site is routed correctly.",
    draftHint:
      "Unapplied settings exist. The states below describe the runtime, not the draft.",
    interfaces: "Capture interfaces: {{names}}",
    countersHint:
      "Counters belong to the current listener instance and reset when it is recreated. Zero alone is not a fault. Matches are not proof of successful routing.",
    dnsPackets: "DNS packets",
    dnsMatched: "DNS matches",
    l7Packets: "L7 packets",
    l7Matched: "L7 matches",
    setErrors: "Address-set write errors",
    timeouts: "DNS hold timeouts",
    details: "Technical details",
    queueStatus: "NFQUEUE {{id}}: {{state}}; FAIL_OPEN: {{failOpen}}",
    logStatus: "NFLOG {{id}}: {{state}}",
    dnsDetail: "DNS: {{detail}}",
    l7Detail: "L7: {{detail}}",
    overruns: "Lost packets: DNS {{dns}}, L7 {{l7}}",
    settingsLink: "Open settings → Advanced",
    diagnosticsLink: "View learner diagnostics",
    states: {
      unknown:
        "No observation is available. This daemon may not report learner diagnostics yet.",
      disabled: "Disabled in the applied settings.",
      stopped:
        "Stopped with the routing service. Start it explicitly to resume.",
      applying: "Settings are being applied; capture is not yet confirmed.",
      no_interfaces:
        "No eligible incoming interfaces. Select them in Settings. Native-VPN clients require enabled processing and verified ingress; pooled VPN clients also require a verified address pool.",
      no_lists:
        "No active domain lists to learn. Add a domain list to an enabled routing rule.",
      unavailable:
        "The listener is unavailable. Check the technical details and journal; ordinary DNS is not disabled by this status.",
      fail_open_unconfirmed:
        "DNS capture is inactive: the kernel did not confirm queue-overflow bypass (FAIL_OPEN). dnsmasq continues to work.",
      snapshot_unavailable:
        "The applied list snapshot is unavailable. Check the last apply result; no learning writes are authorized.",
      active:
        "Capture is configured and the listener is active. This is not an end-to-end routing test.",
    },
  },
  doh: {
    bootstrapError:
      "Choose up to eight installed plain DNS servers with external IPs for bootstrap, or set fixed DoH IPs. DoH and local DNS references cannot be used for bootstrap.",
    limitError: "Up to 32 DoH servers are supported.",
    caError:
      "DoH requires trusted CA certificates. Install the ca-bundle package in Entware.",
    type: "Connection method",
    plain: "Plain DNS (UDP/TCP)",
    https: "DNS-over-HTTPS (DoH)",
    keenetic: "Keenetic",
    url: "DNS server HTTPS URL",
    urlPlaceholder: "https://dns.example/dns-query",
    urlHint:
      "DNS queries are encrypted and use the selected outbound. The server certificate is verified. A failed DNS query does not change VPN health.",
    urlError: "Enter an HTTPS URL without credentials or a # fragment.",
    ips: "Fixed DoH server IPs (optional)",
    ipsHint:
      "One IPv4 or IPv6 per line, without a port. Fixed IPs skip bootstrap lookup. The certificate is still verified against the URL hostname.",
    ipsError: "Enter up to 16 IPv4 or IPv6 addresses without ports.",
    bootstrap: "DNS for finding the DoH server address",
    selectBootstrap: "Select an installed plain DNS server",
    bootstrapHint:
      "Shared by all DoH servers. These servers are queried in order through their own outbound. They resolve only DoH server addresses, not website queries as a fallback. Do not use the router's local DNS: it may loop back to the same DoH service. Set fixed IPs if no bootstrap is selected.",
    invalidFields:
      "Check the HTTPS URL, IPs and the remaining DNS server fields.",
    bootstrapDelete:
      "Selected DNS servers will be removed from bootstrap. DoH servers without fixed IPs still need at least one bootstrap server.",
  },
  deviceVpn: {
    ingressRestriction:
      "Global settings restrict ingress interfaces. The device's network must be included; this assignment does not extend that allowlist.",
    blockScopeWarning:
      "This rule matches all IPv4 traffic from the device. Blocking on VPN failure may also block access to the router or other local networks. Keep management access from another device.",
    lowerPriority:
      "Other rules above may match first. Saving this assignment moves it to the top.",
    title: "VPN for devices",
    description:
      "Send a device's sites and apps through a VPN or group using its reserved IPv4 address.",
    add: "Assign VPN to a device",
    edit: "Device VPN",
    editNamed: "Edit VPN for {{name}}",
    allRules: "All routing rules",
    device: "Choose device",
    chooseDevice: "Choose a device or enter its IPv4 below",
    address: "Device IPv4 address",
    name: "Device name — optional",
    outbound: "VPN or group",
    enabled: "Use this assignment",
    disabled: "Disabled",
    addressHint:
      "Reserve this IPv4 for the device in Keenetic/Netcraze. If it changes or is assigned to another device, the rule follows the address. DHCP is not changed automatically.",
    formDescription:
      "Choose the device and VPN. All of its IPv4 connections match this rule, regardless of website lists.",
    inventoryHint:
      "Devices known to the router. Being listed does not prove that their IPv4 is reserved.",
    inventoryEmpty:
      "The router lists no IPv4 devices. You can enter a reserved address manually.",
    inventoryUnavailable:
      "A fresh device list is unavailable. Refresh it or enter a known reserved IPv4 manually.",
    inventoryTruncated:
      "Only part of the device list is shown. Enter the reserved IPv4 manually if your device is missing.",
    refreshDevices: "Refresh device list",
    conflict: "Address shared by several devices",
    noOutbounds:
      "First create a VPN with a route or a group under VPNs, proxies, groups.",
    ipv6Warning:
      "IPv4 only. This assignment does not route IPv6 through the VPN. If the device uses IPv6, some connections may take a different path.",
    priorityHint:
      "Saving puts this rule first, above website rules. Existing connections may keep their old path — reconnect the app after applying.",
    rulesHint:
      "This view shows simple single-IPv4 assignments, also accessible in routing rules. Removing an assignment restores the other rules, not necessarily direct access.",
    advanced: "When the VPN is unavailable and other conditions",
    scopeHint:
      "Global routing and ingress-interface settings still apply. Traffic to other local networks also matches: place any required exceptions above this assignment in routing rules. This assignment does not redirect the router's own DNS queries. A saved rule does not prove that the VPN works.",
    emptyTitle: "No device VPN assignments yet",
    emptyDescription:
      "Choose Assign VPN to a device, then its reserved IPv4 and a VPN or group.",
    save: "Save assignment",
    saved: "Assignment saved to the draft. Apply the changes in the panel.",
    remove: "Remove assignment",
    removeTitle: "Remove this device's VPN assignment?",
    removeDescription:
      "After applying, the device follows the remaining routing rules. The VPN, its settings and DHCP are unchanged.",
    errors: {
      address:
        "Enter one ordinary device IPv4, such as 192.168.1.50. Networks, IPv6 and address lists are not accepted here.",
      name: "Use at most 80 characters, without control characters.",
      outbound:
        "Choose an existing routed VPN or group. The outgoing path may have been removed — refresh the rules.",
      duplicate:
        "A simple rule already exists for this IPv4, possibly disabled. Edit it in VPN for devices or in routing rules instead of adding a duplicate.",
      changed:
        "The rule changed, was removed or has extra conditions. Close the form and reopen it from the current rule list.",
      fallback:
        "Choose a different existing VPN or group as the fallback path.",
    },
  },
  routeWindow: {
    label: "Rule schedule",
    days: "Mon Tue Wed Thu Fri Sat Sun",
    start: "From",
    end: "Until",
    offset: "UTC offset",
    hint: "Outside the interval, subsequent rules apply. An earlier end time means the following day. The UTC offset is fixed. Changes affect new connections and may take a short time.",
    invalid:
      "Select at least one day, different start and end times, and a UTC offset.",
  },
  trafficDay: {
    today: "Today",
    loading: "Reading daily totals…",
    since: "{{date}} · tracking from {{start}}",
    updated: "updated at {{time}}",
    devices:
      "Received and sent bytes by initiator IP. Sampling every 15 seconds can miss short flows. Resets at router midnight. Data may be incomplete after a restart.",
    rules:
      "Firewall counter changes sampled every minute. These are rule matches, not all device traffic. Resets at router midnight. Data may be incomplete after a restart.",
    partial: "Partial totals due to missed readings or counter resets.",
    empty:
      "No measurements yet. Byte accounting and two consecutive samples are required.",
  },
  trafficSnapshot: {
    title: "Traffic statistics",
    devices: "Devices",
    lists: "Lists",
    rules: "Rules",
    details: "Rule counter details and filters",
    rxTx: "↓ {{rx}} B · ↑ {{tx}} B",
    flows: "Connections with byte counts: {{known}} of {{total}}",
    matches: "{{bytes}} B · packets: {{packets}}",
    deviceHint:
      "↓ Received and ↑ sent per originating IP. Only connections still visible to the router, including its own requests. Not daily usage.",
    ruleHint:
      "Firewall matches since counters were created or reset. Return traffic is not fully included. Shared counts are not divided between lists.",
    partial: "Only some rows have readings",
    noBytes: "No byte counts",
    truncated: "The connection table is incomplete.",
    unavailable: "Snapshot unavailable. Try again later.",
    empty: "No entries in this snapshot.",
    more: "Show more",
  },
  deviceDns: {
    router: "Router DNS",
    hint: "Choose a DNS server for each device on a directly connected LAN. Explicit domain and list DNS settings take priority. Domain routing rules still apply.",
    doh: "Devices send plain DNS to the router. The router uses HTTPS to the selected DoH server with no plaintext fallback on failure.",
    direct:
      "The router sends unencrypted queries to the selected server. Plain DNS requires a same-family IP address on port 53 without a tunnel.",
    missing: "{{server}} — unavailable",
    invalid: "Check client addresses and their assigned DNS servers.",
    deleted: "Addresses that will revert to router DNS: {{total}}.",
  },
  ruleCounters: {
    device: "Device IP",
    list: "List",
    all: "All",
    none: "No rules match both filters.",
    shared: "Counter shared by multiple lists",
    appliedOnly:
      "Filters show applied rules. Devices include only single-source IP rules. Counts are for the entire rule.",
    ipv4: "IPv4",
    ipv6: "IPv6",
    title: "Traffic statistics",
    description:
      "Read connection volumes and firewall counters on demand. This is not a connectivity test.",
    read: "Read counters",
    pending: "Reading counters. Routing and settings are unchanged…",
    failed:
      "Could not get a snapshot. Try again later. This does not mean routing has failed.",
    done: "Snapshot received. Rules: {{count}}.",
    limitsTitle: "What is counted",
    units:
      "Packets and IP-packet bytes at PREROUTING, before route selection, when a particular firewall row matches. Not connection counts or downloaded file sizes; server replies may not pass this row.",
    fastPath:
      "Conntrack and Keenetic hardware acceleration can bypass these rules for later packets. Even a zero counter does not prove there was no traffic or a failure.",
    overlap:
      "Several domains can share one IP. List overlap and rule order affect which row matches. Counters cannot be split by site or added as independent traffic totals.",
    reset:
      "Values accumulate since the last creation or reset of each physical firewall row. The reset time is unknown. Applying settings or restarting can recreate rows. IPv4 and IPv6 snapshots are not simultaneous.",
    noTotals:
      "Interface RX/TX is a separate measure of the entire interface. This report has no per-VPN totals, rates, differences between snapshots or disk history. The button reads counters; it does not reset them.",
    snapshot:
      "Applied-rule snapshot: {{time}}. Showing {{count}} of {{total}}. Values update only when requested.",
    draft:
      "There is an unapplied draft. Names, order and outbounds below come from the applied configuration.",
    localChanges:
      "The editor has unsaved changes. This snapshot does not include them: it describes applied rules.",
    truncated:
      "Only the first 128 rules are shown. This is not the full configuration snapshot.",
    empty: "The applied configuration has no routing rules.",
    unnamed: "Unnamed",
    outbound: "Configured outbound: {{name}}",
    disabled: "Disabled in settings",
    physicalRows:
      "Firewall rows: {{count}} of {{total}} — expand to see counters",
    unavailable: "No readings",
    ambiguous: "Ambiguous association",
    notApplicable: "Not applicable",
  },
  listHints: {
    title: "List hints",
    description:
      "Check on demand for broad networks, matching domains and lists with no settings references. Reads current settings, local files and cached lists without downloading anything or changing rules.",
    check: "Check lists",
    loading: "Checking lists. Settings and routing remain unchanged…",
    failed:
      "Could not get list hints. Try again later. No settings were changed.",
    stale:
      "Settings changed during the check. Check again to get current hints.",
    done: "Check complete. Hints: {{count}}.",
    scope:
      "These are examples to review, not errors. Matching domains do not prove a conflict or the actual traffic path. Results describe the time of this check; it is fine to leave the settings as they are.",
    draft:
      "Checked the current settings draft, which has not been applied to routing yet.",
    stats:
      "Lists inspected: {{lists}} of {{total}}; entries and lines: {{entries}}.",
    partial:
      "This check is incomplete: some sources are unavailable or the analysis reached its size or time budget. This does not affect the lists themselves.",
    samples:
      "Only representative examples are shown, not every possible overlap.",
    conditions:
      "Rules with extra conditions: {{count}}. Only rules with identical protocol, addresses, ports and DSCP are compared; overlaps between different conditions are not checked here.",
    empty: "No hints in the inspected portion of the lists.",
    unused:
      "No references in the service settings: routing, DNS or automated actions. This list may be kept for later; you do not have to delete it.",
    wide: "Network {{entry}} covers many addresses. Check whether the whole range is intended. This check highlights IPv4 /16 or broader and IPv6 /32 or broader; these ranges are valid in themselves.",
    overlap:
      "Domains “{{entry}}” and “{{otherEntry}}” match or include one another. Rule #{{earlier}} → “{{outbound}}” comes before rule #{{later}} → “{{otherOutbound}}”. Check whether this order is intended; both rules have identical extra conditions.",
    unknown:
      "This list has a new hint type whose details are not supported by this panel yet.",
    sources: {
      title: "Sources not fully inspected",
      changed:
        "The source changed or the file was updated while being read. Check again after the list has finished loading.",
      large:
        "Source omitted: it exceeds the remaining size budget of this optional check.",
      invalid: "Some content could not be parsed in the selected format.",
      unavailable:
        "The local file or a matching cached list is currently unavailable.",
    },
  },
  backgroundTasks: {
    title: "Background tasks",
    description:
      "Updated when opened or when you select Refresh. Times use this browser's time zone.",
    scheduleHint:
      "Scheduled checks may skip work when nothing has changed or the task is inactive.",
    refresh: "Refresh",
    loading: "Loading task details…",
    failed: "Could not load task details. Select Refresh to try again.",
    empty: "No background tasks are registered in this snapshot.",
    unknown: "No data",
    notScheduled: "Not scheduled yet",
    outcome: "Last outcome",
    duration: "Last duration",
    milliseconds: "{{value}} ms",
    failures: "Consecutive failures",
    inFlight: "In progress",
    nextRun: "Next scheduled run",
    technicalDetails: "Last attempt details",
    names: {
      resolver: "DNS resolver configuration check",
      keeneticDns: "Keenetic DNS refresh",
      snat: "SNAT health check",
      interfaces: "Interface checks",
      traffic: "Traffic counter collection",
      other: "Background task",
    },
    outcomes: {
      success: "Succeeded",
      noop: "No changes needed",
      failure: "Failed",
      skipped: "Skipped",
      abandoned: "Not completed",
    },
  },
  listContentImport: {
    title: "Import entries",
    hint: "Paste contents or choose a file up to 2 MiB. Add entries to this draft, then save the list when ready.",
    format: "Contents format",
    formats: {
      text: "Text",
      jsonArray: "JSON array",
      yamlPayload: "YAML payload",
    },
    sourceFormatHint:
      "Applies to the URL and the file on the router. Keep Text for existing text and .srs sources.",
    contents: "Contents to import",
    textHint:
      "One IP address, network or domain per line. Domains also match subdomains.",
    jsonHint:
      "A JSON array of strings containing IP addresses, networks or domains. Domains also match subdomains.",
    yamlHint:
      "One payload list of IP addresses, networks or domains. Entries must be single-line strings; other keys and nested structures are not supported. Domains also match subdomains.",
    chooseFile: "Choose file",
    add: "Add to draft",
    reading: "Reading the file…",
    checking: "Checking entries…",
    tooLarge:
      "Nothing was added: the contents exceed 2 MiB. Choose a smaller file or split the text.",
    readFailed:
      "The file could not be read. Choose it again or paste its contents. The draft is unchanged.",
    requestFailed:
      "The import could not be completed. Check your connection to the router and try again. The draft is unchanged.",
    incomplete:
      "Nothing was added because the import limit was reached. Shorten long lines or split the contents into smaller parts.",
    invalid:
      "Nothing was added. Correct the entries below or choose the matching format, then try again.",
    added:
      "Added to draft: {{domains}} domains, {{ipCidrs}} IP addresses/networks. Duplicates skipped: {{duplicates}}.",
    errorsLimited:
      "Only the first 10 errors are shown. Correct them and try again.",
    errors: {
      format: "Choose Text, JSON array or YAML payload.",
      limit: "Use smaller parts: at most 2 MiB and 50,000 entries per import.",
      encoding: "Save the file as UTF-8 and try again.",
      jsonSyntax: "Correct the JSON syntax: check quotes, commas and brackets.",
      jsonArray: "Use a JSON array of strings, not an object.",
      jsonEntry: "Each JSON array entry must be a string.",
      yamlPayload: "Use a single payload: key followed by a block list.",
      yamlSyntax: "Check YAML indentation, list markers and quotes.",
      yamlUnsupported:
        "Use single-line strings under payload:. Remove extra keys, nesting, anchors and tags.",
      entry: "Use an IP address, network or domain.",
    },
  },
  listSourcePreview: {
    title: "List contents",
    button: "Preview contents",
    hint: "Checks the source without saving changes. You can save the list without a preview.",
    catalogTitle: "Preview selected list sources",
    loadingRemote: "Downloading and checking the list…",
    loadingInline: "Checking list entries…",
    failed:
      "The preview could not be completed. Check your connection to the router and try again. You can still save the list.",
    downloadFailed:
      "The list could not be downloaded. Check its address and download route, then try again. You can still save the list.",
    tooLarge:
      "This source exceeds the 2 MiB preview limit. Use a smaller file to check its contents. You can still save the list.",
    unsupportedFormat:
      "The source cannot be checked in this format. Choose the matching Text, JSON array or YAML payload format. Binary SRS lists are detected automatically. You can still save the list.",
    srsVersion: "Binary SRS list, version {{version}}",
    srsVersionUnsupported:
      "SRS version {{version}} is not supported yet. Versions 1–5 can be read.",
    srsDecodeFailed:
      "Could not decode SRS: the file is damaged, truncated, or exceeds the preview decompression limit. You can still save the list.",
    srsPartial:
      "Showing the supported part of SRS. Unsupported conditions: {{fields}}; skipped rules: {{skipped}}. The runtime loader uses the same matching restrictions.",
    srsEntriesChecked: "Entries checked",
    srsEntry: "Entry {{line}}",
    routeUnavailable:
      "The selected download route is unavailable. Choose an available route and try again. You can still save the list.",
    partial:
      "Only part of the list was checked. Split the source into smaller files for a complete preview. You can still save the list.",
    lineTooLongStop:
      "Checking stopped because a source line exceeds 4,096 bytes. Shorten that line and try again. You can still save the list.",
    empty: "No valid entries were found in the checked source.",
    entries: "Preview entries ({{count}})",
    entriesLimited:
      "Only the first 50 unique entries are shown. Counts include all checked lines.",
    errorsTitle: "Lines to check ({{count}})",
    errorsLimited: "Only the first 50 errors are shown.",
    line: "Line {{line}}",
    errorLine: "Line {{line}}: {{message}}",
    counts: {
      lines: "Lines checked",
      valid: "Valid entries",
      unique: "Unique entries",
      duplicates: "Duplicates",
      invalid: "Invalid entries",
      ignored: "Empty lines and comments",
      ipv4: "Unique IPv4",
      ipv6: "Unique IPv6",
      domains: "Unique domains",
    },
    errors: {
      ipv4LeadingZeros: "Remove leading zeros from the IPv4 address.",
      prefix:
        "Check the network prefix after /: 0–32 for IPv4, 0–128 for IPv6.",
      ip: "Check the IP address or network notation.",
      lineTooLong: "Shorten this line to 4,096 bytes or fewer.",
      entry: "Use one IP address, network or domain per line.",
    },
  },
  listPagination: {
    range: "{{from}}–{{to}} of {{total}}",
    previous: "Previous",
    next: "Next",
    selectPage: "Select all on this page",
  },
  serverValidation: {
    listSourceFormat:
      "Choose Text, JSON array or YAML payload for the list source.",
    atLine: "Line {{line}}: {{message}}",
    ipv4LeadingZeros:
      "Remove leading zeros from the IPv4 address, for example 192.168.1.1 instead of 192.168.001.1.",
    ipPrefixLength:
      "Enter a whole prefix length after /: 0–32 for IPv4 or 0–128 for IPv6.",
    futureSchemaVersion:
      "This configuration uses format version {{version}}, but the service supports up to {{supported}}. Update keen-pbr-sb before loading it.",
    invalidSchemaVersion:
      "The configuration has an invalid format version. Select the original backup or check the configuration file.",
    jsonSyntax:
      "The JSON has a syntax error. Check commas, quotes and brackets.",
    jsonNumberOverflow:
      "A number is outside the supported range. Check its notation or use the original backup.",
    jsonType:
      "A JSON value has the wrong type. Open details and check the format of the reported field.",
    jsonMissingField:
      "A required JSON field is missing. Check its name in details and restore its value.",
    jsonObject:
      "The configuration must be a JSON object enclosed in { }. Check that you selected the correct file.",
    jsonDecode:
      "The JSON configuration could not be read. Check details or use the original backup.",
    unknown:
      "The router did not accept this value. See details for the reason.",
    required: "Complete this field.",
    integer: "Enter a whole number.",
    tooManyEntries: "Keep no more than {{max}} entries.",
    schemaMigration:
      "The configuration needs conversion to supported format {{supported}}. Load the original backup; do not edit the version number manually.",
    text: "Enter a text value.",
    boolean: "Choose on or off.",
    range: "Enter a value from {{min}} to {{max}}.",
    integerRange: "Enter a whole number from {{min}} to {{max}}.",
    nonNegative: "Enter a value of at least 0.",
    positive: "Enter a value greater than 0.",
    fraction: "Enter a number from 0 to 1.",
    portList: "Separate ports or ranges with commas.",
    portRange: "Use ports from 1 to 65535, for example 8000–9000.",
    portRangeOrder: "The first port must not exceed the last.",
    portNumber: "Enter a whole port number from 1 to 65535.",
    addressList: "Separate IP addresses or subnets with commas.",
    ipAddressOrCidr:
      "Enter an IPv4/IPv6 address or subnet, such as 10.0.0.1, 10.0.0.0/8 or 2001:db8::/32.",
    ipv4: "Enter a valid IPv4 address.",
    ipv6: "Enter a valid IPv6 address.",
    dnsDomain: "Enter a domain, without a URL scheme, path or IP address.",
    dnsClients:
      "Enter 1 to 32 unique IPv4 or IPv6 device addresses without network prefixes.",
    dnsDeviceServer:
      "Choose DoH or an external static DNS server on port 53. For plain DNS, use the same IP version as the device.",
    urlScheme: "Enter a URL starting with http:// or https://.",
    routeCondition:
      "Add at least one condition: a list, DSCP, address or port.",
    invalidSchedule:
      "Check the days, times and time zone in the schedule. Start and end times must be different.",
    fallbackDifferent: "Choose a backup route different from the primary.",
    fallbackRoutable: "Choose an interface or group as the backup route.",
    fallbackMode: "A backup route is only used in fallback mode.",
    nameEncoding: "The name contains invalid text. Enter it again.",
    nameControls: "Remove control characters from the name.",
    nameLength: "Shorten the name to {{max}} Unicode characters.",
    tagPattern:
      "Start the identifier with a lowercase Latin letter and use only lowercase Latin letters, digits and underscores.",
    tagLength: "Shorten the identifier to {{max}} characters.",
    dnsDifferent: "The primary and backup DNS addresses must differ.",
    dnsAddress: "Enter the DNS server's IPv4 or IPv6 address.",
    dnsPort: "Enter a whole DNS port number from 1 to 65535.",
    dnsRuleServersConflict:
      "The server and servers fields conflict. Keep only servers, or set server to the first entry in that list.",
    dnsIpv6Bracket: "Close the IPv6 address with a ] bracket.",
    dnsIpv6Separator:
      "Add a colon before the port after the closing IPv6 bracket.",
    unknownList: "Choose an existing list.",
    unknownOutbound: "Choose an existing route or group.",
    unknownDns: "Choose an existing DNS server.",
    groupRequired: "Add at least one connection to the group.",
    interfaceRequired: "Choose a network interface.",
    stringArray: "Enter an array of text values.",
    object: "Enter a JSON object with fields enclosed in braces.",
    objectArray: "Enter a JSON array whose entries are objects.",
    number: "Enter a number.",
    hexValue:
      "Enter a hexadecimal value as a string starting with 0x, for example 0x00010000.",
    duplicateValue:
      "This value is already used. Remove the duplicate or choose a different value.",
    nonEmptyArray: "Add at least one entry.",
    identifierWhitespace:
      "Remove spaces at the start and end. The value must not be empty.",
    interfaceInvalid:
      "Check the length and characters of the interface name. See details for the exact requirements.",
    metaUdp443Policy: "Choose a UDP/443 policy: balanced or messages_first.",
    ppeDeoffloadMode: "Choose a PPE handling mode: off or auto.",
    refreshDetourMode:
      "Use the shared download route (inherit) or specify a route (override).",
    ruleFailurePolicy:
      "Choose what happens on failure: use shared settings (inherit), block, or use a fallback.",
    dnsTemplateDuplicate:
      "A template with these DNS addresses already exists. Remove the duplicate or change the addresses.",
    groupCycle:
      "Groups reference each other in a cycle. Change the group members to remove the cycle.",
    vpnServiceId:
      "Use a service identifier of 1–128 Latin letters, digits or these characters: . _ : -.",
    cronInvalid:
      "The schedule was not recognized. Check the cron expression; see details for the cause.",
    catalogIdentity:
      "Check the catalog identifier: use a SHA-256 digest of 64 characters from 0–9 and a–f.",
    listSourceRequired:
      "Add a list source: a URL, a file path, IP addresses/subnets, or domains.",
    downloadPrimaryRequired:
      "Choose the primary download route before adding backup routes.",
    routingTableRequired:
      "The selected route has no routing table. Choose an interface, routing table or group.",
    downloadUrlRequired:
      "Download routes apply only to URL lists. Add a URL or remove the download-route settings.",
    downloadInheritConflict:
      "Remove this list's routes to use the shared download route. Choose override to keep custom routes.",
    conntrackGroupOnly:
      "Connection handling on switch applies only to a group. Remove it from this route.",
    groupChildType:
      "Add an interface, routing table, blocking route or another group to this group.",
    primaryExact:
      "Choose an existing primary route and remove spaces around its identifier.",
    primaryRoutable:
      "Choose an interface or group as the primary route to set a failure action.",
    fwmarkStart: "The starting fwmark is invalid. Check its format in details.",
    fwmarkMask:
      "The fwmark mask is invalid. Check its requirements in details.",
    fwmarkAllocation:
      "Route marks could not be assigned. Check the starting fwmark and mask; see details for the cause.",
    reservedRoutingTable:
      "This routing table number is reserved. Choose another, for example 150.",
    multiportCombination:
      "When a port list is used, iptables cannot combine source and destination ports in one rule. Split the rule.",
    keeneticDnsBuild:
      "Keenetic DNS is unavailable in this build. Choose a DNS server with an explicit IP address.",
    keeneticDnsVersion:
      "Keenetic DNS requires KeeneticOS 3 or newer. Choose an IP-based DNS server or update the OS.",
    keeneticDnsAddress:
      "Remove the Keenetic DNS address: the router supplies it automatically.",
    dnsType:
      "Choose the DNS type: static for an IP address, doh for HTTPS, or keenetic for the router's DNS.",
    keeneticDnsLimit: "Keep only one DNS entry with type keenetic.",
    dnsProbeInvalid:
      "Check the test DNS server address and settings. See details for the cause.",
    conntrackNested:
      "Choose preserve to keep existing connections when a group contains another group.",
    conntrackShared:
      "This member is shared by several groups. Keep connections or reconnect only after failure.",
    conntrackRoute:
      "A routing rule also uses this group member directly. Keep connections or reconnect only after failure.",
    conntrackDns:
      "A DNS server also uses this group member directly. Keep connections or reconnect only after failure.",
    conntrackList:
      "List downloads also use this group member directly. Keep connections or reconnect only after failure.",
    nfqwsCommandSubstitution:
      "Replace command substitutions with explicit values. Commands cannot run from this configuration.",
    nfqwsExpansionSyntax:
      "Use a simple variable reference such as ${NAME}, without shell expressions.",
    nfqwsUndefinedVariable:
      "Enter the value directly or use a variable assigned earlier in this file.",
    nfqwsAssignmentsOnly:
      "Use NAME=value assignments and comments only. Remove shell commands.",
    nfqwsUnsupportedAssignment:
      "Remove the unsupported variable from nfqws2.conf. See details for its name.",
    nfqwsWhitespaceAfterEquals:
      "Remove whitespace immediately after =. Put values containing spaces in quotes.",
    nfqwsUnquotedWhitespace:
      "Put the entire value in quotes so its spaces are treated as part of the value.",
    nfqwsControlOperator:
      "Remove shell commands and control operators. Keep only variable assignments.",
    nfqwsUnterminatedQuote: "Close the quoted value with a matching quote.",
    nfqwsLiteralVariable:
      "Replace the variable reference with its value, or use double quotes to expand it.",
    nfqwsWildcard:
      "Replace wildcards with explicit values so the check and service start use the same arguments.",
    nfqwsPortFilterRequired:
      "Enter at least one port or range, for example 443 or 8000-9000.",
    nfqwsPortEmptyItem:
      "Remove empty items from the port list. Keep one comma between ports or ranges.",
    nfqwsPortRangeSyntax:
      "Write the port range as two numbers separated by one hyphen, for example 8000-9000.",
    nfqwsWritableOwnedOnly:
      "Use --writable=/var/run/keen-pbr-nfqws only in NFQWS_BASE_ARGS.",
    nfqwsWritableDuplicate:
      "Keep only one --writable argument in NFQWS_BASE_ARGS.",
    nfqwsPathRequired: "Enter the path to the referenced file.",
    nfqwsActionEmpty: "Enter an action after --lua-desync= or --dpi-desync=.",
    nfqwsBlobInvalid:
      "Check the blob declaration: use name:@path for a file or name:0xHEX for bytes. The exact name is in the details.",
    nfqwsBlobDuplicate:
      "A blob name appears more than once in the startup command. Keep one declaration in NFQWS_BASE_ARGS and do not redefine built-in blobs. The exact name is in the details.",
    nfqwsPathMissing:
      "The referenced file was not found. Check the path in details and make sure the file exists on the router.",
    nfqwsProfileNewForbidden:
      "Move additional profiles separated by --new to NFQWS_ARGS_CUSTOM.",
    nfqwsProfileEmptyBoundary:
      "Place --new only between two non-empty custom profiles, not at the start or end.",
    nfqwsProfileBoundaryName:
      "Add a profile name after --new=, or use --new without a name.",
    nfqwsProfileConsecutiveBoundaries:
      "Remove repeated --new separators or add a profile between them.",
    nfqwsProfileActionRequired:
      "Add --lua-desync= or --dpi-desync= to the profile. Filters alone do not process traffic.",
    nfqwsWebrtcPassthrough:
      "For webrtc_passthrough, keep exactly --filter-udp=49152-65535 and --filter-l7=stun.",
    nfqwsProfileRequired:
      "Add a strategy profile. IPSET and mode settings alone do not process traffic.",
    nfqwsQueueRange: "Enter a whole queue number from 0 to 65535.",
    nfqwsUserCharacters:
      "Use only letters, digits, underscores, hyphens and dots in the nfqws user name.",
    nfqwsBinaryRejected:
      "nfqws2 did not accept these settings. Open details and correct the reported options.",
  },
  routeFailurePolicy: {
    label: "When the VPN fails",
    inherit: "Use shared settings",
    block: "Block",
    fallback: "Fallback VPN or group",
    inheritHint:
      "Keeps the existing behavior: the service-wide setting and the setting of the selected VPN or group.",
    blockHint:
      "If the selected VPN or group is unavailable, new connections matching this rule are blocked.",
    fallbackHint:
      "If the primary VPN or group is unavailable, new connections matching this rule use the selected fallback.",
    fallbackLabel: "Fallback VPN or group",
    fallbackPlaceholder: "Select a fallback VPN or group",
    fallbackBothDownHint:
      "If both the primary and fallback routes are unavailable, new connections are blocked.",
    fallbackRequired: "Select a fallback VPN or group.",
    fallbackMustDiffer:
      "The fallback route must differ from the primary route.",
    fallbackUnavailable: "Select an existing VPN or group from the list.",
    supportedPrimaryHint:
      "This setting is available for a VPN interface or group. For other routes, select Use shared settings.",
    unsupportedPrimary: "Select Use shared settings for this primary route.",
  },
  operationErrors: {
    details: "Details",
    busy: "The service is still handling another operation. Wait for it to finish, then try again.",
    draft_pending:
      "There are pending changes. Apply or discard them in the bottom bar, then continue.",
    draft_changed:
      "The settings have changed. Refresh the panel data and review your changes before applying them.",
    recovery_required:
      "The operation could not be completed and recovery could not be confirmed. Check the service status on the dashboard before trying again.",
    list_refresh_apply_failed:
      "List refresh did not finish: changes could not be applied to routing. Check its dashboard status and the error details.",
    apply_unchanged:
      "The changes could not be applied. The working configuration is unchanged. See details for the cause.",
    rolled_back:
      "The changes could not be applied. The previous configuration was restored. See details for the cause.",
    validation:
      "The server rejected a value. Check the highlighted fields and error details.",
    unauthenticated: "Sign in to the panel to continue.",
    reauthentication_required:
      "This action requires sign-in confirmation. Confirm it in the sign-in dialog.",
    forbidden:
      "You do not have permission for this action. Check your account permissions.",
    preview_expired:
      "The subscription preview has expired. Fetch the subscription again and select the connections.",
    name_in_use: "This name is already in use. Choose another connection name.",
    no_interface_name:
      "No free interface name could be found. Check the existing connections before trying again.",
    invalid_connection:
      "The connection data was not accepted. Check the link or configuration with your provider.",
    subscription_unavailable:
      "The subscription could not be fetched. Check the link and the provider's availability.",
    service_unavailable:
      "The VPN management service is unavailable. Check the service status on the dashboard.",
    network:
      "No response was received from the service. Check the router connection and current panel data before trying again.",
    unknown:
      "The action could not be completed. Check the current panel data before trying again. The technical cause is available in details.",
  },
  subscriptions: {
    compare: "Compare with provider",
    comparing: "Comparing…",
    compareFailed:
      "Could not fetch the subscription. Check that the provider is reachable.",
    noBaseline: "Comparison requires both a saved and a new server list.",
    delta:
      "Added: {{added}} · Changed: {{changed}} · Removed: {{removed}} · Unchanged: {{unchanged}}",
    compareHint:
      "Compared with the last saved inventory. VPNs have not changed. Refresh fetches the list again and keeps VPNs missing from the provider.",
    edit: "Subscription settings",
    autoRefresh: "Automatic refresh",
    autoRefreshOff: "Off",
    autoRefreshHours: "Every {{hours}} h",
    autoRefreshCustom: "Custom interval",
    autoRefreshCustomHours: "Interval, h",
    autoRefreshInvalid: "Enter a whole number of hours from 1 to 168.",
    autoRefreshHint:
      "Scheduled refresh updates subscription information and existing imported VPN settings, then applies the changes. New servers require confirmation; missing servers are not deleted.",
    nextRefresh: "Next check: {{date}}",
    newServers: "New servers: {{count}}",
    previewNewServers: "Choose new servers",
    newServersHint:
      "Import will create the selected VPNs and their linked routes.",
    noNewServers: "There are no new servers left to import.",
    syncFailed:
      "Could not apply the updated settings to imported VPNs. Check the connection and refresh the subscription again.",
    targetMissing: "This subscription is no longer in the list.",
    title: "Subscriptions",
    description:
      "Provider expiration, traffic limits and server updates. You choose which new VPNs to import.",
    add: "Add subscription",
    rename: "Rename subscription",
    remove: "Remove subscription record",
    refresh: "Refresh metadata",
    url: "Subscription URL",
    name: "Name",
    optionalName: "Subscription name (optional)",
    addHint:
      "Saves the source and links matching VPNs already imported. No new VPNs are created.",
    empty:
      "No saved subscriptions yet. New URL imports appear here automatically. Add the URL once for a previously imported subscription.",
    traffic: "Traffic",
    remaining: "{{remaining}} remaining of {{total}}",
    limit: "Limit: {{total}}; usage not provided",
    used: "Used: {{used}}",
    unknownTraffic: "Provider did not supply a traffic limit",
    expiry: "Expiration",
    unknownExpiry: "Provider did not supply an expiration date",
    expired: "Expired",
    days: "Days remaining: {{count}}",
    nodes: "Subscription nodes: {{count}}",
    linked: "Linked VPNs: {{count}}",
    updated: "Last updated: {{date}}",
    neverUpdated: "Metadata has not been received",
    refreshFailed:
      "Could not refresh metadata. Showing the last received values.",
    loadFailed: "Could not load subscriptions.",
    saveFailed:
      "Could not save the subscription. Check the URL, name and provider availability.",
    actionFailed: "Could not complete the action. Please try again.",
    importMetadataFailed:
      "VPNs were added, but their subscription source was not saved. Add its URL in Subscriptions; do not import the VPNs again.",
    removeHint:
      "Remove the record “{{name}}”? Its VPNs and routes will stay unchanged.",
    refreshed: "Subscription metadata refreshed",
    saved: "Changes saved",
    loading: "Loading subscriptions…",
    saving: "Saving…",
    save: "Save",
    cancel: "Cancel",
    retry: "Retry",
  },
  nfqws: {
    studio: {
      saveAs: "Save as strategy",
      configPreview: "Resulting configuration and files",
      dependencies: "Files referenced by the configuration",
      found: "available",
      addOnApply: "added when applied",
      needsFiles: "Missing files: {{files}}",
      unlisted:
        "Not in the file inventory: {{files}}. These lists are not created automatically. Check their paths before applying.",
      missingFile: "file missing",
      blobsUnknown:
        "Blob file list unavailable. The service will check these files when applying.",
      showAliases: "Show all block names",
      groupAliases: "Group identical blocks",
      stockCatalog: "Default nfqws2 (catalog)",
      refreshFiles: "Refresh file list",
      checkOnApply: "not listed, service will check",
      saved:
        "Saved “{{name}}” to My strategies without restarting the service.",
      nameHint:
        "The copy will appear in My strategies. Switching requires confirmation.",
      versions: "Choose nfqws2 version",
      versionHint:
        "Last 10 GitHub releases for this router. A stable version is selected by default. Downgrades are supported.",
      preview: "prerelease",
      reload: "Refresh",
      selectVersion: "Select for installation",
      confirm:
        "Install {{version}} from GitHub? The service will restart. Check strategy compatibility before downgrading.",
      attempt: "Attempt",
      growth: "Sustained incoming traffic",
      small: "Repeated requests, little incoming data",
      unknown: "Insufficient data",
      failure: "Detector reported failure",
      success: "Detector reported success",
      activity: "Strategy switching history",
      autoSwitched: "Failure. Switching variants:",
      autoRecovered: "Transfer resumed on a new connection",
      autoPause: "All variants failed. Retrying in one minute or later",
      autoRecheck: "Automatic recheck on a new connection",
      retrySeries: "Several connections in a row received almost no data",
      resumeLate: "QUIC data arrived late after a pause. Keeping the current option for now",
      resumeDelayed: "QUIC data arrived late twice. Keeping the current connection",
      resumeSame: "New QUIC connection. Retrying with the last working option",
      resumeRestored: "Data is flowing again with the same QUIC option",
      resumeFailed: "QUIC retry failed. Will try another option on the next connection",
      resumeRetry: "Repeated QUIC stalls. Trying another option for this device",
      uploadWait: "Very little data after a QUIC upload burst. Monitoring",
      quicPriority: "Temporarily prioritize YouTube and Shorts during delays",
      quicPriorityHint: "For YouTube video over QUIC and TCP. Requests AF41 for three seconds with one possible extension. The router may process just this connection on the CPU until it closes. May help on busy Wi-Fi, but cannot speed up the server. IPv4 and iptables only, no route changes.",
      priorityApplied: "Requested higher priority for replies on this connection for 3 seconds. No option change",
      priorityIdle: "This connection received less than 4 KiB during priority. All devices share the marking counter",
      priorityUnmarked: "Data arrived but the rule saw no replies",
      priorityClassified: "The shared reply count rose without new AF41 marks. Existing DSCP values are preserved",
      priorityCpuRequest: "Data bypassed the rule. CPU processing requested for this connection; marking not yet confirmed",
      priorityCpuFailed: "The rule saw no replies. Could not request CPU processing for this connection",
      priorityRuleActive: "The marked packet counter increased. It covers all devices",
      priorityPartial: "The rule marked only a few packets. Most of the data did not pass through it",
      priorityUnknown: "Could not verify the priority counter",
      priorityUnavailable: "Priority unavailable for this video connection. Continuing without prioritization",
      uploadQueued: "Little data after another request. Waiting for data or a new connection to this IP",
      fillQueued: "Repeated slow transfers. Waiting for a new connection to this IP to try another option",
      fillRecovered: "Two fast transfers in a row. Cancelled the pending trial",
      fillRetry: "Repeated slow transfers. Trying another QUIC option on a new connection",
      resumeReturn: "The alternative failed. Returned to the last working option",
      lateSeries: "Two consecutive slow starts on the same variant",
      tlsAnswered: "Fast TLS retry cancelled: the server already replied",
      tlsClosed: "Fast TLS retry cancelled: the connection closed",
      tlsCooldown: "Less than 10 seconds since the last fast TLS retry",
      tlsDecided:
        "TLS retry skipped: attempt already handled or variant changed",
      tlsHeld: "Kept this variant because it recently delivered data",
      tlsLate: "TLS retry skipped: the timer fired too late",
      tlsNewer:
        "TLS retry skipped: the device already opened another connection",
      tlsNotInitial:
        "TLS retry skipped: could not verify the start of the connection",
      tlsPause: "TLS retry skipped: paused after testing all variants",
      tlsSendFailed: "Could not request a fast TLS retry",
      tlsUnavailable: "Could not start the TLS retry timer",
      video: {
        both: "Both TCP and QUIC showed failures on this IP.",
        parallel:
          "On the same device, another IP transferred data over the same protocol in an overlapping window: {{server}}.",
        title: "YouTube and Shorts: IP diagnostics",
        hint: "On supported profiles nfqws2 automatically selects a variant per video server IP, separately for TCP and QUIC. After a failure it checks the next variant on a new connection. You can close the panel.",
        limit:
          "Current connections and up to 64 completed attempts in the last 15 minutes. Startup is monitored for up to 90 seconds. Monitoring continues while data flows and for up to 90 seconds of inactivity, or up to 3 minutes for QUIC with a large buffer. This is not a delay before switching. Traffic alone cannot distinguish Shorts from other videos, identify the first frame or prove IP blocking.",
        unavailable:
          "No recent history. Requires a running nfqws2 with the updated observer and a compatible strategy.",
        loading: "Loading observations…",
        error: "Observations unavailable. The panel will retry automatically.",
        trial: "A manual trial is active. Its test connections are excluded.",
        empty:
          "No video connections yet. Devices appear when nfqws2 sees YouTube traffic. Video routed through a VPN may not appear here.",
        all: "All devices",
        device: "Device",
        only: "Problems only",
        nothing: "No failures in these observations.",
        none: "No observations for this device in the last 15 minutes.",
        when: "Snapshot",
        total: "Connections",
        failures: "Failed",
        growth: "Data transfer",
        uncertain: "Inconclusive",
        failed: "Failed: {{bad}} of {{total}}",
        repeat: "Repeated failures",
        mixed: "Mixed results",
        single: "Single failure",
        growing: "Data transfer observed",
        buffered:
          "Received at least 256 KiB. More progress is needed to confirm sustained transfer",
        trickle:
          "TCP: under 4 KiB in 4 s with outbound activity. Still observing.",
        zero: "No incoming bytes counted",
        little: "Only small replies: below 16 KiB in at least 6 s",
        slowStart: "Slow start: under 32 KiB in 4 s with continuous requests",
        stall: "Transfer nearly stopped after an initial burst",
        other: "Data was received over {{protocol}} on this IP.",
        later:
          "{{seconds}} s after the last failure this device started a new transfer on {{server}} ({{protocol}}). This may be a different request.",
        tcp: "TCP awaiting SYN response",
        syn: "Current port 443 attempts for previously observed pairs. The hostname is unknown before TLS, so these do not count as YouTube failures.",
        partial: "Partial connection snapshot.",
        duration: "Observed for {{seconds}} s",
        first: "First +32 KiB: {{seconds}} s",
        earlyData: "At least 32 KiB already received at the first sample",
        resumes: "Outbound bursts: {{bursts}}",
        resumeTime: "Longest sampled interval until +32 KiB: {{ms}} ms",
        fillTime: "Last burst: sampled time to 128 / 256 / 512 KiB: {{times}} ms (— not measured)",
        slowFills: "Slow transfers: {{slow}}",
        paced: "Transfers lasting about 4 s: {{runs}}",
        resumeStalls: "Pauses after successful startup: {{stalls}}",
        lateGrowth: "Data arrived late. A fast start was not confirmed",
        rx: "Received: {{bytes}} B · gain: {{gain}} B · sent: +{{packets}} packets",
        retry: "ClientHello retries: {{retries}}",
        nocounter: "No counter data",
        info: "How to read the results",
        explain:
          "Two 32 KiB advances confirm data transfer, not playback. For QUIC we also track outbound bursts after pauses and the interval to another 32 KiB. No time is shown when data arrives in the same sample. Idle periods without outbound packets are not failures.",
      },
      cdnTitle: "Advanced tools: manual YouTube test",
      cdnStalled:
        "Requests continued after startup but the transfer nearly stopped",
      cdnObserved: "A new connection to this server used the candidate.",
      cdnNotObserved:
        "No matching new connection yet. The player may be using another server, protocol or an existing connection.",
      cdnHint:
        "Optional. Automatic selection works without this test. Compare time to the first frame manually on one device. The result lasts only until the trial ends and does not affect learning.",
      cdnWaiting: "Waiting for connection counters",
      cdnSampling: "Measuring transfer",
      cdnTls: "Repeated ClientHello without a confirmed reply",
      cdnTlsRetry:
        "No initial TLS reply. Selected another variant for the retry",
      cdnNoSyn: "TCP start not observed. Window candidate not tested",
      cdnNoSplit: "ClientHello split not confirmed",
      cdnReady:
        "Press Start video, then immediately open a new video on the selected device.",
      cdnStarting:
        "Waiting for the first frame. Report a stall if playback does not start.",
      cdnFrameHint:
        "Confirm after 10 seconds of uninterrupted playback and two traffic increases. Unconfirmed attempts are skipped 45 seconds after starting.",
      cdnWinner:
        "Using the best confirmed candidate for this target until the trial ends.",
      cdnExpired: "Trial expired. Normal strategy restored.",
      cdnStopped: "Trial stopped. Normal strategy restored.",
      cdnError:
        "No confirmation or fresh data. Check the trial status. The rollback deadline has not changed.",
      cdnPending: "Waiting for nfqws2…",
      cdnEmpty:
        "No recent observations. An updated reporter, an active rotating profile and new googlevideo.com connections are required.",
      cdnRemaining: "Rollback in {{seconds}} s.",
      cdnBest: "Based on confirmed attempts:",
      cdnGrowth: "Traffic growth: {{count}}/2",
      cdnDelay: "First frame: {{seconds}} s",
      cdnPlay: "Start video",
      cdnFrame: "First frame visible",
      cdnStable: "Playing without stalls",
      cdnStall: "Failed to start or stalled",
      cdnStop: "End trial",
      cdnScore: "stable: {{good}}, failed: {{bad}}, unconfirmed: {{skipped}}",
      cdnWarning:
        "Open a new video for each attempt. The trial compares time to first frame for candidates with two confirmed starts and no failures. It ends after five minutes without changing the shared strategy.",
      cdnWindowWarning:
        "The TCP trial also tests window changes. Before the domain is known this can affect other HTTPS connections from this device to the same IP.",
      cdnAuto: "Compare manually for 5 minutes",
      cdnWindow: "Test wssize + multidisorder only",
      cdnProblem: "Repeated failures · {{minutes}} min left",
      cdnElapsed: "observed for {{seconds}} s",
      cdnFailures: "failures: {{number}}",
      activityHint:
        "Up to 32 recent events for this process. An arrow marks a switch. Traffic growth does not confirm playback.",
      noEvents:
        "No events. Activate a profile with diagnostics and generate traffic.",
      localOnly: "Only in your list — kept unchanged",
      clear: "Clear selection",
      all: "Select all additions",
      append: "Append without restarting",
      builder: "Strategy builder",
      builderHint:
        "Choose blocks. Custom appends rules after the existing Discord, DNS and YouTube rules. Saving does not switch strategies.",
      requires: "The catalog requires nfqws2-keenetic 1.5.1 or newer.",
      keep: "Keep current",
      incoming: "From update (-opkg)",
      localFile: "Current file",
      fullFiles: "Both complete files",
      more: "Show more",
      take: "Select in the builder above",
      picked: "Selected in the builder",
      stock: "Stock nfqws2",
      conflict: "Check options and port ranges:",
      missing: "Lists to add when applying:",
      compare: "Changes after update",
      compareHint:
        "Compare with -opkg files. Lists are saved separately and only on request. Restart the service to apply.",
      noChanges: "No differing -opkg files.",
      compareConfig:
        "Current file first, then incoming. Choose From update in the builder for each desired block.",
      stale: "Save drafts and reload before merging.",
    },
    showArgs: "Show the launch line",
    hideArgs: "Hide",
    argsSummary: "{{count}} arguments, {{chars}} characters",
    repository: "Open the official nfqws2 repository",
    description:
      "Manage nfqws2, strategies, configuration, lists, Lua scripts and logs.",
    refresh: "Refresh data",
    service: "nfqws2 service",
    version: "Installed version: {{version}}",
    running: "Running",
    stopped: "Not running",
    start: "Start",
    stop: "Stop",
    restart: "Restart service",
    install: "Install nfqws2",
    installHint:
      "The nfqws2-keenetic package from the official nfqws repository, verified against the repository index (size and SHA-256). Takes a minute or two.",
    installBlockedByTransaction:
      "A previous package operation did not finish; installation opens up once that record is resolved.",
    installConfirmTitle: "Install nfqws2 from the official repository?",
    installConfirmDescription:
      "HTTPS prerequisites (ca-certificates, wget-ssl) will be installed, the nfqws2-keenetic feed added, the package downloaded, verified against the repository index and installed from the verified file. An exact copy of the installed version is retained for future rollback right away. The service starts itself and begins processing traffic with its default configuration.",
    upgrade: "Update nfqws",
    upgradeUnavailableTitle: "In-panel upgrade is temporarily unavailable",
    upgradeUnavailableDescription:
      "The router will not update nfqws2 safely right now. Refresh the page; if the button stays dark, an unfinished package operation is waiting to be sorted out.",
    upgradeMetadataUnverifiedDescription:
      "The panel does not know which nfqws2 version is really installed: the files were put back from a restore point while the package itself stayed as it was. Updates stay unavailable until the package is restored by hand with opkg over SSH.",
    upgradeGuardedTitle: "Recovery limitation",
    upgradeMissing: {
      exactPrevious:
        "There is no exact copy of the installed version: a failure puts the saved files back, but opkg's record will still name the new version.",
      verifiedTarget:
        "The downloaded package is not pinned or checked against the feed index, so what installs is whatever the feed serves at that moment.",
      metadataRollback:
        "A rollback restores files but not opkg state: the package database will name a version that is no longer on disk.",
      bootRecovery:
        "An operation interrupted by a reboot is not sorted out on its own - the package has to be repaired by hand with opkg over SSH.",
    },
    captureRestorePoint: "Save restore point",
    restoreComponent: "Restore previous files",
    restorePointMissing:
      "Nothing to restore yet. Files are saved automatically just before an upgrade started from this panel.",
    bootRecoveryRan:
      'The daemon already examined this record at startup: plan "{{plan}}", outcome "{{outcome}}". The journal is kept on purpose - the exact package state is not proven.',
    bootRecoveryFailed:
      'At startup the daemon attempted a recovery (plan "{{plan}}") and it did not succeed. The journal is kept: the exact package state is not proven.',
    interruptedTransactionTitle: "A package operation did not finish",
    interruptedTransactionDescription:
      "An upgrade or restore of nfqws2 started and never reported an end — most likely the router restarted while it was running. Check that nfqws2 works before upgrading again; the next upgrade will refuse until this is resolved.",
    restoreComponentConfirmTitle:
      "Restore the nfqws2 files saved before the upgrade?",
    restoreComponentConfirmDescription:
      "The saved binary, configuration and lists are written back. If the service was running, the panel starts it on the restored binary and verifies NFQUEUE; if it was stopped, it remains stopped. Even after a successful file restore, package metadata remains unverified: update checks and upgrades in this panel stay blocked until you repair the package manually with opkg over SSH.",
    restoreComponentLimitTitle: "What this does not do",
    restoreComponentLimitDescription:
      "Files the newer package added are left in place. This returns nfqws2 to the saved files, not the router to its exact earlier state. The retained degraded state blocks future update checks and upgrades in this panel until manual opkg repair over SSH.",
    maintenance: "Maintenance",
    maintenanceHint: "Rare actions: restore points and backups",
    upgradeTip: {
      available:
        "Downloads and installs the newer nfqws2. Censorship circumvention pauses while it installs.",
      upToDate: "The newest version is already installed — nothing to update.",
      checking: "Checking whether a newer version exists.",
      busy: "Another nfqws2 operation is running — wait for it to finish.",
      blocked: "Cannot update right now: the router will not do it safely.",
      metadataUnverified:
        "The panel does not know which version is really installed — that happens after files are put back from a restore point. Restoring the package by hand with opkg over SSH fixes it.",
    },
    serviceHelp: {
      label: "What the service buttons do",
      toggle:
        "The service switch. While nfqws2 is stopped, censorship circumvention does not run at all — the settings are kept.",
      maintenance:
        "Rare actions behind one button: restore points, backups, and re-reading the settings without stopping the service. What each one does is written in the menu itself.",
      restart:
        "Stops nfqws and starts it again with the current settings. Connections drop for a second, but everything you changed takes effect.",
      upgrade:
        "Downloads and installs the newer nfqws2. It saves the current files first, so there is somewhere to go back to. Censorship circumvention pauses while it installs.",
      captureRestorePoint:
        "Remembers nfqws2 as it is right now: the program, the settings and the lists. An upgrade does this by itself — use it when you are about to change something else.",
      restoreComponent:
        "Puts nfqws2 back to the remembered state and checks that it runs again. The files come back but the package does not: updating nfqws2 from the panel stays unavailable until the package is restored by hand.",
      backup:
        "Saves settings, lists, Lua scripts and strategies to a file on your computer — or puts them back from such a file.",
      refresh:
        "Re-reads the service state from the router and shows it here. Does not touch the service itself.",
    },
    updateAvailable: "Update {{version}} is available",
    upToDate: "The latest available nfqws2 version is installed.",
    updateStateUnverified:
      "The package state needs attention. The panel cannot verify the installed nfqws2 version or check for updates until the retained transaction is repaired.",
    upgradeConfirmTitle: "Update nfqws2",
    upgradeConfirmDescription:
      "What installs is the version the configured Entware sources serve, which need not be {{version}}, the release the panel displays. The downloaded package is checked by size and SHA-256 against that same repository's index and exactly that verified file is installed; the panel does not independently confirm the repository itself.",
    automaticBackupTitle: "Automatic backup",
    automaticBackupDescription:
      "Before updating, the panel stores a local copy of the configuration, lists, Lua scripts and strategies and captures the currently installed files for recovery during this request. That capture replaces the previously saved restore point. There is no attributable one-click rollback after the operation ends.",
    downloadBackupBeforeUpgrade:
      "Also download a copy of the original nfqws2 files to this computer",
    operationResult: "nfqws2 operation result",
    operationRunning: "The operation is running. Do not close this page.",
    operationRunningStep: "{{step}} — do not close this page.",
    progressStepBackup: "Saving a configuration backup",
    progressStepCapture: "Saving the current files",
    progressStepInstall: "Installing the package",
    progressStepVerify: "Checking the result",
    progressStepRollback: "Restoring the saved files",
    progressStepRemove: "Removing the package, back to the pre-install state",
    progressStepStop: "Stopping nfqws2",
    progressStepRestore: "Writing the saved files back",
    progressStepStart: "Starting nfqws2",
    operationSucceeded: "The operation completed successfully",
    operationFailed: "The operation failed",
    operationCompleted: "The operation completed successfully.",
    defaultStrategyCreated:
      "The package's new configuration was saved as strategy “{{name}}”.",
    closeResult: "Close message",
    standardStrategyName: "Standard nfqws2 — {{name}}",
    customConfigTitle: "The current configuration is not saved as a strategy",
    customConfigDescription:
      "The active nfqws2.conf matches none of the listed strategies. It may be a standard configuration from another nfqws2 version or one with your changes. Save it before applying another strategy so you can return to these settings.",
    snapshotActive: "Save the current one as a strategy",
    snapshotActiveAlreadySaved:
      "The current configuration is already saved as strategy “{{name}}”.",
    snapshotActiveDescription:
      "The whole active nfqws2.conf becomes a new strategy - with every setting, port and argument it currently holds.",
    applyConfirmTitle: "Apply the strategy?",
    applyDescription:
      "The strategy \u201c{{name}}\u201d replaces nfqws2.conf entirely and the service restarts. Along with the bypass arguments this also changes what the Settings tab shows: interface, ports, policy.",
    applyOverCustomDescription:
      "Confirming replaces nfqws2.conf with “{{name}}” and restarts the service. The current file does not match a saved strategy. Make a separate copy first if needed.",
    strategyHeaders: {
      name: "Strategy",
      origin: "Origin",
      state: "State",
      actions: "Actions",
    },
    strategyOrigin: {
      builtin: "Bundled",
      custom: "Yours",
      overridden: "Bundled, edited",
      draft: "Draft, not saved",
    },
    strategyState: {
      active: "Applied",
      inactive: "Not applied",
    },
    strategiesEmptyTitle: "No strategies yet",
    strategiesEmpty:
      "A strategy is a set of bypass parameters. Add your own, or update nfqws2 to get the bundled ones.",
    strategyEditorTitle: "Editing: {{name}}",
    strategyEditorDescription:
      "Each line is a set of nfqws arguments for one kind of traffic. Save writes the strategy to disk; Apply also restarts the service with it.",
    strategyBreakdownTitle: "Breakdown: {{name}}",
    strategyBreakdownDescription:
      "Read-only explanation of the saved text. Open Text to make changes.",
    editorView: {
      ariaLabel: "Strategy view",
      breakdown: "Breakdown",
      raw: "Text",
    },
    breakdown: {
      unparseable:
        "This strategy cannot be safely broken down. Open Text to see it as is.",
      partial:
        "Only the safely recognised parts are shown. Open Text for the complete strategy.",
      poolCount: "Traffic pools: {{count}}",
      blobCount: "Decoy blobs: {{count}}",
      domains: "Domains",
      domainsMore: "and {{count}} more",
      tcpPorts: "TCP ports: {{ports}}",
      udpPorts: "UDP ports: {{ports}}",
      unknownTransport: "Transport not inferred",
      rotation: "Strategies in rotation: {{count}}",
      switchAfter: "switches after {{count}} failures in a row",
      inseq: "stream threshold {{value}}",
      noRotation: "No rotation — one fixed strategy.",
      liveTitle: "Live rotation",
      liveUnsupported:
        "Live state is not enabled in this active configuration.",
      liveStale:
        "No trustworthy fresh state is available from the running service.",
      liveStarting: "Receiving live state from the newly started service.",
      liveWarming: "no traffic here yet",
      livePartial:
        "Only part of the live state was captured; the exact slot is hidden.",
      liveSlot: "Slot {{slot}} of {{count}}",
      liveTargets: "Targets tracked right now: {{count}}",
      liveDiverged: "Rotation state differs across {{count}} targets",
      liveFailures: "Current failure counter: {{count}} · not a lifetime total",
      liveFailuresVary:
        "Current failure counters differ; up to {{count}} · not lifetime totals",
      passthrough: "Pass-through",
      passthroughDescription:
        "This WebRTC segment only filters STUN on UDP ports 49152–65535; it does not modify packets.",
      pools: {
        main: "Main traffic",
        quic: "QUIC",
        udp: "UDP services",
      },
    },
    workspace: {
      snapshot: "Backup · {{id}}",
      revision: "{{name}} · before edit on {{time}}",
      onDisk: "Saved configuration",
      pending: "Saved, not applied. Restart nfqws2 to load the changes.",
      applySettings: "Apply nfqws2 settings?",
      restart:
        "The service will restart with the saved settings. Connections may be briefly interrupted.",
      start:
        "The service is stopped. Applying these settings will start nfqws2.",
      saveSettingsFirst:
        "Save or discard your unsaved Settings changes before switching strategies.",
      primary: "Main strategies",
      hint: "Choose a strategy to compare. Switching requires confirmation.",
      compare: "Compare",
      reset: "Clear selection",
      current: "Currently in use",
      copy: "Create copy",
      paths:
        "Under /opt/etc/nfqws2/: Lua in lua/, data files in blobs/, lists in lists/. The keen-pbr detector is stored separately.",
      advanced: "Advanced settings",
      import: "Import strategy",
      invalid: "Choose a UTF-8 nfqws2 .conf file up to 2 MB.",
      nameError:
        "Use a new name of up to 80 characters: Latin letters, digits, spaces, dots, hyphens, parentheses or underscores.",
      importHint:
        "Opens a draft. Check interfaces, ports and files before saving. The service will not restart.",
      draft: "Open draft",
      changed: "Changed parameters",
      unknown: "Current file not loaded. Comparison unavailable.",
      unparsed:
        "Only text or additional settings differ. Review the source file.",
      same: "File contents are identical.",
      replaced: "Paths to update in the draft",
      undo: "Discard edits",
      closeEditor: "Close editor",
      short: {
        safe: "Selective processing with minimal intervention.",
        balanced: "A balanced choice for everyday use.",
        max: "More options for video and voice calls.",
      },
    },
    profiles: {
      recommended: "recommended",
      applied: "Applied",
      modified: "changed",
      modifiedHint:
        "The file on the router differs from the packaged profile: the summary above describes the file, not the package.",
      details: "Details",
      poolSummary: "Traffic pools: {{count}}",
      domainPools: "dedicated pools for YouTube, Discord and others",
      sharedPools: "shared pools without per-service splits",
      tier: {
        safe: "Safe",
        balanced: "Balanced",
        max: "Max",
      },
      description: {
        safe: "The familiar conservative behaviour without the defects and risky techniques of the old presets. Use it as a fallback if a stronger profile causes trouble.",
        balanced:
          "Dedicated pools for YouTube, googlevideo and Discord let each traffic group choose its bypass independently. Recommended for most setups.",
        max: "Everything in Balanced plus extra bypass techniques and separate choices for Discord: opening the app and starting a voice connection. Experimental: calls are not guaranteed to work, and some providers may drop the connection. If things get worse, apply your previous strategy.",
      },
    },
    strategyDisplayNames: {
      ver1: "Version 1",
      ver1Alt: "Version 1 — Alternative",
      ver2: "Version 2",
      ver2Alt: "Version 2 — Alternative",
      ver3Safe: "Version 3 — Safe",
      ver4: "Version 4",
      ver6Hybrid: "Version 6 — Hybrid",
      ver9Plus: "Version 9 — Max Plus (E)",
      ver10Plus: "Version 10 — Hybrid Plus (H2)",
      ver5Aggressive: "Version 5 — Aggressive",
      ver7MoreAggressive: "Version 7 — More aggressive",
      ver8MostAggressive: "Version 8 — Most aggressive",
    },
    stockShow: "Stock nfqws2 ({{count}})",
    stockHide: "Hide stock nfqws2 strategies",
    modernShow: "Additional strategies ({{count}})",
    modernHide: "Hide additional strategies",
    rollbackStrategies:
      "Switching requires confirmation. If you edited the active configuration, save a separate copy first.",
    customStrategiesTitle: "My strategies",
    legacyShow: "History and backups ({{count}})",
    legacyHide: "Hide history and backups",
    legacyDescription:
      "Previous editions and automatic backups. Compare them with the current configuration before restoring.",
    strategyNameDescription:
      "The name is only for you - it changes nothing except how the strategy is listed.",
    strategySaveBeforeApply: "Save the strategy first",
    editStrategy: "Open for editing",
    restoreBuiltin: "Restore the bundled one",
    restoreBuiltinDescription:
      "Your edits to \u201c{{name}}\u201d will be dropped and the strategy will return to the version shipped with nfqws2.",
    deleteStrategyTitle: "Delete the strategy?",
    deleteStrategyDescription:
      "The strategy \u201c{{name}}\u201d will be deleted. If it is currently applied, the service keeps running with the old parameters until it restarts.",
    fileHeaders: {
      name: "File",
      size: "Size",
      actions: "Actions",
    },
    fileSections: {
      lists:
        "Domains and addresses nfqws2 applies the bypass to. One file is one list; strategies reference it by name.",
      lua: "Lua scripts that extend how nfqws2 parses traffic. Rarely needed, and only if you know what you are doing.",
      logs: "What the service recorded about its work. Readable, not editable.",
    },
    fileEmpty: {
      lists:
        "Lists decide which traffic the bypass applies to. Create the first one - a list of domains, for example.",
      lua: "Scripts are not needed for normal operation. Create one only if a strategy references such a file.",
      logs: "The service has not written anything yet.",
    },
    fileEmptyTitle: "No files yet",
    fileEditorTitle: "Editing: {{name}}",
    fileDraftBadge: "unsaved",
    fileNotRemovable: "nfqws2 needs this file; it cannot be deleted",
    openFile: "Open",
    fileNameDescription: {
      lists: "The .list extension is added for you if you leave it out.",
      lua: "The .lua extension is added for you if you leave it out.",
      logs: "",
    },
    deleteFileTitle: "Delete the file?",
    deleteFileDescription:
      "The file \u201c{{name}}\u201d will be removed from the router. Strategies that reference it will stop finding their list.",
    clearLogDescription:
      "The contents of \u201c{{name}}\u201d will be erased. The service keeps writing to the same file.",
    groups: {
      scope: "Which traffic to apply to",
      scopeDescription:
        "Which interface the traffic goes through, which ports to inspect, and which devices this works for.",
      bypass: "How to bypass the block",
      bypassDescription:
        "nfqws arguments for each kind of traffic. These normally come from a ready-made strategy rather than being typed by hand.",
      other: "Other",
      otherDescription: "Settings you need while troubleshooting.",
    },
    modes: {
      MODE_AUTO: "Automatic - by lists, or to all traffic when there are none",
      MODE_LIST: "By lists only",
      MODE_ALL: "To all traffic",
    },
    fields: {
      ISP_INTERFACE: {
        label: "ISP interface",
        hint: "The interface the router uses to reach the internet. Leave empty and nfqws2 figures it out.",
      },
      TCP_PORTS: {
        label: "TCP ports",
        hint: "Ports whose traffic to inspect. 80 and 443 are ordinary web; add others only if you know why.",
      },
      UDP_PORTS: {
        label: "UDP ports",
        hint: "The same for UDP. 443 is QUIC - YouTube and other Google services.",
      },
      POLICY_NAME: {
        label: "KeeneticOS policy",
        hint: "Name of the Keenetic access policy whose devices the bypass applies to. Empty means everyone.",
      },
      POLICY_EXCLUDE: {
        label: "Invert: exclude this policy",
        hint: "The bypass works for everyone except the devices of that policy.",
      },
      IPV6_ENABLED: {
        label: "Handle IPv6",
        hint: "Turn on if your ISP hands out IPv6 and part of the traffic goes over it.",
      },
      LOG_LEVEL: {
        label: "Verbose log",
        hint: "The service records more detail. Useful while troubleshooting, otherwise it just takes space.",
      },
      NFQWS_EXTRA_ARGS: {
        label: "When to apply the bypass",
        hint: "By lists means only what the list files name. To all traffic loads the router harder.",
      },
      NFQWS_BASE_ARGS: {
        label: "Base arguments",
        hint: "Shared by every kind of traffic. Usually set by the strategy and left alone.",
        help: "nfqws2 applies these arguments to all traffic, whatever bypass method is chosen further down. The selected strategy fills them in. A wrong option here breaks the bypass entirely rather than one kind of traffic: both sites and video stop loading. Edit them only if you know what each option does — and remember what was there before.",
      },
      NFQWS_ARGS: {
        label: "Arguments for TCP",
        hint: "How to bypass blocking of ordinary web traffic - HTTP and HTTPS.",
      },
      NFQWS_ARGS_QUIC: {
        label: "Arguments for QUIC",
        hint: "QUIC is UDP on port 443: YouTube and other Google services.",
      },
      NFQWS_ARGS_UDP: {
        label: "Arguments for the rest of UDP",
        hint: "Everything on UDP other than QUIC: games, voice, some VPNs.",
      },
      NFQWS_ARGS_CUSTOM: {
        label: "Your own arguments",
        hint: "Appended to the rest. The place for what you worked out yourself.",
      },
      NFQWS_ARGS_IPSET: {
        label: "Arguments for ipset addresses",
        hint: "Applied to traffic going to IP addresses from an ipset, rather than by domain.",
      },
    },
    tabs: {
      diagnostics: "Diagnostics",
      ariaLabel: "nfqws2 sections",
      settings: "Settings",
      strategies: "Strategies",
      files: "Files and lists",
      probe: "Found by probe",
      lists: "Lists",
      lua: "Lua scripts",
      logs: "Logs",
    },
    notInstalled: {
      title: "nfqws2 is not installed",
      description:
        "This page remains available, but management requires the official nfqws2-keenetic package.",
      ourInstaller: "Using the keen-pbr-sb installer (recommended)",
      original: "Using the original nfqws2 repository",
    },
    settingsTitle: "nfqws2 settings",
    blobs: {
      title: "Active blobs",
      hint: "Choose a file for each name. All listed sections will change. Files stay intact. Only applying restarts the service.",
      empty:
        "No active blob references with a unique file binding under /opt/etc/nfqws2/blobs/.",
      noFiles: "No replacement files available. Check /opt/etc/nfqws2/blobs/.",
    },
    wanIpv6: {
      scopes:
        "Global: {{global}} · private (ULA): {{local}} · link-local: {{link}} · other: {{other}}",
      check: "Check WAN IPv6",
      notice:
        "Both tests use the selected WAN. Cloudflare and Google will see your IPv6 address. The extended test asks for the AAAA record of example.com over HTTPS and HTTP/3.",
      extended: "Test DoH and HTTP/3",
      noHttp3: "This build does not support HTTP/3",
      tlsFailed: "TLS handshake failed",
      dnsFailed: "TLS succeeded but no valid AAAA answer was received",
      dnsOk: "TLS succeeded and an AAAA answer was received",
      external: "Test via {{name}}",
      pending: "Testing…",
      busy: "A test is in progress. Try again in a few seconds.",
      recheck: "WAN status changed. Check the interface again.",
      elapsed: "{{ms}} ms",
      connected: "Connected",
      unreachable: "No usable route or address",
      refused: "Connection refused",
      bind: "Could not bind to WAN",
      unsupported: "IPv6 is unavailable on this system",
      timeout: "Timed out",
      failed: "Connection check failed",
      hint: "Checks interface state and global IPv6 address assignment. Connectivity is a separate manual test. Settings are not changed.",
      choose:
        "Enter the WAN interface name above to check it. No need to save.",
      global: "global IPv6 address present",
      none: "no global IPv6 address detected",
      down: "interface down or disconnected",
      missing: "interface not found",
      error: "Could not read the interface status. Try again.",
    },
    dnsPatch: "DoT/DoH patch for the current strategy",
    dnsPatchHint:
      "Process connections to public resolvers on TCP 443 and 853. Leaves router DNS and UDP unchanged. Each strategy has its own rules.",
    dnsPatchConflict:
      "DNS settings were customized or are incompatible with this patch. Review them in the editor.",
    logLimitLabel: "Maximum size of each nfqws log",
    logLimitHint:
      "Once a minute, old lines beyond the limit are removed while recent lines are retained. A file may temporarily exceed the limit between checks. No nfqws restart is needed.",
    logAgeHint:
      "Once a minute, records with recognized timestamps older than the selected age are removed. This works for the auto-hostlist log; diagnostic lines without dates are kept and can only be limited by size.",
    logLimitSaved: "nfqws automatic log cleanup settings saved",
    logLimitLoadFailed: "Could not load the log cleanup settings",
    settingsLoadFailed:
      "Could not load nfqws2 settings. Try loading them again.",
    settingsSaveFailed:
      "Could not finish saving. Check the details and try again.",
    connectivity: {
      savedRestartFailed:
        "Files were saved but nfqws2 could not restart. Select “Retry applying”.",
      retryApply: "Retry applying",
      label: "Exclude Android connectivity checks from nfqws",
      hint: "Enable if Android reports “Wi-Fi has no Internet” while websites still open. This may help when Keenetic is the gateway for a separate Wi-Fi access point.",
      domains: "Which addresses are excluded",
      scope:
        "These domains and their subdomains are added to exclude.list. Exclusions take effect in strategies and modes that use this list. It includes all of google.com and two Google advertising domains; VPN routes stay unchanged.",
      preserve:
        "Disabling removes only entries added by this checkbox. Your pre-existing exclusions are kept.",
      applyRunning:
        "Save writes exclusions without restarting. Save and apply restarts nfqws2.",
      applyStopped:
        "Changes will be saved to the exclusion list and take effect when nfqws2 next starts.",
    },
    settingsDescription:
      "Save writes the configuration without restarting. Save and apply loads the settings after confirmation.",
    strategiesTitle: "Strategies",
    strategiesDescription:
      "Select a bundled strategy, edit it, save a user version or apply it to nfqws2.",
    builtin: "bundled",
    activeStrategy: "active",
    activeStrategyLabel: "Currently applied:",
    activeStrategyCustom: "manually modified configuration",
    selectedForEditing: "Selected for editing: {{name}}",
    strategyAlreadyApplied:
      "This strategy is already applied — there is nothing to re-apply.",
    strategyAppliedAndRestarted:
      "The strategy was applied and the nfqws2 service restarted.",
    addStrategy: "New strategy",
    strategyName: "New strategy name",
    applyStrategy: "Apply",
    saveStrategy: "Save",
    strategyNoChanges: "No changes to save",
    confirmDelete: "Delete the selected file or strategy?",
    fileName: "New filename without extension",
    newFile: "New file",
    save: "Save",
    saveDrafts: "Save drafts",
    saveAndRestart: "Save and apply",
    draftCount: "Modified files: {{count}}",
    saved: "Changes saved",
    clearLog: "Clear log",
    confirmClearLog: "Clear the selected nfqws2 log?",
    logCleared: "Log cleared",
    logTailShown:
      "Only the latest log entries are shown, newest first. Older entries remain in the file.",
    fileLoadFailed: "Could not load the file.",
    configMissing: "nfqws2.conf was not found.",
    backup: {
      button: "Backups",
      title: "nfqws2 backups",
      description:
        "Back up or restore the configuration and lists independently.",
      configTitle: "nfqws2 configuration",
      configDescription:
        "Configuration files, Lua scripts, and user strategies.",
      listsTitle: "nfqws2 lists",
      listsDescription: "All user and service .list files.",
      allTitle: "Everything together",
      allDescription: "Configuration and lists in a single backup.",
      download: "Download",
      restore: "Restore",
      downloaded: "The backup was created and downloaded.",
      restoreTitle: "Restore nfqws2",
      restored: "The nfqws2 files were restored and the service restarted.",
      scopeMissing: "The file does not contain the selected nfqws2 section.",
      unsavedBlocked:
        "Restore is unavailable: save or discard the unsaved changes in this section first.",
    },
  },
  configTransfer: {
    export: "Export",
    import: "Import",
    exportAll: "Export configuration and lists",
    importAll: "Import configuration and lists",
    imported: "Import completed",
    exported: "The export was prepared and downloaded.",
    exportFailed: "Failed to create the export file.",
    replaceOutboundConflicts:
      "Replace existing routes and groups tagged {{tags}}? If cancelled, conflicting entries will be skipped.",
    replaceTransportConflicts:
      "Replace existing VPN and proxies tagged {{tags}}? If cancelled, conflicting entries will be skipped.",
    transportSecretsWarning:
      "The export contains connection links, passwords, and other VPN or proxy secrets. Save it to this computer?",
    invalidFormat: "The file is not a compatible keen-pbr-sb export.",
    replaceLists:
      "Replace all existing lists? Choose Cancel to merge them instead.",
    replaceRules:
      "Replace all routing rules? Choose Cancel to append imported rules instead.",
    mapOutbound:
      "Route “{{missing}}” does not exist. Select one of: {{available}}",
    outboundRequired:
      "Every imported rule must be mapped to an existing route or group.",
  },
  configHistory: {
    title: "Settings history",
    hint: "Last 32 changes. Counts for rules, lists and outbounds are shown when available. Names and values are never stored.",
    counts: "Added: {{added}} · Modified: {{modified}} · Removed: {{removed}}",
    empty: "No saved changes in the history.",
    error: "Could not load settings history.",
    route: "Routing",
    lists: "Lists",
    daemon: "Service",
    outbounds: "Outbounds",
    transports: "VPN and proxies",
    other: "Other settings",
  },
  observer: {
    invalidNfqws: "Invalid nfqws service status",
    mode: "Observer · Read only",
    applying: "Applying settings",
    broken: "Service error",
    restart: "Restart required",
    starting: "Starting",
    stopping: "Stopping",
    exits: "Outbounds: {{total}}",
    exitHealth:
      "Healthy: {{healthy}} · Degraded: {{degraded}} · Unavailable: {{unavailable}} · Unknown: {{unknown}}",
    lastChange: "Last settings change: {{time}}",
    unavailable: "Could not load service status.",
    service: "Service",
    running: "Running",
    stopped: "Stopped",
    healthy: "Healthy",
    offline: "Unavailable",
    degraded: "Degraded",
    unknown: "No data",
    draft: "There are unapplied settings.",
    refresh: "Refresh",
    logout: "Sign out",
    logoutFailed: "Could not sign out. Please try again.",
  },
  auth: {
    title: "Sign in to keen-pbr-sb",
    description: "Authenticate to open routing management.",
    otherManagement: "Open internet access",
    loginMethod: "Sign-in method",
    routerLogin: "Keenetic",
    primaryLogin: "Return to the primary sign-in method",
    internalPassword: "keen-pbr password",
    entwarePassword: "Entware root password",
    entwareHint:
      "Use the Entware root password, not the Keenetic web password. The factory default is not accepted. Use only a trusted connection.",
    entwareEnabled:
      "Entware root login is enabled. To turn it off, run keen-pbr web-password entware-off in Entware SSH.",
    entwareWillRemove:
      "Saving will disable Entware login without changing the root password.",
    invalidEntwarePassword:
      "Incorrect Entware password or root account unavailable.",
    entwareRemoved:
      "Entware login is no longer available. Choose another method.",
    invalidInternalPassword: "Incorrect keen-pbr password.",
    internalRemoved:
      "The additional keen-pbr password has been disabled. Return to the primary sign-in method.",
    internalEnabled:
      "The separate keen-pbr password is also enabled. In the Entware terminal, run keen-pbr web-password set to change it or keen-pbr web-password remove to disable it.",
    internalWillRemove:
      "Saving this change will remove the additional keen-pbr password.",
    internalHint:
      "Enter the separate panel password set with keen-pbr web-password set. No username is needed.",
    username: "Username",
    password: "Password",
    showPassword: "Show password",
    hidePassword: "Hide password",
    cannotSignIn: "Cannot sign in",
    supportCenter: "Support center",
    signIn: "Sign in",
    signingIn: "Signing in…",
    signOut: "Sign out",
    invalidCredentials: "Invalid username or password.",
    routerRejected:
      "Keenetic rejected the service sign-in request (HTTP 401). Check whether this account can sign in to the router web interface.",
    routerNdw4Unavailable:
      "Unable to negotiate NDW4 login with the router. Check version compatibility.",
    routerNdw2Rejected:
      "Keenetic rejected NDW2 login (HTTP 401). Check that your installed panel supports NDW4.",
    routerNotConfirmed:
      "Keenetic did not confirm sign-in through the service. This does not necessarily mean the password is wrong.",
    routerForbidden:
      "Keenetic denied access (HTTP 403). Check the account permissions in the router web interface.",
    routerLimited: "Keenetic temporarily limited sign-in (HTTP 429).",
    loginLimited: "Too many sign-in attempts. Wait before trying again.",
    retryInSeconds: "Try again in {{seconds}} s.",
    routerUnexpected:
      "Keenetic returned an unexpected response. The keen-pbr log contains the sign-in stage and HTTP status.",
    routerUnavailable:
      "The service could not verify the account through Keenetic. Check that the router web interface is available.",
    settingsChanged: "Sign-in settings changed. Reload this page.",
    sessionLimit:
      "The session limit was reached. Sign out of the panel on another device or wait.",
    busy: "The sign-in service is busy. Try again shortly.",
    loginFailed:
      "Sign-in failed (HTTP {{status}}). Check the service log for details.",
    unavailable: "The authentication service is unavailable.",
    unavailableTitle: "Unable to verify access",
    protectedTransportTitle: "Use local access or HTTPS",
    protectedTransportRequired:
      "Router-account credentials can be entered over a direct local connection or a protected Keenetic HTTPS domain. External and proxied HTTP remain blocked.",
    loopbackOnlyTitle: "Sign-in is disabled",
    loopbackOnlyDescription:
      "The API is now loopback-only and this LAN browser cannot change its settings. Run recovery on the router itself or restore auth.json over SSH to enable sign-in again.",
    retry: "Try again",
    credentialsHint:
      "Use the sign-in method selected in keen-pbr-sb settings. When Keenetic verification is enabled, enter the router web interface credentials.",
    stepUp: {
      title: "Confirm your password",
      description:
        "This operation installs software on the router or changes how it can be reached. Enter your password again - the confirmation lasts a few minutes.",
      confirm: "Confirm",
    },
  },
  common: {
    ruleEditTargetChanged:
      "This rule changed, was deleted, or is no longer uniquely identifiable. Your draft is still here. Copy any changes you need, then reopen the rule from the list before saving or deleting it.",
    // Labels of shared interface primitives. They used to be hardcoded in
    // English inside components/ui/*, so a Russian user saw "Close" on the
    // dialog close button.
    chrome: {
      sidebar: "Sidebar",
      toggleSidebar: "Collapse or expand the menu",
      closeDialog: "Close dialog",
      closePanel: "Close panel",
      close: "Close",
      skipToContent: "Skip to content",
    },
    // "How long it has been up" durations. Kept apart from overview.router.*
    // on purpose: router, daemon, routing-runtime and interface uptime are
    // four different quantities that reset for unrelated reasons.
    uptime: {
      // KeeneticOS's own format: HH:MM:SS, with a day count in front once it
      // passes twenty-four hours. A second convention sitting next to the
      // firmware's own numbers would make a reader stop and wonder whether the
      // two mean the same thing.
      withDays: "{{days}}d {{clock}}",
      // Shown when no confirmed link up-transition is known. Substituting any
      // other uptime we happen to have would report a number that resets for
      // reasons that have nothing to do with this interface.
      unknown: "unknown",
    },
    help: {
      title: "Help",
      about: "About this section",
    },
    systemOutbounds: {
      wan: "Ordinary internet",
      block: "Block",
    },
    moreControls: "More",
    expandable: {
      more: "Read more",
      less: "Show less",
    },
    loading: "Loading the page",
    tableSearch: {
      clear: "Clear search",
      results: "Found {{count}} of {{total}}",
      empty: "Nothing matches. Change the query or clear the search.",
    },
    setupFromCatalog: "Set up from the catalogue",
    retry: "Try again",
    updateStatus: {
      available: "Update available",
      current: "No updates",
      checking: "Checking for updates",
      unavailable: "Update check unavailable",
    },
    dependencies: {
      title: "Depends on this: {{count}}",
      more: "{{count}} more",
      collapse: "Collapse",
      none: "Nothing depends on this - deleting it breaks nothing",
      kind: {
        routingRule: "Routing rules:",
        dnsRule: "DNS rules:",
        dns: "DNS:",
        dnsServer: "DNS servers:",
        failoverGroup: "Groups:",
        list: "Lists:",
        listRefresh: "URL list refresh:",
      },
      brokenReference: {
        missingList: "{{owner}} → list {{target}}",
        listDetour: "List {{list}} → {{target}}",
        listRefresh: "URL list updates → {{target}}",
      },
    },
    listRefreshRoute: {
      primary: "Primary download route",
      primaryEmpty: "System route",
      primaryPlaceholder: "Select a primary route",
      primaryHint:
        "If the primary route is unavailable, fallback routes are tried strictly in order.",
      fallbacks: "Fallback download routes",
      addFallback: "Add a fallback route",
      noFallbacks: "No fallback routes are available",
      fallbackLimit: "Up to three fallback routes can be selected",
      fallbackPlaceholder: "No fallback routes selected",
      fallbackPlaceholderDescription:
        "They are tried in order if the download fails.",
      fallbackHint:
        "Used only after a network or HTTP failure on the primary route. A direct connection is not added after the configured chain.",
      systemDirect: "system route",
    },
    language: "Language",
    theme: "Theme",
    reportIssue: "Report an issue",
    enabled: "Enabled",
    disabled: "Disabled",
    close: "Close",
    cancel: "Cancel",
    save: "Save",
    saving: "Saving…",
    openAdvancedEditor: "Advanced editor",
    unsavedChanges: {
      title: "Discard changes?",
      description:
        "This form has unsaved changes. Closing it now will discard them.",
      continueEditing: "Continue editing",
      discard: "Discard",
      advancedEditorDisabled:
        "Save or discard the changes in this form before switching views.",
    },
    copy: "Copy",
    copied: "Copied",
    clipboardUnavailable: "Clipboard unavailable",
    edit: "Edit",
    delete: "Delete",
    moveUp: "Move up",
    moveDown: "Move down",
    unableToLoadData: "Unable to load data",
    loadErrorDescription:
      "We can't load data right now. Try refreshing the page.",
    noneShort: "-",
    multiSelectList: {
      addItem: "Add item",
      emptyMessage: "No items found.",
      availableItems: "Available items",
      noItemsSelected: "No items selected",
      addFirstItem: "Add your first item to start building this list.",
      removeItem: "Remove {{item}}",
      reorderItem: "Move {{item}}",
      reorderItems: "Change order",
    },
    listUsage: {
      usedElsewhere: "Also in: {{summary}}",
    },
    interfacePicker: {
      open: "Open interface picker",
      kinds: {
        bridge: "network segment (bridge)",
        ethernet: "Ethernet port",
        firmwareWg: "firmware WireGuard/AWG",
        keenPbr: "keen-pbr tunnel",
        ppp: "PPP connection",
        service: "service interface",
        tun: "TUN tunnel",
        wifiAp: "Wi-Fi access point",
        wireguard: "WireGuard",
        wisp: "Wi-Fi uplink (WISP)",
      },
      empty: "No interfaces found.",
      notExists: "(not exists)",
      notFound: "Interface does not exist.",
    },
    validation: {
      tagNamePattern:
        "Can only contain a-z, 0-9 and underscores. Max 24 characters, must start with a letter.",
    },
    selection: {
      select: "Select",
      done: "Done",
      selectAll: "Select all visible rows",
      selectAllShort: "Select all",
      selectRow: "Select {{rowLabel}}",
    },
  },
  runtime: {
    healthy: "Healthy",
    notHealthy: "Not healthy",
    activeOutbound: "Active route: {{value}}",
    activeInterface: "Active {{value}}",
    outboundStatus: {
      healthy: "Healthy",
      degraded: "Degraded",
      unavailable: "Unavailable",
      unknown: "Unknown",
    },
    interfaceStatus: {
      active: "Active",
      backup: "Backup",
      degraded: "Degraded",
      unavailable: "Unavailable",
      unknown: "Unknown",
    },
    fallback: {
      table: "Routing table {{value}}",
      blackhole: "Block all incoming traffic",
    },
  },
  language: {
    selectorAria: "Language selector",
    english: "English",
    russian: "Russian",
  },
  theme: {
    selectorAria: "Theme selector",
    useSystem: "Use system setting",
    light: "Light",
    dark: "Dark",
  },
  nav: {
    groups: {
      general: "General",
      internet: "Internet",
      networkRules: "Traffic Rules",
    },
    items: {
      systemMonitor: "Dashboard",
      catalog: "List catalogue",
      settings: "Settings",
      outbounds: "Routes and groups",
      transports: "VPN and proxies",
      routesAndTunnels: "VPN, proxies, groups",
      rules: "Routing rules",
      connections: "Connections",
      dnsServers: "DNS Servers",
      lists: "Lists",
      routingRules: "Routing rules",
      dnsRules: "DNS Rules",
    },
  },
  notifications: {
    probeTitle: "Found by probe",
    probeRouted: "Routed via {{outbound}}: {{items}}.",
    probeOther: "Routed through a tunnel: {{items}}.",
    probeBoth: "{{domains}} and {{ips}}",
    probeDomains: "{{count}} domains",
    probeDomains_one: "{{count}} domain",
    probeDomains_few: "{{count}} domains",
    probeDomains_many: "{{count}} domains",
    probeIps: "{{count}} IP addresses",
    probeIps_one: "{{count}} IP address",
    probeIps_few: "{{count}} IP addresses",
    probeIps_many: "{{count}} IP addresses",
    probeOpen: "Details",
    probeRead: "Mark as read",
    probeReadFailed: "Could not mark the notification as read. Try again.",
    subscriptions: {
      open: "Open subscription",
      chooseServers: "Choose servers",
      newServers: "New servers are available in subscription “{{name}}”.",
      newServersCount: "New servers in subscription “{{name}}”: {{count}}.",
      trafficLow: "Subscription “{{name}}” is running low on traffic.",
      trafficRemaining:
        "Subscription “{{name}}” has {{percent}}% of its traffic remaining.",
      trafficExhausted:
        "Subscription “{{name}}” has used up its traffic allowance.",
      expiresSoon: "Subscription “{{name}}” expires soon.",
      expiresInDays: "Subscription “{{name}}” expires in {{days}} days.",
      expired: "Subscription “{{name}}” has expired.",
      syncFailed:
        "Could not apply VPN updates from subscription “{{name}}”. Open the subscription and check the details.",
      loadFailed:
        "Could not check subscriptions. Other notifications are available.",
    },
    messages: {
      runtimeApplyUnverified:
        "The final routing state could not be determined while applying settings. The service marked routing as broken. Check its current dashboard status and the error details.",
      runtimeFailed:
        "The service reported a routing failure. Check its current dashboard status and the error details.",
      runtimeStartFailed:
        "Routing could not be started. Check its current dashboard status and the error details.",
      subscriptionRefreshFailed:
        "Automatic subscription refresh did not finish. Open Subscriptions and check the last check time and error details.",
      unknownError:
        "The service reported an error. Open the details or journal.",
      unknownWarning:
        "The service reported a warning. Open the details or journal.",
      unknownInfo:
        "Service message. Details are available below and in the journal.",
      operationWasBusy:
        "The action did not start because another operation was running at the time. Check its result in the panel before retrying.",
      operationHadDraft:
        "The action was declined because an unapplied draft existed. Check the current changes before retrying.",
      operationNeededLogin:
        "The action required sign-in confirmation. Check its result in the current session before retrying.",
      vpnServiceUnavailable:
        "The VPN management service was unavailable during the action. Check its current dashboard state.",
      responseUnavailable:
        "No service response was received for the action. Check the router connection and the action's result in the panel.",
      groupSwitchRejected:
        "The switch in group “{{name}}” was not applied; its previous selection was preserved. Check the group before trying again.",
      groupSwitchUnverified:
        "Neither switching group “{{name}}” nor restoring its previous selection could be confirmed. Check the group's current state.",
      configDraftChanged:
        "Changes were not applied because the draft changed before the operation started. Routing was unchanged at the time of the error. Refresh the data before retrying.",
      configApplyFailed:
        "Settings could not be applied. Check the service's current state and the details before retrying.",
      configRecoveryVpnRestartFailed:
        "Recovery after a save error did not finish because the VPN service could not be restarted. Check the service on the dashboard before retrying.",
      configRecoveryUnverified:
        "Saving did not finish, and recovery could not be confirmed. Check the current service state and configuration before retrying.",
      routingStopFailed:
        "Routing could not be stopped after a save error. Check the current service state on the dashboard.",
      routingAnchorMissing:
        "Routing could not be refreshed because an outgoing path for one rule could not be confirmed. Check the rules and their selected VPNs.",
      firewallRefreshFailed:
        "Routing and firewall rules could not be refreshed. Check the current routing state on the dashboard.",
      controlResponseInterrupted:
        "The response to a control command could not be delivered because the connection between services closed. Check the action's result in the panel.",
      listsRefreshFailed:
        "Lists could not be refreshed: {{names}}. Open Lists to check their sources and causes.",
      listStatusDiskFull:
        "The refresh error for list “{{name}}” could not be recorded because storage was full. Check the router's free storage space.",
      listStatusSaveFailed:
        "The refresh error for list “{{name}}” could not be recorded. Check the list's state and journal details.",
      listSrsIncomplete:
        "Some conditions in list “{{name}}” could not be imported from SRS. Check source-format compatibility; omitted conditions are listed in the details.",
      metaPolicyUnverified:
        "Meta/WhatsApp traffic rules could not be confirmed. Check the current routing state on the dashboard.",
      firewallRefreshUnverified:
        "The routing-rule update could not be verified. A recheck is scheduled. Check the current state on the dashboard.",
      accelerationRulesUnverified:
        "Traffic-visibility rules for hardware acceleration could not be reconciled. Check this item in dashboard diagnostics.",
      tunnelProbeRouted:
        "Automatic checks routed {{count}} hosts through “{{name}}”. Review them in the automatic list on the dashboard.",
      tunnelProbeFailed:
        "Automatic site checks could not be completed. Check their dashboard status and the error details.",
      resolverHookFailed:
        "System DNS settings could not be applied: the handler exited with code {{code}}. Check DNS diagnostics.",
      listDnsFailed:
        "List “{{name}}” could not be refreshed because DNS did not resolve source {{source}}. Check DNS and the list URL.",
      listTimedOut:
        "List “{{name}}” could not be refreshed because source {{source}} did not respond in time. Check its availability and try again.",
      listConnectionFailed:
        "List “{{name}}” could not be refreshed because connecting to {{source}} failed. Check the source's availability and download route.",
      listHttpFailed:
        "Source {{source}} returned HTTP {{code}} while refreshing list “{{name}}”. Check the URL and source availability.",
      listNotModifiedWithoutCache:
        "Source {{source}} did not send the contents of list “{{name}}”, and there is no matching local copy. Choose Download again on the Lists page.",
      listShrinkKept:
        "List “{{name}}” shrank from {{previous}} to {{candidate}} entries; the previous version was kept. Open Lists to compare and accept the reduction.",
      listEmptyKept:
        "The update for list “{{name}}” contained no entries; its previous version with {{previous}} entries was kept. Check the list source and format.",
      listSrsUnsupported:
        "List “{{name}}” from {{source}} contained no supported domains or IP addresses. Check the source format.",
      listDownloadRouteUnavailable:
        "The configured route could not be used to download list “{{name}}”. Check the VPN or group selected for list downloads.",
      listRefreshFailed:
        "List “{{name}}” could not be refreshed from {{source}}. Check the source and error details.",
    },
    details: "Details",
    clearFailed: "Could not save cleared notifications. Try again.",
    loading: "Loading notifications…",
    loadFailed: "Could not load notifications. Check the router connection.",
    clear: "Clear",
    title: "Notifications",
    empty: "Nothing to report",
    updateAvailable: "Version {{version}} is available",
    nfqwsUpdateAvailable: "nfqws2 update {{version}} is available",
  },
  connections: {
    age: {
      live: "Active",
      now: "just now",
      seconds: "{{count}}s ago",
      minutes: "{{count}}m ago",
      hours: "{{count}}h ago",
    },
    deviceCount: "{{count}} devices",
    routeDirect: "Direct",
    empty: "No connections",
    emptyTitle: "No active connections",
    title: "Connections",
    description:
      "Active connections and up to 1,500 recent records. DNS traffic observed by keen-pbr adds the last known domain next to the exact IP. Data refreshes every 3 seconds.",
    filter: "Filter by device, domain, address, or state",
    activeOnly: "Active only",
    loadMore: "Load more ({{loaded}} of {{total}})",
    loadingMore: "Loading...",
    loadFailed:
      "Could not load connections. Check your connection to the router and retry.",
    refreshFailed:
      "Could not refresh connections. Previously loaded data is shown.",
    loadMoreFailed:
      "Could not load the next page. Previously loaded connections remain in the list.",
    sort: "Sort",
    sortRecent: "Newest first",
    sortSource: "By device",
    sortDestination: "By destination",
    sortRoute: "By route",
    state: "State",
    device: "Device / source",
    destination: "Destination",
    protocol: "Protocol",
    route: "Route",
  },
  transports: {
    naiveComponent: {
      title: "Naive needs a separate component",
      description:
        "NaiveProxy runs on Chromium's network stack, which sing-box keeps in a separate library of several dozen megabytes. It is not installed with the package so it does not take up room on routers that never use naive. It can be fetched now, from the same sing-box release that is installed.",
      install: "Fetch the component",
      installing: "Fetching…",
      installed: "Component installed, the VPN or proxy can start",
      failed: "Could not fetch the component",
    },
    latencyValue: "{{value}} ms",
    latencyAge: "{{seconds}}s ago",
    latencyRefresh: "Measure now",
    latencyRefreshFailed: "Could not start the check",
    latencyMeasurementFailed: "Could not measure this VPN's latency.",
    latencyRefreshNotStarted:
      "A new check was not started. Try again in a few seconds.",
    latencyRefreshTimedOut:
      "A fresh check result has not arrived yet. Try again.",
    latencyRefreshNeedsRoute:
      "Add a route to this VPN before measuring its latency.",
    traffic: {
      receive: "Receive",
      transmit: "Transmit",
      received: "Received",
      transmitted: "Sent",
      chart: "Receive and transmit chart",
      showChart: "Show chart",
      hideChart: "Hide chart",
      noTraffic: "No traffic yet",
      // Shown when this interface's counters have not been updated for a
      // while. Without it, a dead tunnel renders the same byte totals as a
      // live one.
      stale: "Stale: counters have not been updated for a while",
    },
    dnsDetour: "DNS through this tunnel",
    singBoxMissing: {
      title: "sing-box is not installed",
      description:
        "For VLESS, VMess, Trojan, Shadowsocks and other proxy connections, click “Install sing-box” at the top of the page. WireGuard, AmneziaWG and native Keenetic/Netcraze VPNs work without it.",
    },
    title: "VPN and proxies",
    description:
      "Managed proxies and VPN interfaces already configured in KeeneticOS that can be used for keen-pbr routing.",
    tabs: {
      all: "All",
      other: "Other",
      ariaLabel: "VPN and proxy types",
    },
    headers: {
      name: "Name",
      state: "State",
      latency: "Latency",
      usedBy: "Used by",
      actions: "Actions",
    },
    groups: {
      managed: "keen-pbr-sb tunnels and proxies",
      native: "KeeneticOS interfaces",
      nativeDescription:
        "These are existing router-firmware interfaces. keen-pbr-sb currently only shows them and lets you point a route at them; create, edit, start, restart or delete the interface itself in the Keenetic web configurator.",
      orphan: "Routes without a tunnel",
      nativeInterfaceNotFound: "KeeneticOS interface not found",
      orphanDescription:
        "These saved routes have no linked tunnel in the panel, for example after a VPN was deleted in KeeneticOS or for another Entware package. Open a route to change its interface or delete it after reviewing its dependencies.",
    },
    refresh: "Refresh",
    add: "Add proxy or connect VPN",
    unavailable: "VPN and proxy manager unavailable",
    empty: "No VPN or proxies configured.",
    emptyTitle: "No VPN or proxies yet",
    processMode: {
      action: "sing-box mode",
      unavailable:
        "Process mode settings are unavailable. Update keen-pbr-sb and transport-manager.",
      title: "sing-box process mode",
      description:
        "Choose how managed sing-box proxies run. This setting does not affect native KeeneticOS tunnels.",
      modes: {
        isolated: {
          label: "Isolated",
          description:
            "Each proxy runs in its own process. This uses more memory, but one proxy failure does not stop the others.",
        },
        shared: {
          label: "Shared",
          description:
            "All managed proxies run in one process. This uses less memory, but the process becomes a shared failure boundary.",
        },
      },
      restartWarning:
        "Applying this setting restarts every managed sing-box proxy and interrupts its current sessions.",
      apply: "Apply",
      applying: "Applying…",
      applied: "sing-box process mode changed",
    },
    interface: "Interface",
    server: "Server",
    connection: "Connection",
    technicalTag: "Technical tag",
    interfaceName: "Interface name",
    pathConfidence: "Detection source",
    details: {
      show: "Show details",
      hide: "Hide details",
    },
    exitCheck: {
      action: "Check",
      tip: "Sends a request through this connection and shows the address the outside world sees.",
      tipNoOutbound:
        "Nothing to check: this connection has no outbound in the routing configuration.",
      requestFailed: "The check did not run",
      // Short on purpose: the chip sits in the same row as the buttons, and a
      // long sentence pushes that row onto a second line. The address is the
      // valuable part, so it stays and the reasoning goes.
      changed: "Working: the outside sees {{through}}",
      same: "Address unchanged: {{direct}} - traffic goes around it",
      noControl: "Left through this connection: {{through}}",
      unattributed: "Nothing to bind to - the answer proves nothing",
      unreachable: "No answer",
    },
    loopProtection: {
      action: "Exclude server from tunnel",
      confirm:
        "Add {{server}} to the first pass-through rule? This creates the transport_servers list, an ignore route named transport_bypass, and a highest-priority routing rule.",
      saved: "Routing-loop protection was added",
      tagConflict:
        "Tag {{tag}} is already used by another route type. Rename it and try again.",
    },
    pid: "PID",
    updatedAt: "Updated",
    autoRecovery: "Auto recovery",
    enabled: "Enabled",
    paused: "Paused by user",
    retryCount: "Recovery attempts",
    nextRetryAt: "Next retry",
    start: "Start",
    stop: "Stop",
    restart: "Restart",
    latency: "Latency",
    latencyUnavailable: "not measured",
    started: "VPN or proxy start requested",
    stopped: "VPN or proxy stop requested",
    restarted: "VPN or proxy restart requested",
    nativeManagedExternally:
      "This is a KeeneticOS interface. You can start, stop, restart and link it to a route here; creation and parameter editing stay in KeeneticOS.",
    nativeInterface: {
      keeneticOwner: "KeeneticOS",
      catalogRefreshing:
        "Keenetic VPN details are refreshing. Names and types are shown from the last received data.",
      managedByFirmware:
        "Creation and parameter editing stay in KeeneticOS; start, stop and restart are available here",
      logicalName: "Keenetic interface",
      kernelName: "System interface",
      protocol: "Protocol",
      role: "Role",
      roleClient: "Client",
      roleServer: "Server",
      roleUnknown: "Unknown",
      liveState: "Live state",
      liveUp: "Present and enabled",
      liveDown: "Present but disabled",
      liveUnavailable: "Not found in the kernel inventory",
      liveUnavailableShort: "No data",
      connectedState: "Connection",
      connected: "Connected",
      notWorking: "Not working",
      probeFailed: "Probe failed",
      connectedUnverified: "Connected · path unverified",
      connectedPending: "Connected · awaiting check",
      connectedUnverifiedDescription:
        "Keenetic reports that the tunnel is connected. The service has not confirmed the route through it. These are separate checks; see the result details below.",
      probeFailedDescription:
        "The test request failed. This does not prove that all traffic through the VPN is unavailable. Expand the row for details.",
      disconnected: "Disconnected",
      linkState: "Link",
      linkUp: "Link up",
      linkDown: "Link down",
      uptime: "Up for",
      uptimeFromFirmware: "Reported by KeeneticOS: survives a keen-pbr restart",
      uptimeObserved: "Seen by this daemon: resets when it restarts",
      latency: "Latency",
      boundRoute: "Route",
      routeNotConfigured: "Not configured",
      management: "Management",
      managementReadOnly: "Read only",
      managementLifecycle: "Start and restart",
      managementUnsupported: "Not supported",
      managementLifecycleDescription:
        "You can start, stop and restart the interface from this row. Creation and parameter editing stay in KeeneticOS; an exact panel import can also be deleted here.",
      managementReadOnlyDescription:
        "keen-pbr-sb shows this KeeneticOS interface and can create a route to it. Creating and editing stay in KeeneticOS; only an exact panel-owned import can become a deletion candidate here.",
      managementBlockersTitle: "Why management is disabled",
      managementReady: "Start, stop and restart are available",
      managementReadinessUnavailable:
        "The installed backend does not report management readiness yet.",
      managementBlockers: {
        unsupported_kind: "Editing this interface type is not supported yet",
        unsupported_role:
          "Server interfaces will be managed in a separate section",
        role_unknown: "KeeneticOS did not report the interface role",
        kernel_identity_unresolved:
          "The KeeneticOS and Linux interface identities could not be matched safely",
        typed_rci_unavailable: "Typed KeeneticOS commands are not enabled yet",
        automatic_backup_unavailable:
          "A complete restorable interface snapshot is not available yet",
        ownership_unknown: "The interface owner has not been established",
        optimistic_revision_unavailable:
          "Concurrent-change protection is not enabled yet",
      },
      unknown: "Unknown",
      unresolved: "Not resolved",
      routeNotClient:
        "This interface is a VPN server: it accepts incoming connections, so outgoing traffic cannot be routed into it.",
      routeUnresolved:
        "The interface has no system name yet, so there is nothing for a route to attach to. This usually means the tunnel is disabled in KeeneticOS — enable it and come back.",
      routeConfigUnavailable:
        "A route cannot be created until the current configuration is loaded.",
      hide: "Hide from the panel",
      restore: "Restore to the panel",
      showHidden: "Show hidden ({{count}})",
      hideHidden: "Stop showing hidden interfaces",
    },
    nativeMutation: {
      ownershipLabel: "Panel ownership",
      deleteReadinessLabel: "Panel deletion",
      deleteReady: "Eligible for authoritative check",
      deleteUnavailable: "Not eligible for panel deletion",
      deleteAction: "Delete panel-imported VPN",
      deleteBlockersTitle: "Why panel deletion is unavailable",
      ownership: {
        not_applicable: "Not applicable",
        foreign: "Created outside this panel",
        panel_owned_active: "Panel-owned active interface",
        panel_owned_tombstone: "Panel-owned deletion tombstone",
        unavailable: "Ownership evidence unavailable",
      },
      blockers: {
        unsupported_kind: "This interface type cannot be deleted here",
        invalid_or_protected_target:
          "The firmware target is protected or invalid",
        catalog_not_fresh: "A fresh KeeneticOS interface list is required",
        ownership_inventory_unavailable:
          "Panel ownership evidence is unavailable",
        ownership_absent: "There is no panel ownership claim",
        ownership_not_active: "The panel ownership claim is not active",
        ownership_kind_mismatch:
          "The current interface type differs from the owned snapshot",
        import_journal_not_authoritatively_clean:
          "Native import state is not authoritatively clean",
        import_recovery_required: "Finish native import recovery first",
        import_journal_unsafe: "The native import journal is unsafe",
        import_journal_unavailable: "The native import journal is unavailable",
        delete_recovery_required: "Finish the previous deletion recovery first",
        delete_journal_unsafe: "The native deletion journal is unsafe",
      },
      acknowledgements: {
        externalWriter:
          "I accept that another KeeneticOS/NDMS writer could change the interface during this operation.",
        globalSave:
          "I understand that the global KeeneticOS save persists every pending router change, not only this VPN deletion.",
      },
      unverifiedSave: {
        title: "KeeneticOS save acknowledged; final persistence unverified",
        active_save_acknowledged_unverified:
          "The interface is still active after a global save acknowledgement, but external writers were not excluded and startup persistence is not proved.",
        deleted_save_acknowledged_unverified:
          "The panel retained a durable deletion tombstone and rollback snapshot, but external writers were not excluded and startup persistence is not proved.",
        deleteResult:
          "KeeneticOS acknowledged the global save. The deletion tombstone and rollback snapshot are durable, but this is intentionally amber: external writers were not excluded and final startup persistence remains unverified.",
      },
      deleteDialog: {
        title: "Delete VPN?",
        description:
          "VPN {{name}} will be deleted. If it has a dedicated route, that route will be deleted with it.",
        globalSaveWarning:
          "Deletion may continue with a global KeeneticOS configuration save. That save includes all pending router changes.",
        linkedRouteWarning:
          "The linked route “{{name}}” will be deleted with the VPN. If the router rejects VPN deletion, the route will be restored.",
        routePreparationFailedTitle: "The route was not removed",
        routePreparationFailedDescription:
          "The VPN was not deleted: the related changes could not be prepared. Reason: {{reason}}",
        inUse:
          "This VPN is used by: {{dependencies}}. Deleting the VPN will also remove it from those groups, rules, and settings.",
        moreDependencies: "{{count}} more",
        routeRestoreFailedTitle: "The route could not be restored",
        routeRestoreFailedDescription:
          "The router rejected VPN deletion, but restoration of the linked route was not confirmed. The VPN was not deleted; refresh and inspect the route.",
        staleTitle: "Fresh ownership evidence is required",
        staleDescription:
          "The interface or its ownership revision changed. Close this dialog, refresh the inventory and review the new evidence.",
        typeName: "Type {{name}} exactly",
        exactNameHelp:
          "The name is case-sensitive and is never corrected automatically.",
        blockedTitle: "Deletion was not started",
        blockedDescription:
          "The router rejected deletion. The VPN was not changed, and its linked route was restored if one existed.",
        blockedReason: "Reason: {{reason}}",
        recoveryLatched:
          "A durable transaction may remain. Close this dialog and use the page-level recovery check; do not submit another deletion.",
        deleting: "Deleting VPN…",
        deleted: "VPN deleted",
        finishing: "Finishing deletion. The list will update automatically.",
        deleteFailed: "The VPN could not be deleted. Refresh and try again.",
        refreshAndRetry:
          "The list changed and is being refreshed. Press the trash button again.",
        delete: "Delete",
      },
      forget: {
        regionLabel: "Retained native VPN deletions",
        title: "Retained deletion records",
        description:
          "These records keep encrypted rollback data after a panel-managed VPN is deleted. Forgetting a record changes only local panel metadata: it does not change the router or save the KeeneticOS configuration.",
        candidate: "Eligible for final checks",
        blocked: "Not eligible",
        blockersTitle: "Why this record cannot be forgotten",
        deferredTitle: "Checks repeated after confirmation",
        openDialog: "Permanently forget this deletion",
        dialogTitle: "Permanently discard rollback data?",
        dialogDescription:
          "This irreversibly removes the encrypted rollback snapshot and deletion record for {{name}}. No router interface is deleted or changed.",
        staleTitle: "Fresh deletion evidence is required",
        staleDescription:
          "The retained record or its revision changed. Close this dialog, refresh the inventory and review the new evidence.",
        typeName: "Type {{name}} exactly",
        rollbackAcknowledgement:
          "I understand that the encrypted rollback data will be permanently discarded and cannot be restored by this panel.",
        foreignAcknowledgement:
          "I understand that if an interface with this name appears later, the panel will treat it as foreign and will not claim or remove it automatically.",
        sending: "Submitting once…",
        confirm: "Permanently forget",
        rejectedTitle: "The record was not forgotten",
        rejectedDescription:
          "The authoritative checks rejected this one request. Nothing is retried automatically; review the refreshed inventory before deciding again.",
        unknownTitle: "The forget outcome is unknown",
        unknownDescription:
          "The response was missing or untrusted. Do not submit another request until a fresh inventory shows the retained record and the recovery notice is resolved.",
        artifactState:
          "Rollback snapshot: {{snapshot}}. Deletion record: {{tombstone}}.",
        artifactStates: {
          unknown: "not proven",
          retained: "retained",
          absent_durable: "durably absent",
        },
        forgottenDescription:
          "Rollback data and the retained deletion record for {{name}} are durably absent. Any future interface with that name is foreign.",
        recoveryTitle: "A retained-deletion cleanup needs reconciliation",
        recoveryDescription:
          "A previous one-shot request may have removed only part of the local metadata. No router mutation or global save was attempted. Refresh the fresh inventory; the panel never repeats the request automatically.",
        refreshInventory: "Refresh retained deletions",
        blockers: {
          catalog_not_fresh: "A fresh KeeneticOS interface list is required",
          target_present:
            "An interface with this name is currently present in KeeneticOS",
          ownership_schema_not_forget_capable:
            "This deletion record cannot be retired by this panel version",
          import_journal_not_authoritatively_clean:
            "Native import state is not authoritatively clean",
          import_recovery_required: "Finish native import recovery first",
          import_journal_unsafe: "The native import journal is unsafe",
          import_journal_unavailable:
            "The native import journal is unavailable",
          delete_recovery_required:
            "Finish the previous deletion recovery first",
          delete_journal_unsafe: "The native deletion journal is unsafe",
        },
        deferred: {
          encrypted_snapshot_or_absence:
            "Prove the exact encrypted snapshot or its durable absence",
          keen_pbr_dependencies:
            "Check that no panel configuration or runtime object still refers to the interface",
          retained_kernel_interface_absence:
            "Prove that no retained kernel interface remains",
          fresh_dual_scope_absence:
            "Observe stable absence in both runtime and running configuration",
        },
        stops: {
          none: "No stop condition remains",
          writer_missing: "The exclusive panel writer was not available",
          writer_lost: "The exclusive panel writer was lost",
          import_wal_not_authoritatively_clean:
            "Native import state is not authoritatively clean",
          delete_wal_unfinished:
            "A native deletion transaction still needs recovery",
          delete_wal_unsafe: "The native deletion journal is unsafe",
          ownership_absent: "The retained deletion record is absent",
          ownership_unreadable:
            "The retained deletion record could not be read safely",
          ownership_not_forget_capable:
            "This deletion record cannot be retired by this panel version",
          ownership_changed:
            "The retained deletion record changed during the request",
          snapshot_unreadable:
            "The encrypted rollback snapshot could not be read safely",
          snapshot_mismatch:
            "The encrypted rollback snapshot no longer matches the retained record",
          snapshot_retirement_failed:
            "Durable removal of the rollback snapshot was not proved",
          keen_pbr_dependency_scan_incomplete:
            "The panel dependency scan was incomplete",
          keen_pbr_dependencies_present:
            "Panel configuration or runtime objects still refer to this interface",
          kernel_inventory_unavailable:
            "The kernel interface inventory was unavailable",
          retained_kernel_interface_present:
            "A retained kernel interface is still present",
          runtime_observation_failed:
            "The runtime interface observation failed",
          running_config_observation_failed:
            "The running-configuration observation failed",
          observation_scope_mismatch:
            "The two authoritative observations did not describe the required scopes",
          observed_target_present:
            "The interface appeared during the final checks",
          observed_marker_present:
            "The retained ownership marker appeared during the final checks",
          observed_catalog_unsafe:
            "The final KeeneticOS catalog was incomplete or unsafe",
          tombstone_retirement_failed:
            "The deletion record was not proved durably absent",
          unexpected_failure:
            "An unexpected failure left the outcome requiring reconciliation",
        },
        outcomes: {
          blocked: "The record was not forgotten",
          recovery_required: "Local metadata cleanup is incomplete",
          forgotten: "Deletion record permanently forgotten",
        },
      },
      recovery: {
        regionLabel: "Native VPN mutation recovery",
        pendingTitle: "A native VPN operation is pending",
        pendingDescription:
          "This tab or another tab has an outstanding one-shot operation. New native writes remain locked until its typed result or a recovery check resolves it.",
        unsafeTitle: "VPN creation and deletion are temporarily unavailable",
        unsafeDescription:
          "The router found a damaged or unreadable record of an unfinished operation. Existing VPNs were not changed. Restart keen-pbr; if this message remains, diagnostics are required.",
        importTitle: "Native import recovery is required",
        importDescription:
          "Run one bodyless check. It never resends the VPN profile, deletes an interface or performs a global save.",
        deleteTitle: "Finishing deletion",
        deleteDescription:
          "Keenetic has already handled the request. The panel is refreshing the list; do not delete the interface again.",
        unknownTitle: "The operation outcome is unknown",
        unknownDescription:
          "Do not repeat the import or deletion. Use the matching page-level recovery check after the router is reachable.",
        reconfirmTitle: "A fresh owner decision is required before global save",
        checking: "Checking once…",
        checkImport: "Check import recovery once",
        checkDelete: "Check deletion recovery once",
        continueDelete: "Continue deletion recovery once",
        outcomes: {
          import_no_work: {
            title: "No import recovery work remains",
            description:
              "The bodyless check proved the import journal clean. The inventory was refreshed.",
          },
          import_completed: {
            title: "Import recovery completed",
            description:
              "Forward-only bookkeeping completed and the exact imported identity was proved. The inventory was refreshed.",
          },
          import_blocked: {
            title: "Import recovery remains locked",
            description:
              "This single pass could not prove safe completion. Nothing was retried automatically.",
          },
          delete_no_work: {
            title: "No deletion transaction remains",
            description:
              "The recovery check found no durable deletion to continue. The inventory was refreshed.",
          },
          delete_terminal: {
            title: "Deletion reached an unverified-save terminal state",
            description:
              "The durable result is shown in amber because final KeeneticOS startup persistence is not proved.",
          },
          delete_blocked: {
            title: "Deletion recovery remains locked",
            description:
              "This single pass could not prove safe completion. Nothing was retried automatically.",
          },
          unknown: {
            title: "Recovery outcome is unknown",
            description:
              "The router response was missing or untrusted. Native writes remain locked; do not repeat the original operation.",
          },
        },
      },
    },
    nativeImport: {
      title: "Import WireGuard / AmneziaWG",
      importingToast: "Importing VPN",
      checkPaused: "The saved link check for “{{name}}” is paused.",
      completionPending:
        "The panel has not confirmed the VPN link yet. Select Retry to check and finish linking. There is no need to import the VPN again.",
      importedToast: "VPN added and route connected",
      panelLinkCreationFailed:
        "The VPN was created in KeeneticOS, but the panel could not save its link. Do not import it again; refresh the list and connect the detected interface.",
      displayNameRequired:
        "Enter the tunnel name above first. It will be used in KeeneticOS and for the automatically created route.",
      description:
        "Import is available after sign-in over a protected Keenetic HTTPS domain or a direct local connection verified by the router. The structural preview is local. Only after your explicit risk acceptance does the application send the source once to the dedicated Keenetic import endpoint; it is never placed in page state, storage, query caches, URLs, logs, or automatic retries.",
      fileDescription:
        "Select or drop a WireGuard/AmneziaWG client .conf or .vpn file. It is previewed locally and retained only in a one-shot in-memory vault until you explicitly start import.",
      transportBlockedTitle: "A protected sign-in is required for import",
      transportBlockedDescription:
        "Open the panel through a protected Keenetic HTTPS domain or the router's local management address, then sign in. External or proxied HTTP is blocked; the local network must still be trusted against interception.",
      dropzoneLabel: "Select or drop a WireGuard or Amnezia configuration file",
      dropzone: "Drop a .conf/.vpn here or click to choose",
      fileHint:
        "One file: .conf up to {{confSize}} KiB or Amnezia .vpn up to {{uriSize}} KiB",
      uriPasteLabel: "Amnezia URI",
      uriPastePlaceholder: "Paste vpn://… here with Ctrl+V",
      uriPasteHint:
        "The URI is parsed immediately on paste and is not retained in the field or page state.",
      pastedInput: "Pasted WireGuard / AmneziaWG input",
      analyzing: "Checking: {{name}}",
      clear: "Remove the selected file",
      errorTitle: "Input was not accepted",
      aliasConflictTitle: "The suggested name is already in use",
      aliasConflictDescription:
        "KeeneticOS already has an interface with this display or technical name. A different name must be explicitly chosen before a future save; the existing interface was not changed.",
      apply: "Create interface in Keenetic",
      routerCreationNotice:
        "The tunnel will be created on the router and appear in the Keenetic/Netcraze panel. Existing VPNs will not be changed.",
      preflighting: "Checking…",
      sending: "Creating…",
      preflightStatus: "Checking access without sending the configuration…",
      sendingStatus:
        "The configuration was sent once. Waiting for the redacted result; do not repeat the request.",
      preflightFailedTitle: "Could not start import",
      preflightFailedDescription:
        "The service could not prepare the import. The configuration was not sent and existing VPNs were not changed. See the service log for details.",
      preflightUnsupportedSlot:
        "This service build rejected the number of a free Keenetic interface. A corrected service version is needed; refreshing the page will not help. The configuration was not sent.",
      preflightNoFreeSlot:
        "No free WireGuard interface was found. Check the connections in Keenetic. The configuration was not sent and existing VPNs were not changed.",
      preflightPendingOperation:
        "Data from a previous import or deletion remains. Check that operation's result in the VPN section first. The new configuration was not sent.",
      selectionExpiredTitle: "Select the configuration again",
      selectionExpiredDescription:
        "Authentication, locality, or the selection revision changed before the one-shot request. No secret request was sent; the old in-memory copy was wiped.",
      notImportedTitle: "Interface was not created",
      notImportedDescription:
        "The router rejected the request before import started. Nothing changed on the router. Select the configuration again and retry after refreshing the page.",
      unknownTitle: "Checking the new interface",
      unknownDescription:
        "The panel is checking the result with the router. The configuration is not sent again.",
      noBlindRetry:
        "Wait a few seconds. The created interface will appear in the list automatically.",
      results: {
        completedTitle: "Interface created in running KeeneticOS",
        completedDescription:
          "Both the firmware and Linux interface identities were proved after creation. Nothing has been saved to the panel yet.",
        blockedTitle: "Import stopped without confirmed completion",
        blockedDescription:
          "The server refused or stopped the operation. Review the typed stop below before selecting the profile again.",
        recovery_requiredTitle: "Finishing the new interface",
        recovery_requiredDescription:
          "Keenetic accepted the operation. The panel is finishing its check and refreshing the interface list.",
        firmwareInterface: "KeeneticOS interface",
        kernelInterface: "Linux interface",
        runningOnly:
          "The tunnel is enabled and the KeeneticOS configuration is saved.",
        useInPanel: "Use this created interface in the panel",
        panelCandidate: "{{firmware}} · Linux {{kernel}} · newly created",
        stop: "Stop: {{stop}}",
      },
      applyBlockedTitle: "Interface creation is disabled for now",
      applyBlockedDescription:
        "The panel checks the file or URI safely in this browser only. The server now describes the future create-only flow, but no keys are sent and the Keenetic write API remains disabled.",
      createOnlyRange:
        "A new interface will use the first free number ({{first}}–{{last}}). Existing VPNs will not be changed.",
      readinessBlockers: "Why apply is not available yet",
      blockers: {
        writer_disabled: "the apply API and Keenetic writes are disabled",
        allocator_range_unfenced:
          "Keenetic cannot yet be constrained to the eligible name range",
        recovery_journal_not_integrated:
          "the recovery journal is not connected to startup yet",
        reconcile_barrier_not_integrated:
          "catalog and firewall convergence cannot yet be confirmed",
      },
      requiredGuards: "Required safeguards not ready",
      guards: {
        typed_rci: "typed RCI commands",
        automatic_backup: "automatic backup and rollback",
        ownership_check: "interface ownership check",
        optimistic_revision: "concurrent-change protection",
      },
      preview: {
        protocol: "Type",
        addresses: "Interface addresses",
        dns: "DNS servers",
        peers: "Peers",
        allowedIps: "Allowed networks",
        privateKey: "Private key",
        presharedKeys: "Peers with PSK",
        presentRedacted: "Present, value hidden",
        absent: "Absent",
        endpoint: "Endpoint",
        hiddenOrMultiple: "Not set or multiple peers",
        keepalive: "Keepalive",
        listenPort: "Local port",
        mtu: "MTU",
        aliasSuggestion: "Suggested name",
        seconds: "{{count}} s",
        amneziaParameters: "Amnezia parameters",
      },
      errors: {
        "single-file-only": "Select exactly one file.",
        "supported-extension-required":
          "A file with the .conf or .vpn extension is required.",
        "empty-file": "The file is empty.",
        "file-too-large": "The file exceeds the size limit.",
        "not-text": "The file is not a valid text .conf.",
        "read-failed": "The browser could not read the file.",
        "secret-buffer-failed":
          "The browser could not retain the one-shot secret safely. Select the file again after freeing memory.",
        input_too_large: "The configuration exceeds the size limit.",
        invalid_encoding: "The configuration contains invalid text.",
        unsupported_uri:
          "Only the official Amnezia vpn:// URI is supported; other URI schemes are rejected.",
        invalid_base64: "The Amnezia URI contains damaged base64url data.",
        invalid_compression:
          "The Amnezia URI contains damaged or unsupported compressed data.",
        invalid_json: "The Amnezia URI does not contain valid JSON.",
        unsupported_json_schema:
          "The Amnezia URI does not contain exactly one unambiguous WireGuard/AmneziaWG client configuration.",
        malformed_line: "Invalid syntax near line {{line}}.",
        unknown_section: "Unknown section near line {{line}}.",
        duplicate_section:
          "The [Interface] section repeats near line {{line}}.",
        duplicate_field: "A field repeats near line {{line}}.",
        duplicate_peer:
          "The same peer public key is repeated in the configuration.",
        unknown_field: "Unknown field near line {{line}}.",
        dangerous_directive:
          "Up/Down command directives are forbidden for security (line {{line}}).",
        missing_required_field:
          "A required WireGuard section or field is missing.",
        invalid_field: "A field contains an invalid value.",
        limit_exceeded:
          "The configuration contains too many lines, peers or values.",
      },
    },
    setupWizard: "Setup wizard",
    singBoxInstall: {
      actionInstall: "Install sing-box",
      actionUpdate: "Update sing-box",
      tipInstall:
        "Downloads and installs sing-box so VPN and proxy connections can run.",
      tipUpdate: "Installs the version this build was tested with.",
      tipUpToDate: "sing-box is already up to date.",
      tipRunning: "An install is already running.",
      tipChecking: "Checking what this router needs…",
      tipBlocked: "Not possible on this router right now.",
      tipWillStopTunnels:
        "Your VPN and proxy connections will stop for a moment and start again afterwards.",
      consentTitle: "Update sing-box?",
      consentBody:
        "Your VPN and proxy connections will stop for about a minute while sing-box is updated, then start again on their own. Running now: {{count}}.",
      consentConfirm: "Update and restart",
      setupTitle: "sing-box is not installed",
      setupBody:
        "WireGuard and AmneziaWG work without sing-box. Install it for VLESS, VMess, Trojan, other proxies and JSON configurations.",
      leftDown:
        "These connections did not start again and need to be started by hand: {{tags}}.",
      notDurable:
        "sing-box is running from the new binary, but its directory could not be synced. A sudden reboot or power loss may undo this install; check the installed version after the router starts.",
      runningPlain: "Installing…",
      stop: "Stop",
      tipStop: "Stops the install. Nothing on the router has changed yet.",
      cancelRefused: "The install could not be stopped",
      received: "Downloaded {{megabytes}} MB…",
      requestRefused: "The install did not start",
      requestFailed: "The install request failed",
      mayHaveApplied:
        "The install had already started when this failed, so the binary may already have been replaced. Check the installed version above before retrying.",
      stagedVersion: "The archive contained {{version}}.",
      phaseReadingRelease: "Reading the release…",
      phaseDownloadingArchive: "Downloading the archive…",
      phaseDownloadingChecksums: "Downloading the checksums…",
      phaseVerifyingArchive: "Verifying the archive against its checksum…",
      phaseUnpacking: "Unpacking…",
      phaseCheckingStagedVersion: "Asking the unpacked binary its version…",
      phaseInstalling: "Putting the binary in place…",
      phaseRecordingMarker: "Recording the binary as ours…",
      blocker: {
        architecture_unsupported:
          "This build has no sing-box asset for this router's architecture.",
        entware_absent: "Entware was not found, so opkg could not be asked.",
        target_not_writable:
          "The directory the binary lives in cannot be written to.",
        foreign_binary_present:
          "A sing-box that this daemon did not install is already there. Replacing it is your decision, not ours.",
        transports_running:
          "Stop the running sing-box transports first: the install replaces the binary they are using.",
        transport_state_unknown:
          "The transport manager did not answer, so it is not known whether anything is running.",
      },
      versionUnavailable:
        "Could not run the downloaded sing-box or read its version. Nothing was replaced. Check the service log for the cause.",
      outcome: {
        installed: "sing-box installed.",
        cancelled: "Install stopped. Nothing on the router changed.",
        release_refused: "The release was refused.",
        download_failed: "A download failed.",
        checksum_mismatch: "The archive did not match its published checksum.",
        archive_unusable: "The archive contained no usable binary.",
        staged_version_mismatch:
          "The downloaded sing-box reports a different version. Nothing was replaced.",
        install_failed: "The binary could not be put in place.",
        marker_not_written:
          "sing-box was installed, but the record that it belongs to keen-pbr was not written. Until it is, this page will treat the binary as yours and refuse to touch it.",
      },
      verdict: {
        ready: "The release is usable.",
        release_unreadable: "The release could not be read.",
        archive_missing:
          "The release has no archive for this router's architecture.",
        checksums_missing:
          "The release provides neither a checksum file nor a usable SHA-256 digest for this archive, so it was not installed unverified.",
        checksum_unusable:
          "The checksums file has no usable line for this archive.",
        checksum_mismatch: "The published checksum did not match.",
      },
    },
    subscriptionImport: {
      open: "Import subscription",
      title: "Subscription import",
      description:
        "Fetches a sing-box subscription, shows what it contains, and creates a transport for each entry you select. Connection links stay on the router and never reach the browser.",
      urlPlaceholder: "https://provider.example/subscription",
      urlHint:
        "http and https only. URLs with credentials before the host name (user:password@) are refused: a URL ends up in logs and history.",
      fetch: "Fetch",
      apply: "Import selected ({{count}})",
      applying: "Importing...",
      selectionLimit:
        "You can import up to {{limit}} connections at a time. Selected: {{count}}.",
      completed: "Subscription imported. Connections ready: {{count}}.",
      done: "Done",
      discardConfirm: "Close the import and discard the current selection?",
      expired: "The preview has expired - the daemon keeps it for ten minutes.",
      expiredRefetch: "Fetch again",
      problemsSummary: "Entries marked in the list need attention: {{count}}.",
      urlRefused: {
        scheme_not_allowed: "Only http and https subscriptions can be fetched.",
        credentials_in_url:
          "The URL carries credentials before the host name. They would end up in logs and history; ask the provider for a link without them.",
        destination_not_permitted:
          "The URL points at the router itself or a private network. A subscription lives on the public internet.",
        malformed: "This is not a fetchable URL.",
      },
      tagLabel: "Tag",
      unnamed: "Entry on line {{line}}",
      createdSummary: "Transports created: {{count}}.",
      alreadyImportedSummary:
        "Already imported by an earlier run and left alone: {{count}}.",
      failedEntry: "Line {{line}} ({{tag}}) was not created",
      nextSteps:
        "Successfully created connections are already running and linked to routing. Entries with errors remain in the list.",
      dispositions: {
        duplicate_in_document: "duplicate of line {{line}}",
        already_configured: "already configured",
        tag_conflict: "name is taken",
        scheme_not_supported: "unsupported scheme",
        malformed: "not a connection link",
      },
      problems: {
        tag_required: "choose a free name",
        tag_invalid: "lowercase letters, digits and _, up to 24",
        tag_duplicate: "this name is used twice",
      },
      documentKind: {
        json_document:
          "This is a sing-box configuration file, not a subscription. Add it as a JSON connection in the transport dialog instead.",
        empty: "The subscription is empty.",
        unrecognized:
          "The response is not a subscription: no connection links found. Check the URL - some providers serve an HTML page when the link is wrong.",
        too_large: "The response is too large to be a subscription.",
        link_list: "No entries.",
        base64_link_list: "No entries.",
      },
    },
    routeOffer: {
      title: "KeeneticOS interface detected",
      question:
        "The existing KeeneticOS interface “{{name}}” is not used by keen-pbr-sb routing yet. Create only a route for it without changing the interface itself?",
      create: "Create route only",
      dismiss: "Don't ask again",
      created:
        "The “{{name}}” route was created in the draft; the existing KeeneticOS interface was not changed. Apply the configuration to activate the route.",
    },
    deleteTitle: "Delete VPN or proxy?",
    deleteDescription:
      "The managed process will be stopped and its definition removed.",
    deleteWithRouteDescription:
      "Deleting this tunnel also deletes its route. The list below shows what that touches; route changes go to the draft and take effect when the config is applied.",
    routeStagedForDelete:
      "The tunnel's route was removed from the draft - apply the configuration for the change to take effect.",
    deleteTunnelAfterRouteFailed:
      "The route is already removed from the draft, but the tunnel could not be deleted. Retry deleting the tunnel or discard the draft.",
    killSwitchStaged:
      "The kill-switch change was added to the draft - apply the configuration for it to take effect.",
    configMessages: {
      create: "VPN or proxy created",
      update: "VPN or proxy updated",
      delete: "VPN or proxy deleted",
      nativeLinked:
        "The existing Keenetic interface was linked to routing; the interface itself was not changed",
      nativeTrackerUpdated:
        "The existing Keenetic interface link was updated; the interface itself was not changed",
    },
    form: {
      createOutbound: "Create a route now",
      createOutboundHint:
        "The route appears in the shared list with the same name and can be picked in routing rules straight away.",
      outboundExists: "A route tagged {{tag}} already exists",
      createTitle: "Add proxy or connect VPN",
      editTitle: "Edit VPN or proxy",
      editNativeTrackerTitle: "Edit Keenetic interface link",
      editNativeTrackerDescription:
        "This changes only the keen-pbr-sb record for an existing KeeneticOS interface. The WireGuard/AmneziaWG interface itself is left unchanged.",
      missingTitle: "VPN or proxy not found",
      missingDescription:
        "Return to the VPN and proxies list and choose an existing entry.",
      back: "Back to VPN and proxies",
      loadErrorTitle: "Transport data could not be loaded",
      loadErrorDescription:
        "Check that the service is available and try again. Saving is disabled to avoid overwriting the current configuration.",
      description:
        "Add an isolated proxy TUN or connect an interface already configured in KeeneticOS to routing. This form does not create or edit Keenetic interfaces.",
      tag: "Tag",
      tagHint:
        "1–24 characters: start with a lowercase Latin letter, then use only a–z, 0–9 and underscore. Example: my_tunnel.",
      sourceMode: "How to add",
      displayName: "Name",
      displayNamePlaceholder: "For example, Netherlands - primary",
      displayNameHint:
        "Shown in the interface instead of the technical tag. The tag stays unchanged, so routes and groups keep working.",
      displayNameInvalid: "Enter a name — 1 to 80 characters.",
      useAliasSuggestion: "Use “{{name}}”",
      advancedSettings: "Advanced settings",
      simpleSettings: "Simple settings",
      technicalSettings: "Advanced technical settings",
      technicalIdentityImmutable:
        "The technical tag and interface name cannot change after creation because routes reference them.",
      backendUpdateRequired:
        "The installed backend does not support tunnel aliases. Install this version's IPK, then save again.",
      type: "Type",
      native: "Connect existing Keenetic interface",
      nativeInterface: "Existing Keenetic interface",
      nativeInterfacePlaceholder: "Select a configured Keenetic interface",
      nativeInterfaceHidden: "hidden",
      nativeInterfaceUnavailable: "unavailable",
      nativeInterfaceUnavailableServer: "unavailable: VPN server",
      nativeInterfaceUnavailableDisabled: "unavailable: disabled in KeeneticOS",
      nativeInterfaceHint:
        "keen-pbr-sb does not create or edit the selected interface: it must already be configured in KeeneticOS. An “unavailable” interface is usually disabled there; VPN servers cannot be selected because outgoing traffic cannot be routed into them. Hidden interfaces remain in this list and are clearly marked.",
      singBox: "sing-box/Amnezia/WireGuard connection",
      singBoxLegacy: "sing-box (legacy VLESS configuration)",
      interface: "Interface name",
      autoStart: "Start automatically",
      countryDisplay: "Server country",
      geo: {
        disabled: "Do not detect or show a country",
        manual: "Set the country manually",
        auto: "Detect automatically (at your own risk)",
        autoWarning:
          "The server host/IP and resolved IP will be sent to ipwho.is over the router's current route. No request is made without this explicit choice.",
        countryPlaceholder: "Select a country",
      },
      shareLink: "Connection link",
      shareLinkHint:
        "Subscriptions and links are both supported: VLESS, VMess, Trojan, Shadowsocks, Hysteria2, TUIC, AnyTLS, SOCKS and HTTP proxy links, plus Amnezia vpn:// URIs for WireGuard/AmneziaWG. A subscription address opens the list of its connections.",
      subscriptionDetected:
        "This looks like a subscription rather than one connection.",
      importFile: "Import file",
      outboundJson: "sing-box connection JSON",
      outboundJsonHint:
        "Advanced mode for any connection type supported by the installed sing-box version. The tag is assigned automatically.",
      keepConnection: "Leave blank to keep the saved connection",
      server: "Server",
      port: "Port",
      uuid: "UUID",
      serverName: "REALITY server name",
      publicKey: "REALITY public key",
      shortId: "REALITY short ID",
      fingerprint: "uTLS fingerprint",
      mtu: "MTU",
      bootstrapDns: "Bootstrap DNS",
      tunAddress: "TUN address (optional)",
      tunAddressPlaceholder: "Automatic dedicated /30 subnet",
      tunAddressHint:
        "Leave blank to derive a stable address from 172.19.0.0/16 using the tag. For a manual override, enter a usable /30 host such as 10.77.0.1/30.",
      bootstrapDnsHint:
        "DNS server IP addresses, one per line. They resolve the VPN server before the tunnel starts; an optional port is supported.",
      keepSecret: "Leave blank to keep the saved UUID",
      saving: "Saving…",
      save: "Save",
    },
    routing: {
      title: "This VPN or proxy is not used by a route yet",
      description:
        "First create an Interface route for this interface. For automatic switching, create a group and add two or more interface routes to it.",
      createOutbound: "Create route",
      createFailover: "Create group",
      bindOutbound: "Create route",
      alreadyBound: "Already linked to “{{tag}}”",
      openOutbound: "Open the route",
      noTraffic:
        "Nothing is routed here, so no traffic will use this transport.",
    },
    usedBy: "Used by:",
    usedByNone: "Not bound to a route",
    states: {
      connected: "Running",
      down: "Down",
      starting: "Starting",
      up: "Up",
      degraded: "Degraded",
    },
    operationalStates: {
      down: "Down",
      starting: "Starting",
      supervisorDegraded: "Degraded",
      processRunning: "Process running",
      verificationPending: "Awaiting verification",
      healthy: "Working",
      runtimeDegraded: "Has issues",
      runtimeUnavailable: "Unresponsive",
      runtimeUnknown: "Status unknown",
    },
  },
  brand: {
    logoAlt: "keen-pbr-sb logo",
    tagline: "Routing, VPN, and Keenetic network services in one interface.",
    openMenu: "Open menu",
    closeMenu: "Close menu",
    hideMenu: "Collapse menu",
    showMenu: "Expand menu",
  },
  headerHealth: {
    healthy: "All systems are operating normally",
    attention: "Some systems require attention",
    failed: "Some systems are not working",
  },
  warning: {
    draftChanged: "Configuration was changed. Save it to disk to apply it.",
    applyFailed:
      "Changes could not be applied. Active routing was not changed; your edits remain in the draft. Reason: {{reason}}",
    actions: {
      applying: "Applying...",
      apply: "Apply",
      discarding: "Discarding...",
      discard: "Discard changes",
      applyingAndRestarting: "Applying & Restarting...",
      applyAndRestart: "Apply & Restart",
      restarting: "Restarting...",
      restart: "Restart",
    },
    compact: {
      keenRestartRequired: "Pending changes",
      keenRestartRequiredDescription:
        "New settings found. Apply to restart keen-pbr.",
      keenAndDnsmasqRestartRequired: "Out of sync",
      keenAndDnsmasqRestartRequiredDescription:
        "Apply changes to sync keen-pbr and dnsmasq.",
      dnsmasqRestartRequired: "DNS-server config is outdated",
      dnsmasqRestartRequiredDescription:
        "dnsmasq needs a restart to update its resolver config.",
      dnsmasqRestarting: "Restarting dnsmasq...",
      dnsmasqRestartingDescription: "dnsmasq is restarting. Please wait.",
      dnsmasqUnavailable: "dnsmasq probe failed",
      dnsmasqUnavailableDescription:
        "keen-pbr could not query the dnsmasq health TXT record. Try Apply & Restart if this persists.",
      staleAfterTimeout:
        "dnsmasq last reloaded at {{actualTs}}. Restart routing runtime if this stays stale.",
    },
    full: {
      unsavedTitle: "Configuration is unsaved",
      staleTitle: "dnsmasq is using a stale resolver config",
      staleDescription:
        "The expected resolver hash ({{expected}}…) doesn't match dnsmasq's active hash ({{actual}}…).",
    },
  },
  postApply: {
    applied: "Changes applied",
    routing: "Check a site affected by the routing changes.",
    dns: "Check a site affected by the DNS changes.",
    checkSite: "Check a site",
    openDiagnostics: "Open diagnostics",
  },
  lifecycle: {
    running: "Applying changes",
    runningDescription: "keen-pbr is executing the operation step by step.",
    success: "Operation completed",
    successDescription: "All stages completed successfully.",
    error: "Operation failed",
    errorDescription: "Remaining stages were skipped. Check the failed stage.",
    errorReason: "Reason: {{reason}}",
    dismiss: "Dismiss",
    stages: {
      validate_config: "Validate configuration",
      commit_and_apply: "Commit and apply",
      start_routing: "Start routing",
      stop_routing: "Stop routing",
      restart_routing: "Restart routing",
    },
  },
  overview: {
    lightweight: "Lightweight dashboard",
    lightweightHint:
      "This browser checks router metrics and service status less often. Actions still refresh the status immediately.",
    runtimeEvents: {
      title: "Switches and recoveries",
      description:
        "The last 20 events observed while the panel is open. Reloading the page clears this history; it is not a complete system log.",
      empty: "No important changes have been observed while the panel is open.",
      loading: "Getting the initial state of services and routes…",
      loadFailed:
        "Could not get system state. New events will appear when the connection recovers.",
      stale:
        "Some data is not updating. Previously observed events remain here.",
      openJournal: "Open log",
      openDetails: "View state",
      showMore: "Show all events",
      showLess: "Show fewer",
      observedTime: "Observation time in the panel, using this device's clock",
      unknownName: "Unnamed",
      groupSwitched: "Group “{{name}}” switched: “{{from}}” → “{{to}}”",
      routeDegraded: "A check found a problem with route “{{name}}”",
      routeUnavailable: "A check reported route “{{name}}” as unavailable",
      routeRecovered: "A check confirmed that route “{{name}}” recovered",
      dnsChanged: "DNS applied a new configuration",
      dnsProblem: "The DNS state check found a problem",
      dnsRecovered: "The DNS state check passed again",
      runtimeFailed: "The keen-pbr-sb service reported an error",
      runtimeRecovered: "The keen-pbr-sb service resumed operation",
      serviceRestarted: "The keen-pbr-sb process restarted",
      transportUnavailable:
        "The VPN process for “{{name}}” stopped operating normally",
      transportRecovered: "The VPN process for “{{name}}” resumed operation",
      transportRestarted: "The VPN process for “{{name}}” restarted",
    },
    firstRun: {
      title: "Start setting up routing",
      description:
        "The wizard helps you choose a VPN and the sites to route through it. Settings are applied only when you press an action button; opening the wizard changes nothing.",
      connection: "Add a VPN with its route, or choose an existing one.",
      dns: "The wizard selects DNS for domain lists automatically.",
      catalog: "Choose services from the list catalogue.",
      check: "Check a site and its route on the dashboard.",
      restore: "Restore a backup",
      repeatHint:
        "The wizard is always available under More → Help, or at the bottom of the sidebar on a phone.",
    },
    summary: {
      healthy: {
        title: "Everything is fine",
        description: "Routing, DNS, VPN, and proxies are operating normally.",
      },
      waiting: {
        title: "Loading system state",
        description:
          "Services are being queried; current state will appear automatically.",
      },
      warning: {
        title: "Attention required",
        description:
          "Services are running and traffic flows. One thing is worth a look: a stopped tunnel, a group failover, or an unsaved draft.",
      },
      degraded: {
        title: "Something is broken",
        description:
          "A service, DNS, or routing is down — or a list has no working route left.",
      },
      routing: "Routing",
      configuration: "Lists: {{lists}} · Rules: {{rules}}",
      draft: "Unsaved draft",
      attention: {
        ariaLabel: "Sections requiring attention",
        service: "Check services",
        dns: "Check DNS",
        routing: "Check routing",
        outbounds: "Problem routes: {{count}}",
      },
    },
    router: {
      title: "Router",
      unavailable:
        "Router details are unavailable: the firmware is not answering service requests.",
      cpu: "CPU",
      memory: "Memory",
      memoryValue: "{{used}} MB / {{total}} MB ({{percent}}%)",
      memoryValueCompact: "{{percent}}% · {{used}}/{{total}} MB",
      memoryTotalOnly: "{{total}} MB",
      disk: "Entware disk",
      diskValue: "{{used}} MB / {{total}} MB ({{percent}}%)",
      diskValueCompact: "{{percent}}% · {{used}}/{{total}}",
      capacityMb: "{{value}} MB",
      capacityGb: "{{value}} GB",
      wan: "WAN address",
      clients: "Clients",
      clientsValue: "{{active}} of {{total}}",
      firmware: "Firmware",
      uptime: "Uptime",
      uptimeValue: "{{days}}d {{hours}}h {{minutes}}m",
      uptimeHoursValue: "{{hours}}h {{minutes}}m",
      uptimeMinutesValue: "{{minutes}}m",
      loadAverage: "Load average",
    },
    services: {
      summary: {
        keenPbr: "Routes traffic into the right tunnel by list",
        singbox: "Runs the VLESS, Trojan and similar tunnels",
        nfqws: "Circumvents blocking for traffic that stays direct",
      },
      version: "Version {{version}}, build {{build}}",
      unknown: "State unknown",
      badgeTransitioning: "In progress",
      restart: "Restart",
      restartRouting: "Restart routing",
      restartRequested: "Restart requested",
      processRestarting: "Restarting keen-pbr-sb…",
      processRestartingDetail:
        "The panel and sing-box tunnels may disconnect briefly. nfqws is not restarted.",
      processRestartUnconfirmed:
        "Could not confirm the restart. Refresh the page and check the services.",
      restartComplete: "Restart complete: routing and DNS are ready",
      // The command's terminal result. A toast holds one line - enough to say
      // a restart failed, nowhere near enough to say why.
      outcomeSucceeded: "{{service}}: restart succeeded",
      outcomeFailed: "{{service}}: restart failed",
      outcomeExitCode: "Exit code: {{code}}",
      outcomeNoExitCode: "No exit code reported",
      outcomeNoOutput: "The command produced no output.",
      restartFailed: "Restart failed",
      singboxRestartComplete:
        "sing-box restarted. Disabled VPNs and auto-start preferences were preserved.",
      readinessUnconfirmed:
        "Routing, DNS and VPN readiness could not be confirmed. Check the service state.",
      restartFailedDetail: "Restart failed: {{error}}",
      switchFailed: "Could not switch the service",
      title: "Services",
      singbox: "sing-box",
      nfqws: "nfqws2",
      transportsRunning: "{{running}} of {{total}} running",
      noTransports: "No VPN or proxies configured",
      notInstalled: "Not installed",
      running: "Service is running",
      stopped: "Service is stopped",
      badgeUp: "Running",
      badgeDown: "Stopped",
      badgeAbsent: "None",
    },
    pageDescription: "Overview of routing runtime, routes, VPN, and proxies",
    runtime: {
      title: "Routing runtime",
      description: "Control policy-based routing.",
      loadError: "Failed to load routing runtime state.",
      version: "Version",
      router: "Router",
      status: "Routing status",
      dnsmasqHealthy: "dnsmasq healthy",
      dnsmasqWaiting: "dnsmasq reloading",
      dnsmasqStale: "dnsmasq restart required",
      dnsmasqUnavailable: "dnsmasq probe failed",
      dnsmasqUnknown: "dnsmasq status unknown",
      actions: {
        start: "Start",
        stop: "Stop",
        restart: "Restart",
      },
    },
    routeTraffic: {
      title: "Traffic on used interfaces",
      description:
        "Cumulative RX and TX counters for interfaces referenced by active routes. They include all traffic on each interface and may have different start times, so these shares do not prove which route handled traffic or whether traffic bypassed a tunnel.",
      total: "Shown counters",
      rest: "Others",
      idle: "Used interfaces are up, but their counters are still zero.",
      unavailable:
        "Traffic counters are not available for the used interfaces.",
      loadErrorTitle: "Unable to load traffic counters",
      loadErrorDescription:
        "The dashboard could not read the current interface inventory.",
      idleCounters: "Used interfaces with zero counters: {{count}}.",
      unavailableCounters:
        "Used interfaces without available counters: {{count}}.",
    },
    outbounds: {
      liveTraffic: "Traffic through used VPN and proxies",
      trafficCountersHint:
        "A tunnel interface counts only traffic on that path, while WAN counts all traffic on the physical connection. The values therefore do not have to match.",
      connected: "Connected",
      connectedFor: "Connected {{duration}}",
      disconnected: "Disconnected",
      waitingForTraffic: "Waiting for traffic statistics…",
      dayShort: "d",
      summary: {
        tunnels: "Into tunnels - {{count}} lists",
        direct: "Direct - {{count}}",
        blocked: "Blocked - {{count}}",
      },
      listCount: "Lists: {{count}}",
      idleSummary: "Unused — {{count}}",
      idleNames: "{{names}} — all healthy",
      hint: {
        table: "Traffic goes straight through the provider, past the tunnels",
        tableTunnel:
          "Traffic follows a {{protocol}} VPN or proxy routing table",
        blackhole: "Connections are not let out",
        ignore: "Traffic passes without changing its route",
        groupVia: "Going through {{active}}, {{backup}} on standby",
        groupViaOnly: "Going through {{active}}",
        groupBackup: "Backup: {{backup}}",
        groupIdle: "No exit in the group is answering",
      },
      activeMember: "Active: {{name}}",
      issue: {
        interfaceUnreachable:
          "The tunnel is not up, so the system has nowhere to send traffic through it. Usually that means the transport is stopped or still starting.",
        routeMissing: "No active route is installed",
        selectionMismatch: "The selected route does not match the active route",
        probeTimeout: "The availability check timed out",
        connectionRefused: "The remote endpoint refused the connection",
        networkUnreachable: "The network or endpoint is currently unreachable",
        dnsFailed: "The remote endpoint address could not be resolved",
        permissionDenied: "The system could not perform the access check",
        verificationPending:
          "A fresh check of this route has not finished yet. This does not mean that the route or tunnel is broken.",
        verificationStale:
          "There is no fresh check result yet. The previous state is not treated as evidence of a failure.",
        cannotVerify:
          "Cannot verify this route. The check could not be tied to this transport, so a successful reply may have come over the router's own connection instead of through the tunnel.",
        degraded: "The route is responding unreliably",
        unavailable: "No route is currently available",
        member: "{{name}}: {{reason}}",
        open: "Open “VPN, proxies, groups”",
      },
      members: "{{count}} in group",
      kind: {
        failover: "Groups",
        table: "Table",
        blackhole: "Blackhole",
        ignore: "Pass-through",
        interface: "Interface",
      },
      status: {
        healthy: "Healthy",
        unavailable: "Not responding",
        degraded: "Down",
        unknown: "Unknown",
        misconfigured: "Misconfigured",
      },
      member: {
        active: "Active",
        backup: "Backup",
        degraded: "Not responding",
        unavailable: "Unavailable",
        unknown: "Unknown",
      },
      title: "Routes and groups",
      loadError: "Unable to load route and group health.",
      emptyTitle: "No routes or groups configured",
      emptyDescription: "Add a route or group to see its health.",
      startSetup: "Quick setup",
      inUse: "In use",
      urltestTitle: "urltest",
      headers: {
        tag: "Tag",
        destination: "Destination",
        status: "Status",
      },
      destination: {
        interface: "Interface {{name}}",
        interfaceWithGateway: "Interface {{name}} (gw: {{gateway}})",
        table: "Table {{value}}",
        outbound: "Route {{name}}",
      },
    },
    routing: {
      title: "Diagnostics",
      loadError: "Unable to load routing checks.",
      inventoryUnavailable:
        "Unable to check routing: the service has not refreshed its route data yet. The check retries automatically. If this message persists, check the service log.",
      emptyTitle: "No routing checks reported yet",
      emptyDescription:
        "Routing checks will appear after the next apply or runtime restart.",
      showHealthyEntries: "Show healthy entries too",
      allHealthyTitle: "Everything is good",
      allHealthyDescription: "No failing routing health entries right now.",
      noChecksTitle: "No checks reported",
      noChecksDescription: "Routing health has no entries to display.",
      sections: {
        firewall: "Firewall",
        routes: "Routes",
        policies: "Policies",
      },
      statuses: {
        ok: "Healthy",
        degraded: "Degraded",
        error: "Check failed",
        missing: "Missing",
        mismatch: "Mismatch",
        unknown: "Unknown status",
      },
      actions: {
        mark: "mark",
        drop: "drop",
        pass: "pass",
        unknown: "Unknown action",
      },
      routeTypes: {
        unicast: "Unicast route",
        blackhole: "Discard traffic",
        unreachable: "Network unreachable",
        unknown: "Unknown route type",
      },
      technicalDetails: "Technical details",
      advancedTitle: "Advanced diagnostics",
      advancedDescription:
        "Technical data for troubleshooting or requesting help. Not needed for everyday setup. Opening this section does not run checks or change settings.",
      details: {
        disabledByConfiguration: "Disabled by configuration",
        ruleNotFound:
          "Rule not found in the {{backend}} {{table}} table ({{family}}, criteria: {{criteria}})",
        criteriaAny: "any",
        unexpectedRoute: "An unexpected route was found in the table",
        nftRuleNotFound:
          "Rule not found in the nftables PREROUTING chain ({{family}}, criteria: {{criteria}})",
        markMismatch: "Mark mismatch: expected {{expected}}, got {{actual}}",
        markMaskMismatch:
          "Mark or mask mismatch: expected {{expected}}, got {{actual}}",
        actionMismatch:
          "Rule action mismatch: expected {{expected}}, found {{actual}}",
        routeTypeMismatch:
          "Route type mismatch: expected {{expected}}, found {{actual}}",
        metricMismatch:
          "Metric mismatch: expected {{expected}}, got {{actual}}",
        policyMissing:
          "Policy rule missing for {{families}}: mark {{mark}}, table {{table}}",
      },
      ppe: {
        title: "Hardware acceleration visibility",
        states: {
          verifiedActive: "Active and verified",
          admissibleOnly: "Conditions met, not active",
          degraded: "Needs attention",
          inactive: "Inactive",
          off: "Off",
          unknown: "State unknown",
        },
        capabilities: {
          supported: "supported",
          unsupported: "not supported",
          unknown: "not yet proven",
        },
        capability: "Hardware contract: {{value}}",
        modes: {
          auto: "automatic",
          off: "off",
        },
        mode: "Configured mode: {{value}}",
        protocolStates: {
          active: "active",
          inactive: "inactive",
        },
        connskipWindow: "CPU window: first {{count}} packets",
        protocolPorts:
          "{{protocol}} {{state}}; wanted: {{desired}}; applied: {{applied}}",
        noPorts: "none",
        rawCounter: "{{chain}} raw: {{packets}} packets / {{bytes}} bytes",
        lastReconcile: "last reconcile {{value}}",
        observedAt: "observed {{value}}",
        counterCaveat:
          "These are raw rule hits, not a connection count and not proof that a flow returned to hardware acceleration after the CPU window.",
      },
      chain: "chain",
      prerouting: "prerouting",
      defaultRoute: "Default route",
      ipv4: "IPv4",
      ipv6: "IPv6",
      yes: "yes",
      no: "no",
      tableLabel: "table {{value}}",
      priorityLabel: "priority {{value}}",
      fwmarkLabel: "mark {{value}}",
      fwmarkExpectedActual: "expected {{expected}}, got {{actual}}",
      actualLabel: "actual {{value}}",
      routeTypeFallback: "route",
      routeVia: "via {{value}}",
      routeGateway: "gw {{value}}",
      routeMetric: "metric {{value}}",
      issues: {
        tableMissing: "table missing",
        defaultRouteMissing: "default route missing",
        interfaceMismatch: "interface mismatch",
        gatewayMismatch: "gateway mismatch",
      },
    },
    diagnosticsDownload: {
      button: "Download diagnostics file",
      modal: {
        title: "Download diagnostics",
        description: "The report includes:",
        items: {
          config: "Number of rules, lists and outbounds",
          serviceHealth: "Service health",
          routingHealth: "Routing health",
          outbounds: "Outbound counts by status",
          dns: "DNS check result",
        },
        trustWarning:
          "The report excludes names, subscription URLs, raw configuration and log lines. Share list entries only with people you trust.",
        includeListsOption:
          "Include domains and IP ranges entered in lists for this download",
        downloadAction: "Download file",
      },
    },
    dnsCheck: {
      card: {
        title: "DNS check",
        description:
          "Checks whether a test DNS query from this browser reaches the router.",
        disabledDescription:
          "Enable `dns.dns_test_server` option in the config file to run the DNS self-check.",
        configuredServers: "Configured DNS servers",
        noServers:
          "No upstream DNS servers are configured on the DNS Servers page.",
        via: "via {{detour}}",
        checking: "Checking...",
        runAgain: "Run again",
        testFromPc: "Test from another device",
      },
      modal: {
        title: "Test DNS from another device",
        description:
          "Run the generated `nslookup` command on your PC or phone while this dialog stays open.",
        copyCommand: "Copy and run this command:",
        warning:
          "The DNS test query has not arrived yet. Make sure the device is using your router DNS and try the command again.",
        copyAria: "Copy command",
        expired:
          "The waiting period has ended. Run the check again to get a new command.",
        browserUnconfirmed:
          "The manual query reached the router, but the browser DNS path is unconfirmed. Your browser may have separate DNS settings.",
      },
      status: {
        disabled: "Built-in DNS probe is disabled in config.",
        browserSuccess:
          "The test DNS query from the browser reached the router.",
        manualProbeSuccess:
          "The test DNS query from the device reached the router.",
        browserProbeFail:
          "DNS path unconfirmed: the router did not observe the test query. Another DNS path or a browser restriction may be involved; this does not mean DNS is broken. See the guidance below.",
        sseUnavailable:
          "Check unavailable: the connection to router events was unavailable or interrupted. Run the check again; the DNS result is still unknown.",
        browserFail:
          "The browser test DNS query was not observed. The cause is unknown.",
        sseFail:
          "Result unknown: the connection to router events was unavailable or interrupted.",
        browserChecking: "Checking browser DNS path...",
        browserUnknown: "Browser DNS status is not known yet.",
        manualSuccess: "The manual DNS query reached the router.",
        manualWaiting: "Waiting for your manual nslookup command...",
        manualIncomplete: "No manual DNS query was observed.",
        ready: "Select Run again to check this browser's DNS path.",
      },
      path: {
        configUnknown: "The forced DNS setting is not available yet.",
        draft:
          "There is a settings draft. The currently applied forced DNS setting is not confirmed here.",
        enforcementSelected:
          "Forced DNS is enabled for selected IP addresses only.",
        enforcementOn: "Forced DNS is enabled in the saved configuration.",
        enforcementOff: "Forced DNS is disabled in the saved configuration.",
        helpTitle: "If domain rules do not work everywhere",
        scope:
          "This result covers only the test query, not DNS in every app or device. Test on the affected device connected through this router; a separate VPN may change its DNS path.",
        enforcementScope:
          "Forced DNS sends plain queries (port 53) to the router only for clients processed by the service. It does not redirect DNS-over-HTTPS (port 443) or Private Relay. The displayed setting is not a check of installed firewall rules.",
        dotBlocked:
          "Port 853 blocking is also enabled in the configuration. A device with a custom DNS-over-TLS provider may stop resolving names: fallback to plain DNS is not guaranteed.",
        dotAllowed:
          "DNS-over-TLS (port 853) blocking is disabled in the configuration.",
        encryptionTradeoff:
          "For comparison, you can temporarily change the settings below and repeat the check. This reduces DNS or IP address privacy; restore the previous values afterwards if you need them.",
        androidTitle: "Android: Private DNS",
        android:
          "Find Private DNS in the device settings. Temporarily turn it off for the comparison. Setting names vary by device.",
        browserTitle: "Browser: secure DNS (DoH)",
        browser:
          "Check Use secure DNS or DNS-over-HTTPS in your browser's privacy settings. A custom provider may bypass router DNS even when the system uses plain DNS.",
        appleTitle: "Apple: Private Relay",
        apple:
          "iCloud Private Relay hides DNS queries and changes Safari's traffic path. For comparison, you can temporarily turn off Limit IP Address Tracking for the current Wi-Fi network.",
        openSettings: "Configure forced DNS",
      },
    },
    targetFacts: {
      availabilityTitle: "Website availability",
      availability: {
        device: "This device",
        router: "Router",
        idle: "The check has not run yet.",
        checking: "Checking availability…",
        responded: "Response received.",
        httpResponse: "The server responded: HTTP {{status}}.",
        unconfirmed: "The check did not complete successfully.",
        checkScope:
          "A failed check does not mean the website or VPN is unavailable. The router may use a different path from this device.",
        details: "Check details",
        reasons: {
          browser:
            "The browser did not complete the request: a network error or browser restriction may be responsible.",
          timeout: "No response was received within the time limit.",
          dns: "The router's availability check could not resolve the website's IP address through DNS.",
          tls: "A secure connection to the website (TLS) could not be established.",
          connection:
            "The router could not connect, or the connection was interrupted.",
          sizeLimit: "The response exceeded this check's size limit.",
          request:
            "The panel did not receive the check result from the router.",
          invalidResponse:
            "The router returned a response without a check result.",
          unknown:
            "The router could not complete the HTTP request to the website.",
        },
      },
      nfqwsTitle: "nfqws",
      nfqwsChecking: "Checking nfqws lists…",
      nfqwsIncludedList: "is in an nfqws processing list.",
      nfqwsExcludedList: "is in an nfqws exclusion list.",
      nfqwsNotInLists: "was not found in the nfqws lists.",
      nfqws: {
        busy: "nfqws list check is busy. Try again shortly.",
        unknown: "the nfqws lists could not be checked.",
        covered: "The target is in the nfqws lists.",
        excluded:
          "An exclusion matches. It applies only within its own profile, not across all nfqws settings.",
        uncovered:
          "No list-condition matches were found in nfqws processing profiles.",
        mixed:
          "Results differ between profiles or IP addresses. This does not mean the target is excluded from all nfqws processing.",
      },
      nfqwsScope:
        "Lists were checked against the saved settings. Actual processing also depends on the protocol, port, visible hostname and profile order. This check does not confirm successful circumvention.",
      nfqwsUnrestricted:
        "An nfqws profile is configured to process traffic without an address list restriction.",
      nfqwsProfiles: "Profile details: {{count}}",
      nfqwsProfile: "Profile {{index}}",
      nfqwsProfileNamed: "Profile {{index}} — {{name}}",
      nfqwsPassThrough: "This profile has no DPI circumvention actions.",
      nfqwsVisibleHost:
        "Domain conditions apply only when nfqws can see the hostname in the connection.",
      nfqwsProfileResults: {
        matched: "List conditions match",
        excluded: "Excluded within this profile",
        unmatched: "List conditions do not match",
        unrestricted: "Include lists do not restrict this profile",
        mixed: "Results differ between IP addresses",
        unknown: "List conditions could not be checked",
        hostname_required:
          "A visible hostname is needed to determine the result",
        ip_required: "An IP address is needed",
        auto_pending: "No match yet; this profile uses an automatic hostlist",
      },
      nfqwsMatch: "{{role}}: {{entry}} matched {{matched}} ({{list}})",
      role: {
        hostlist: "domain list",
        hostlist_auto: "auto list",
        hostlist_exclude: "excludes",
        ipset: "address list",
        ipset_exclude: "address excludes",
      },
      registryTitle: "Russian blocking registry",
      registryConsent:
        "Also check the address against the blocking registry. An outside service answers it, so the address you ask about becomes known to it.",
      registrySaving: "Saving registry lookup consent",
      registryConsentLoadFailed:
        "The stored consent could not be read. External lookup remains disabled.",
      registryDurabilityUnknown:
        "The setting changed, but storage durability could not be confirmed.",
      registryDisabled: "Registry lookup is off.",
      registryChecking: "Checking…",
      registry: {
        "not-checked":
          "The lookup did not run, which is not the same as not being blocked.",
        listed: "This target is on the blocking registry.",
        whitelisted: "This target is on the whitelist.",
        "not-listed": "This target is not on the registry.",
        "subnet-only":
          "The target itself is not on the registry, but its addresses fall inside blocked prefixes.",
      },
      registrySubnets: "Blocked prefixes: {{subnets}}",
      registryCdn: "Addresses belong to CDNs: {{providers}}",
      registrySource: "Source: {{service}}",
    },
    batch: {
      title: "Compare several addresses and paths",
      description:
        "Enter one domain or HTTPS URL per line. Test the page, CSS, scripts, images and video host as separate addresses. Up to 12 address, path and IP-family combinations, one at a time without retries.",
      influence:
        "Probes generate traffic and may affect nfqws2 auto-learning. Do not run them while capturing a failing connection. This check does not change settings, lists or tunnel health.",
      targets: "Addresses to check",
      placeholder: "example.com\nhttps://static.example.com/style.css",
      paths: "Check through",
      policy: "Current routing rules",
      direct: "Without a keen-pbr mark",
      pathHelp:
        "Unmarked traffic follows the router's route, which is not necessarily outside a VPN. Only interface outbounds can be selected separately; groups follow current rules. Stopped VPNs are not started.",
      family: "IP family",
      method: "Method: HEAD",
      invalidSize: "A series must contain between 1 and 12 probes.",
      invalidResponse:
        "The service returned an incomplete or incompatible check result.",
      start: "Start comparison",
      stop: "Stop series",
      stopping:
        "No more probes will start. Waiting for the current request, up to 60 seconds.",
      progress: "Finished: {{count}} of {{total}}",
      count: "Probes in series: {{count}} of 12",
      invalidTargets:
        "Enter a domain, IP or HTTPS URL on port 443. Remove credentials, the # fragment and spaces from the address.",
      selectPaths: "Select at least one path and IP family.",
      limit:
        "A series can contain at most 12 probes. Select fewer addresses, paths or IP families.",
      queued: "Waiting to start",
      running: "Checking DNS, routing and the server response…",
      cancelled: "Not started — series stopped",
      apiFailed:
        "The service did not return a check result. The series stopped; website availability is unknown. Check the panel connection and service version.",
      dnsFailed: "DNS returned no address. HTTP was not checked.",
      noAddress: "No address for this IP family. HTTP was not checked.",
      answered: "Server responded: HTTP {{code}}",
      httpError:
        "Server responded: HTTP {{code}}. This is an HTTP error, not a missing connection.",
      connectionFailed: "No HTTP response received",
      unavailable: "Path was not checked",
      details: "Check details",
      dns: "DNS before HTTP: source, server and addresses",
      actual: "Selected IP / connected IP / interface",
      timing: "Time, ms",
      timingValues:
        "Total: {{elapsed}}; until TCP: {{connect}}; until TLS: {{tls}}; HTTP budget: {{timeout}}",
      when: "Request start / finish",
      interpretation:
        "DNS uses the current router resolver before probing the selected path. HEAD checks only the response headers, without downloading content or following redirects. This is router-originated traffic, not a browser, video playback, Discord voice or client nfqws2-path test. TCP/TLS times are cumulative from request start; the result does not prove the presence or absence of DPI.",
      export: "Download JSON report",
      exportPrivacy:
        "The report contains entered URLs, query parameters, IPs and selected outbound names. Review it before sharing. It is not automatically saved in settings or on the server.",
    },
    routingTest: {
      device: "Device",
      deviceHint: "Any · choose a device or enter an IP",
      badSource: "Select a device or enter one IPv4 or IPv6 address.",
      retry: "Check again",
      guidance: {
        deviceOnly:
          "The router received a site response, but this device's browser did not. The connection path or browser-check restrictions may explain the difference; it does not prove a DNS problem.",
        dns: "The DNS request in the availability check failed. The routing check runs separately and may obtain an IP address. Check DNS if the error repeats.",
        service:
          "The service did not return all check results. Website responses are shown above. Check the service status and try again.",
        openDns: "View DNS diagnostics",
        openService: "View service status",
      },
      title: "Where does this traffic go?",
      placeholder: "e.g. google.com or 1.2.3.4",
      submit: "Check route",
      invalidTarget: "Please enter a valid domain or IP.",
      requestFailed: "Routing test failed. Please try again.",
      emptyTitle: "No route matched",
      emptyDescription: "Try another domain or IP address.",
    },
    routingJourney: {
      familyCounts: "IPv4: {{v4}} · IPv6: {{v6}}",
      deviceDns: "Device DNS",
      listDns: "List DNS",
      domainDns: "Domain DNS",
      routerDns: "Router DNS",
      noForcedDns: "DNS is not enforced for this address",
      sourceScope:
        "This is the device DNS policy. The router resolves the target for this evaluation. Device answers may differ. Only the selected IP family is shown.",
      clientFlows:
        "Connections are filtered by the selected IP. Rule counters are shared. No requests originate from the device.",
      heading: "How the route was chosen",
      dns: "Diagnostic DNS",
      dnsScope:
        "This is the resolver queried by the router. Its upstream and cache use are unknown.",
      literal: "IP address entered. No DNS lookup.",
      dnsFail:
        "No addresses obtained for {{types}}. This does not establish a network outage.",
      noIp: "No IP: only the domain name can be checked",
      lists: "List matches",
      none: "No matches in loaded lists",
      probe: "Found by probe",
      membership: "Listed. The origin of this entry is unknown.",
      registry:
        "When added, the site responded via “{{exit}}” but not directly. The registry confirmed the domain.",
      connectivity:
        "When added, the site responded only via “{{exit}}”. No registry check was required.",
      ipRegistry:
        "The probe succeeded via “{{exit}}” but not directly. The IP was confirmed separately.",
      plan: "Configured route",
      applied: "Live rules",
      rule: "#{{number}} → {{exit}}",
      priority: "The first matching rule takes priority.",
      conditional: "#{{number}} → {{exit}}: packet details required.",
      uncertain: "#{{number}} → {{exit}}: depends on earlier rules.",
      conflict: "#{{number}} routes via “{{exit}}” but has lower priority.",
      sameExit: "#{{number}} also matches with the same exit.",
      member: "Group member by {{family}} mark",
      same: "Exit matches",
      differentRule: "Same exit, different rule",
      differentExit: "Exit differs from the plan",
      unknown: "Not enough data to compare",
      flows: "Connections to the IP",
      transportScope:
        "Across devices. A connection to the IP does not confirm that site data loaded.",
      flowCounts:
        "In snapshot: {{total}}. Matching mark: {{matching}}, different: {{different}}.",
      unmarked: "In snapshot: {{total}}. Marks cannot be compared.",
      noFlows: "No connections to this IP in the snapshot.",
      partial: "Partial snapshot.",
      noSnapshot: "Snapshot unavailable.",
      scope:
        "Rules predict the path, not delivery. Different sites and devices can share an IP.",
    },
    routingDiagnostics: {
      appliedRoute: "Route / VPN",
      configuredPath: "In the rule:",
      selectedGroupMember: "Selected in group: {{member}} (last poll)",
      listNotFound: "No match",
      ruleConditions: "Rule conditions",
      routeMismatch: "Route mismatch",
      noMatchingRule: "No separate VPN route is configured for this site.",
      pathTitle: "Routing path check",
      pathDescription:
        "Shows rule, firewall, and router-local route lookup decisions. This is not a website availability test.",
      pathRule: "Selected rule",
      pathFirewall: "Firewall",
      pathKernel: "Kernel route",
      pathDefault: "Default route",
      pathUnknown: "Could not confirm",
      pathFirewallMarked: "{{outbound}}, mark {{mark}}",
      pathKernelResolved: "{{interface}}",
      pathKernelResolvedTable: "{{interface}}, table {{table}}",
      pathKernelTableOnly: "Table {{table}}",
      pathKernelUnroutable: "Routing is blocked",
      pathKernelUnavailable: "Could not confirm the route",
      pathKernelNotApplicable: "Route lookup was not reached",
      resultTitle: "Routing result",
      ruleDetailsTitle: "Rule diagnostics",
      evidence: {
        title: "Diagnostic details",
        scope:
          "DNS, rules and connections were checked at different times. Route lookup runs on the router; it is not a complete test of a client's path or the site's response.",
        dns: "1. DNS",
        dnsLiteral: "An IP address was supplied; no DNS lookup is needed.",
        dnsConfigured: "Resolver configured for this check",
        dnsSystem: "Router's system resolver",
        dnsUnknown: "The DNS response source was not reported.",
        dnsScope:
          "This identifies address resolution for this check, not the upstream DNS server or a cache hit.",
        snapshot:
          "Connection snapshot: {{time}}. Showing {{count}} of {{total}} records for the tested IPs in the bounded snapshot.",
        snapshotUnavailable: "The current connection snapshot is unavailable.",
        truncated:
          "The snapshot or response is limited; not all records are shown.",
        listRule: "2. List and rule",
        noList: "No list match was found.",
        expectedRule: "Active configuration rule: {{rule}}",
        actualRule: "Rule from current firewall sets: {{rule}}",
        mark: "3. Firewall mark",
        counterTitle: "PREROUTING rule counters",
        counterScope:
          "Counts packets reaching this physical firewall row, not all site or VPN traffic. Conntrack and hardware acceleration may bypass it. Values accumulate; recreating a row may reset them. Zero does not mean a failure.",
        counterMissing: "The service did not provide rule counters.",
        counterUnavailable: "The rule counters could not be read.",
        counterAmbiguous:
          "The counters could not be unambiguously associated with this rule.",
        counterNotApplicable:
          "Classification counters do not apply to this result.",
        counterEmpty:
          "The snapshot was read, but contains no associated physical rule rows.",
        counterSnapshot:
          "Counter snapshot: {{time}}. Showing {{count}} of {{total}} physical rule rows.",
        counterTruncated: "The response is limited; not all rows are shown.",
        counterRule:
          "{{family}} · {{table}} / {{chain}} · position {{position}}",
        counterMarkAction: "Action: mark",
        counterDropAction: "Action: drop",
        counterPassAction: "Action: skip marking",
        counterSet: "IP set: {{set}}",
        counterMark: "Mark: {{mark}}; mask: {{mask}}",
        counterTotals: "Packets: {{packets}}; bytes: {{bytes}}",
        markValue: "Mark: {{mark}}; keen-pbr-sb mask: {{mask}}",
        policy: "4. Candidate policy routing rules",
        policyScope:
          "Order and a matching mark do not prove which rule was selected: if a table has no suitable route, the kernel may continue with the next rule.",
        policyMissing: "The service did not provide a policy routing snapshot.",
        policyUnavailable:
          "The current policy routing rules could not be read.",
        policyNotApplicable:
          "Policy routing rule checks do not apply to this result.",
        policySnapshot:
          "Rule snapshot: {{time}}. Showing {{count}} of {{total}} candidate rules.",
        policyTruncated:
          "The response is limited; not all candidate rules are shown.",
        policyEmpty:
          "No candidate rules for this mark were found in the readable snapshot. This does not mean there is no route.",
        policyRule: "{{family}} · priority {{priority}} · table {{table}}",
        policyMark: "Rule mark: {{mark}}; rule mask: {{mask}}",
        policyMarkMatching:
          "The mark condition matches; selection of this rule is unconfirmed.",
        policyIncomplete:
          "Not all rule conditions or actions were parsed. Neither a match nor a mismatch is confirmed.",
        fib: "5. Router-local route lookup",
        fibResolved: "A route was found on the router.",
        fibUnroutable: "The kernel returned a prohibited or unreachable route.",
        fibNotApplicable: "Route lookup does not apply to this result.",
        fibUnknown: "The route lookup result is unconfirmed.",
        fibDetails: "Interface: {{interface}}; table: {{table}}",
        connections: "6. Observed connections",
        httpTitle: "7. Manual HTTPS check",
        httpCheck: "Check HTTPS through this route",
        httpScope:
          "A HEAD request to the site's root over HTTPS on port 443, without following redirects. It originates on the router: it does not test a client's path, PREROUTING or nfqws.",
        httpPending: "Running an HTTPS check from the router…",
        httpRequestFailed:
          "Could not obtain the HTTPS check result. The main diagnostic result is preserved.",
        httpAnswered: "HTTP response received",
        httpNotAttempted: "No HTTPS request was sent.",
        httpUnavailable: "The HTTPS check result is unavailable.",
        httpIncomplete: "The HTTPS check did not complete",
        httpFresh:
          "The route was evaluated again for this attempt. Its details may differ from the main snapshot.",
        httpRoute:
          "IP: {{ip}}; interface: {{interface}}; mark: {{mark}}; table: {{table}}",
        httpConnectedIp: "Connected peer address: {{ip}}",
        httpAttemptedAt: "Attempt time: {{time}}",
        httpElapsed: "Total time: {{time}} ms",
        httpConnect:
          "Until connection established, from request start: {{time}} ms",
        httpTls: "Until TLS completed, from request start: {{time}} ms",
        httpResponse:
          "An HTTP status, including 403, 405 or a redirect, confirms a response was received, not that the site works for a client.",
        httpContextRequired:
          "Client packet details are needed to select the route.",
        httpNoRoute: "The route could not be determined for this attempt.",
        httpDestinationChanged:
          "The DNS answer changed and no longer contains the chosen IP. Run the main check again.",
        httpBlockedRoute: "The current rules block this route.",
        httpBindingFailed:
          "The request could not be bound to the selected interface or mark.",
        httpTlsError:
          "TLS could not be completed. This does not prove a routing failure.",
        httpTimeout:
          "The request timed out. This does not prove a routing failure.",
        httpConnectionFailed:
          "A connection to the server could not be established.",
        httpUnsupportedTarget:
          "An HTTPS check is unavailable for this address.",
        httpTransportError: "The HTTP check tool is unavailable or failed.",
        httpBudgetExhausted:
          "This request had no time left for the HTTPS check. Run it again manually.",
        httpResponseLimit:
          "The response headers exceeded the size limit. The complete check result was not obtained.",
        noConnections:
          "No connections to this IP appear in the snapshot. This does not mean the VPN or site is unavailable.",
        markMatching: "The mark matches within the keen-pbr-sb mask.",
        markDifferent: "The mark differs within the keen-pbr-sb mask.",
        markUnconfirmed:
          "Mark comparison is unconfirmed: a mark or non-zero mask is missing.",
        connectionMark: "Raw connection mark: {{mark}}",
        lastSeen: "Last observed: {{time}}",
      },
      ip: "IP",
      resultListMatch: "List match",
      resultListMatchVia: "{{list}} (via {{via}})",
      expectedOutbound: "Expected outbound",
      actualOutbound: "Active rule output",
      status: "Status",
      statusUnknown: "Unknown",
      hostLabel: 'Host "{{target}}"',
      inRuleLists: "In rule domain/IP lists?",
      showAllRules: "Show all rules",
      listMatch: "{{list}}: {{via}}",
      noConditions: "No extra conditions",
      unappliedDraft:
        "An unapplied draft exists. This result uses the active configuration and live firewall state.",
      insufficientContext:
        "A destination alone is not enough to decide rules that also use source, interface, protocol, port, or DSCP conditions.",
      packetContextRequired: "Packet details required",
      conditions: {
        lists: "Lists",
        proto: "Protocol",
        sourceIp: "Source IP",
        destinationIp: "Destination IP",
        sourcePort: "Source port",
        destinationPort: "Destination port",
        dscp: "DSCP",
      },
    },
    routingLegend: {
      title: "Legend",
      inLists: "In domain/IP lists",
      notInLists: "Not in domain/IP lists",
      inIpsetAndLists: "In IPSet and in lists",
      notInIpsetAndNotInLists: "Not in IPSet and not in lists",
      inIpsetButShouldNotBe: "In IPSet but should not be",
      notInIpsetButShouldBe: "Not in IPSet but should be",
    },
  },
  pages: {
    backup: {
      title: "Backup",
      description:
        "Pick what to include and download a single keen-pbr-sb configuration file.",
      sectionTitle: "What goes in",
      sectionDescription: "Choose the sections to save.",
    },
    restore: {
      title: "Restore",
      description:
        "Restore selected groups from a file, or roll back the last change.",
      sectionTitle: "Restore source",
      sectionDescription:
        "Choose a saved copy or the last automatically saved state.",
    },
    catalog: {
      routeRuleName: "Catalog — lists: {{count}}",
      title: "List catalogue",
      description:
        "Ready-made sets of domains and rules. Pick the ones you want and say where their traffic should go.",
      categoriesAriaLabel: "Catalog categories",
      source: "Source:",
      packagedSource: "The catalogue ships with the package",
      updatedAt: "updated {{date}}",
      count: "lists: {{count}}",
      downloadVia: "Download via",
      directly: "Directly",
      checkNow: "Check now",
      rememberDetour: "Remember route",
      detourStored:
        "Route remembered. The catalogue ships with the package and updates with it.",
      refreshed: "Catalogue updated",
      refreshFailed:
        "Could not refresh; showing the previous catalogue. Try downloading through a tunnel.",
      searchPlaceholder: "Search by name",
      empty: "Nothing found",
      emptyTitle: "Nothing matched",
      ruleSet: "rule set",
      domains: "{{count}} domains",
      cidrs: "{{count}} CIDRs",
      domainsAndCidrs: "{{domains}} domains · {{cidrs}} CIDRs",
      actionTunnel: "tunnel",
      actionBlock: "block",
      actionDirect: "direct",
      alreadyAdded: "already added",
      selected: "Selected: {{count}}",
      addTunnel: "Add a tunnel",
      routeTo: "Route to",
      continue: {
        open: "Choose sites",
        return: "Return to catalogue",
        selectionKept: "Catalogue selection kept: {{count}}.",
        operationPending: "Wait for the operation to finish.",
        applyDnsFirst:
          "Save and apply the DNS changes before configuring lists.",
        selectRoute: "Choose a VPN or route",
        chooseRoute:
          "Choose a VPN, add one, or explicitly choose lists without a route.",
        listsOnly: "Lists only, without a route",
        setupIncomplete: "Setup is not complete yet",
        configureDns:
          "A DNS server using the “{{route}}” route is needed. Choose this route for a DNS server or add another DNS server. Save and apply the changes, then return to the catalogue.",
        selectedVpn: "selected VPN",
        openDns: "Configure DNS",
      },
      blockSelected: "The selected lists will be blocked",
      directSelected:
        "The selected lists will bypass every tunnel and go direct",
      mixedSelection:
        "Lists with different actions - tunnel, block, direct - must be added separately.",
      mixedSelectionShort:
        "Keep the lists that share one action; add the rest in a second pass.",
      invalidSelection: "The selected items do not contain importable data.",
      configUnavailable:
        "Could not reload the current configuration. Nothing was changed.",
      add: "Add",
      added: "Lists added: {{count}}",
      installed: "Already added",
      partial: "Partially added",
      coveredByInstalled: "Included in “{{name}}”",
      coveredBySelection: "Selected through “{{name}}”",
      ipCompanionBadge: "+ IP",
      ipCompanionHint:
        "A separate IP set will be added together with the primary list ({{count}}).",
      ipCompanionInline: "Also included: {{name}} - {{count}} IP subnets",
      ipCompanionRemote: "Also included: {{name}} - URL-updated IP list",
      ipCompanionGeneric: "Also included: {{name}} - IP list",
      risks: {
        unknownSummary:
          "The catalogue reported an additional restriction. Open the details.",
        title: "Please note",
        broadTrafficScope:
          "This list covers a very large part of the internet. All matching traffic will use the selected route.",
        requiresAcceptance:
          "A separate confirmation will be required before applying.",
        unknown: "The catalogue reported a risk: {{code}}.",
      },
      refreshState: {
        failed: "Could not update the list.",
        success: "Succeeded: {{date}}",
        successVia: "Succeeded: {{date}} · via {{detour}}",
        attempt: "Last attempt: {{date}}",
        attemptVia: "Last attempt: {{date}} · via {{detour}}",
        error: "Error: {{message}}",
        neverSucceeded: "not updated yet",
        neverAttempted: "not attempted yet",
      },
      priorityGuard: {
        title: "Blocking-rule priority accounted for",
        description:
          "The new rule will be placed before these blocking rules: {{rules}}. Rules are checked from top to bottom, so a shared CDN address cannot be blocked before the selected route handles it. Existing rules keep their current order.",
      },
      naming: {
        title: "Lists and rules",
        description:
          "Review the lists and rules to be added. Nothing changes until you confirm.",
        listName: "List name",
        routeRuleName: "Routing rule name",
        dnsRuleName: "DNS rule name",
        dnsRuleHint:
          "A DNS rule will be created for {{server}}, which uses the selected route.",
        blackholeHint:
          "No system blocking output exists yet. It will be created automatically and used only by this rule.",
        confirm: "Add",
      },
      setup: {
        preview: "Check",
        applying: "Adding…",
        previewReady: "Setup checked",
        previewSummary:
          "New lists: {{lists}}. Routing rules: {{routes}}. Route: {{route}}. DNS rules: {{dnsRules}}; server: {{dns}}.",
        batchPolicyTitle: "One shared setup without redundant rules",
        batchPolicyOutbound:
          "This session creates at most one shared routing rule for the selected lists and related IP sets. One shared DNS rule is created for all domain lists; IP sets are not added to it. Lists already covered by the selected route are not duplicated; after adding, you can split or fine-tune the rules in the editor.",
        batchPolicyBlock:
          "This session creates at most one shared rule for the selected blocking lists. Lists already covered by blocking are not duplicated, and no DNS rule is created for blocking.",
        batchPolicyDirect:
          "The selected lists will be added without a routing rule or DNS rule because the direct route is selected.",
        batchPolicyDirectRoute:
          "One routing rule to the main table is created for the selected lists, so their traffic goes direct, past every tunnel. The rule is placed at the top of the table so a broader rule below cannot override it. No DNS rule is created. If no outbound on the main table exists yet, one is added.",
        planTitle: "Lists in the checked plan",
        ipListCidrs: "IP list · {{count}} subnets",
        ipListRemote: "IP list · updated from URL",
        ipList: "IP list",
        mixedList: "Domains and IP addresses",
        domainList: "Domains",
        remoteList: "URL-backed list",
        localList: "Local list",
        willAdd: "will be added",
        willReuse: "already added",
        willUpdate: "will be updated",
        updateList: "Update list",
        applied: "Catalog setup applied",
        alreadyInstalledTitle: "Already installed",
        alreadyInstalled:
          "{{lists}} already exists in the configuration. Duplicates will not be created; the preview below shows whether any related rules are still missing.",
        manageRoute: "Manage route",
        existingRoute:
          "There are existing rules for this list. Choose one to change its route.",
        editRoute: "{{name}} → {{outbound}} · Edit",
        inactiveRoute: " (disabled)",
        sharedRoute: " (shared rule)",
        autoDns: "Automatically select DNS via this route",
        alreadyInstalledButton: "Already installed",
        noRoute: "not created",
        noDnsRule: "rule not created",
        automaticDnsHint:
          "A matching DNS server is selected automatically for the route. If none exists, the wizard creates a separate available plain DNS through that route without changing primary DNS servers.",
        warningTitle: "Review required",
        acceptWarnings:
          "I have reviewed the warnings and agree to apply this exact checked plan.",
        warnings: {
          sourceDetourNotFound:
            "The selected download route no longer exists. The list will be added without it.",
          sourceDetourNotRoutable:
            "The selected route cannot carry downloads. The list will be added without it.",
          sourceDetourNotApplicable:
            "The selected list has no remote file, so it does not need a download route.",
          dnsAutomaticUnavailable:
            "No free built-in DNS server is available for this route. Select a compatible DNS server manually in the advanced editor.",
          dnsIgnoredForBlock: "A DNS rule is not created for a blocking list.",
          dnsDetourMissing:
            "The selected DNS server is not attached to the route. Check that it can resolve domains through the intended output.",
          dnsDetourMismatch:
            "The DNS server uses a different route. Name resolution and application traffic may leave through different outputs.",
        },
      },
      categories: {
        all: "All",
        ai: "AI",
        social: "Social",
        media: "Media",
        developer: "Development",
        cloud: "Cloud",
        cdn: "CDN",
        hosting: "Hosting",
        gaming: "Gaming",
        block: "Blocking",
      },
    },
    settings: {
      tabs: {
        ariaLabel: "Settings sections",
        general: "General",
        incoming: "Incoming connections",
        access: "Access",
        logging: "Logging",
        advanced: "Advanced",
        maintenance: "Maintenance",
      },
      incoming: {
        title: "Incoming connections",
        description:
          "Choose inbound interfaces and configure how clients of native Keenetic VPN servers participate in keen-pbr-sb routing.",
      },
      backup: {
        title: "Backup and restore",
        description:
          "Create a selective backup or restore keen-pbr-sb settings from a previously saved file.",
        create: "Create backup",
        restore: "Restore from backup",
        groups: {
          general: "General settings",
          transports: "VPN and proxies",
          outbounds: "Routes and groups",
          dns: "DNS settings",
          routing: "Lists and routing rules",
          nfqws_config: "nfqws2 configuration",
          nfqws_lists: "nfqws2 lists",
        },
        choices: {
          general: "General settings",
          vpn: "VPN, proxies, groups and their routes",
          listsDns: "Lists, rules and DNS",
          nfqws_config: "nfqws2 configuration",
          nfqws_lists: "nfqws2 lists",
        },
        dialog: {
          backupTitle: "Backup",
          backupDescription:
            "Pick the data and download a single keen-pbr-sb configuration file.",
          restoreTitle: "Restore",
          restoreDescription:
            "Restore the selected groups from a file, or roll back the last change.",
        },
        secretsWarning:
          "If VPN and proxies are selected, the file contains their UUIDs, passwords, keys and subscription links in plain text. Keep the copy somewhere safe and do not pass it on.",
        vpnHint:
          "Includes subscription sources, auto-refresh schedules and VPN links.",
        validationNote:
          "The configuration is validated before it is written and applied only after the check passes.",
        createButton: "Create and download",
        createPending: "Creating\u2026",
        created: "Backup created",
        createFailed: "Could not create the backup",
        readFailed: "Could not read the backup",
        rollbackCheckFailed:
          "Could not check whether rollback is available. Reopen the restore dialog to try again.",
        restored: "Configuration restored",
        rolledBack: "Rolled back",
        restoredRefreshFailed:
          "Restoration completed, but the panel could not refresh its data. Reload the page; do not repeat the restoration.",
        actionFailed:
          "Could not complete the restore operation. Check the service status before trying again.",
        confirmRestore: "Restore \u201c{{filename}}\u201d?",
        confirmRollback: "Roll the configuration back?",
        restoreHint:
          "A rollback copy is created automatically before the change.",
        restoreSubscriptions:
          "Subscription sources in this copy: {{count}}. Current sources and auto-refresh schedules will be replaced with those from the copy, and VPN links will be reconciled with the restored configuration.",
        restoreSubscriptionsEmpty:
          "This copy has no subscription sources. Current sources and their auto-refresh schedules will be removed.",
        restoreSubscriptionsLegacy:
          "This copy has no subscription section. Current sources and auto-refresh schedules will be kept, and VPN links will be reconciled with the restored configuration.",
        rollbackHint:
          "The state from before the last update or restore will be brought back.",
        cancel: "Cancel",
        confirm: "Confirm",
        confirmPending: "Working\u2026",
        rollbackButton: "One-click rollback",
        chooseFile: "Choose a backup file",
      },
      remoteAccess: {
        title: "Access from outside",
        description:
          "This setting controls the panel’s WAN rule. Home and guest network access depends on router policies.",
        enabled: "Allow access from the internet",
        port: "External port",
        portHint: "Port used by the panel.",
        fixedPortHint: "Only port {{port}} is supported.",
        warning:
          "The WAN rule is in place. Internet reachability has not been tested. Direct HTTP access is unencrypted.",
        beforeSave:
          "Saving will request a WAN rule for the panel. Direct HTTP access is unencrypted.",
        unexpectedRule:
          "Access is disabled in settings, but the service still reports an applied WAN rule for the panel. Check the router rules. Internet reachability was not tested.",
        unconfirmed:
          "The current WAN rule could not be verified. Check again after the router finishes applying changes.",
        unavailable:
          "Could not check login settings. Refresh the page before enabling access.",
        loginDisabled:
          "Login is disabled. Enable it before allowing access from the internet.",
        listenLoopback:
          "The panel listens on {{listen}}. Only the router itself can connect to this address.",
        keeneticAuthBlocked:
          "Internet access cannot be enabled with Router account login: the router administrator password would cross plaintext WAN HTTP. Use the separate keen-pbr-sb password or keep access local.",
        save: "Save",
        saved: "Access settings saved",
      },
      logging: {
        title: "Log",
        description: "What keen-pbr-sb records about its own work.",
        enabled: "Write the log to a file",
        level: "Verbosity",
        levelHint:
          "Normal is enough day to day. The detailed levels are for investigating a problem and grow the file noticeably.",
        sizeLimitEnabled: "Automatically clean up by size",
        ageLimitEnabled: "Automatically remove old records",
        maxFileBytes: "Maximum log file size",
        maxFileBytesHint:
          "The current file and one previous copy are retained: up to {{size}} each ({{total}} in total). The limit applies on the next write without restarting.",
        maxAgeDays: "Remove records older than (days)",
        ageHint:
          "Once a minute, records with recognized timestamps older than the selected age are removed. Lines without dates are kept. No service restart is needed.",
        retentionDisabled: "Automatic cleanup is off. Log size is unlimited.",
        sizeKiB: "{{size}} KiB",
        sizeMiB: "{{size}} MiB",
        pathHint:
          "File: /opt/var/log/keen-pbr.log. The previous rotated copy is keen-pbr.log.1.",
        viewer: {
          open: "Open log",
          title: "keen-pbr-sb log",
          description:
            "The latest service log lines. Viewing them does not change the router.",
          ariaLabel: "keen-pbr-sb log contents",
          refresh: "Refresh",
          refreshing: "Refreshing…",
          loading: "Loading log…",
          empty: "The log is empty.",
          failed: "Could not read the log",
        },
        diagnostics: {
          download: "Download diagnostics",
          downloading: "Collecting diagnostics…",
          failed: "Could not collect diagnostics",
          title: "Diagnostics file",
          description:
            "Download a summary of the router, service, network and background tasks.",
          trustWarning:
            "The report excludes names, subscription URLs, raw configuration and log lines. Share list entries only with people you trust.",
          includeLists:
            "Include domains and IP ranges entered in lists for this download",
          confirm: "Download file",
        },
        levels: {
          error: "Errors only",
          warn: "Errors and warnings",
          info: "Normal",
          verbose: "Detailed",
          debug: "Debug",
        },
        save: "Save",
        saved: "Logging settings saved",
      },
      auth: {
        title: "Web interface login",
        description: "How access to keen-pbr-sb is verified.",
        enabled: "Require sign-in",
        provider: "Verification method",
        providerRouter: "Router account",
        providerLocal: "Separate keen-pbr-sb password",
        providerRouterHint:
          "The Keenetic firmware checks the credentials; keen-pbr-sb never stores the password.",
        providerLocalHint:
          "Login and password are stored in auth.json on the router.",
        endpoint: "Router web interface address",
        endpointMode: "Router address discovery",
        endpointModeAuto: "Automatically via NDMS",
        endpointModeManual: "Manually",
        endpointModeAutoHint:
          "Keenetic reports its local address and port through NDMS. Currently detected: {{endpoint}}.",
        endpointModeManualHint:
          "Use only a local address assigned to the router itself.",
        endpointFallbackAdvanced: "Advanced settings",
        endpointFallback: "Fallback address",
        endpointFallbackHint:
          "Optional. Used only while the local NDMS service is temporarily unavailable.",
        endpointUnavailable: "temporarily unavailable",
        username: "Username",
        password: "Password",
        verifyHint:
          "Enter the router credentials: they are verified before saving so you cannot lock yourself out.",
        localStoreHint:
          "Set the login and password you will use for keen-pbr-sb.",
        remoteAccessConflict:
          "Turn off Internet access and wait until its firewall state is verified closed before switching to the router account.",
        systemAuthUnavailable:
          "Router-account login cannot be enabled safely yet: keen-pbr-sb could not verify both the system login and its administrator-lockout protection. The separate password was preserved.",
        protectedTransportRequired:
          "Router credentials can be entered only over a fresh direct local connection verified by the router. Reopen this page through the router's local management address.",
        disableConfirm:
          "Stage sign-in to be disabled after the daemon restarts? The current daemon will keep requiring sign-in until then. After restart, the API becomes loopback-only and this page cannot turn sign-in back on; recovery requires a process on the router or SSH restoring auth.json.",
        disabledRecoveryWarning:
          "Saving stages sign-in to be disabled. The current daemon keeps requiring sign-in until its next restart. After restart, the API is loopback-only; recovery requires a process on the router or restoring auth.json over SSH.",
        disableRestartRequired:
          "The disabled setting is saved, but the current daemon still requires sign-in. Restart the keen-pbr-sb daemon to activate loopback-only recovery mode; after that, re-enable sign-in only from the router itself or through SSH.",
        save: "Save login method",
        saved: "Login settings saved, sign in again",
      },
      title: "Settings",
      description: "Global defaults that apply to all your routes and rules.",
      saved: "Settings staged. Apply new config to persist them.",
      general: {
        title: "General",
        description: "Default behavior for all routes.",
        strictEnforcementLabel:
          "Block traffic when a route drops (kill-switch)",
        strictEnforcementHint:
          "If a VPN or interface goes offline, traffic matching its rules is blocked instead of falling back to the main routing table. Can be overridden per route.",
        strictEnforcementHelp:
          "A kill switch protects against leaks. Normally, when a tunnel goes down, the traffic that was routed through it quietly falls back to the ordinary internet and the site sees your real address — with no sign that anything changed. With the kill switch on, that traffic goes nowhere until the tunnel is back: pages stop loading, but nothing escapes past the tunnel. Individual routes can override this setting.",
        strictEnforcementOptions: {
          automatic: "Automatic (recommended)",
          enabled: "Always block",
          disabled: "Do not block",
        },
        strictEnforcementHints: {
          automatic:
            "Gatewayless tunnels are protected against leaks while regular gateways remain permissive. Individual routes can override this mode.",
          enabled:
            "An unavailable path is blocked for every interface route so traffic cannot fall back to the main routing table.",
          disabled:
            "Global blocking is disabled. Traffic may fall back to the main routing table unless the route overrides this setting.",
        },
        skipMarkedPacketsLabel: "Skip packets that are already marked",
        skipMarkedPacketsHelp:
          "Other programs on the router mark packets too — that is how they flag traffic they have already routed themselves. With this setting on, keen-pbr leaves those packets alone instead of routing them a second time. Turn it off only if you are sure nothing else on the router marks packets: otherwise one packet ends up under two rules at once, and where it goes is anyone's guess.",
        clearDynamicSetsOnApplyLabel:
          "Clear learned domain addresses on full apply",
        clearDynamicSetsOnApplyHint:
          "Clear dynamic addresses learned by dnsmasq during a full config apply. Disable this to preserve them until TTL expiry and avoid a cold routing start.",
        ttlBypassEnabledLabel: "Leave the TTL alone on packets nfqws2 handled",
        ttlBypassEnabledHint:
          "Keenetic firmware can rewrite the TTL. Every nfqws2 strategy depends on it: the decoy packet has to expire in transit, or the circumvention breaks. Leave this on unless you know otherwise. Turning it off removes the rule rather than merely stopping future installs.",
        ipv6EnabledLabel: "Enable IPv6 support",
        ipv6EnabledHint:
          "Install IPv6 routes, firewall rules, and dnsmasq targets. When explicitly disabled, managed dnsmasq suppresses AAAA and SVCB/HTTPS (types 64/65): A records keep working, but HTTP/3 and ECH discovery may be unavailable.",
        firefoxDohCanaryLabel: "Disable automatic Secure DNS in Firefox",
        firefoxDohCanaryHint:
          "Helps Firefox use the network DNS so domain-based routing rules can apply.",
        firefoxDohCanaryScopeLabel: "Which browser settings this affects",
        firefoxDohCanaryScope:
          "Applies only to automatically enabled DoH in Firefox. It does not change manually selected DoH or Secure DNS in Chrome, Edge or Yandex Browser. It does not block HTTPS DNS providers or websites.",
        clientDnsEnforcementLabel: "Force clients to use router DNS",
        clientDnsSelected: "Only for specified IP addresses",
        clientDnsAddresses: "Device addresses",
        clientDnsTargetsHint:
          "Enter 1 to 32 addresses separated by commas. Include IPv4 and IPv6 separately. Reserve the addresses for these devices. Other clients are not subject to DNS redirection or port 853 blocking by this service.",
        clientDnsInvalid:
          "Enter 1 to 32 distinct IP addresses without prefixes or ranges.",
        clientDnsEnforcementHint:
          "Sends plain DNS (port 53) to the router or the server assigned to the device. By default, also blocks port 853: devices with a custom DNS-over-TLS provider may lose name resolution. Does not redirect DNS-over-HTTPS (port 443) or Private Relay. Check device DNS settings before enabling.",
        tunnelProbeEnabledLabel:
          "Route hosts nfqws2 cannot fix through a tunnel",
        tunnelProbeEnabledHint:
          "Reads what nfqws2 recorded as failing, measures each host twice - once over your provider's own interface and once over the tunnel below - and adds only the ones that answered through the tunnel and not directly.",
        probeMode: "Domain selection",
        probeConfirmed: "Require Antifilter confirmation",
        probeAll: "Skip registry lookup",
        probeConfirmedHint:
          "By default, only domains in the local Antifilter registry qualify. When unavailable the decision is deferred.",
        probeAllHint:
          "Add all domains that responded only over the tunnel. Transient failures may cause false positives. Exclusions and IP checks stay in effect.",
        tunnelProbeHelp:
          "The service adds domains that only respond through the selected path. By default it also checks Antifilter. After repeated direct successes, removal is suggested, never automatic. Results from the router and client devices may differ.",
        tunnelProbeOutboundLabel: "Tunnel to measure against",
        tunnelProbeOutboundAuto: "Choose automatically",
        tunnelProbeOutboundHint:
          "An existing rule takes priority: the probe follows its current outgoing interface, including a group. For a new rule choose a tunnel or leave the first available interface.",
        probeIp: "Check destination IPs (experimental)",
        probeIpsTitle: "IP observations",
        probeIpsTarget: "· TCP/443 · {{host}}",
        probeIpsCounts: "Comparisons: {{count}}. Tunnel only: {{matches}}.",
        probeScope:
          "We compare the same hostname and IP over HTTPS/TCP. Repeated YouTube and Shorts server failures may also trigger a check. An HTTP response, even 403 or 404, means the server replied. Video playback and QUIC are not tested. A difference alone does not prove IP blocking.",
        probePaths: "Last check: direct — {{direct}}; tunnel — {{tunnel}}.",
        probeRedirect: "redirect to another site (HTTP {{code}})",
        probeBind: "could not bind to the network interface",
        probeTls: "TLS failed",
        probeResolve: "name resolution failed",
        probeConnect: "connection failed",
        probeTimeout: "timed out",
        probeSilent: "no response",
        probeIpsDirect: "Server replied directly",
        probeIpsPending: "Insufficient evidence",
        probeIpsWatching: "Observing, route unchanged",
        probeIpsNoProof: "No separate IP confirmation, not routed",
        probeIpsProof: "IP confirmed independently",
        probeObserve: "Observation only",
        probeStrictHint:
          "Strict mode: only repeated differences confirmed by an independent IP registry can change routing. A domain match is not IP confirmation.",
        probeObserveHint:
          "Compare the same HTTPS destination over both paths. No IPs are added to lists or routes.",
        tunnelProbeHostsLabel: "Hosts that were moved",
        tunnelProbeHostsHint:
          "Remove takes a host out of the list; the automation may find it again. Never puts it on a separate list that is checked before the probe and before the registry: it is not measured and not moved again, whatever a later measurement says.",
        tunnelProbeHostsEmpty: "Nothing here yet.",
        tunnelProbeHostsRouted: "Domains in file: {{count}}",
        tunnelProbeHostsMixed:
          "In file: {{domains}} domains, {{ips}} IP addresses.",
        tunnelProbeHostsExcluded: "Never route:",
        tunnelProbeHostRemove: "Remove",
        tunnelProbeHostRemoveHint: "Take out of the list; may be found again",
        tunnelProbeHostExclude: "Never",
        tunnelProbeHostExcludeHint: "Take out and never route again",
        tunnelProbeHostRestore: "Restore",
        tunnelProbeHostRestoreHint: "Lift the bar; it may be found again",
        tunnelProbeReviewSummary:
          "Several checks from the router succeeded directly.",
        tunnelProbeReviewHint:
          "This only removes the host from the automatic list. Other rules may still route it through a VPN. Check the site on your device after the change.",
        tunnelProbeReviewAction: "Try without the tunnel",
        tunnelProbeReviewRefresh: "Refresh results",
        tunnelProbeReviewRefreshHint:
          "Results refresh when you return to the panel or press this button. This does not start a new site check.",
        tunnelProbeReviewUnavailable:
          "No repeat-check results are available yet. The listed hosts stay unchanged.",
        tunnelProbeReviewLimited:
          "Repeat checks cover up to 512 hosts in the list; the remaining hosts are not covered yet.",
        tunnelProbeHostsDraftNotice:
          "There is a settings draft. The buttons below change the active automatic list, not the draft.",
        tunnelProbeHostChangeFailed:
          "The automatic list could not be changed. Refresh the results and try again.",
        tunnelProbeHostsRefreshFailed:
          "The host list could not be refreshed. Check that the panel is reachable and try again.",
        tunnelProbeHostRemoved:
          "The host was removed from the automatic list. Other routing rules are unchanged.",
        tunnelProbeLastPass: "Last check",
        tunnelProbeNoPassYet: "No check has run yet.",
        probeCounts:
          "Checked: {{checked}}. Added: {{routed}}. Not in registry: {{held}}. Waiting for a retry: {{pending}}.",
        probeIndexReady: "Local registry ready.",
        probeDetails: "Check details",
        probeIndexCached:
          "Update failed. Using the previous registry snapshot.",
        probeIndexUpdating: "Downloading the local registry.",
        probeIndexStale:
          "Registry snapshot expired. No new hosts will be added.",
        probeIndexUnavailable:
          "Local registry unavailable. No new hosts will be added.",
        probeIndexDate: " Data from {{date}}.",
        probeIndexUnknown: "Could not check against the registry: {{hosts}}",
        tunnelProbeRefused: "Not running: {{reason}}.",
        tunnelProbeRouted: "Added to the file during this check: {{hosts}}",
        tunnelProbeHeldBack:
          "A tunnel would help, but the registry did not confirm: {{hosts}}",
        tunnelProbeListAuto: "Create a new list",
        tunnelProbeListLabel: "List that receives confirmed hosts",
        tunnelProbeListHint:
          "Leave empty and the list, its file and a routing rule are created when you save. Name an existing list and it is given a file if it has none, keeping everything it already holds - every source of a list is read together.",
        inboundInterfacesLabel: "Inbound interfaces",
        inboundInterfacesHint:
          "Only packets arriving on the selected interfaces will be processed by policy routing. Leave this empty to match traffic from any interface.",
        inboundInterfacesAddAction: "Add interface",
        inboundInterfacesLoading: "Loading interfaces...",
        inboundInterfacesNoAvailable: "No more interfaces available.",
        inboundInterfacesEmptyTitle: "No inbound interfaces selected",
        inboundInterfacesEmptyDescription:
          "Add interfaces here if you want policy routing to apply only to specific ingress interfaces.",
        inboundInterfacesLoadError:
          "Live interface inventory is temporarily unavailable. Saved selections are still editable.",
        inboundInterfacesStatusUp: "Up",
        inboundInterfacesStatusDown: "Down",
        inboundInterfacesStatusLoading: "Loading",
        inboundInterfacesStatusMissing: "Missing",
        inboundInterfacesMissingDetail:
          "This interface is saved in config but is not present in the current live interface inventory.",
        internalVpnServersTitle: "Internal VPN servers",
        internalVpnServersDescription:
          "Choose whether traffic and DNS requests from native Keenetic VPN servers with a dedicated system interface are processed by keen-pbr-sb. Switches take effect only after the shared settings form is saved.",
        internalVpnServersEmptyTitle: "No VPN servers found",
        internalVpnServersEmptyDescription:
          "KeeneticOS did not report a supported VPN server with a resolved system interface.",
        internalVpnServersLoadingTitle: "Loading VPN servers",
        internalVpnServersLoadingDescription:
          "Waiting for the KeeneticOS interface inventory. Saved policies will remain unchanged.",
        internalVpnServersUnavailableTitle:
          "VPN server inventory is unavailable",
        internalVpnServersUnavailableDescription:
          "This KeeneticOS version did not provide a supported VPN server inventory. Saved policies remain editable below.",
        internalVpnServersStaleTitle:
          "Showing the last known VPN server configuration",
        internalVpnServersStaleDescription:
          "A fresh KeeneticOS response is temporarily unavailable. Saved policies can be removed, but confirming new servers and changing switches is disabled until the inventory refreshes.",
        internalVpnServersLoadErrorTitle: "Could not load VPN servers",
        internalVpnServersLoadErrorDescription:
          "The KeeneticOS interface inventory is temporarily unavailable. Saved policies remain editable below.",
        internalVpnServersConfirmationTitle:
          "KeeneticOS did not report the WireGuard interface role",
        internalVpnServersConfirmationDescription:
          "Confirm that this is an internal VPN server rather than a client connection. Once confirmed, its clients can be routed through keen-pbr-sb.",
        internalVpnServersConfirmationAction: "Confirm VPN server",
        internalVpnServersProcessLabel: "Through keen-pbr-sb",
        internalVpnServersInheritLabel: "Inherit",
        internalVpnServersStatusUp: "Enabled",
        internalVpnServersStatusDown: "Disabled",
        internalVpnServersStatusMissing: "Missing",
        internalVpnServersStatusUnknown: "Unknown",
        internalVpnServersMissingHint:
          "This policy is saved, but the interface is currently unavailable. It will not be removed automatically.",
        internalVpnServersConfirmationAriaLabel:
          "Confirm {{server}} as an internal VPN server",
        internalVpnServersToggleAriaLabel:
          "Process clients of {{server}} through keen-pbr-sb",
        internalVpnServersInheritAriaLabel:
          "Return {{server}} to the inherited policy",
        internalVpnServicesTitle:
          "L2TP, IKEv1/IKEv2, SSTP and OpenConnect servers",
        internalVpnServicesDescription:
          "These servers have no dedicated Linux interface while idle. keen-pbr-sb safely identifies them by fresh KeeneticOS client pools without treating ordinary LAN traffic as VPN traffic.",
        internalVpnServicesEmptyTitle:
          "No supported server with a client pool found",
        internalVpnServicesEmptyDescription:
          "The current KeeneticOS configuration has no enabled supported server with a valid client address pool.",
        internalVpnServicesLoadingTitle: "Loading KeeneticOS servers",
        internalVpnServicesLoadingDescription:
          "Waiting for the current L2TP, IKEv1/IKEv2, SSTP and OpenConnect configuration. Saved policies remain unchanged.",
        internalVpnServicesUnavailableTitle:
          "Server configuration is unavailable",
        internalVpnServicesUnavailableDescription:
          "KeeneticOS did not provide a fresh authoritative server configuration. New switches are temporarily disabled.",
        internalVpnServicesStaleTitle:
          "Showing the last known server configuration",
        internalVpnServicesStaleDescription:
          "A fresh KeeneticOS response is unavailable. A saved policy can be returned to inherited behavior, but new changes are disabled.",
        internalVpnServicesLoadErrorTitle:
          "Could not load servers with client pools",
        internalVpnServicesLoadErrorDescription:
          "Check keen-pbr-sb access to NDMS. Saved policies are never removed automatically.",
        internalVpnServicesProcessLabel: "Through keen-pbr-sb",
        internalVpnServicesInheritLabel: "Inherit",
        internalVpnServiceNames: {
          l2tp: "L2TP/IPsec VPN server",
          ikev1: "IKEv1/IPsec VPN server",
          ikev2: "IKEv2/IPsec VPN server",
          sstp: "SSTP VPN server",
          openconnect: "OpenConnect VPN server",
        },
        internalVpnServicesStatusEnabled: "Enabled",
        internalVpnServicesStatusDisabled: "Disabled",
        internalVpnServicesStatusMissing: "Missing",
        internalVpnServicesPoolLabel: "Client pool",
        internalVpnServicesBoundInterfaceLabel: "Bound to",
        internalVpnServicesUnavailableHint:
          "Changes are disabled until the server is enabled and its client pool is confirmed by a fresh KeeneticOS response.",
        internalVpnServicesToggleAriaLabel:
          "Process clients of {{server}} through keen-pbr-sb",
        internalVpnServicesInheritAriaLabel:
          "Return {{server}} to the inherited policy",
      },
      autoupdate: {
        scheduleHint: "How often to check the remote lists for updates.",
        schedule: {
          hourly: "Every hour",
          daily: "Every day",
          weekly: "Every week",
          monthly: "Every month",
          custom: "Custom schedule (cron)",
          atHour: "at {{hour}}:00",
          dayOfMonth: "on day {{day}}",
          weekdays: {
            sunday: "On Sundays",
            monday: "On Mondays",
            tuesday: "On Tuesdays",
            wednesday: "On Wednesdays",
            thursday: "On Thursdays",
            friday: "On Fridays",
            saturday: "On Saturdays",
          },
        },
        title: "URL list refresh",
        description:
          "Schedule and global download route chain for remote lists.",
        enabledLabel: "Enable lists autoupdate",
        enabledHint:
          "Automatically download the latest version of your remote lists and update routing when they change.",
        cronLabel: "Refresh schedule",
        cronHintPrefix: "How often to check for updates. Uses cron format. Use",
        cronHintSuffix: "for help.",
        openInGuru: "Open in Crontab Guru",
        routeTitle: "Global download route",
        routeDescription:
          "Used by URL lists by default. An individual list can override this chain.",
        inheritedListsCount:
          "URL lists currently inheriting this chain: {{count}}.",
      },
      softwareUpdate: {
        downloadPath: "Download updates through",
        routerPath: "Ordinary router path",
        saveDownloadPath: "Save download path",
        downloadPathHint:
          "If the selected VPN or group is unavailable, the download will not start. There is no automatic fallback to the ordinary path. DNS queries still use the router DNS.",
        downloadPathFailed:
          "Could not read or save the download path. Check the service and try again. The installed package has not changed.",
        downloadChoicesUnavailable:
          "Could not load VPNs and groups. The download path has not changed. Try again, or select the ordinary router path and save your choice.",
        channel: "Update channel",
        stableChannel: "Stable (main)",
        alphaChannel: "Alpha",
        saveChannel: "Save channel",
        switchAvailable: "Channel switch available",
        channelHint:
          "Choosing a channel does not install an update or change VPN or DNS settings.",
        alphaWarning:
          "Alpha contains test builds and may have bugs. Save a backup before installing.",
        channelSaveFailed:
          "Could not save the channel. Check its current value before trying again.",
        source: "Source",
        channelSwitchPending:
          "Channel saved. The installed package has not changed. Install the selected channel's release separately to switch.",
        downgradeBlocked:
          "The selected channel offers an older version. The panel does not downgrade: wait for a newer release or use a verified rollback with its matching configuration.",
        cancel: "Cancel",
        rollbackConfirmTitle: "Restore the previous keen-pbr-sb version?",
        rollbackConfirmHint:
          "The saved IPK and the configuration that came with it will be installed. The current package stays available to roll forward again.",
        rollbackConfirmAction: "Restore the previous IPK",
        rollbackButton: "One-click rollback",
        rollbackUnavailable: "Rollback is not available",
        rollbackReasonRecoveryPending:
          "An interrupted update is still being recovered. Finish recovery before counting on a rollback.",
        rollbackReasonRecoveryUnknown:
          "The rescue store cannot say what is installed. Run rescue recovery before relying on a rollback.",
        rollbackReasonHelperMissing:
          "The rescue helper is not installed, so there is nothing here to restore with.",
        rollbackReasonNeverCaptured:
          "No previous package has been saved yet. Only an update started from this panel saves one, so a package installed with opkg leaves nothing to roll back to.",
        rollbackReasonPackageUnverified:
          "The saved previous package does not match its checksum and will not be installed.",
        rollbackReasonSnapshotUnverified:
          "The configuration saved alongside the previous package is incomplete, so restoring it would not reproduce that version.",
        rollbackStarting: "Restoring the previous package",
        rollbackFailed: "Could not start the package rollback",
        operationFailed:
          "The operation could not be completed. Check the current version before trying again.",
        progressUnavailable:
          "Update progress is unavailable. The panel will keep checking automatically.",
        downloadBackup: "Download backup",
        backupFailed:
          "Could not download the backup. The update was not started.",
        reconnecting:
          "Reconnecting to the panel to check update progress. Do not start the update again.",
        admissionUnknown:
          "Checking whether the update started. Do not start it again.",
        resultUnknown:
          "The update result could not be confirmed yet. Check its status again or reopen the panel later. Do not start the installation again.",
        checkProgress: "Check status",
        stopMonitoring: "Stop monitoring",
        stopMonitoringHint: "This does not stop the update on the router.",
        progressLabel: "Update progress",
        inProgress: "Update in progress",
        title: "keen-pbr-sb update",
        description:
          "Checks the latest release in the selected channel, its signature and checksums. Updates the IPK while preserving settings, VPNs, proxies, and the panel account.",
        current: "Installed",
        latest: "Latest release",
        check: "Check for updates",
        checking: "Checking…",
        availableToast: "Update {{version}} is available.",
        install: "Install update",
        running:
          "During the update, the panel, routing and DNS may be temporarily unavailable. The panel will reconnect automatically.",
        upToDate: "The latest published version is installed.",
        newerThanPublished:
          "The installed version is newer than the latest published release. A downgrade will not be offered.",
        changesTitle: "What changed in {{version}}",
        changesRange: "Changes from {{current}} to {{version}}",
        partialHistory:
          "Only some changes are shown. See the full changelog for more entries.",
        noNewChanges: "No additional changes are listed for these versions.",
        releaseNotesMissing:
          "The changes between these versions could not be determined. See the full changelog.",
        releasePage: "Release page",
        fullChangelog: "Full changelog",
        confirm:
          "Install keen-pbr-sb {{version}}? Routing services and the web UI will restart briefly. Review the changes on this page before continuing.",
        result: "Update log",
        waitingForLog: "Update started; waiting for the first log lines…",
        checkFailed: "Could not check for updates.",
        cachedResult:
          "GitHub is temporarily unavailable. Showing the last saved data.",
        unavailableValue: "check unavailable",
        startFailed: "Could not start the update.",
      },
      advanced: {
        title: "Advanced routing settings",
        description:
          "Advanced settings - only change these if you know what you're doing.",
        ppeDeoffloadModeLabel: "Selective hardware acceleration visibility",
        ppeDeoffloadModeHint:
          "Automatic mode acts only when the full live Keenetic PPE contract is proven and nfqws2 is actively inspecting traffic. Passing those conditions does not by itself mean the rule is active; the Diagnostics card reports the verified runtime state. The system-wide hardware acceleration switch is never changed.",
        ppeDeoffloadModeOptions: {
          off: "Off (safe default)",
          auto: "Automatic when supported",
        },
        ppeDeoffloadQuicEnabledLabel: "Also cover QUIC (UDP/443 only)",
        ppeDeoffloadQuicEnabledHint:
          "Applies only in automatic mode. High UDP and WebRTC ports are never added by this option.",
        reconnectUnmarkedFlowsOnRoutingChangeLabel:
          "Reconnect direct flows after routing changes",
        reconnectUnmarkedFlowsOnRoutingChangeHint:
          "This is the master switch for reconnection after routing changes. When disabled, both regular reconnection of direct flows and enhanced reconnection for the lists below are turned off; old flows wait for conntrack to expire naturally.",
        reconnectOwnedFlowsOnRoutingChangeListsLabel:
          "Lists for enhanced reconnection",
        reconnectOwnedFlowsOnRoutingChangeModeLabel:
          "Enhanced reconnection mode",
        reconnectOwnedFlowsOnRoutingChangeModeOptions: {
          automatic: "Automatic (recommended)",
          manual: "Manual",
        },
        reconnectOwnedFlowsOnRoutingChangeListsHint:
          "WhatsApp/UDP can otherwise keep using the old path. When this setting is not specified, the catalog-installed WhatsApp list is selected automatically. An active call may reconnect once when the route actually switches after a successful route or list change. Only flows owned by the selected lists are terminated: foreign marks and services outside those lists are left untouched, and no global conntrack flush is performed.",
        reconnectOwnedFlowsOnRoutingChangeListsAddAction: "Add a list",
        reconnectOwnedFlowsOnRoutingChangeListsNoAvailable:
          "All available lists have been added",
        reconnectOwnedFlowsOnRoutingChangeListsEmptyTitle: "No lists selected",
        reconnectOwnedFlowsOnRoutingChangeListsEmptyDescription:
          "Select the lists whose connections should use enhanced reconnection.",
        reconnectOwnedFlowsOnRoutingChangeListsRecommended:
          "Automatic recommendation: WhatsApp",
        reconnectOwnedFlowsOnRoutingChangeListsAutomaticStatus:
          "WhatsApp is currently selected automatically. Changing the selection turns it into an explicit setting.",
        reconnectOwnedFlowsOnRoutingChangeListsAutomaticUnavailableStatus:
          "Automatic mode is active, but no catalog-installed WhatsApp list was found.",
        reconnectOwnedFlowsOnRoutingChangeListsOptOutStatus:
          "Explicit opt-out is saved: enhanced reconnection is disabled for all lists.",
        reconnectOwnedFlowsOnRoutingChangeListsExplicitStatus:
          "This is an explicit selection. Removing every list saves an explicit opt-out.",
        reconnectOwnedFlowsOnRoutingChangeListsDisabledStatus:
          "The master switch is off, so enhanced reconnection is disabled for the selected lists.",
        metaUdp443PolicyLabel: "Meta and WhatsApp transport",
        metaUdp443PolicyHint:
          "Applies automatically to all local clients routed through the active packaged Meta/WhatsApp IP companion. On iptables, each rate-limited action affects only one exact tiny idle TCP/443 flow; shared Meta ranges mean this can also reconnect an idle Instagram flow.",
        metaUdp443AndroidBackgroundTitle:
          "Messages arrive only after opening WhatsApp?",
        metaUdp443AndroidBackgroundDescription:
          "In Android settings, set WhatsApp battery use to Unrestricted, allow background data (including while Data Saver is on), and remove it from any sleeping-apps list. The exact wording differs between manufacturers. Keep Balanced selected: router transport settings cannot wake an app suspended by Android.",
        metaUdp443PolicyOptions: {
          balanced: "Balanced (recommended)",
          messagesFirst: "Messages first (TCP)",
        },
        metaUdp443PolicyWarningTitle:
          "Experimental: message delivery may also become less reliable",
        metaUdp443PolicyWarningDescription:
          "This experimental mode rejects only UDP/443 to the packaged Meta/WhatsApp IP companion on one unambiguous active keen-pbr-sb route. Affected clients may then use TCP for messages and media. This may improve initial delivery, but live Android testing also showed later WhatsApp sessions stalling without sending message data. Balanced remains recommended; return to it if messages stay at zero ticks. Instagram and other Meta services in the same IP ranges are also affected. The call notification may appear immediately, but audio may take 10–20 seconds to start. This policy does not block UDP/3478, UDP/5349, or P2P/high-port media. For now, disable IPv6 routing before enabling this mode because the packaged companion has no verified authoritative IPv6 coverage.",
        fwmarkStartLabel: "Firewall mark starting value",
        fwmarkStartHint:
          "The starting fwmark assigned to your first route. Each additional route gets the next value in the range.",
        fwmarkMaskLabel: "Firewall mark mask",
        fwmarkMaskHintPrefix:
          "Bitmask defining which bits are used for fwmarks. Must be a continuous block of hex",
        fwmarkMaskHintSuffix: "digits, e.g.",
        tableStartLabel: "IP routing table starting value",
        tableStartHint:
          "The routing table ID assigned to your first route. Each additional route gets the next ID.",
        ipsetHashsizeLabel: "IPSet hash table size",
        ipsetHashsizeHint:
          "Optional for iptables. Leave empty for 1024. Changing it recreates keen-pbr IP sets and clears addresses learned by dnsmasq.",
        ipsetMaxelemLabel: "IPSet maximum elements",
        ipsetMaxelemHint:
          "Optional for iptables. Leave empty for 65536. Increase it for very large lists; changing it recreates keen-pbr IP sets and clears addresses learned by dnsmasq.",
      },
      actions: {
        saving: "Saving...",
        save: "Save",
      },
    },
    dnsServers: {
      sections: {
        servers: {
          title: "Servers",
          description:
            "Choose DNS servers for general queries or pin individual domains in the server editor.",
        },
      },
      title: "DNS Servers",
      searchPlaceholder: "Search by name, address, domain or route",
      domainBindings: "Domains: {{domains}}",
      description: "DNS servers used to look up website addresses.",
      fallbackSaved: "DNS server order for general queries saved to the draft",
      keeneticAddress: "Keenetic built-in DNS",
      actions: {
        add: "Add DNS server",
      },
      empty: {
        title: "No DNS servers yet",
        description: "Add a DNS server to look up website addresses.",
      },
      loadErrorDescription:
        "We can't load DNS servers right now. Try refreshing the page.",
      headers: {
        name: "Name",
        address: "Address",
        outbound: "Route",
        actions: "Actions",
      },
      delete: {
        confirmWithReferences:
          'DNS server "{{serverTag}}" is currently used by {{count}} rule(s){{fallbackSuffix}}.\nDelete and automatically remove those references?',
        fallbackSuffix: " and as fallback",
      },
      deleteDialog: {
        title: "Delete DNS servers?",
        description:
          "Confirming this operation will make the following changes:",
        confirm: "Delete",
        items: {
          serverPrefix: "DNS server",
          serverSuffix: "will be deleted.",
          dnsRule: "DNS rule “{{name}}” will be deleted.",
          dnsRuleNarrowed:
            "DNS rule “{{name}}” will keep its remaining servers.",
          domains:
            "Domain bindings to this server will be removed: {{domains}}.",
          fallback: "The DNS server list for general queries will change.",
        },
      },
      bulk: {
        selected: "{{count}} selected",
        delete: "Delete selected",
        enableAction: "Enable",
        disableAction: "Disable",
        confirmSetEnabled:
          "{{action}} the selected rules ({{count}})? The draft will change only after confirmation.",
        confirmDelete:
          "Delete DNS servers {{tags}}?\nAutomatically remove stale references?",
      },
      none: "none",
    },
    dnsServerUpsert: {
      createTitle: "Create DNS server",
      editTitle: "Edit DNS server",
      missingCardDescription: "The requested DNS server could not be found.",
      missingCardTitle: "Missing DNS server",
      missingDescription:
        "Return to the DNS servers table and choose a valid entry.",
      back: "Back to DNS servers",
      description:
        "Select this server for specific DNS rules or for general DNS queries.",
      cardDescription:
        "Choose a ready-made provider or enter your own DNS server address.",
      editCardTitle: "Edit {{tag}}",
      presets: {
        label: "DNS provider",
        custom: "Custom server",
        includeBackup: "Add the backup server",
        includeBackupHint:
          "Server {{address}} will be added with the same domain bindings. If it already exists, its bindings will be extended.",
        backupDisplayName: "{{name}} - backup",
        saveCustom: "Save as a custom template",
        saveCustomHint:
          "The template is stored in the keen-pbr-sb configuration and included in backups.",
      },
      fields: {
        displayName: "Name",
        displayNamePlaceholder: "For example, Home DNS",
        displayNameHint:
          "This name is shown in the interface. The technical identifier is generated automatically.",
        tag: "Name",
        tagHint: "A short name for this server, used in DNS rules.",
        technicalId: "Technical ID",
        technicalIdCreateHint:
          "Generated automatically. Change it only when compatibility with an existing configuration requires it.",
        technicalIdEditHint:
          "Stable identifier used by DNS rules; it cannot be changed after creation.",
        type: "DNS type",
        typeHint:
          "Keenetic reuses the router's current built-in DNS. Plaintext DNS uses a manually entered IP address.",
        typeOptions: {
          keenetic: "Keenetic DNS",
          static: "Plaintext DNS",
        },
        keeneticNotice: {
          legacy:
            "This is an existing Keenetic built-in DNS entry. It is preserved unchanged for compatibility.",
          description:
            "Configure DNS servers in the Keenetic web interface for this mode.",
          openLink: "Go to settings",
          navigation:
            "Go to Network Rules -> Internet safety -> DNS Configuration (Russian UI: Сетевые правила -> Интернет-фильтры -> Настройка DNS).",
          dotDohOnly:
            "If any DoT or DoH servers are configured there, only those servers will be used.",
        },
        address: "Address",
        addressPlaceholder: "1.1.1.1 or [2606:4700::1111]:53",
        addressHint:
          "The server's IP address, e.g. `1.1.1.1` or `[2606:4700::1111]:53`.",
        domains: "Use for domains",
        domainsPlaceholder: "youtube.com\ngooglevideo.com",
        domainsHint:
          "Optional. Separate domains with commas or new lines, without https:// or paths. Bindings include subdomains and take precedence over list-based DNS rules. Traffic routes stay unchanged.",
        domainsPreview: "Domains and their subdomains: {{domains}}",
        secondaryAddress: "Template backup address",
        secondaryAddressPlaceholder: "For example, 1.0.0.1",
        secondaryAddressHint:
          "Optional IPv4 address. It can be created as a backup DNS server in the same change.",
        detour: "Make requests via route",
        detourEmpty: "Not selected",
        detourPlaceholder: "Optional route tag",
        detourHint:
          "Optional: send DNS queries for this server through a specific route (e.g. a VPN).",
      },
      validation: {
        displayNameRequired: "Enter a readable DNS server name.",
        displayNameTooLong: "The name must not exceed 80 characters.",
        tagRequired: "Name is required.",
        tagUnique: "Name must be unique.",
        typeRequired: "DNS type is required.",
        addressRequired: "Address is required.",
        addressInvalid:
          "Address must be a valid IPv4/IPv6 value with an optional port.",
        domainsInvalid:
          "Check the domains: use names such as example.com, without https://, paths or IP addresses. Use punycode (xn--…) for international names.",
        templateAddressInvalid:
          "A saved template requires a valid IPv4 address without a port.",
        templateInvalid:
          "The template could not be saved. Check its name, IPv4 addresses, and the number of saved templates.",
      },
      actions: {
        create: "Create DNS server",
        save: "Save DNS server",
      },
    },
    setupWizard: {
      title: "Setup wizard",
      setUpLater: "Set up later",
      description:
        "Connect a VPN, choose services and check the result. Settings are saved when you press action buttons; opening the wizard changes nothing.",
      steps: {
        connection: "Connection",
        services: "Services",
        done: "Done",
      },
      connection: {
        title: "Step 1. Connect a VPN",
        description:
          "Choose a file or paste your connection details. The panel creates the VPN and its route, then lets you choose which services to send through it.",
        defaultName: "My VPN",
        previewDetails: "Connection details",
        fileHint:
          "Choose a .conf or .vpn file from your VPN provider. You can also paste its contents in the Connection link tab.",
        nameHint:
          "This name will appear in the panel. Keep it or enter your own.",
        geoAuto: "Detect from the server",
        nativeOnlyPlaceholder: "vpn://…  [Interface]…",
        nativeOnlyHint:
          "Paste an Amnezia vpn:// link or a WireGuard / AmneziaWG configuration. Install sing-box first to use other links.",
        singBoxRequired:
          "This format needs sing-box. Install it above or choose a WireGuard / AmneziaWG configuration.",
        finishingImport:
          "Finishing the VPN route connection. The wizard will continue automatically; do not import the VPN again.",
        completionPaused:
          "The VPN route connection could not be completed. Retry to continue from the saved step without importing the VPN again.",
        saveHint:
          "You can change the name and leave the country hidden. The route is created automatically with the VPN.",
        countryRequired: "Choose a country or select the option to hide it.",
        otherImport: "Import another VPN or a subscription",
        otherImportHint:
          "For WireGuard, AmneziaWG, a file or a subscription, open the regular import. Then return to the wizard and select the created route below.",
        linkLabel: "Connection link",
        linkHint:
          "Links like vless://, vmess://, trojan://, ss://, hy2:// work — your VPN provider issues them.",
        nameLabel: "Name",
        namePlaceholder: "For example, Netherlands — primary",
        create: "Create the tunnel and route",
        creating: "Creating…",
        existingHint:
          "Already have a configured tunnel or route? You can point services at it.",
        existingLabel: "Existing route",
        existingPlaceholder: "Select a route…",
        useExisting: "Use the selected one",
        inventoryLoading: "Loading the current tunnels and routes…",
        inventoryErrorTitle: "The wizard could not be prepared",
        inventoryUnavailable:
          "The tunnels and routes could not be loaded. Retry loading to continue setup.",
      },
      services: {
        title: "Step 2. What goes through the VPN",
        dnsHint:
          "For domain lists, the wizard uses a suitable DNS server or creates one together with the rules. Other DNS settings stay unchanged.",
        description:
          "Tick the services — their traffic goes through “{{name}}”. The panel creates and applies the lists and rules itself; everything else stays direct.",
        loading: "Loading the catalogue…",
        catalogErrorTitle: "The catalogue could not be loaded",
        catalogUnavailable:
          "Check that the service is available and try again. The tunnel and route created in step one are already saved.",
        empty:
          "The catalogue is empty or unavailable. Skip this step — lists can be added later from the list catalogue.",
        selectionInvalid:
          "This combination cannot be set up in one step — pick services without blocking tiles.",
        configUnavailable:
          "Could not reload the active configuration before preview.",
        draftBlocked:
          "Discard or apply the existing configuration draft before using quick setup.",
        warningsTitle: "Review the warnings before setting up",
        acceptWarnings: "I understand, continue",
        applying: "Setting up…",
        route: "Route the selected ({{count}})",
        skip: "Skip",
      },
      done: {
        title: "Setup complete",
        summary:
          "Settings are saved and applied. {{count}} services are configured for “{{name}}”. Now check that a site opens.",
        summaryNoLists:
          "The route “{{name}}” is ready. Services can be added later from the list catalogue.",
        openDashboard: "Open dashboard",
        openTunnels: "Open VPN and proxies",
        openRules: "Open routing rules",
        checkSite: "Check a site",
        checkHint:
          "Enter a site from a selected list to see its route and availability. Saving settings alone does not confirm that the site opens.",
        openDns: "Open DNS servers",
        openCatalog: "Open list catalogue",
      },
    },
    routingRules: {
      title: "Routing rules",
      searchPlaceholder: "Search by name, condition or route",
      reorderPausedBySearch:
        "Reordering is paused while a search is active; clear the query to drag rules again.",
      description:
        "Rules that decide which route handles matching traffic. Evaluated top to bottom.",
      unnamed: "Unnamed",
      actions: {
        reorder: "Drag to reorder",
        addRule: "Add routing rule",
        saveChanges: "Save changes",
        enableRule: "Enable rule",
        disableRule: "Disable rule",
      },
      messages: {
        saved: "Routing rules staged. Apply new config to persist them.",
      },
      bulk: {
        selected: "{{count}} selected",
        enable: "Enable selected",
        disable: "Disable selected",
        enableAction: "enable",
        disableAction: "disable",
        delete: "Delete selected",
        confirmSetEnabled:
          "{{action}} the selected rules ({{count}})? The draft will change only after confirmation.",
        confirmDelete:
          "Delete {{count}} routing rule(s)? You can cancel before saving.",
      },
      empty: {
        title: "No routing rules yet",
        description:
          "Add a routing rule to direct matching traffic to a route.",
      },
      headers: {
        enabled: "On",
        order: "Order",
        orderShort: "#",
        name: "Name",
        criteria: "Match",
        outbound: "Route",
        runtime: "Runtime",
        actions: "Actions",
      },
      criteriaLabels: {
        lists: "Lists",
        proto: "Proto",
        dscp: "DSCP",
        sourceIp: "Source IP",
        destinationIp: "Destination IP",
        sourcePort: "Source port",
        destinationPort: "Destination port",
      },
    },
    routingRuleUpsert: {
      delete: {
        title: "Delete this routing rule?",
        description:
          "The rule stops applying. Lists, routes and DNS rules stay as they are - nothing references a routing rule.",
        confirm: "Delete rule",
      },
      createTitle: "Create routing rule",
      editTitle: "Edit routing rule",
      editCardTitle: "Edit {{name}}",
      description: "This rule directs matching traffic to the specified route.",
      cardDescription:
        "Choose lists and a route, then optionally narrow by protocol, ports, and addresses.",
      simpleCardDescription:
        "Choose a list and a route. That is enough for a working rule; optional match conditions stay in the advanced editor.",
      advancedConditionsPresent:
        "This rule already has additional conditions. They will be preserved; open the advanced editor to review or change them.",
      messages: {
        deleted:
          "Routing rule removed from the draft. Apply the new config to make the change take effect.",
        saved: "Routing rule staged. Apply new config to persist it.",
      },
      missing: {
        cardDescription: "The requested routing rule could not be found.",
        cardTitle: "Missing routing rule",
        description:
          "Return to the routing rules table and choose a valid entry.",
        back: "Back to routing rules",
      },
      validation: {
        displayNameRequired: "Enter a readable rule name.",
        displayNameTooLong: "The name must not exceed 80 characters.",
        technicalIdRequired: "Technical ID is required.",
        duplicateTechnicalId:
          'A rule with technical ID "{{id}}" already exists.',
        atLeastOneCondition:
          "Specify at least one condition: list, DSCP, source/destination address, or source/destination port.",
        dscpRange: "DSCP must be an integer between 1 and 63.",
        outboundRequired: "A route is required.",
      },
      actions: { create: "Create rule", save: "Save rule" },
      fields: {
        displayName: "Name",
        displayNameHint: "A readable rule name shown throughout the interface.",
        technicalId: "Technical ID",
        technicalIdHint:
          "A stable internal identifier. It is generated automatically and only needs manual control for exact integrations.",
        lists: "Lists",
        listsPlaceholderDescription:
          "Add one or more configured list names to match for this rule.",
        noListsSelected: "No lists selected",
        listsHint: "Choose which of your lists this rule applies to.",
        selectInstalledList: "Select an installed list",
        openLists: "Go to lists",
        proto: "Proto",
        any: "Any",
        anyLower: "any",
        protocol: "Protocol",
        protoHint: "Filter by protocol (TCP, UDP, etc.). Leave empty for any.",
        dscp: "DSCP",
        dscpHint: "Match packets with this DSCP tag. Leave empty for any.",
        sourcePort: "Source port",
        destinationPort: "Destination port",
        sourcePortHint:
          "Source port(s). Comma-separated, ranges allowed. Prefix `!` to negate.",
        destinationPortHint:
          "Destination port(s). Comma-separated, ranges allowed. Prefix `!` to negate.",
        sourceAddresses: "Source addresses",
        destinationAddresses: "Destination addresses",
        sourceAddressHint:
          "Source IP/CIDR. Comma-separated. Prefix `!` to negate.",
        destinationAddressHint:
          "Destination IP/CIDR. Comma-separated. Prefix `!` to negate.",
        outbound: "Route",
        selectOutbound: "Select route",
        configuredOutbounds: "Configured routes",
        outboundHint: "Which route should handle matching traffic.",
      },
      placeholders: {
        dscp: "46",
        sourcePort: "80,443 or 10000-20000",
        destinationPort: "443 or !53,123",
        sourceAddresses: "192.168.1.10,10.0.0.0/8",
        destinationAddresses: "2001:db8::1 or !203.0.113.0/24",
      },
    },
    rules: {
      title: "Routing rules",
      description:
        "Where traffic goes, by lists and conditions. A list's DNS server is assigned in the list editor.",
      tabs: {
        ariaLabel: "Rule sections",
        routing: "Routing",
        dns: "DNS",
      },
    },
    routesAndTunnels: {
      otherRoutes: {
        title: "Other routes",
        description:
          "Routes without a tunnel of their own: to firmware interfaces or other packages. This block is usually empty.",
      },
      title: "VPN, proxies, groups",
      description:
        "How traffic leaves the router: VPN and proxies, router interfaces, groups and system destinations.",
      tabs: {
        ariaLabel: "VPN, proxy and group sections",
        tunnels: "VPN and proxies",
        interfaces: "Routes",
        failover: "Groups",
        system: "System",
      },
    },
    outbounds: {
      plain: {
        interface: "Traffic leaves through {{name}}",
        urltest: "A group automatically switches to a working tunnel",
        table: "Traffic goes straight through the provider, past the tunnels",
        blackhole: "Connections are not let out",
        ignore: "Traffic passes without changing its route",
      },
      interfaceSubline: "interface {{name}}",
      interfaceMissing: "Interface not found",
      usage: {
        none: "Nothing uses this",
        some: "Lists sent here: {{lists}}, rules: {{rules}}",
      },
      groups: {
        interfaces: "Tunnels and interfaces",
        failover: "Groups",
        system: "System routes",
      },
      split: {
        working: "Working",
        broken: "Not working: interface not found",
        brokenDescription:
          "These routes point at an interface that no longer exists. Traffic will not go through them: the tunnel was deleted or renamed. Open the route and pick an existing interface, or delete the entry.",
      },
      groupsEmpty: {
        interfaces: "No tunnels or interfaces have been added yet.",
        failover: "No groups have been configured yet.",
        system: "No system routes have been configured yet.",
      },
      tabs: {
        ariaLabel: "Route and group sections",
      },
      title: "Routes and groups",
      description:
        "Traffic destinations: tunnels and interfaces, tunnel groups, and system routes.",
      actions: {
        new: "Add route or group",
        newGroup: "Add group",
      },
      bulk: {
        selected: "{{count}} selected",
        delete: "Delete selected",
        confirmDelete:
          "Delete {{count}} route(s) or group(s)? Dependencies are not validated until save.",
      },
      deleteDialog: {
        title: "Delete routes or groups?",
        description:
          "Confirming this operation will make the following changes:",
        confirm: "Delete",
        items: {
          outboundPrefix: "Route",
          outboundSuffix: "will be deleted.",
          dependentOutboundPrefix: "Dependent group",
          dependentOutboundSuffix: "will be deleted.",
          routingRule: "Routing rule “{{name}}” will be removed.",
          routingRuleFallback:
            "Rule “{{name}}” will be kept without a fallback. If its primary VPN fails, new connections matching this rule will be blocked.",
          ruleDetail: "{{label}}: {{value}}",
          dnsDetour: 'DNS server "{{server}}" will be changed.',
          listDownloadRoutes:
            'List "{{list}}" download routes will be changed.',
          globalListRefreshRoutes:
            "The global URL list refresh routes will be changed.",
          downloadRoutes: "Download routes",
          urltestGroupChanged:
            'Tier #{{group}} in group "{{outbound}}" will be changed.',
          urltestGroupRemoved:
            'Tier #{{group}} in group "{{outbound}}" will be deleted.',
          groupOutbounds: "Group routes",
        },
      },
      empty: {
        title: "No routes or groups yet",
        description: "Add a route or group to start building routing behavior.",
      },
      headers: {
        tag: "Name",
        type: "Source",
        summary: "Details",
        purpose: "What it does",
        memberChain: "Switchover order",
        usedBy: "Used by",
        runtime: "Runtime",
        actions: "Actions",
      },
      summary: {
        interface: "ifname={{value}}",
        gateway4: "gateway4={{value}}",
        gateway6: "gateway6={{value}}",
        table: "table={{value}}",
        urltest: "routes={{value}}",
      },
      messages: {
        missingReference:
          'Route "{{outbound}}" references missing route "{{referenced}}".',
      },
      brokenReferences: {
        title: "The configuration contains broken references",
      },
    },
    outboundUpsert: {
      createTitle: "Create route or group",
      editTitle: "Edit route or group",
      createGroupTitle: "Create group",
      editGroupTitle: "Edit group",
      groupCardDescription:
        "A group combines several tunnels and automatically switches to a working one.",
      editCardTitle: "Edit {{tag}}",
      description:
        "A route can use a network interface, an existing routing table, or a tunnel group that picks a working tunnel by itself.",
      cardDescription: "Configure a route, system action, or group.",
      missing: {
        cardDescription: "The requested route or group could not be found.",
        cardTitle: "Missing route",
        description: "Return to Routes and groups and choose a valid entry.",
        back: "Back to routes",
      },
      actions: { create: "Create route", save: "Save route" },
      common: {
        noExtraFields:
          "No additional fields are required for this type beyond the route tag.",
      },
      fields: {
        displayName: "Name",
        displayNameHint:
          "A readable route or group name shown throughout the interface.",
        technicalId: "Technical ID",
        technicalIdHint:
          "A stable internal identifier used by rules and references. It is generated automatically.",
        tag: "Technical ID",
        tagHint:
          "A unique name for this route. Referenced in traffic rules and groups.",
        type: "Type",
        outboundTypes: "Route types",
        typeOptions: {
          interface: "Interface",
          table: "Routing table",
          urltest: "Tunnel group (auto-select)",
          blackhole: "Blackhole",
          ignore: "Ignore",
        },
      },
      interface: {
        title: "Interface settings",
        description:
          "Set the egress interface and optional IPv4/IPv6 gateways for this route.",
        interface: "Interface",
        interfacePlaceholder: "Select or type an interface",
        interfaceHint: "Egress interface name, e.g. `tun0`, `eth0`, `wg0`.",
        gateway: "Gateway (IPv4)",
        gatewayHint: "Optional IPv4 gateway for this route.",
        gateway6: "Gateway (IPv6)",
        gateway6Hint: "Optional IPv6 gateway for this route.",
      },
      table: {
        title: "Routing table settings",
        description: "Map this route to an existing kernel routing table.",
        field: "Table ID",
        hint: "Kernel routing table ID for this route.",
      },
      blackhole: {
        title: "Blackhole behavior",
        description:
          "Blackhole routes intentionally drop all matching traffic.",
      },
      ignore: {
        title: "Ignore behavior",
        description:
          "Ignore routes pass matching traffic through without policy-based routing changes.",
      },
      urltest: {
        groupsTitle: "Group members",
        groupsDescription:
          "Add VPNs or proxies in preference order. The selection policy is configured below.",
        groupTitle: "Tier {{index}}",
        groupDescription:
          "Tier {{index}} — VPNs and proxies in higher tiers are preferred; the next tier is used when the one above is unavailable.",
        groupWeight: "Tier weight",
        groupWeightHint:
          "Lower weights have higher priority. Leave empty to use the default weight of 1.",
        interfaceOutbounds: "VPN or proxy",
        addOutbound: "Add VPN or proxy",
        noInterfaceOutbounds: "No VPNs or proxies with a route found.",
        addInterfaceOutboundsFirst:
          "Create a route for at least one VPN or proxy first so the group has selectable targets.",
        addGroup: "Add tier",
        advancedTitle: "Advanced",
        advancedHint:
          "Availability probing, retries, and the circuit breaker. The defaults suit most setups.",
        probingTitle: "Probing and retries",
        probingDescription: "Availability probing and retries after failures.",
        selectionMode: "Selection mode",
        selectionModeOptions: {
          latency: "Lowest latency",
          priority: "Priority with return to primary",
        },
        selectionModeHints: {
          latency:
            "Selects the fastest healthy route and avoids switching while the difference remains within tolerance.",
          priority:
            "Always uses the first healthy route in the first healthy group and returns to it after recovery.",
        },
        conntrackOnSwitch: "Established connections on switch",
        conntrackOnSwitchOptions: {
          default: "Automatic (recommended)",
          preserve: "Keep on the previous route",
          delete_on_failure: "Reconnect only after failure",
          delete: "Reconnect through the new route",
        },
        conntrackOnSwitchHints: {
          default:
            "When a regular VPN fails, its established flows reconnect through the backup. Flows are not removed for a nested group.",
          preserve:
            "Existing flows stay on their original path while new flows use the selected route. This is the most conservative mode.",
          delete_on_failure:
            "When the selected exit fails, its flows are removed so applications reconnect through the backup. On return to the preferred exit, existing backup flows are preserved and only new flows use the preferred route.",
          delete:
            "After a successful switch, only flows owned by this group are removed so applications reconnect through the new route.",
        },
        probeUrl: "Probe URL",
        probeUrlHint:
          "The service fetches this URL at the configured interval to verify the interface is alive and measure latency.",
        interval: "Interval (ms)",
        intervalHint: "How often to request the Probe URL (in milliseconds).",
        probeTimeout: "Probe timeout (ms)",
        probeTimeoutHint:
          "Maximum time to wait for one probe attempt to complete.",
        tolerance: "Tolerance (ms)",
        toleranceHint:
          "Do not switch routes unless the latency difference exceeds this value. Prevents flapping.",
        retryAttempts: "Retry attempts",
        retryAttemptsHint:
          "Extra probe attempts before marking the route as failed.",
        retryInterval: "Retry interval (ms)",
        retryIntervalHint:
          "Delay between retries after a failed probe (in milliseconds).",
      },
      circuitBreaker: {
        title: "Circuit breaker - limit probing on persistent failure",
        description:
          "Prevents excessive probing when an interface or probe URL is persistently unavailable.",
        failures: "Failures before open",
        failuresHint: "Open the circuit after this many consecutive failures.",
        successes: "Successes to close",
        successesHint: "Successful probes required to close the circuit again.",
        timeout: "Open timeout (ms)",
        timeoutHint:
          "How long the circuit stays open before half-open probing begins (in ms).",
        halfOpen: "Half-open probes",
        halfOpenHint:
          "Number of probe attempts allowed during the half-open phase before the circuit fully closes or reopens.",
      },
      strictEnforcement: {
        label: "Kill-switch override",
        hint: "Override the global kill-switch setting for this route.",
        default: "Default (as in global config)",
        explanations: {
          default: "Use the global kill-switch setting.",
          enabled:
            "Enabled: if the interface goes down, traffic for this route is blocked instead of leaking directly through the WAN.",
          disabled:
            "Disabled: if the interface goes down, traffic may use another matching route, including the regular WAN.",
        },
      },
      validation: {
        displayNameRequired: "Enter a readable route name.",
        displayNameTooLong: "The name must not exceed 80 characters.",
        tagRequired: "Tag is required.",
        duplicateTag: 'Route tag "{{tag}}" already exists.',
        missingReference:
          'Route "{{outbound}}" references missing route "{{referenced}}".',
        groupRequired: "Add at least one group tier.",
        groupStepRequired: "Add a VPN or proxy to tier {{index}}.",
        groupDuplicate:
          'VPN or proxy "{{target}}" is already present in another tier.',
        groupMissingReference: 'Group member "{{target}}" no longer exists.',
        groupCycle:
          "Groups cannot reference each other in a cycle. Change the group members.",
        urlRequired: "Enter a probe URL.",
        urlHttpRequired: "The probe URL must start with http:// or https://.",
        integerRange: "Enter an integer from {{minimum}} through {{maximum}}.",
        conntrackNested:
          'This mode cannot be used with nested group "{{target}}". Choose Automatic or keep established connections.',
        conntrackShared:
          'VPN or proxy "{{target}}" is also used by another group. Choose Automatic, keep connections, or reconnect only after failure.',
        conntrackRoute:
          'VPN or proxy "{{target}}" is also used by a routing rule. Choose a less aggressive connection mode.',
        conntrackDns:
          'VPN or proxy "{{target}}" is also used by a DNS server. Choose a less aggressive connection mode.',
        conntrackList:
          'VPN or proxy "{{target}}" is also used to download lists. Choose a less aggressive connection mode.',
      },
    },
    dnsRules: {
      title: "DNS Rules",
      searchPlaceholder: "Search by name, list or DNS server",
      description:
        "Control which DNS server is used for domains in your lists.",
      actions: {
        add: "Add DNS rule",
        enableRule: "Enable rule",
        disableRule: "Disable rule",
      },
      bulk: {
        selected: "{{count}} selected",
        enable: "Enable selected",
        disable: "Disable selected",
        delete: "Delete selected",
        confirmDelete: "Delete {{count}} DNS rule(s)?",
      },
      messages: {
        saved: "DNS configuration staged. Apply new config to persist it.",
      },
      validation: {
        invalidFallback:
          "Primary DNS servers must reference existing server tags.",
        invalidFallbackChange:
          "Cannot change fallback while DNS rules are invalid.",
        invalidResult: "Cannot save because resulting DNS rules are invalid.",
      },
      fallback: {
        title: "Primary DNS servers",
        description:
          "DNS servers for queries that do not match a specific DNS rule, listed in your chosen order.",
        add: "Add primary DNS server",
        placeholderTitle: "No primary DNS servers selected",
        placeholderDescription:
          "Add one or more DNS servers in the order you want.",
        noneDefined: "No DNS servers defined on the DNS Servers page.",
        noneAvailable: "All DNS servers are already selected.",
      },
      empty: {
        title: "No DNS rules yet",
        description:
          "No rules yet - add a rule to route DNS lookups for specific lists through a chosen server.",
      },
      headers: {
        enabled: "On",
        name: "Name",
        criteria: "Match",
        serverTag: "DNS server",
        allowDomainRebinding: "Local addresses",
        actions: "Actions",
      },
      criteriaLabels: {
        lists: "Lists",
      },
      rebinding: {
        enabled: "Allowed",
        disabled: "Blocked",
      },
    },
    dnsRuleUpsert: {
      delete: {
        title: "Delete this DNS rule?",
        description:
          "Domains from its lists resolve the usual way again. The lists and DNS servers themselves stay as they are.",
        confirm: "Delete rule",
      },
      createTitle: "Create DNS rule",
      editTitle: "Edit DNS rule",
      editCardTitle: "Edit {{name}}",
      description:
        "This rule defines which DNS server to use for domains in a specific list.",
      cardDescription: "Set the list names and DNS server for this rule.",
      messages: {
        deleted:
          "DNS rule removed from the draft. Apply the new config to make the change take effect.",
        saved: "DNS rule staged. Apply new config to persist it.",
      },
      validation: {
        displayNameRequired: "Enter a readable DNS rule name.",
        displayNameTooLong: "The name must not exceed 80 characters.",
        technicalIdRequired: "Technical ID is required.",
        duplicateTechnicalId:
          'A DNS rule with technical ID "{{id}}" already exists.',
        duplicateId: "DNS rule technical IDs must be unique.",
        notFound: "The requested DNS rule was not found.",
        fixErrors: "Fix validation errors before saving.",
        serverRequired: "Select one or more DNS servers from the list.",
        listsRequired: "Rule must include at least one list.",
        unknownLists: "Unknown lists: {{lists}}",
        duplicate: "Duplicate rule entry.",
      },
      missing: {
        cardDescription: "The requested DNS rule could not be found.",
        cardTitle: "Missing DNS rule",
        description: "Return to DNS Rules and choose a valid entry.",
        back: "Back to DNS rules",
      },
      actions: { create: "Create rule", save: "Save rule" },
      fields: {
        displayName: "Name",
        displayNameHint:
          "A readable DNS rule name shown throughout the interface.",
        technicalId: "Technical ID",
        technicalIdHint:
          "A stable internal identifier. It is generated automatically and only needs manual control for exact integrations.",
        serverTag: "DNS server",
        selectServer: "Select DNS server",
        dnsServers: "DNS servers",
        serverSelectionHint:
          "With multiple servers, keen-pbr rotates between them and tries the next one on failure. The first server is not a permanent primary.",
        noServers: "No DNS servers defined on the DNS Servers page.",
        listNames: "Domain lists",
        allowDomainRebinding: "Allow domain rebinding for these domains",
        allowDomainRebindingHint:
          "Enable this only when you know this domain list points to internal services. Responses for matched domains will be allowed to contain internal/private IPs (for example 192.168.0.0/16, 10.0.0.0/8, and other local network ranges).",
        listPlaceholderDescription:
          "Choose which lists this rule applies to. Matching domains will use the selected DNS servers.",
        noListsSelected: "No lists selected",
        noLists:
          "No lists found. Please, create first filter on the Lists page.",
      },
    },
    lists: {
      title: "Lists",
      searchPlaceholder: "Search by name, source or rule",
      description:
        "Groups of domains and IP addresses you can use in your traffic and DNS rules.",
      actions: {
        new: "Add list",
        update: "Update",
        updateAll: "Update all",
        forceRefreshHint: "Download again, keeping the list-reduction check.",
      },
      empty: {
        title: "No lists yet",
        description:
          "Create your first list to use it in routing and DNS rules.",
      },
      headers: {
        name: "Name",
        type: "Source",
        stats: "Entries",
        rules: "Used in",
        actions: "Actions",
      },
      delete: {
        confirm: 'Delete list "{{name}}"?',
        confirmWithReferences:
          'Delete list "{{name}}" and remove its references from routing and DNS rules?',
      },
      deleteDialog: {
        title: "Delete lists?",
        description:
          "Confirming this operation will make the following changes:",
        confirm: "Delete",
        staged:
          "Safe deletion was staged as a draft. Review the changes, then apply them.",
        revisionChanged:
          "The configuration changed in the meantime. The impact was recalculated from fresh data — review it again.",
        referencesLabel: "What to do with dependencies",
        referencesRemoveOption: "Remove references and orphaned rules",
        referencesRemoveHint:
          "References to the deleted lists will be removed. Rules with no other match condition will be deleted so the draft remains valid.",
        referencesReplaceHint:
          "Every reference will be safely rebound to “{{name}}”. Duplicate references will be merged automatically.",
        items: {
          listPrefix: "List",
          listSuffix: "will be deleted.",
          routeRuleRemoved: "Routing rule “{{name}}” will be deleted.",
          routeRuleUpdated: "Routing rule “{{name}}” will be changed.",
          dnsRuleRemoved: "DNS rule “{{name}}” will be deleted.",
          dnsRuleUpdated: "DNS rule “{{name}}” will be changed.",
        },
      },
      bulk: {
        selected: "{{count}} selected",
        refreshSelected: "Update selected (URL)",
        deleteSelected: "Delete selected lists",
        confirmDeleteSimple: "Delete lists: {{names}}?",
        confirmDeleteWithRefs:
          "Delete lists: {{names}} and remove references from routing/DNS rules where needed?",
        noUrlBacked: "None of the selected lists are URL-backed.",
      },
      location: {
        inline: "Inline",
      },
      refresh: {
        draftBlocked: "Apply draft config before updating lists.",
        updateDisabled: "Apply the staged draft before refreshing",
      },
      rule: {
        configured: "Configured",
      },
      messages: {
        refreshedOne: "List refresh finished.",
        refreshedAll: "Lists refresh finished.",
        refreshUnconfirmed:
          "Could not confirm the list refresh. Check its status in the table.",
        refreshRequestFailed:
          "Could not refresh the list. Check the connection and try again.",
        refreshFailedOne:
          'List "{{names}}" was not updated. See logs for details.',
        refreshFailedMany:
          "{{count}} lists were not updated: {{names}}. See logs for details.",
        refreshFailedMore: "+{{count}} more",
      },
      shrink: {
        counts: "Entries: previously {{previous}} → received {{candidate}}.",
        kept: "The list became much smaller. The previous version remains in use.",
        accept: "Accept smaller list",
        pending: "Updating…",
        acceptHint:
          "Use this version instead of the previous one. If the server returns a different reduced version, a new comparison will be shown.",
      },
      lastUpdated: "Updated: {{value}}",
      lastRefreshFailed: "Update failed at {{value}}: {{message}}",
      lastRefreshFailedVia:
        "Update failed at {{value}} via {{detour}}: {{message}}",
      technicalId: "Technical ID: {{id}}",
      neverUpdated: "Never updated",
      noStats: "-",
      statsLoaded: "Downloaded",
      statsNotLoaded: "Not downloaded",
      statsLocalFile: "Local file",
      statsFileDomains: "Domains in file: {{count}}",
      statsInline: "In configuration: {{count}}",
      probeFileHint:
        "The probe adds these addresses automatically. You can remove them in Settings. Entries in the Domains / IP fields are stored separately.",
      statsParts: {
        domains: "Domains",
        ipv4: "IPv4",
        ipv6: "IPv6",
        empty: "Empty",
      },
      statsNotLoadedFailed:
        "The last download attempt failed - details are in the line under the list name.",
      source: {
        url: "From a link",
        file: "From a file",
        domains: "Domain list",
        ip_cidrs: "Address list",
        empty: "Empty",
      },
    },
    listUpsert: {
      shrinkPolicy: {
        title: "Smaller list updates",
        description:
          "These thresholds apply only to this URL source. If the list becomes much smaller, the previous version is kept; you can accept the new one on the Lists page.",
        previousLabel: "Check lists with at least this many entries",
        previousHint:
          "If the previous version has fewer entries, reductions are accepted automatically. Leave blank for 50 entries.",
        retainedLabel: "Minimum entries retained, %",
        retainedHint:
          "From 0 to 100%. Leave blank for 50%. An empty result still needs manual acceptance when the list-size threshold is reached.",
        invalidPrevious:
          "Enter a non-negative whole number of entries, or leave blank.",
        invalidRetained: "Enter a number from 0 to 100, or leave blank.",
      },
      templates: {
        button: "Pick a ready-made list",
        editDescription:
          "The template fills the URL in this list. Save to keep the change.",
        title: "Ready-made lists",
        description:
          "Choose a list. Set routing and DNS in the catalogue before saving.",
        search: "Search by name or address",
        add: "Select",
        catalogManaged:
          "Related domain and IP sets are installed together through the catalog.",
        openCatalog: "Open catalog",
        empty: "Nothing found",
        categories: {
          ai: "AI services",
          social: "Social and messengers",
          media: "Media and streaming",
          gaming: "Games",
          developer: "Work and development",
          cloud: "Clouds and platforms",
          block: "Blocking",
          other: "Other",
        },
      },
      createTitle: "Create list",
      editTitle: "Edit list",
      editCardTitle: "Edit {{name}}",
      fallbackName: "list",
      description:
        "A list can contain domains and IPs you enter directly, load from a URL, or import from a file.",
      cardDescription:
        "Review the list source, TTL, and matching entries before saving.",
      simpleCardDescription:
        "Enter a readable name and choose the list source. The technical ID is generated automatically.",
      messages: {
        created: "List staged. Apply new config to persist it.",
        updated: "List changes staged. Apply new config to persist them.",
      },
      missing: {
        cardDescription: "The requested list could not be found.",
        cardTitle: "Missing list",
        description: "Return to the lists table and choose a valid entry.",
        back: "Back to lists",
      },
      actions: {
        saving: "Saving...",
        create: "Create list",
        save: "Save list",
      },
      common: {
        title: "List settings",
        description:
          "Set a readable name and choose the source. The internal identifier is generated automatically.",
      },
      sourceSwitcher: {
        title: "Source type",
        description:
          "Choose which source to edit. Switching only changes what is shown; nothing you have typed is lost until you save.",
        downloadRoute: "download route",
        confirmDiscard:
          "Saving keeps only the selected source and discards: {{discarded}}. Continue?",
      },
      sourceGroups: {
        url: {
          button: "URL",
          title: "Remote URL",
          description:
            "Load list entries from a remote HTTP or HTTPS endpoint and control the cache lifetime for resolved IPs.",
        },
        file: {
          button: "File on device",
          title: "Local file",
          description: "Read list entries from a file available on the router.",
        },
        inline: {
          button: "Domains / IPs",
          title: "Domains / IPs",
          description: "Enter domains and IPs directly in the config.",
        },
      },
      dnsRule: {
        title: "DNS server for this list",
        description:
          "Domains from this list resolve through the selected server. Without one the list uses the primary servers.",
        none: "Not set",
        shared:
          "DNS for this list comes from the rule \u201c{{names}}\u201d, shared by several lists. Change it in the full DNS rules list, where everything it affects is visible.",
        openRules: "Open DNS rules",
      },
      refreshRoute: {
        modeLabel: "Refresh route",
        modes: {
          inherit: "Use the global chain",
          override: "Set for this list",
        },
        inheritHint:
          "This list uses the global primary and fallback routes from settings.",
        overrideHint:
          "This list uses its own route chain instead of the global one.",
        inheritSummary:
          "Download route: {{chain}}. Change it in the global URL list refresh settings.",
        overrideSummary:
          "Individual download route: {{chain}}. Change it in the advanced editor.",
      },
      quickSetup: {
        title: "Quick rule setup",
        description:
          "Optionally point the list at a route and assign it a DNS server together with creation. All changes are saved in one operation.",
        recommendedDescription:
          "For a stable default, simple mode points the list at the selected route and assigns it a DNS server.",
        createRouteRule: "Create a routing rule for this list",
        selectOutbound: "Select a route or group",
        createDnsRule: "Assign a DNS server to this list",
        selectDnsServer: "Select a DNS server",
        noDnsServers:
          "Create a DNS server first, then it will become available here.",
        noCompatibleDnsServer:
          "The selected route has no DNS server using the same outbound. Create a compatible DNS server first or use the advanced editor.",
        createDnsServerFromPreset: "DNS server for the selected route",
        createDnsServerFromPresetHint:
          "A compatible plain DNS server will be created with the list and attached to the selected route. Nothing is saved unless the complete setup validates.",
        dnsCreateFailed:
          "Could not prepare a compatible DNS server. Check the route and selected preset.",
        manualHint:
          "Leave the checkboxes off to configure rules manually after creating the list.",
        recommendedHint:
          "Fine tuning and independent rules remain available in the advanced editor.",
        recommendedPlan: {
          title: "Recommended setup",
          description:
            "The list, its routing rule, and its DNS server are validated and saved together.",
          route: "Route: {{route}}",
          dnsReuse: "DNS: reuse {{dns}}",
          dnsCreate: "DNS: create {{dns}}",
          notSelected: "not selected",
        },
        routeRequired: "Select a route or group for the routing rule.",
        dnsRequired: "Select a DNS server for the DNS rule.",
      },
      fields: {
        displayName: "Name",
        displayNameHint: "A readable list name shown throughout the interface.",
        technicalId: "Technical ID",
        technicalIdCreateHint:
          "Stable identifier used in rules and references: lowercase Latin letters, digits, and underscores.",
        technicalIdEditHint:
          "Used in rules and references. The technical ID cannot be changed after creation.",
        name: "Name",
        nameHint: "Stable identifier used in rules and references.",
        ttlMs: "IP cache duration (ms)",
        ttlMsHint:
          "How long to keep resolved IPs in the ipset. `0` = no timeout.",
        detour: "Make requests via route",
        detourEmpty: "Not selected",
        detourPlaceholder: "Optional route tag",
        detourHint:
          "Optional route to use when downloading this list from a remote URL.",
        fallbackDetours: "Fallback download routes",
        fallbackDetoursAdd: "Add a fallback route",
        fallbackDetoursEmpty: "No fallback routes are available",
        fallbackDetoursLimit: "Up to three fallback routes can be selected",
        fallbackDetoursPlaceholder: "No fallback routes selected",
        fallbackDetoursPlaceholderDescription:
          "They are tried in order if the download fails.",
        fallbackDetoursHint:
          "Used only after a network or HTTP failure on the primary route. A direct connection is never added automatically.",
        url: "Remote URL",
        urlHint:
          "Optional: a plain-text list or an `.srs` file in format version 1-5. It is merged with the other content; sing-box is not required for `.srs`.",
        file: "Absolute file path",
        fileHint:
          "Optional: a file path on the device to load entries from. Combined with other sources.",
        domains: "Domains",
        domainsHint:
          "Domains to include, one per line. `example.com` will also match all subdomains.",
        ipCidrs: "IP CIDRs",
        ipCidrsHint:
          "IP addresses or CIDR ranges, one per line. E.g. `93.184.216.34`, `10.0.0.0/8`.",
      },
      validation: {
        displayNameRequired: "Enter a readable list name.",
        displayNameTooLong: "The name must not exceed 80 characters.",
        sourceRequired: "Fill in the selected source so the list can be used.",
        nameRequired: "Technical ID is required.",
        duplicateName: "A list with this technical ID already exists.",
        invalidTtl: "TTL must be a non-negative integer.",
        refreshDetourRequired:
          "Select a primary route for the individual refresh chain.",
      },
    },
  },
} as const
