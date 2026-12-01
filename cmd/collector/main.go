package main

import (
	"bytes"
	"context"
	"crypto/md5"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"firewall-collector/internal/config"
	"firewall-collector/internal/flowdedup"
	"firewall-collector/internal/netflow"
	"firewall-collector/internal/observability"
	"firewall-collector/internal/ping"
	"firewall-collector/internal/ratelimit"
	"firewall-collector/internal/relay"
	"firewall-collector/internal/safego"
	"firewall-collector/internal/sflow"
	"firewall-collector/internal/snmp"
	"firewall-collector/internal/ssh"
	"firewall-collector/internal/sshtool"
	"firewall-collector/internal/syslog"
	"firewall-collector/internal/tftp"
)

// Package-level observability state. These live at package scope so
// the metrics callbacks (registered with observability.New) can read
// them even though the Collector struct isn't constructed yet when
// the metrics server is started. Only main() ever writes to them;
// the /readyz handler reads via closure.
var (
	listenerBoundMu sync.RWMutex
	listenerBound   = map[string]bool{}

	lastHeartbeatMu sync.RWMutex
	lastHeartbeat   time.Time
)

const version = "1.3.56"

// deviceSNMP is the subset of *snmp.SNMPClient that pollDevice uses. Declaring
// it as an interface lets tests inject a fake client in place of a live SNMP
// connection. *snmp.SNMPClient satisfies it implicitly.
type deviceSNMP interface {
	GetSystemStatus(vendor ...string) (*relay.SystemStatus, error)
	GetInterfaceStats() ([]relay.InterfaceStats, error)
	GetInterfaceAddresses() ([]relay.InterfaceAddress, error)
	GetVPNStatus(vendor ...string) ([]relay.VPNStatus, error)
	GetHardwareSensors(vendor ...string) ([]relay.HardwareSensor, error)
	GetProcessorStats(vendor ...string) ([]relay.ProcessorStats, error)
	GetHAStatus(vendor ...string) ([]relay.HAStatus, error)
	GetSecurityStats(vendor ...string) (*relay.SecurityStats, error)
	GetSDWANHealth(vendor ...string) ([]relay.SDWANHealth, error)
	GetLicenseInfo(vendor ...string) ([]relay.LicenseInfo, error)
	GetDiskUsage(vendor ...string) ([]relay.DiskUsage, error)
	GetLoadAverage(vendor ...string) ([]relay.LoadAverage, error)
	GetARPTable() ([]relay.TopologyEntry, error)
	GetFDBTable() ([]relay.TopologyEntry, error)
	GetTopologyNeighbors(vendor ...string) ([]relay.TopologyNeighbor, error)
	Close() error
}

// metricSink is the subset of *relay.Client's send methods that pollDevice and
// sendPerformanceStatus use. Lets tests capture what would be sent to the
// server. *relay.Client satisfies it.
type metricSink interface {
	SendSystemStatuses([]relay.SystemStatus) error
	SendInterfaceStats([]relay.InterfaceStats) error
	SendInterfaceAddresses([]relay.InterfaceAddress) error
	SendVPNStatuses([]relay.VPNStatus) error
	SendHardwareSensors([]relay.HardwareSensor) error
	SendProcessorStats([]relay.ProcessorStats) error
	SendHAStatuses([]relay.HAStatus) error
	SendSecurityStats([]relay.SecurityStats) error
	SendSDWANHealth([]relay.SDWANHealth) error
	SendLicenseInfo([]relay.LicenseInfo) error
	SendDiskUsage([]relay.DiskUsage) error
	SendLoadAverage([]relay.LoadAverage) error
	SendTopologyEntries([]relay.TopologyEntry) error
	SendTopologyNeighbors([]relay.TopologyNeighbor) error
	// SendVPNInventory posts a complete config-level ipsec tunnel listing
	// (schema v7; no-op against a lower-schema server, never spooled).
	SendVPNInventory(relay.VPNInventory) error
	// TopologySupported gates the (expensive full-table) topology walks on
	// the negotiated relay schema — no point walking what can't be sent.
	TopologySupported() bool
}

// snmpDialer constructs a deviceSNMP for a device. Defaults to a live SNMP
// client (snmp.NewSNMPClient); tests override it with a fake.
type snmpDialer func(host string, port int, community, version string, v3 *snmp.SNMPv3Config) (deviceSNMP, error)

type Collector struct {
	cfg           *config.ProbeConfig
	relayClient   *relay.Client
	trapReceiver  *snmp.TrapReceiver
	syslogTCP     *syslog.SyslogReceiver
	syslogUDP     *syslog.UDPSyslogReceiver
	sflowReceiver *sflow.SFlowReceiver
	// netflowReceiver serves NetFlow v5/v9 + IPFIX on up to two UDP ports
	// (content-based version dispatch, shared template/sampler caches).
	netflowReceiver *netflow.NetFlowReceiver
	// flowDedup is the dual-export tracker (PROBE_FLOW_DEDUP): when a device
	// sends BOTH sFlow and NetFlow for the same interfaces, one family's FLOW
	// samples are suppressed so server-side aggregates aren't double-counted.
	flowDedup      *flowdedup.Tracker
	pingCollector  *ping.PingCollector
	tftpServer     *tftp.Server
	tftpListenIP   string
	tftpServerIP   string // admin-set on the server, IP firewalls reach the collector at
	tftpServerIPMu sync.RWMutex
	devices        []relay.DeviceInfo

	// observedHostKeys holds the latest SSH host-key fingerprint observed per
	// device (device ID -> "SHA256:..."), reported to the server on heartbeat for
	// host-key change detection. The collector keeps no other host-key state.
	observedHostKeys   map[uint]string
	observedHostKeysMu sync.RWMutex

	// Config-backup debouncer for syslog-triggered backups. Key = "<deviceID>:<cfgtid>".
	// One CLI commit emits N log lines sharing a cfgtid; we collapse them to one
	// backup attempt. Per plan: 60s debounce.
	//
	// Security (2026-07-02 audit H1): syslog is unauthenticated UDP, so a spoofed
	// packet can forge a config-change event. cfgtid is attacker-controlled, so
	// varying it would otherwise defeat the debounce and fan out into unbounded
	// timers + one SSH/TFTP fetch each against the real firewall. cfgBackupTimers
	// is capped, and lastBackupAt throttles actual fetches to one per device per
	// minBackupInterval regardless of cfgtid.
	cfgBackupTimers map[string]*time.Timer
	lastBackupAt    map[uint]time.Time
	cfgBackupMu     sync.Mutex
	// unresolvedFortiOSLogged rate-limits the "FortiOS syslog from <ip> matches
	// no registered device" hint to once per source IP per
	// unresolvedFortiOSLogEvery; bounded (unresolvedFortiOSLogMaxIPs) because
	// the source IP of unauthenticated UDP is attacker-chosen.
	unresolvedFortiOSLogged map[string]time.Time
	deviceMu                sync.RWMutex
	ifaceIPMap              map[string]uint // interface IP → device ID cache
	// ifaceIPAmbiguous maps an interface IP the cache has seen reported by 2+
	// DIFFERENT devices to the SET of device IDs that share it — HA/CARP shared
	// VIPs, A-P cluster synced interfaces, or a live IP-reassignment window.
	// resolveDeviceByIP still returns a (last-writer) device for these so
	// flow/trap/syslog attribution keeps working, but source-attribution BINDING
	// uses the sharing set to accept a legit member (source ∈ set) while still
	// rejecting an OUTSIDER that forges the cluster IP (known source ∉ set) —
	// the two HA members legitimately share the IP (AUDIT-186 HA/CARP fix).
	ifaceIPAmbiguous map[string]map[uint]struct{}
	ifaceIPMu        sync.RWMutex

	// pendingTFTP tracks collector-INITIATED config backups awaiting their TFTP
	// upload: device ID → a slice of live expiry deadlines (one per outstanding
	// trigger). The collector composes every backup filename and drives the
	// upload over SSH, so a genuine upload always has a live pending trigger for
	// the claimed device. It is COUNT-VALUED so a benign double-trigger (the
	// poll and syslog paths both firing within the window) admits both legit
	// uploads. The WRQ handler accepts an upload whose claimed device has a live
	// trigger REGARDLESS of the WRQ source IP (so a branch device SNATing through
	// a monitored NAT/hub isn't false-rejected) and treats an upload with ZERO
	// live triggers as unsolicited (a forged cross-device claim) — the AUDIT-187
	// forgery guard, NAT-safe.
	pendingTFTP   map[uint][]time.Time
	pendingTFTPMu sync.Mutex
	stopChan      chan struct{}
	stopOnce      sync.Once
	pollWg        sync.WaitGroup
	// sshPollWg tracks per-device SSH poll goroutines. runSSHPollCycle
	// launches one per device that needs polling; they can outlive a
	// stop() signal by up to 10 minutes (SSH command timeout) if not
	// explicitly joined.
	sshPollWg sync.WaitGroup
	// Circuit breaker: consecutive failure counts per device
	failCount   map[uint]int
	failCountMu sync.Mutex
	// SSH polling: last poll time per device ID
	sshLastPoll   map[uint]time.Time
	sshLastPollMu sync.Mutex

	// pollCycleCount drives the slow-cadence L2 topology collection (every
	// topologyCycleInterval-th SNMP cycle, first cycle included so topology
	// appears at startup). Only touched from snmpPollingLoop's goroutine.
	pollCycleCount uint64
	// snmpARPEmpty / snmpFDBEmpty record, per device, whether the most recent
	// SNMP topology cycle returned an EMPTY ARP / FDB table. The SSH loop
	// (separate goroutine and cadence) only sends its supplements when the
	// matching flag is affirmatively true — under the server's replace
	// semantics, SSH and SNMP snapshots for the same (device, entry type)
	// would otherwise overwrite each other every cycle. Unknown (device never
	// topology-polled, collector restarted, walk error) means "don't send".
	snmpARPEmpty   map[uint]bool
	snmpFDBEmpty   map[uint]bool
	snmpARPEmptyMu sync.Mutex

	// SNMP-derived device throughput (see throughput.go). prevIface caches
	// per-device, per-ifIndex counter samples between polls; lastComputed
	// caches the latest computed device totals for the SSH performance row.
	// Both guarded by throughputMu and pruned together on device-list refresh.
	prevIface    map[uint]map[int]ifSample
	lastComputed map[uint]throughputSample
	lastVitals   map[uint]vitalsSample
	throughputMu sync.Mutex

	// Observability (AUDIT-057). metrics is created at startup and
	// shared with the metricsServer. lastSuccessfulPollMu guards the
	// per-device last-successful-poll map; the metrics package holds
	// its own copy, but the Collector also reads from this map when
	// (future) code wants to know "has device X ever polled OK?"
	metrics              *observability.Metrics
	metricsServer        *observability.Server
	lastSuccessfulPoll   map[uint]time.Time
	lastSuccessfulPollMu sync.RWMutex

	// Injectable seams so pollDevice can be tested without a live SNMP
	// connection or server. Wired to the real implementations in main();
	// overridden in tests. newSNMP dials the device; sink receives the
	// collected metrics (defaults to relayClient).
	newSNMP snmpDialer
	sink    metricSink
}

func main() {
	// Report our build to the server on register and every heartbeat, so a
	// stale collector is one query away rather than something to infer from
	// side effects in unrelated telemetry.
	relay.SetAgentVersion(version)
	log.SetFlags(log.LstdFlags | log.Lshortfile)
	// AUDIT-238: install the slog handler honoring PROBE_LOG_LEVEL /
	// PROBE_LOG_FORMAT. Without this call, main() never configured slog and both
	// env vars were silently ignored in production (only the test invoked it).
	setupLoggerWith(os.Stderr)

	if isSSHToolSubcommand(os.Args[1:]) {
		os.Exit(sshtool.Run(os.Args[2:], os.Stdin, os.Stdout, os.Stderr))
	}

	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("Config error: %v", err)
	}
	probeCfg := &cfg.Probe

	if probeCfg.RegistrationKey == "" {
		log.Fatal("PROBE_REGISTRATION_KEY environment variable is required")
	}
	serverURL, err := normalizeServerURL(probeCfg.ServerURL)
	if err != nil {
		log.Fatalf("PROBE_SERVER_URL: %v", err)
	}
	// Every relay endpoint is built by appending "/api/..." to this value, so
	// it must be the normalised form (no surrounding space, no trailing slash).
	probeCfg.ServerURL = serverURL

	fmt.Println("========================================")
	fmt.Println("  Firewall Collector Starting")
	fmt.Printf("  Version: %s\n", version)
	fmt.Println("========================================")
	fmt.Printf("  Server URL:      %s\n", probeCfg.ServerURL)
	fmt.Printf("  Poll Interval:   %v\n", probeCfg.PollInterval)
	fmt.Printf("  Sync Interval:   %v\n", probeCfg.SyncInterval)
	fmt.Printf("  SNMP Trap:       %v (port %d)\n", probeCfg.SNMPTrapEnabled, probeCfg.SNMPTrapPort)
	fmt.Printf("  Syslog:          %v (port %d)\n", probeCfg.SyslogEnabled, probeCfg.SyslogPort)
	fmt.Printf("  sFlow:           %v (port %d)\n", probeCfg.SFlowEnabled, probeCfg.SFlowPort)
	fmt.Printf("  NetFlow/IPFIX:   %v (ports %d/%d, dedup %s)\n", probeCfg.NetFlowEnabled, probeCfg.NetFlowPort, probeCfg.IPFIXPort, probeCfg.FlowDedupPolicy)
	fmt.Printf("  Ping:            %v (interval %v)\n", probeCfg.PingEnabled, probeCfg.PingInterval)
	fmt.Println("========================================")
	fmt.Println()

	relay.ConfigureLimits(probeCfg.MaxQueueSize, probeCfg.MaxBatchSize)

	relayClient := relay.NewClient(relay.Config{
		ServerURL:          probeCfg.ServerURL,
		RegistrationKey:    probeCfg.RegistrationKey,
		SyncInterval:       probeCfg.SyncInterval,
		HeartbeatInterval:  probeCfg.HeartbeatInterval,
		TLSCertFile:        probeCfg.TLSCertFile,
		TLSKeyFile:         probeCfg.TLSKeyFile,
		CACertFile:         probeCfg.CACertFile,
		InsecureSkipVerify: probeCfg.InsecureSkipVerify,
		MaxBatchSize:       probeCfg.MaxBatchSize,
		QueueDiskPath:      probeCfg.QueueDiskPath,
	})

	// Observability (AUDIT-057): start the metrics + probe server
	// early so /healthz is reachable as soon as we have a process to
	// probe, even before the first heartbeat. Bind to loopback by
	// default — set PROBE_METRICS_ADDR to "0.0.0.0:9090" to expose
	// on all interfaces (e.g. for a Prometheus scraper outside the
	// host).
	metricsAddr := config.GetEnv("PROBE_METRICS_ADDR", "127.0.0.1:9090")

	metrics := observability.New(observability.Config{
		Version:           version,
		Vendor:            "community",
		HeartbeatInterval: probeCfg.HeartbeatInterval,
		ApprovedFn:        relayClient.IsApproved,
		LastHeartbeatFn: func() time.Time {
			lastHeartbeatMu.RLock()
			defer lastHeartbeatMu.RUnlock()
			return lastHeartbeat
		},
		EnabledListenersFn: func() []string {
			// Order is significant only for /readyz's "X-Ready-Reason"
			// header value; the actual check iterates the whole slice.
			names := make([]string, 0, 6)
			if probeCfg.SNMPTrapEnabled {
				names = append(names, "snmp_trap")
			}
			if probeCfg.SyslogEnabled {
				names = append(names, "syslog_tcp", "syslog_udp")
			}
			if probeCfg.SFlowEnabled {
				names = append(names, "sflow")
			}
			// NetFlow counts as enabled only with at least one non-zero port —
			// enabled-with-both-ports-0 is warned at startup and never binds,
			// and it must not hold /readyz at 503 forever.
			if probeCfg.NetFlowEnabled && (probeCfg.NetFlowPort != 0 || probeCfg.IPFIXPort != 0) {
				names = append(names, "netflow")
			}
			if probeCfg.TFTPConfigEnabled {
				names = append(names, "tftp")
			}
			return names
		},
		ListenerBoundFn: func(name string) bool {
			// Reads from the package-level listenerBound map, which
			// the receiver start paths below update via
			// markListenerBound(). Returning true for unknown names
			// would be a bug, but /readyz only iterates names from
			// EnabledListenersFn() so the map should never be
			// queried with an unconfigured name.
			listenerBoundMu.RLock()
			defer listenerBoundMu.RUnlock()
			return listenerBound[name]
		},
	})
	// AUDIT-210: feed the firewall_collector_queue_depth gauge from the live
	// relay queues. Installed BEFORE the metrics server starts serving so no
	// scrape can race the source assignment. QueueDepth returns 0 until the
	// queues are lazily opened on the first Send*, which is fine.
	metrics.SetQueueDepthSource(relayClient.QueueDepth)

	metricsServer := observability.NewServer(metrics, metricsAddr)
	if err := metricsServer.Start(); err != nil {
		// Bind failure is fatal in production (operator forgot to
		// change the port) but we want the log line to point at
		// PROBE_METRICS_ADDR clearly so they can fix it.
		log.Fatalf("Failed to start metrics server on %s: %v (set PROBE_METRICS_ADDR to a free port, e.g. 127.0.0.1:9091)", metricsAddr, err)
	}
	fmt.Printf("  -> Metrics server on %s (PROBE_METRICS_ADDR)\n", metricsAddr)

	// Register with server. Retry with bounded backoff before giving up: a
	// transient server outage or a rolling redeploy shouldn't hard-kill the
	// collector on the first failure (which would also stop the disk-spillover
	// queue from draining). Each attempt logs the server's actual error
	// (Register surfaces the response body), so a genuine misconfig is visible.
	// After the attempts are exhausted we exit non-zero so the container's
	// restart policy takes over for longer outages.
	fmt.Println("[1/6] Registering with server...")
	{
		const maxAttempts = 6
		var regErr error
		for attempt := 1; attempt <= maxAttempts; attempt++ {
			if regErr = relayClient.Register(); regErr == nil {
				break
			}
			if attempt == maxAttempts {
				log.Fatalf("Failed to register after %d attempts: %v", maxAttempts, regErr)
			}
			backoff := time.Duration(attempt*attempt) * time.Second // 1s,4s,9s,16s,25s
			log.Printf("Registration attempt %d/%d failed: %v — retrying in %s", attempt, maxAttempts, regErr, backoff)
			time.Sleep(backoff)
		}
	}
	fmt.Printf("  -> Registered as '%s' (ID: %d)\n\n", relayClient.GetProbeName(), relayClient.GetProbeID())

	c := &Collector{
		cfg:                probeCfg,
		relayClient:        relayClient,
		stopChan:           make(chan struct{}),
		failCount:          make(map[uint]int),
		prevIface:          make(map[uint]map[int]ifSample),
		lastComputed:       make(map[uint]throughputSample),
		metrics:            metrics,
		metricsServer:      metricsServer,
		lastSuccessfulPoll: make(map[uint]time.Time),
	}

	// Wire the injectable seams to their live implementations.
	c.newSNMP = func(host string, port int, community, version string, v3 *snmp.SNMPv3Config) (deviceSNMP, error) {
		cl, err := snmp.NewSNMPClient(host, port, community, version, v3)
		if err != nil {
			return nil, err
		}
		return cl, nil
	}
	c.sink = c.relayClient
	// Report observed SSH host-key fingerprints on each heartbeat.
	c.relayClient.SetObservedHostKeysProvider(c.snapshotObservedHostKeys)
	// Relay schema v4: execute heartbeat-delivered server commands and report
	// results. Doubly gated on the negotiated schema ≥ 4 inside the relay
	// (parse side and result-POST side), so nothing happens against a v3
	// server. PR-1 ships only the `noop` command type.
	c.relayClient.SetCommandHandler(newCommandExecutor(c.relayClient).HandleCommands)
	// Count primary-metric send failures (M12). Also wire the previously-dead
	// queue drop and data-batch-outcome metrics (AUDIT-210): both are installed
	// before the send goroutines start, so the drop path never races the hook.
	if c.metrics != nil {
		c.relayClient.SetMetricSendFailedHook(c.metrics.IncMetricSendFailed)
		c.relayClient.SetQueueDropHook(c.metrics.IncQueueDropped)
		c.relayClient.SetDataBatchSentHook(c.metrics.OnDataBatchSent)
	}
	// Dual-export dedup (Tranche 3): one tracker shared by the sFlow and
	// NetFlow flow-sample callbacks below. The onChange hook fires once per
	// suppression-state CHANGE per (exporter, family) — the per-sample
	// suppressed counter is bumped at the drop sites, not here.
	c.flowDedup = flowdedup.NewTracker(probeCfg.FlowDedupPolicy, func(exporter, family string, active bool) {
		other := "netflow"
		if family == "netflow" {
			other = "sflow"
		}
		if active {
			log.Printf("[FlowDedup] exporter %s: %s active, suppressing %s flow samples (policy %s)",
				exporter, other, family, c.flowDedup.Policy())
		} else {
			log.Printf("[FlowDedup] exporter %s: %s quiet, %s flow samples resumed (policy %s)",
				exporter, other, family, c.flowDedup.Policy())
		}
	})

	// Start TFTP server for config fetch if enabled
	if probeCfg.TFTPConfigEnabled {
		fmt.Println("[TFTP] TFTP config backup enabled - starting TFTP server...")
		c.startTFTPServer()
	} else {
		fmt.Println("[TFTP] TFTP config backup disabled")
	}

	// Start heartbeat + data sync loops
	fmt.Println("[2/6] Starting heartbeat and data sync loops...")
	safego.Go("relay:heartbeat", func() {
		c.runHeartbeatLoop(&lastHeartbeatMu, &lastHeartbeat)
	})
	safego.Go("relay:dataSend", func() {
		if err := relayClient.DataSendLoop(); err != nil {
			log.Printf("Data send loop error: %v", err)
		}
	})
	fmt.Printf("  -> Heartbeat every %v, sync every %v\n\n", probeCfg.HeartbeatInterval, probeCfg.SyncInterval)

	// Fetch initial device list
	fmt.Println("[3/6] Fetching device list...")
	if devices, tftpIP, err := relayClient.FetchDevicesAndConfig(); err != nil {
		log.Printf("  -> Initial device fetch failed: %v", err)
	} else {
		c.deviceMu.Lock()
		c.devices = devices
		c.deviceMu.Unlock()
		c.setTFTPServerIP(tftpIP)
		c.applyTFTPAllowlist()
		fmt.Printf("  -> %d devices assigned\n", len(devices))
		for _, d := range devices {
			community := d.SNMPCommunity
			if len(community) > 2 {
				community = community[:2] + "****"
			}
			enabledStr := "enabled"
			if !d.Enabled {
				enabledStr = "DISABLED"
			}
			fmt.Printf("     %s (id=%d) %s:%d v%s community=%s vendor=%s [%s]\n",
				d.Name, d.ID, d.IPAddress, d.SNMPPort, d.SNMPVersion, community, d.Vendor, enabledStr)
			if d.SSHPollEnabled {
				log.Printf("[SSH] TFTP candidate: device id=%d name=%s ip=%s ssh_port=%d", d.ID, d.Name, d.IPAddress, d.SSHPort)
			}
		}
	}
	fmt.Println()

	// Run SNMP connectivity diagnostic on first enabled device
	c.runStartupDiagnostic()

	// Start SNMP polling + device refresh
	fmt.Println("[4/6] Starting SNMP polling...")
	safego.Go("snmp:polling", c.snmpPollingLoop)
	c.pollWg.Add(1)
	safego.Go("device:refresh", func() {
		defer c.pollWg.Done()
		c.deviceRefreshLoop()
	})
	fmt.Printf("  -> Polling every %v, device refresh every %v\n\n", probeCfg.PollInterval, probeCfg.DeviceRefreshInterval)

	// Start SSH config-backup polling (FortiGate, OPNsense, pfSense, Palo Alto;
	// other vendors are skipped by the ssh.NewConfigBackupClient factory)
	fmt.Println("[5/6] Starting SSH polling...")
	safego.Go("ssh:polling", c.sshPollingLoop)
	fmt.Printf("  -> SSH polling every %v\n\n", 5*time.Minute)

	// Conditionally start receivers
	fmt.Println("[5/6] Starting receivers...")
	probeID := relayClient.GetProbeID()

	// newLimiter builds a per-source-IP limiter for one UDP listener with that
	// listener's own limits (a syslog flood can't consume the sFlow budget, and
	// each firewall — a distinct source IP — gets its own per-source bucket).
	// Returns nil when disabled — the receivers treat nil as "no limit". Burst
	// auto-defaults to 2× the per-source rate inside ratelimit.New.
	newLimiter := func(perSourcePPS, globalPPS int) *ratelimit.Limiter {
		if !probeCfg.RateLimitEnabled {
			return nil
		}
		return ratelimit.New(ratelimit.Config{
			PerSourceRate: float64(perSourcePPS),
			GlobalRate:    float64(globalPPS),
			MaxSources:    probeCfg.RateLimitMaxSources,
		})
	}
	if probeCfg.RateLimitEnabled {
		log.Printf("UDP rate limiting enabled (per-source/global pps): sflow %d/%d, netflow %d/%d, syslog %d/%d, trap %d/%d; max %d sources/listener",
			probeCfg.SFlowRateLimitPPS, probeCfg.SFlowRateLimitGlobalPPS,
			probeCfg.NetFlowRateLimitPPS, probeCfg.NetFlowRateLimitGlobalPPS,
			probeCfg.SyslogRateLimitPPS, probeCfg.SyslogRateLimitGlobalPPS,
			probeCfg.TrapRateLimitPPS, probeCfg.TrapRateLimitGlobalPPS,
			probeCfg.RateLimitMaxSources)
	}

	if probeCfg.SNMPTrapEnabled {
		trapReceiver := snmp.NewTrapReceiver(probeCfg.ListenAddr, probeCfg.SNMPTrapPort, probeCfg.TrapCommunity)
		trapReceiver.SetRateLimiter(newLimiter(probeCfg.TrapRateLimitPPS, probeCfg.TrapRateLimitGlobalPPS), func() { c.metrics.IncRateLimitedDrop("snmp_trap") })
		if err := trapReceiver.Start(func(trap *relay.TrapEvent) {
			trap.ProbeID = probeID
			if trap.DeviceID == 0 {
				trap.DeviceID = c.resolveDeviceByIP(trap.SourceIP)
			}
			relayClient.SendTrap(trap)
		}); err != nil {
			log.Printf("  -> SNMP Trap failed to start: %v", err)
		} else {
			c.trapReceiver = trapReceiver
			markListenerBound("snmp_trap", true)
			c.metrics.SetListenerBound("snmp_trap", true)
			fmt.Printf("  -> SNMP Trap on %s:%d\n", probeCfg.ListenAddr, probeCfg.SNMPTrapPort)
		}
	}

	if probeCfg.SyslogEnabled {
		syslogTCP := syslog.NewSyslogReceiver(probeCfg.ListenAddr, probeCfg.SyslogPort)
		// M16 of the 2026-07-01 audit: give the TCP path the same per-source
		// rate limit as UDP (they share the port and the PPS budget).
		syslogTCP.SetRateLimiter(newLimiter(probeCfg.SyslogRateLimitPPS, probeCfg.SyslogRateLimitGlobalPPS), func() { c.metrics.IncRateLimitedDrop("syslog") })
		// AUDIT-305: surface malformed-message drops as a metric — the receivers
		// count these silently now (no per-message log), so this hook is the only
		// operator signal.
		syslogTCP.SetParseErrorHook(func() { c.metrics.IncSyslogParseError("tcp") })
		if err := syslogTCP.Start(func(msg *relay.SyslogMessage) {
			c.handleSyslogMessage(msg, probeID)
		}); err != nil {
			log.Printf("  -> Syslog TCP failed to start: %v", err)
		} else {
			c.syslogTCP = syslogTCP
			markListenerBound("syslog_tcp", true)
			c.metrics.SetListenerBound("syslog_tcp", true)
		}

		syslogUDP := syslog.NewUDPSyslogReceiver(probeCfg.ListenAddr, probeCfg.SyslogPort)
		syslogUDP.SetRateLimiter(newLimiter(probeCfg.SyslogRateLimitPPS, probeCfg.SyslogRateLimitGlobalPPS), func() { c.metrics.IncRateLimitedDrop("syslog") })
		syslogUDP.SetParseErrorHook(func() { c.metrics.IncSyslogParseError("udp") })
		syslogUDP.SetWorkers(probeCfg.UDPWorkers)
		if err := syslogUDP.Start(func(msg *relay.SyslogMessage) {
			c.handleSyslogMessage(msg, probeID)
		}); err != nil {
			log.Printf("  -> Syslog UDP failed to start: %v", err)
		} else {
			c.syslogUDP = syslogUDP
			markListenerBound("syslog_udp", true)
			c.metrics.SetListenerBound("syslog_udp", true)
			fmt.Printf("  -> Syslog TCP+UDP on %s:%d\n", probeCfg.ListenAddr, probeCfg.SyslogPort)
		}
	}

	if probeCfg.SFlowEnabled {
		sflowReceiver := sflow.NewSFlowReceiver(probeCfg.ListenAddr, probeCfg.SFlowPort)
		sflowReceiver.SetRateLimiter(newLimiter(probeCfg.SFlowRateLimitPPS, probeCfg.SFlowRateLimitGlobalPPS), func() { c.metrics.IncRateLimitedDrop("sflow") })
		sflowReceiver.SetWorkers(probeCfg.UDPWorkers)
		// Counter samples (schema v2): resolve device the same way as flows; the
		// relay client drops these when the server negotiated v1, so it's safe to
		// always register the handler. The dedup tracker is deliberately NOT
		// consulted here: counter samples are interface counters (the
		// SNMP-fallback bandwidth source), not flow records — NetFlow carries
		// nothing equivalent, so there is no double-count to prevent and
		// suppressing them would silently drop bandwidth telemetry.
		sflowReceiver.SetCounterHandler(func(cs *relay.InterfaceCounterSample) {
			cs.ProbeID = probeID
			// Source-attribution binding (AUDIT-186): the counter sample is
			// keyed on the in-band agent_address; reject only when a KNOWN,
			// uniquely-attributable UDP source disagrees, and accept HA/CARP
			// shared IPs or unresolvable sources (see bindSFlowSample).
			deviceID, accept := c.bindSFlowSample("sFlow", cs.SamplerAddress, cs.SourceIP)
			if !accept {
				return
			}
			if cs.DeviceID == 0 {
				cs.DeviceID = deviceID
			}
			relayClient.SendInterfaceCounterSample(cs)
		})
		if err := sflowReceiver.Start(func(sample *relay.FlowSample) {
			// Source-attribution binding (AUDIT-186) then dual-export dedup, in
			// that order — sflowFlowSendDecision sets sample.DeviceID and drops a
			// forged sample BEFORE it can mutate the flowdedup key state. sFlow's
			// SamplerAddress is the in-band agent address (NetFlow's is the UDP
			// source), and on FortiGate those commonly differ, so the tracker
			// keys on the resolved device identity for the two families to meet.
			if !c.sflowFlowSendDecision(sample, time.Now()) {
				return
			}
			sample.ProbeID = probeID
			relayClient.SendFlowSample(sample)
		}); err != nil {
			log.Printf("  -> sFlow failed to start: %v", err)
		} else {
			c.sflowReceiver = sflowReceiver
			markListenerBound("sflow", true)
			c.metrics.SetListenerBound("sflow", true)
			fmt.Printf("  -> sFlow on %s:%d\n", probeCfg.ListenAddr, probeCfg.SFlowPort)
			// Apply the fleet source-IP allowlist now (audit M2). The earlier
			// applyTFTPAllowlist() ran before this receiver existed, so without
			// this the receiver would accept any source until the first device
			// refresh. Deny-all until devices are known.
			c.applyTFTPAllowlist()
		}
	}

	if probeCfg.NetFlowEnabled {
		if probeCfg.NetFlowPort == 0 && probeCfg.IPFIXPort == 0 {
			log.Printf("  -> NetFlow enabled but PROBE_NETFLOW_PORT and PROBE_IPFIX_PORT are both 0 — nothing to bind, skipping")
		} else {
			netflowReceiver := netflow.New(probeCfg.ListenAddr, probeCfg.NetFlowPort, probeCfg.IPFIXPort)
			netflowReceiver.SetWorkers(probeCfg.UDPWorkers)
			netflowReceiver.SetRateLimiter(newLimiter(probeCfg.NetFlowRateLimitPPS, probeCfg.NetFlowRateLimitGlobalPPS), func() { c.metrics.IncRateLimitedDrop("netflow") })
			netflowReceiver.SetParseEventCallback(func(event string) { c.metrics.IncNetFlowEvent(event) })
			// Template/sampler cache persistence rides in the disk-spillover
			// directory: without it a restart blinds v9/IPFIX decoding for up
			// to one template-refresh cycle (30 min) per exporter. No disk
			// path = no persistence (in-memory-only deployments re-learn from
			// the wire, same as a first start).
			if probeCfg.QueueDiskPath != "" {
				netflowReceiver.SetTemplatePersistPath(probeCfg.QueueDiskPath + "/netflow-templates.json")
			}
			// Operator sampling-rate overrides (PROBE_NETFLOW_SAMPLING_OVERRIDES,
			// "exporterIP=rate" pairs): step 1 of the sampler precedence chain,
			// outranking anything the exporter reports — the escape hatch for
			// exporters that self-report a wrong rate (MikroTik ROS6 exports it
			// byte-swapped). Overrides are configuration, not learned state:
			// they never persist to the template cache file and are re-applied
			// here on every start. Applied before Start so the very first
			// record already resolves against the pinned rate.
			for ip, rate := range probeCfg.NetFlowSamplingOverrides {
				netflowReceiver.SetSamplingOverride(ip, rate)
				log.Printf("[NetFlow] Sampling override: exporter %s pinned to rate 1:%d", ip, rate)
			}
			if err := netflowReceiver.Start(func(sample *relay.FlowSample) {
				// Resolve the device BEFORE the dedup gate — must mirror the
				// sFlow path exactly so both families derive the SAME tracker
				// key for one device (see the comment there).
				if sample.DeviceID == 0 {
					sample.DeviceID = c.resolveDeviceByIP(sample.SamplerAddress)
				}
				// Dual-export dedup, mirror of the sFlow gate above (only
				// suppresses under prefer-sflow; it also records NetFlow
				// activity so the sFlow gate knows this exporter is live).
				if c.flowDedup.SuppressNetFlow(flowdedup.Key(sample.DeviceID, sample.SamplerAddress), time.Now()) {
					c.metrics.IncFlowDedupSuppressed("netflow")
					return
				}
				sample.ProbeID = probeID
				relayClient.SendFlowSample(sample)
			}); err != nil {
				log.Printf("  -> NetFlow failed to start: %v", err)
			} else {
				c.netflowReceiver = netflowReceiver
				markListenerBound("netflow", true)
				c.metrics.SetListenerBound("netflow", true)
				fmt.Printf("  -> NetFlow/IPFIX on %s (NetFlow port %d, IPFIX port %d; 0 = disabled)\n",
					probeCfg.ListenAddr, probeCfg.NetFlowPort, probeCfg.IPFIXPort)
				// Apply the fleet source-IP allowlist now — same reason as the
				// sFlow block above: the earlier applyTFTPAllowlist() ran
				// before this receiver existed. Deny-all until devices are known.
				c.applyTFTPAllowlist()
			}
		}
	}

	if probeCfg.PingEnabled {
		c.deviceMu.RLock()
		devices := make([]relay.DeviceInfo, len(c.devices))
		copy(devices, c.devices)
		c.deviceMu.RUnlock()

		pingCollector := ping.NewPingCollector(probeCfg.PingInterval, probeCfg.PingTimeout, probeCfg.PingCount)
		pingCollector.Start(devices, probeID, func(result *relay.PingResult) {
			log.Printf("[Collector] Ping result: device=%d target=%s latency=%.2f loss=%.0f%% success=%v",
				result.DeviceID, result.TargetIP, result.Latency, result.PacketLoss, result.Success)
			relayClient.SendPingResult(result)
		})
		c.pingCollector = pingCollector
		fmt.Printf("  -> Ping every %v\n", probeCfg.PingInterval)
	}
	fmt.Println()

	fmt.Println("[6/6] Collector is running")
	fmt.Println("========================================")
	fmt.Println()

	// Wait for shutdown signal
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh

	fmt.Println()
	fmt.Println("Shutting down collector...")
	c.stop()
	fmt.Println("Collector stopped")
}

// runHeartbeatLoop wraps relayClient.HeartbeatLoop so we can record
// the timestamp of every successful heartbeat (read by /readyz) and
// increment the success/failure Prometheus counters on each cycle.
// This is "wiring only" — the actual heartbeat logic is unchanged.
func (c *Collector) runHeartbeatLoop(mu *sync.RWMutex, last *time.Time) {
	if err := c.relayClient.SendHeartbeat(); err != nil {
		log.Printf("Initial heartbeat error: %v", err)
		c.metrics.OnHeartbeatFailure()
	} else {
		mu.Lock()
		*last = time.Now()
		mu.Unlock()
		c.metrics.OnHeartbeatSuccess()
	}

	ticker := time.NewTicker(c.cfg.HeartbeatInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			if err := c.relayClient.SendHeartbeat(); err != nil {
				log.Printf("Heartbeat error: %v", err)
				c.metrics.OnHeartbeatFailure()
				continue
			}
			mu.Lock()
			*last = time.Now()
			mu.Unlock()
			c.metrics.OnHeartbeatSuccess()
		case <-c.stopChan:
			return
		}
	}
}

// markListenerBound records that the named listener has either
// successfully bound (bound=true) or been stopped (bound=false), so
// /readyz and the firewall_collector_listener_bound gauge reflect
// current reality.
func markListenerBound(name string, bound bool) {
	listenerBoundMu.Lock()
	listenerBound[name] = bound
	listenerBoundMu.Unlock()
}

// classifyPollErr maps an SNMP client error to a small, low-cardinality
// reason label for the firewall_collector_poll_failures_total counter.
// Keeping the set small prevents the Prometheus label space from
// blowing up if some buggy device starts returning unique error
// strings per poll.
func classifyPollErr(err error) string {
	if err == nil {
		return "other"
	}
	msg := err.Error()
	switch {
	case strings.Contains(msg, "timeout"):
		return "timeout"
	case strings.Contains(msg, "connection refused"):
		return "conn_refused"
	case strings.Contains(msg, "no such host"):
		return "dns"
	case strings.Contains(msg, "auth") || strings.Contains(msg, "community"):
		return "auth"
	default:
		return "other"
	}
}

func (c *Collector) runStartupDiagnostic() {
	c.deviceMu.RLock()
	devices := make([]relay.DeviceInfo, len(c.devices))
	copy(devices, c.devices)
	c.deviceMu.RUnlock()

	var target *relay.DeviceInfo
	for i := range devices {
		if devices[i].Enabled {
			target = &devices[i]
			break
		}
	}

	if target == nil {
		fmt.Println("  [Diagnostic] No enabled devices — skipping SNMP connectivity test")
		return
	}

	// Credential validation
	fmt.Println("  [Diagnostic] === SNMP Credential Check ===")
	fmt.Printf("  [Diagnostic] Target: %s (id=%d)\n", target.Name, target.ID)
	fmt.Printf("  [Diagnostic] IP: %s  Port: %d  Version: %s\n", target.IPAddress, target.SNMPPort, target.SNMPVersion)
	fmt.Printf("  [Diagnostic] Community length: %d chars\n", len(target.SNMPCommunity))
	if target.SNMPCommunity == "" && target.SNMPVersion != "3" {
		fmt.Println("  [Diagnostic] *** WARNING: SNMP community string is EMPTY! Device will not respond. ***")
		fmt.Println("  [Diagnostic] *** Check device SNMP settings in the server admin panel. ***")
		return
	}
	if target.SNMPPort == 0 {
		fmt.Println("  [Diagnostic] *** WARNING: SNMP port is 0! Must be 161 (or valid port). ***")
		return
	}
	if target.SNMPVersion == "" {
		fmt.Println("  [Diagnostic] *** WARNING: SNMP version is empty! Defaulting to v2c. ***")
	}
	if target.SNMPVersion == "3" {
		fmt.Printf("  [Diagnostic] V3 Username: %q  AuthType: %s  PrivType: %s\n",
			target.SNMPV3Username, target.SNMPV3AuthType, target.SNMPV3PrivType)
		if target.SNMPV3Username == "" {
			fmt.Println("  [Diagnostic] *** WARNING: SNMPv3 username is EMPTY! ***")
		}
	}
	fmt.Printf("  [Diagnostic] Vendor from server: %q\n", target.Vendor)

	var v3 *snmp.SNMPv3Config
	if target.SNMPVersion == "3" {
		v3 = &snmp.SNMPv3Config{
			Username: target.SNMPV3Username,
			AuthType: target.SNMPV3AuthType,
			AuthPass: target.SNMPV3AuthPass,
			PrivType: target.SNMPV3PrivType,
			PrivPass: target.SNMPV3PrivPass,
		}
	}

	fmt.Println()
	fmt.Println("  [Diagnostic] === SNMP Connection Test ===")
	client, err := snmp.NewSNMPClient(target.IPAddress, target.SNMPPort, target.SNMPCommunity, target.SNMPVersion, v3)
	if err != nil {
		fmt.Printf("  [Diagnostic] CONNECT FAILED: %v\n", err)
		return
	}
	defer client.Close()
	fmt.Println("  [Diagnostic] UDP socket opened OK")

	// Test 1: Vendor-neutral sysObjectID GET (works on ANY SNMP device)
	fmt.Println()
	fmt.Println("  [Diagnostic] === Test 1: Basic SNMP (sysObjectID — works on any device) ===")
	start := time.Now()
	basicResult, basicErr := client.GetRaw([]string{".1.3.6.1.2.1.1.2.0"})
	elapsed := time.Since(start)
	if basicErr != nil {
		fmt.Printf("  [Diagnostic] BASIC SNMP FAILED (%v): %v\n", elapsed.Round(time.Millisecond), basicErr)
		fmt.Println("  [Diagnostic] >>> Device is NOT responding to ANY SNMP request.")
		fmt.Println("  [Diagnostic] >>> This means: wrong community string, SNMP disabled on device,")
		fmt.Println("  [Diagnostic] >>> firewall blocking UDP 161, or device unreachable.")
		if elapsed >= 10*time.Second {
			fmt.Println("  [Diagnostic] >>> Timeout = no response. Packets sent but nothing came back.")
		}
	} else {
		fmt.Printf("  [Diagnostic] BASIC SNMP OK (%v): sysObjectID = %v\n", elapsed.Round(time.Millisecond), basicResult)
	}

	// Test 2: Vendor-specific system status. An empty vendor is the
	// standards-only generic profile (1.3.49), not FortiGate.
	vendor := target.Vendor
	if vendor == "" {
		vendor = "generic"
	}
	fmt.Println()
	fmt.Printf("  [Diagnostic] === Test 2: Vendor-specific poll (vendor=%s) ===\n", vendor)
	start = time.Now()
	status, err := client.GetSystemStatus(vendor)
	elapsed = time.Since(start)
	if err != nil {
		fmt.Printf("  [Diagnostic] VENDOR POLL FAILED (%v): %v\n", elapsed.Round(time.Millisecond), err)
		if basicErr == nil {
			fmt.Println("  [Diagnostic] >>> Basic SNMP works but vendor OIDs fail!")
			fmt.Printf("  [Diagnostic] >>> This device may not be a %s, or its enterprise MIB is not enabled.\n", vendor)
		}
	} else {
		fmt.Printf("  [Diagnostic] VENDOR POLL OK (%v): %s — CPU=%.1f%% Mem=%.1f%% Sessions=%d\n",
			elapsed.Round(time.Millisecond), status.Hostname, status.CPUUsage, status.MemoryUsage, status.SessionCount)
	}
	fmt.Println()
}

func (c *Collector) snmpPollingLoop() {
	// Poll immediately on startup (don't wait for first ticker)
	c.runPollCycle()

	ticker := time.NewTicker(c.cfg.PollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-c.stopChan:
			return
		case <-ticker.C:
			c.runPollCycle()
		}
	}
}

// topologyCycleInterval: collect L2 topology (ARP/FDB/LLDP) every Nth SNMP
// cycle — ~5 minutes at the default 60s poll interval, matching typical
// ARP/FDB aging (300s). Hardcoded rather than an env var; promotable to a
// server-pushed setting later with zero wire-format change.
const topologyCycleInterval = 5

func (c *Collector) runPollCycle() {
	c.deviceMu.RLock()
	devices := make([]relay.DeviceInfo, len(c.devices))
	copy(devices, c.devices)
	c.deviceMu.RUnlock()

	// True on the very first cycle so topology appears at startup.
	collectTopology := c.pollCycleCount%topologyCycleInterval == 0
	c.pollCycleCount++

	sem := make(chan struct{}, 10) // Limit concurrent SNMP polls
	enabledCount := 0
	skippedCount := 0
	for _, dev := range devices {
		if !dev.Enabled {
			continue
		}
		// Circuit breaker: skip devices with 3+ consecutive failures (backoff for 4 cycles)
		c.failCountMu.Lock()
		failures := c.failCount[dev.ID]
		c.failCountMu.Unlock()
		if failures >= 3 {
			// Poll every 5th cycle (skip 4 cycles) when in failure state
			if failures%5 != 0 {
				c.failCountMu.Lock()
				c.failCount[dev.ID]++
				c.failCountMu.Unlock()
				skippedCount++
				continue
			}
		}
		enabledCount++
		c.pollWg.Add(1)
		sem <- struct{}{} // Acquire semaphore slot
		dev := dev
		safego.Go("snmp:device:"+dev.Name, func() {
			defer c.pollWg.Done()
			defer func() { <-sem }() // Release semaphore slot
			c.pollDevice(dev, collectTopology)
		})
	}
	if skippedCount > 0 {
		log.Printf("[SNMP] Poll cycle: %d/%d devices enabled, %d skipped (backoff)", enabledCount, len(devices), skippedCount)
	} else {
		log.Printf("[SNMP] Poll cycle: %d/%d devices enabled", enabledCount, len(devices))
	}
}

func (c *Collector) sshPollingLoop() {
	ticker := time.NewTicker(1 * time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-c.stopChan:
			return
		case <-ticker.C:
			c.runSSHPollCycle()
		}
	}
}

func (c *Collector) runSSHPollCycle() {
	c.deviceMu.RLock()
	devices := make([]relay.DeviceInfo, len(c.devices))
	copy(devices, c.devices)
	c.deviceMu.RUnlock()

	now := time.Now()
	c.sshLastPollMu.Lock()
	if c.sshLastPoll == nil {
		c.sshLastPoll = make(map[uint]time.Time)
	}
	c.sshLastPollMu.Unlock()

	sem := make(chan struct{}, 5) // Limit concurrent SSH polls (lower than SNMP due to connection overhead)
	var wg sync.WaitGroup

	for _, dev := range devices {
		if !dev.Enabled || !dev.SSHPollEnabled || dev.SSHUsername == "" || dev.SSHPassword == "" {
			continue
		}

		interval := time.Duration(dev.SSHPollInterval) * time.Second
		if interval <= 0 {
			interval = 15 * time.Minute
		}

		c.sshLastPollMu.Lock()
		lastPoll, exists := c.sshLastPoll[dev.ID]
		if exists && now.Sub(lastPoll) < interval {
			c.sshLastPollMu.Unlock()
			continue
		}
		c.sshLastPoll[dev.ID] = now
		c.sshLastPollMu.Unlock()

		wg.Add(1)
		sem <- struct{}{}
		c.sshPollWg.Add(1)
		dev := dev
		safego.Go("ssh:device:"+dev.Name, func() {
			defer wg.Done()
			defer c.sshPollWg.Done()
			defer func() { <-sem }()
			c.sshPollDevice(dev)
		})
	}
	wg.Wait()
}

func (c *Collector) sshPollDevice(dev relay.DeviceInfo) {
	sshClient, err := ssh.NewConfigBackupClient(dev.Vendor, dev.IPAddress, dev.SSHPort, dev.SSHUsername, dev.SSHPassword)
	if err != nil {
		log.Printf("[SSH] Skipping %s (%s): %v", dev.Name, dev.IPAddress, err)
		return
	}
	if err := sshClient.Connect(); err != nil {
		log.Printf("[SSH] Connect failed for %s (%s): %v", dev.Name, dev.IPAddress, err)
		return
	}
	defer sshClient.Close()
	c.recordObservedHostKey(dev.ID, sshClient.ObservedHostKey())

	checksum, err := sshClient.GetConfigChecksum()
	if err != nil {
		log.Printf("[SSH] Config checksum failed for %s: %v", dev.Name, err)
	} else {
		c.checkAndSendConfigRevision(dev, checksum, sshClient)
	}

	// The remaining SSH diagnostics are vendor-specific. FortiGate runs the
	// FortiOS `diagnose`/`get`/`execute` CLI; OPNsense reads hardware sensors via
	// sysctl. Dispatch by concrete client type so we never mis-drive a device
	// with another vendor's commands.
	switch client := sshClient.(type) {
	case *ssh.OPNsenseClient:
		if out, err := client.GetHardwareSensors(); err == nil {
			c.sendOPNsenseSensors(dev, out)
		} else {
			log.Printf("[SSH] Hardware sensors failed for %s: %v", dev.Name, err)
		}
		// L2 bridge-FDB supplement (bridged boxes only — a routed OPNsense
		// has no if_bridge and yields nothing). Same double-gating as the
		// FortiGate path: schema v5 + affirmatively-empty SNMP FDB.
		if c.sink.TopologySupported() && c.snmpFDBWasEmpty(dev.ID) {
			c.sendSSHBridgeFDB(dev, client, ssh.ParseFreeBSDBridgeList, ssh.ParseFreeBSDBridgeFDB)
		}
		return
	case *ssh.FortiGateClient:
		c.fortiGateSSHDiagnostics(dev, client)
	}
}

// fortiGateSSHDiagnostics runs the FortiOS-only SSH telemetry commands (process
// top, interface errors, sensors, license, performance, VPN status). Failures
// are logged: a command timeout closes the whole SSH connection, so every
// diagnostic after it fails too, and the log must say why the poll came back
// empty.
func (c *Collector) fortiGateSSHDiagnostics(dev relay.DeviceInfo, fgt *ssh.FortiGateClient) {
	logFail := func(check string, err error) {
		log.Printf("[SSH] %s failed for %s: %v", check, dev.Name, err)
	}

	if out, err := fgt.GetInterfaceList(); err != nil {
		logFail("Interface list", err)
	} else {
		c.sendInterfaceErrors(dev, out)
	}

	if out, err := fgt.GetSensorInfo(); err != nil {
		logFail("Sensor list", err)
	} else {
		c.sendSensorDetails(dev, out)
	}

	if out, err := fgt.GetLicenseStatus(); err != nil {
		logFail("License status", err)
	} else {
		c.sendLicenseDetails(dev, out)
	}

	if out, err := fgt.GetPerformanceStatus(); err != nil {
		logFail("Performance status", err)
	} else {
		c.sendPerformanceStatus(dev, out)
	}

	if phase1, phase2, err := fgt.GetVPNStatus(); err != nil {
		logFail("VPN status", err)
	} else {
		c.sendVPNStatuses(dev, phase1, phase2)
	}

	// ARP supplement: only when the server speaks schema v5 AND the last SNMP
	// topology cycle affirmatively returned an empty ARP table — the server
	// replaces a device's ARP snapshot on every send, so SSH and SNMP sources
	// must never alternate. Known limitation: on multi-VDOM FortiGates
	// `get system arp` needs a VDOM context and fails, so the supplement
	// silently yields nothing there.
	if c.sink.TopologySupported() && c.snmpARPWasEmpty(dev.ID) {
		if arpOutput, err := fgt.GetARPTable(); err == nil {
			c.sendSSHARPTable(dev, arpOutput)
		}
	}

	// Bridge-FDB supplement: FortiGates expose no BRIDGE-MIB over SNMP, but
	// the hardware/software-switch MAC table — the ONLY per-physical-port
	// attribution the box offers, and what the server's transitive
	// suppression needs to see which device a daisy-chained peer actually
	// hangs off — is available via `diagnose netlink brctl`. Same gating as
	// ARP: schema v5 + affirmatively-empty SNMP FDB.
	if c.sink.TopologySupported() && c.snmpFDBWasEmpty(dev.ID) {
		c.sendSSHBridgeFDB(dev, fgt, ssh.ParseBridgeList, ssh.ParseBridgeFDB)
	}

	// Process snapshot runs LAST: it is the only FortiOS command here with an
	// interactive form (`diagnose sys top`). The bounded form ends on its own
	// (verified on FortiOS 7.6.8), and that alone is what prevents the leak.
	// If a firmware ever ignored the iteration count, the command would time
	// out after 60s and its CLI process would still leak one admin-session
	// slot per poll; running it last only keeps the other diagnostics from
	// being lost with it.
	if out, err := fgt.GetProcessTop(); err != nil {
		logFail("Process top", err)
	} else {
		c.sendProcessSnapshot(dev, out)
	}
}

// bridgeFDBSource is the vendor-neutral seam for SSH bridge-FDB collection —
// FortiGateClient (`diagnose netlink brctl`) and OPNsenseClient
// (`ifconfig -g bridge` / `ifconfig <br> addr`) both satisfy it; the matching
// output parsers are passed alongside.
type bridgeFDBSource interface {
	GetBridgeList() (string, error)
	GetBridgeFDB(bridge string) (string, error)
}

// sendSSHBridgeFDB enumerates the device's bridges and relays their MAC host
// tables as the device's FDB topology snapshot (Source "ssh", member port
// NAMES — the server resolves names against interface stats).
func (c *Collector) sendSSHBridgeFDB(dev relay.DeviceInfo, src bridgeFDBSource,
	parseList func(string) []string, parseFDB func(string) []ssh.BridgeFDBEntryInfo) {
	listOut, err := src.GetBridgeList()
	if err != nil {
		return // no bridges / VDOM context — nothing to supplement
	}
	bridges := parseList(listOut)
	if len(bridges) == 0 {
		return
	}
	// Bound the per-device SSH round trips — a firewall has a handful of
	// switches at most; more likely indicates parser confusion.
	if len(bridges) > 8 {
		bridges = bridges[:8]
	}
	now := time.Now()
	var entries []relay.TopologyEntry
	for _, bridge := range bridges {
		out, err := src.GetBridgeFDB(bridge)
		if err != nil {
			continue
		}
		for _, e := range parseFDB(out) {
			entries = append(entries, relay.TopologyEntry{
				Timestamp:  now,
				DeviceID:   dev.ID,
				EntryType:  "fdb",
				IfName:     e.Interface,
				MACAddress: e.MACAddress,
				Source:     "ssh",
			})
		}
	}
	if len(entries) == 0 {
		return
	}
	if len(entries) > snmp.MaxTopologyEntriesPerDevice {
		log.Printf("[SSH] Bridge FDB topology for %s truncated: %d entries dropped (cap %d)",
			dev.Name, len(entries)-snmp.MaxTopologyEntriesPerDevice, snmp.MaxTopologyEntriesPerDevice)
		entries = entries[:snmp.MaxTopologyEntriesPerDevice]
	}
	if err := c.sink.SendTopologyEntries(entries); err != nil {
		log.Printf("[SSH] Failed to send bridge FDB topology for %s: %v", dev.Name, err)
	}
}

// sendSSHARPTable parses FortiOS `get system arp` output and relays it as the
// device's ARP topology snapshot (Source "ssh", interface names instead of
// ifIndexes — the server resolves names against interface stats).
func (c *Collector) sendSSHARPTable(dev relay.DeviceInfo, output string) {
	parsed := ssh.ParseARPTable(output)
	if len(parsed) == 0 {
		return
	}
	now := time.Now()
	entries := make([]relay.TopologyEntry, 0, len(parsed))
	for _, e := range parsed {
		entries = append(entries, relay.TopologyEntry{
			Timestamp:  now,
			DeviceID:   dev.ID,
			EntryType:  "arp",
			IfName:     e.Interface,
			MACAddress: e.MACAddress,
			IPAddress:  e.IPAddress,
			Source:     "ssh",
		})
	}
	if len(entries) > snmp.MaxTopologyEntriesPerDevice {
		log.Printf("[SSH] ARP topology for %s truncated: %d entries dropped (cap %d)",
			dev.Name, len(entries)-snmp.MaxTopologyEntriesPerDevice, snmp.MaxTopologyEntriesPerDevice)
		entries = entries[:snmp.MaxTopologyEntriesPerDevice]
	}
	if err := c.sink.SendTopologyEntries(entries); err != nil {
		log.Printf("[SSH] Failed to send ARP topology for %s: %v", dev.Name, err)
	}
}

// isFortiGateVendor reports whether a device vendor string denotes FortiGate.
// Only the literal "fortigate" does: an empty vendor is generic (1.3.49, same
// as the SNMP vendor resolver and the SSH client factory), so an unclassified
// device never gets the FortiGate-only paths (TFTP capture via FortiOS CLI,
// server-inferred backup quality). The server backfilled every empty vendor
// before this build (0.11.290, migration v71), so no real FortiGate loses them.
func isFortiGateVendor(vendor string) bool {
	return vendor == "fortigate"
}

func (c *Collector) checkAndSendConfigRevision(dev relay.DeviceInfo, checksum string, client ssh.ConfigBackupClient) {
	// TFTP backup is a FortiGate-only path (`execute backup config tftp`); other
	// vendors always use the direct SSH config read below.
	if isFortiGateVendor(dev.Vendor) && c.cfg.TFTPConfigEnabled && c.tftpServer != nil {
		c.fetchConfigViaTFTP(dev, checksum, "poll")
		return
	}

	config, err := client.GetConfig()
	if err != nil {
		log.Printf("[SSH] Get config failed for %s: %v", dev.Name, err)
		return
	}

	rev := relay.ConfigRevision{
		DeviceID:   dev.ID,
		Timestamp:  time.Now(),
		Checksum:   checksum,
		ConfigText: config,
		Length:     len(config),
	}
	// SSH-driven backups return the running config in cleartext (no masked
	// passwords), so the quality is "full". FortiGate is left empty so the
	// server's FortiGate-aware validator can classify the backup itself.
	//
	// The value we set here is only a default: the server re-validates
	// OPNsense/pfSense captures on receipt and downgrades a truncated one to
	// "suspect" regardless of what we claimed. That matters for a single-document
	// XML config, where a partial capture would otherwise diff as "the entire
	// configuration was removed".
	if !isFortiGateVendor(dev.Vendor) {
		rev.BackupQuality = "full"
	}
	if err := c.relayClient.SendConfigRevision(&rev); err != nil {
		log.Printf("[SSH] Failed to send config revision for %s: %v", dev.Name, err)
		return
	}
	c.metrics.OnConfigRevisionSent("poll", "full")
}

// parseUploadFilename extracts the deviceID and the trigger source the
// collector encoded into the TFTP filename. Two formats are supported:
//
//	"fgt_<id>_<trigger>_config" — current format, encodes provenance
//	"fgt_<id>_config"           — legacy (older collectors)
//
// Returns (deviceID, triggerSource). triggerSource defaults to "poll" for
// the legacy path so older inflight backups continue to land cleanly.
//
// Parsing a device ID out of the filename does NOT authorize recording it:
// tftpUploadAllowed binds the upload to a collector-issued pending trigger
// (AUDIT-187), so an upload the collector did not initiate — an ad-hoc/manual
// push straight to the TFTP port with no pending trigger for that device — is
// rejected in strict mode (recorded + logged in warn mode).
func parseUploadFilename(filename string) (uint, string) {
	parts := strings.Split(filename, "_")
	if len(parts) < 2 {
		return 0, "poll"
	}
	id, err := strconv.ParseUint(parts[1], 10, 32)
	if err != nil {
		return 0, "poll"
	}
	trigger := "poll"
	// "fgt_<id>_<trigger>_config" → 4 parts; the trigger is parts[2].
	// "fgt_<id>_config"           → 3 parts; no embedded trigger.
	if len(parts) >= 4 {
		switch parts[2] {
		case "syslog", "poll", "manual":
			trigger = parts[2]
		}
	}
	return uint(id), trigger
}

// devIDFromFilename keeps the legacy two-return-value contract for any caller
// that doesn't care about the trigger source.
func devIDFromFilename(filename string) uint {
	id, _ := parseUploadFilename(filename)
	return id
}

// detectBackupQuality scans the uploaded config bytes for FortiOS 7.2.1+
// password-masking markers. A masked backup is *not* fully restorable —
// secrets must be re-entered after restore — and we surface that on the
// revision row so operators see it in the UI.
func detectBackupQuality(data []byte) string {
	// Same markers as configdiff.vendor_fortigate.go (kept in sync intentionally).
	if bytes.Contains(data, []byte("config_masked_password")) ||
		bytes.Contains(data, []byte("ENC <removed>")) {
		return "masked"
	}
	return "full"
}

func (c *Collector) startTFTPServer() {
	addr := c.cfg.TFTPListenAddr
	log.Printf("[TFTP] Starting TFTP server on %s (enabled=%v)", addr, c.cfg.TFTPConfigEnabled)

	tftpServer := tftp.NewServer(&tftp.Config{
		Addr:    addr,
		Timeout: 60 * time.Second,
	})

	tftpServer.SetWriteHandler(func(filename string, data []byte, clientAddr net.Addr) error {
		log.Printf("[TFTP] Received WRQ from %s for file: %s (%d bytes)", clientAddr.String(), filename, len(data))

		deviceID, triggerSource, allowed := c.tftpUploadAllowed(filename, clientAddr)
		if !allowed {
			return nil
		}
		log.Printf("[TFTP] Parsed device ID: %d, trigger: %s", deviceID, triggerSource)

		checksum := checksumFromData(data)
		quality := detectBackupQuality(data)
		log.Printf("[TFTP] Config checksum: %s, quality: %s", checksum, quality)

		rev := relay.ConfigRevision{
			DeviceID:      deviceID,
			Timestamp:     time.Now(),
			Checksum:      checksum,
			ConfigText:    string(data),
			Length:        len(data),
			TriggerSource: triggerSource,
			BackupQuality: quality,
		}

		log.Printf("[TFTP] Sending config revision to server for device %d (trigger=%s quality=%s)...",
			deviceID, triggerSource, quality)
		if err := c.relayClient.SendConfigRevision(&rev); err != nil {
			log.Printf("[TFTP] ERROR - Failed to send config revision for device %d: %v", deviceID, err)
		} else {
			log.Printf("[TFTP] SUCCESS - Received and sent config for device %d (len=%d, checksum=%s, trigger=%s, quality=%s)",
				deviceID, len(data), checksum, triggerSource, quality)
			c.metrics.OnConfigRevisionSent(triggerSource, quality)
		}
		return nil
	})

	if err := tftpServer.ListenAndServe(); err != nil {
		log.Printf("[TFTP] ERROR - Failed to start TFTP server: %v", err)
		return
	}

	c.tftpServer = tftpServer
	c.tftpListenIP = c.cfg.TFTPListenAddr
	// Apply the source-IP allowlist + rate limit now (deny-all until the device
	// list is fetched), then re-apply after every device-list refresh.
	c.applyTFTPAllowlist()
	markListenerBound("tftp", true)
	c.metrics.SetListenerBound("tftp", true)
	log.Printf("[TFTP] Server started on %s (outbound IP determined per-device at backup time)", addr)
}

// tftpMinWRQInterval is the AUDIT-050 per-source-IP minimum interval between
// accepted TFTP write requests. FortiGate config backups are infrequent
// (poll-triggered), so 30s amply spaces legitimate uploads while throttling a
// flood from a single source.
const tftpMinWRQInterval = 30 * time.Second

// applyTFTPAllowlist restricts the TFTP write server to the source IPs of the
// devices this probe currently monitors and enforces a per-source-IP rate
// limit. The tftp.Server has carried these AUDIT-050 controls since they were
// added, but cmd/collector never called them — so the WRQ handler accepted
// forged config uploads from ANY host that could reach UDP/69, letting an
// attacker submit an authoritative config-revision for any device_id and poison
// config-change detection (2026-06-23 audit, H2). Called at startup and on
// every device-list refresh so the allowlist tracks the assigned fleet. An empty
// device list yields a non-nil empty allowlist (deny-all) — the secure default
// while no devices are assigned.
//
// LC-41: the whole function used to early-return when c.tftpServer was nil —
// correct back when TFTP was the only consumer, but after the sFlow (M2) and
// NetFlow (Tranche 3) allowlist blocks were appended below, running with
// PROBE_TFTP_CONFIG_ENABLED=false silently skipped them too, leaving both flow
// receivers at their nil = allow-any default forever (the exact forgery
// scenario the allowlists exist to prevent). The nil check now guards only the
// TFTP-specific statements; every receiver's allowlist is applied regardless
// of TFTP enablement.
func (c *Collector) applyTFTPAllowlist() {
	c.deviceMu.RLock()
	ips := deviceSourceIPs(c.devices)
	c.deviceMu.RUnlock()

	if c.tftpServer != nil {
		c.tftpServer.SetAllowedSourceIPs(ips)
		c.tftpServer.SetMinWRQInterval(tftpMinWRQInterval)
		log.Printf("[TFTP] Source-IP allowlist applied: %d device IP(s), min WRQ interval %v", len(ips), tftpMinWRQInterval)
	}

	// Apply the same fleet source-IP allowlist to the sFlow receiver (audit M2):
	// sFlow attributes samples by the datagram's agent_address, which is not the
	// UDP source, so without this a spoofed datagram could forge samples for a
	// monitored device. Deny-all (non-nil empty) while no device has an IP.
	if c.sflowReceiver != nil {
		c.sflowReceiver.SetAllowedSourceIPs(ips, func() { c.metrics.IncRateLimitedDrop("sflow_srcip") })
		log.Printf("[sFlow] Source-IP allowlist applied: %d device IP(s)", len(ips))
	}

	// Same policy for the NetFlow/IPFIX receiver: v5/v9/IPFIX attribute flows
	// to the UDP source address, so any host that can reach the port could
	// forge flow records for a monitored firewall unless the fleet list is
	// enforced. (The function keeps its historical name — it is the single
	// "push the fleet allowlist to every receiver" hook, called at startup and
	// on every device-list refresh.)
	if c.netflowReceiver != nil {
		c.netflowReceiver.SetAllowedSourceIPs(ips, func() { c.metrics.IncRateLimitedDrop("netflow_srcip") })
		log.Printf("[NetFlow] Source-IP allowlist applied: %d device IP(s)", len(ips))
	}
}

// deviceSourceIPs returns the non-empty management IPs of the given devices —
// the set permitted to submit TFTP config uploads. Returns a non-nil empty
// slice when no device has an IP, so SetAllowedSourceIPs denies all (rather than
// nil = allow-all).
func deviceSourceIPs(devices []relay.DeviceInfo) []string {
	ips := make([]string, 0, len(devices))
	for _, d := range devices {
		if d.IPAddress != "" {
			ips = append(ips, d.IPAddress)
		}
	}
	return ips
}

func (c *Collector) determineOutboundIP(targetHost string) string {
	// Determine the IP address this machine would use to reach targetHost
	// This is the IP the firewall should send TFTP to
	conn, err := net.Dial("udp", targetHost+":123")
	if err != nil {
		log.Printf("[TFTP] Could not determine outbound IP: %v, using %s", err, c.cfg.ListenAddr)
		return c.cfg.ListenAddr
	}
	defer conn.Close()
	addr := conn.LocalAddr().(*net.UDPAddr)
	log.Printf("[TFTP] Determined outbound IP for %s: %s", targetHost, addr.IP.String())
	return addr.IP.String()
}

func checksumFromData(data []byte) string {
	h := md5.Sum(data)
	return fmt.Sprintf("%x", h)
}

func (c *Collector) setTFTPServerIP(ip string) {
	ip = strings.TrimSpace(ip)
	c.tftpServerIPMu.Lock()
	prev := c.tftpServerIP
	c.tftpServerIP = ip
	c.tftpServerIPMu.Unlock()
	if prev != ip {
		if ip == "" {
			log.Printf("[TFTP] Admin-set TFTP server IP cleared — will fall back to per-device auto-detection")
		} else {
			log.Printf("[TFTP] Admin-set TFTP server IP: %s", ip)
		}
	}
}

func (c *Collector) getTFTPServerIP() string {
	c.tftpServerIPMu.RLock()
	defer c.tftpServerIPMu.RUnlock()
	return c.tftpServerIP
}

func (c *Collector) fetchConfigViaTFTP(dev relay.DeviceInfo, checksum string, triggerSource string) {
	// TFTP capture drives `execute backup config tftp` over a FortiGate SSH
	// client, so it is FortiGate-only. Guard here — the shared chokepoint for
	// both the poll and syslog-triggered callers — so a config-change syslog
	// spoofed with a non-FortiGate device's source IP can't mis-drive that box
	// with FortiOS CLI.
	if !isFortiGateVendor(dev.Vendor) {
		log.Printf("[TFTP] Skipping TFTP config backup for %s — TFTP capture is FortiGate-only (vendor=%q, trigger=%s)", dev.Name, dev.Vendor, triggerSource)
		return
	}
	if c.tftpServer == nil {
		log.Printf("[TFTP] TFTP server not available for device %d (%s)", dev.ID, dev.Name)
		return
	}
	if triggerSource == "" {
		triggerSource = "poll"
	}

	var tftpTarget string
	if configured := c.getTFTPServerIP(); configured != "" {
		tftpTarget = configured
		log.Printf("[TFTP] Using admin-configured server IP %s for device %s", tftpTarget, dev.Name)
	} else {
		tftpTarget = c.determineOutboundIP(dev.IPAddress)
		log.Printf("[TFTP] No admin-configured server IP — auto-detected %s for device %s", tftpTarget, dev.Name)
	}
	// Encode trigger in the filename so the TFTP write handler (registered once
	// at server-start time) can recover provenance per upload without shared state.
	filename := fmt.Sprintf("fgt_%d_%s_config", dev.ID, triggerSource)
	log.Printf("[TFTP] Initiating TFTP config backup for device %d (%s) - filename: %s, target: %s, trigger: %s",
		dev.ID, dev.Name, filename, tftpTarget, triggerSource)

	// Arm the pending-trigger registry BEFORE issuing the SSH command, so the
	// WRQ handler accepts the resulting upload even when it arrives from a NATed
	// source (a branch device behind a monitored hub) and even if it races
	// slightly ahead of this call returning (AUDIT-187 expectation binding).
	c.registerPendingTFTP(dev.ID)

	err := c.sendConfigRevisionViaTFTP(dev, checksum, filename, tftpTarget)
	if err != nil {
		log.Printf("[TFTP] ERROR - TFTP config backup failed for %s: %v", dev.Name, err)
	} else {
		log.Printf("[TFTP] TFTP config backup initiated for %s - waiting for upload...", dev.Name)
	}
}

func (c *Collector) sendConfigRevisionViaTFTP(dev relay.DeviceInfo, checksum string, filename string, tftpTarget string) error {
	log.Printf("[TFTP] Connecting to device %s via SSH to send TFTP backup command...", dev.IPAddress)
	sshClient := ssh.NewFortiGateClient(dev.IPAddress, dev.SSHPort, dev.SSHUsername, dev.SSHPassword)
	if err := sshClient.Connect(); err != nil {
		return fmt.Errorf("SSH connect failed: %w", err)
	}
	defer sshClient.Close()
	c.recordObservedHostKey(dev.ID, sshClient.ObservedHostKey())

	log.Printf("[TFTP] SSH to %s: instructing firewall to upload config '%s' to collector at %s",
		dev.Name, filename, tftpTarget)
	output, err := sshClient.BackupConfigTFTP(filename, tftpTarget)
	// Log raw output unconditionally so we can see exactly what the firewall said,
	// even if cleanOutput would have stripped it. Bytes count helps diagnose silent
	// channel closes.
	log.Printf("[TFTP] FortiGate raw response from %s (%d bytes):\n---\n%s\n---",
		dev.Name, len(output), output)
	if err != nil {
		return fmt.Errorf("TFTP backup command failed: %w", err)
	}
	log.Printf("[TFTP] SSH command accepted by %s — waiting for firewall to TFTP-upload config to collector", dev.Name)

	return nil
}

func (c *Collector) sendProcessSnapshot(dev relay.DeviceInfo, output string) {
	processes := ssh.ParseProcessTop(output)
	if len(processes) == 0 {
		return
	}
	relayProcesses := make([]relay.ProcessInfo, len(processes))
	for i, p := range processes {
		relayProcesses[i] = relay.ProcessInfo{
			Name:    p.Name,
			PID:     p.PID,
			CPU:     p.CPU,
			Memory:  p.Memory,
			Command: p.Command,
		}
	}
	snap := relay.ProcessSnapshot{
		DeviceID:  dev.ID,
		Timestamp: time.Now(),
		Processes: relayProcesses,
	}
	if err := c.relayClient.SendProcessSnapshot(&snap); err != nil {
		log.Printf("[SSH] Failed to send process snapshot for %s: %v", dev.Name, err)
	}
}

func (c *Collector) sendInterfaceErrors(dev relay.DeviceInfo, output string) {
	interfaces := ssh.ParseInterfaceList(output)
	if len(interfaces) == 0 {
		return
	}
	now := time.Now()
	snaps := make([]relay.InterfaceErrorSnapshot, 0, len(interfaces))
	for _, iface := range interfaces {
		snaps = append(snaps, relay.InterfaceErrorSnapshot{
			DeviceID:    dev.ID,
			Timestamp:   now,
			Interface:   iface.Name,
			InErrors:    iface.InErrors,
			InDiscards:  iface.InDiscards,
			OutErrors:   iface.OutErrors,
			OutDiscards: iface.OutDiscards,
		})
	}
	if err := c.relayClient.SendInterfaceErrorSnapshots(snaps); err != nil {
		log.Printf("[SSH] Failed to send interface errors for %s: %v", dev.Name, err)
	}
}

func (c *Collector) sendSensorDetails(dev relay.DeviceInfo, output string) {
	sensors := ssh.ParseSensorInfo(output)
	if len(sensors) == 0 {
		log.Printf("[SSH] No sensors parsed from %s, raw output length: %d", dev.Name, len(output))
		return
	}
	log.Printf("[SSH] Sending %d sensor details for %s", len(sensors), dev.Name)
	now := time.Now()
	details := make([]relay.SensorDetail, 0, len(sensors))
	for _, s := range sensors {
		details = append(details, relay.SensorDetail{
			DeviceID:  dev.ID,
			Timestamp: now,
			Name:      s.Name,
			Value:     s.Value,
			Unit:      s.Unit,
			Status:    s.Status,
		})
	}
	if err := c.relayClient.SendSensorDetails(details); err != nil {
		log.Printf("[SSH] Failed to send sensor details for %s: %v", dev.Name, err)
	}
}

// sendOPNsenseSensors parses a sysctl hardware-sensor dump and relays it as
// hardware sensors (temperature / voltage / current / power / fan). All rows are
// stamped with a single client-side timestamp: the server dedups batches by a
// content hash of the body, so identical zero-timestamp polls on an idle
// appliance would collide and be dropped as replays — and a client timestamp
// also survives spillover-queue replay with the correct time.
func (c *Collector) sendOPNsenseSensors(dev relay.DeviceInfo, output string) {
	parsed := ssh.ParseOPNsenseSensors(output)
	if len(parsed) == 0 {
		return
	}
	now := time.Now()
	sensors := make([]relay.HardwareSensor, 0, len(parsed))
	for _, s := range parsed {
		sensors = append(sensors, relay.HardwareSensor{
			DeviceID:  dev.ID,
			Timestamp: now,
			Name:      s.Name,
			Type:      s.Type,
			Value:     s.Value,
			Status:    s.Status,
			Unit:      s.Unit,
		})
	}
	log.Printf("[SSH] Sending %d hardware sensors for %s", len(sensors), dev.Name)
	if err := c.relayClient.SendHardwareSensors(sensors); err != nil {
		log.Printf("[SSH] Failed to send hardware sensors for %s: %v", dev.Name, err)
	}
}

func (c *Collector) sendLicenseDetails(dev relay.DeviceInfo, output string) {
	licenses := ssh.ParseLicenseStatus(output)
	if len(licenses) == 0 {
		return
	}
	now := time.Now()
	details := make([]relay.LicenseDetail, 0, len(licenses))
	for _, l := range licenses {
		details = append(details, relay.LicenseDetail{
			DeviceID:    dev.ID,
			Timestamp:   now,
			Description: l.LicenseType,
			ExpiryDate:  l.Expires,
			Status:      l.Status,
			Details:     l.Details,
		})
	}
	if err := c.relayClient.SendLicenseDetails(details); err != nil {
		log.Printf("[SSH] Failed to send license details for %s: %v", dev.Name, err)
	}
}

func (c *Collector) sendPerformanceStatus(dev relay.DeviceInfo, output string) {
	perf := ssh.ParsePerformanceStatus(output)
	if perf == nil {
		return
	}

	// Single throughput source: the SNMP interface-delta computation (see
	// throughput.go) is the sole origin of network_in_kbps/out_kbps. This row
	// relays the cached value instead of the coarser SSH-reported average so
	// a 15-minute SSH row can't dilute the chart's AVG with an independent
	// (often stale-window) number. Stale/missing cache → 0,0: a FortiGate
	// with working SSH but broken SNMP shows no throughput until SNMP is
	// fixed.
	inKbps, outKbps := c.cachedThroughput(dev.ID, time.Now())

	activeCPU := perf.CPUUser + perf.CPUSystem + perf.CPUNice + perf.CPUIowait + perf.CPUIrq + perf.CPUSoftirq
	status := relay.SystemStatus{
		DeviceID:       dev.ID,
		Timestamp:      time.Now(),
		Source:         relay.SystemStatusSourceSSHPerf, // AUDIT AL-M2: supplementary freshness row
		CPUUsage:       activeCPU,
		MemoryUsage:    perf.MemoryUsedPercent,
		MemoryTotal:    perf.MemoryTotal,
		MemoryFree:     perf.MemoryFree,
		MemoryFreeable: perf.MemoryFreeable,
		SessionCount:   perf.SessionCount,
		Uptime:         perf.Uptime,
		NetworkInKbps:  inKbps,
		NetworkOutKbps: outKbps,
		CPUUser:        perf.CPUUser,
		CPUSystem:      perf.CPUSystem,
		CPUNice:        perf.CPUNice,
		CPUIdle:        perf.CPUIdle,
		CPUIowait:      perf.CPUIowait,
		CPUIrq:         perf.CPUIrq,
		CPUSoftirq:     perf.CPUSoftirq,
	}
	// Alert coherence: source cpu/mem/disk/sessions from the latest SNMP vitals
	// so this SSH row can't fire/flap a threshold alert on a different CPU/mem
	// methodology (or a missing disk value) than the SNMP rows carry. The CPU
	// breakdown and MemoryFreeable stay SSH-sourced (their only feed). Stale or
	// missing SNMP cache → keep the SSH-parsed values (best effort during an
	// SNMP outage; the server's no-data guard covers a resulting disk_usage==0).
	if v, ok := c.cachedVitals(dev.ID, time.Now()); ok {
		status.CPUUsage = v.cpuUsage
		status.MemoryUsage = v.memoryUsage
		status.DiskUsage = v.diskUsage
		status.DiskTotal = v.diskTotal
		status.SessionCount = v.sessions
	}
	if err := c.sink.SendSystemStatuses([]relay.SystemStatus{status}); err != nil {
		log.Printf("[SSH] Failed to send performance status for %s: %v", dev.Name, err)
	}

	if perf.SessionRate > 0 || perf.MaxSessions > 0 {
		procStats := []relay.ProcessorStats{}
		if perf.SessionRate > 0 {
			procStats = append(procStats, relay.ProcessorStats{
				DeviceID:  dev.ID,
				Timestamp: time.Now(),
				Index:     -1,
				Usage:     float64(perf.SessionRate),
			})
		}
		if perf.MaxSessions > 0 {
			procStats = append(procStats, relay.ProcessorStats{
				DeviceID:  dev.ID,
				Timestamp: time.Now(),
				Index:     -2,
				Usage:     float64(perf.MaxSessions),
			})
		}
		if err := c.sink.SendProcessorStats(procStats); err != nil {
			log.Printf("[SSH] Failed to send processor stats for %s: %v", dev.Name, err)
		}
	}
}

func (c *Collector) sendVPNStatuses(dev relay.DeviceInfo, phase1Output, phase2Output string) {
	// The Checked parsers report a scan that stopped early (a line over the
	// scanner limit): the rows parsed so far still go out, but such a listing
	// is not complete, so it never becomes an inventory.
	phase1Tunnels, p1Err := ssh.ParseVPNPhase1Checked(phase1Output)
	phase2Tunnels, p2Err := ssh.ParseVPNPhase2Checked(phase2Output)

	phase1Map := make(map[string]ssh.VPNPhase1Info)
	for _, p1 := range phase1Tunnels {
		if _, exists := phase1Map[p1.Name]; exists {
			log.Printf("[SSH] WARNING: Duplicate Phase1 tunnel name '%s' on device %s, using first occurrence", p1.Name, dev.Name)
		}
		phase1Map[p1.Name] = p1
	}

	// One timestamp for the whole cycle: the rows and the schema-v7 inventory
	// must carry the same instant, so the server can tell a row from THIS read
	// apart from one an older read left behind.
	now := time.Now()
	var statuses []relay.VPNStatus
	for _, p2 := range phase2Tunnels {
		status := relay.VPNStatus{
			DeviceID:   dev.ID,
			Timestamp:  now,
			TunnelName: p2.Name,
			TunnelType: "ipsec",
			Phase1Name: p2.Phase1Name,
			Source:     relay.VPNSourceSSHConfig,
		}
		if p1, ok := phase1Map[p2.Phase1Name]; ok {
			status.RemoteIP = p1.RemoteGateway
			status.Status = p1.Status
			status.InterfaceName = p1.Interface
			status.Mode = p1.Mode
		}
		if status.RemoteIP == "" {
			status.RemoteIP = p2.RemoteGateway
		}
		// The phase2 traffic selectors, in canonical CIDR. Without these the row
		// renders no subnet detail on the map AND can never be matched to a
		// provisioned tunnel by selector — the four named children of a
		// multi-subnet tunnel would show as one nameless edge.
		status.LocalSubnet = p2.LocalSubnet
		status.RemoteSubnet = p2.RemoteSubnet
		if status.Status == "" {
			status.Status = "unknown"
		}
		statuses = append(statuses, status)
	}

	if len(statuses) > 0 {
		if err := c.sink.SendVPNStatuses(statuses); err != nil {
			log.Printf("[SSH] Failed to send VPN statuses for %s: %v", dev.Name, err)
		}
	}

	// Schema-v7 inventory: only when BOTH config reads are structurally
	// complete — otherwise a truncated or failed read would claim that the
	// tunnels it missed were deleted. An empty but complete config sends [].
	// Sent after the rows' send was attempted, whatever its outcome.
	if reason := sshInventorySkipReason(phase1Output, phase2Output, p1Err, p2Err); reason != "" {
		log.Printf("[SSH] VPN inventory skipped for %s: %s", dev.Name, reason)
		return
	}
	if err := c.sink.SendVPNInventory(sshVPNInventory(dev.ID, now, statuses)); err != nil {
		log.Printf("[SSH] Failed to send VPN inventory for %s: %v", dev.Name, err)
	}
}

// sshInventorySkipReason names the first condition that keeps an SSH config
// read from becoming a VPN inventory, or "" when the read is complete. The
// log must say which one failed: a parse error and an incomplete listing need
// different fixes.
func sshInventorySkipReason(phase1Output, phase2Output string, p1Err, p2Err error) string {
	switch {
	case p1Err != nil:
		return fmt.Sprintf("phase1 parse error: %v", p1Err)
	case p2Err != nil:
		return fmt.Sprintf("phase2 parse error: %v", p2Err)
	case !ssh.ConfigBlockComplete(phase1Output, "vpn ipsec phase1-interface"):
		return "phase1 output is not a complete config listing"
	case !ssh.ConfigBlockComplete(phase2Output, "vpn ipsec phase2-interface"):
		return "phase2 output is not a complete config listing"
	}
	return ""
}

// sshVPNInventory lists the phase2 names of one SSH config read, deduplicated
// and never nil.
func sshVPNInventory(deviceID uint, takenAt time.Time, rows []relay.VPNStatus) relay.VPNInventory {
	inv := relay.VPNInventory{DeviceID: deviceID, Source: relay.VPNSourceSSHConfig, TakenAt: takenAt, Tunnels: []string{}}
	seen := make(map[string]bool)
	for _, r := range rows {
		if r.TunnelName == "" || seen[r.TunnelName] {
			continue
		}
		seen[r.TunnelName] = true
		inv.Tunnels = append(inv.Tunnels, r.TunnelName)
	}
	return inv
}

// pollVPN sends the device's VPN rows (as before) and, for FortiGate, the
// schema-v7 VPN inventory: the complete list of `ipsec` tunnel names from the
// base tunnel table (fgVpnTunTable), which lists every configured site-to-site
// phase2 whether or not it is up. The inventory is what lets the server stop
// showing a tunnel that was deleted from the device.
//
// It is sent only when the base walk SUCCEEDED (GetVPNStatus returns an error
// on a base-walk failure and nothing is sent then), including when the table
// is empty — `sendMetric` would drop an empty result, so the rows and the
// inventory are handled here instead. It is sent after the rows' send was
// attempted, and normally whatever its outcome: a base-table row that spools
// carries this cycle's timestamp and its name is in this cycle's list, so the
// server never treats it as gone. Dial-up and SSL-VPN rows are session
// listings (a disconnected peer simply vanishes), so they are never part of an
// inventory — but the inventory's TIME is what the server uses to end a
// dial-up session (one absent from two polls), so it is skipped for a poll
// whose dial-up rows the server will not have: a failed dial-up walk, or a
// failed rows send that carried dial-up sessions.
func (c *Collector) pollVPN(client deviceSNMP, dev relay.DeviceInfo, vendor string, now time.Time) {
	items, err := client.GetVPNStatus(vendor)
	var partial *snmp.PartialVPNWalkError
	if err != nil && !errors.As(err, &partial) {
		return
	}
	for i := range items {
		items[i].DeviceID = dev.ID
		items[i].Timestamp = now
		items[i].Source = relay.VPNSourceSNMP
	}
	rowsFailed := false
	if len(items) > 0 {
		if serr := c.sink.SendVPNStatuses(items); serr != nil {
			rowsFailed = true
			log.Printf("[SNMP] Failed to send VPN statuses for %s: %v", dev.Name, serr)
		}
	}
	if !isFortiGateVendor(vendor) {
		return
	}
	// The server ends a dial-up SESSION whose row is older than the device's
	// last two SNMP inventories (a connected peer's row always carries the
	// poll's own timestamp). So an inventory must never go out for a poll whose
	// dial-up rows the server does not have: not when the dial-up walk failed
	// (every live session would read as absent), and not when the rows' send
	// failed while carrying dial-up rows (they are buffered or dropped, and the
	// inventory, never buffered, would arrive without them). Skipping only
	// delays deletion evidence by a poll; sending would end live sessions.
	if partial != nil {
		log.Printf("[SNMP] VPN inventory skipped for %s: %v", dev.Name, partial)
		return
	}
	if rowsFailed && hasDialupRow(items) {
		log.Printf("[SNMP] VPN inventory skipped for %s: the VPN rows (with dial-up sessions) did not reach the server", dev.Name)
		return
	}
	inv, ok := snmpVPNInventory(dev.ID, now, items)
	if !ok {
		log.Printf("[SNMP] VPN inventory skipped for %s: a base-table row has no tunnel name (walk changed mid-way)", dev.Name)
		return
	}
	if ierr := c.sink.SendVPNInventory(inv); ierr != nil {
		log.Printf("[SNMP] Failed to send VPN inventory for %s: %v", dev.Name, ierr)
	}
}

// hasDialupRow reports whether a poll's rows include a dial-up session.
func hasDialupRow(rows []relay.VPNStatus) bool {
	for _, r := range rows {
		if r.TunnelType == "ipsec-dialup" {
			return true
		}
	}
	return false
}

// snmpVPNInventory builds the SNMP inventory from one cycle's rows: the names
// of the `ipsec` (base-table) rows, deduplicated, never nil. ok is false when a
// base-table row has an empty name — the column walk saw a row appear or
// vanish part-way, so the listing cannot be vouched for and is skipped.
func snmpVPNInventory(deviceID uint, takenAt time.Time, rows []relay.VPNStatus) (relay.VPNInventory, bool) {
	inv := relay.VPNInventory{DeviceID: deviceID, Source: relay.VPNSourceSNMP, TakenAt: takenAt, Tunnels: []string{}}
	seen := make(map[string]bool)
	for _, r := range rows {
		if r.TunnelType != "ipsec" {
			continue
		}
		if r.TunnelName == "" {
			return relay.VPNInventory{}, false
		}
		if !seen[r.TunnelName] {
			seen[r.TunnelName] = true
			inv.Tunnels = append(inv.Tunnels, r.TunnelName)
		}
	}
	return inv, true
}

// sendMetric collects one optional metric set, stamps each record with the
// device ID and poll time, and forwards it to the sink. Collection errors and
// empty results are skipped silently — these metrics are optional per device
// (a device that doesn't support one simply returns nothing); only a send
// failure is logged. get/stamp/send are closures because Go generics cannot
// call a method or set a struct field generically.
func sendMetric[T any](get func() ([]T, error), stamp func(*T), send func([]T) error, devName, label string) {
	items, err := get()
	if err != nil || len(items) == 0 {
		return
	}
	for i := range items {
		stamp(&items[i])
	}
	if err := send(items); err != nil {
		log.Printf("[SNMP] Failed to send %s for %s: %v", label, devName, err)
	}
}

func (c *Collector) pollDevice(dev relay.DeviceInfo, collectTopology bool) {
	// Credential guard: skip devices with obviously invalid SNMP settings
	if dev.SNMPVersion != "3" && dev.SNMPCommunity == "" {
		log.Printf("[SNMP] SKIP %s (%s): community string is EMPTY (check server device settings)", dev.Name, dev.IPAddress)
		return
	}
	if dev.SNMPPort == 0 {
		log.Printf("[SNMP] SKIP %s (%s): SNMP port is 0 (check server device settings)", dev.Name, dev.IPAddress)
		return
	}

	var v3 *snmp.SNMPv3Config
	if dev.SNMPVersion == "3" {
		v3 = &snmp.SNMPv3Config{
			Username: dev.SNMPV3Username,
			AuthType: dev.SNMPV3AuthType,
			AuthPass: dev.SNMPV3AuthPass,
			PrivType: dev.SNMPV3PrivType,
			PrivPass: dev.SNMPV3PrivPass,
		}
	}

	// An empty vendor is the standards-only generic profile (1.3.49), not
	// FortiGate; name it so the poll-duration metric label says what was polled.
	vendor := dev.Vendor
	if vendor == "" {
		vendor = "generic"
	}

	// Observability: time the poll so the histogram records actual
	// wall-clock duration. Done in a deferred closure so the histogram
	// captures success and failure paths uniformly.
	pollStart := time.Now()
	defer func() {
		c.metrics.OnPollDuration(dev.ID, vendor, time.Since(pollStart))
	}()

	client, err := c.newSNMP(dev.IPAddress, dev.SNMPPort, dev.SNMPCommunity, dev.SNMPVersion, v3)
	if err != nil {
		log.Printf("[SNMP] Connect failed for %s (%s:%d v%s community_len=%d): %v",
			dev.Name, dev.IPAddress, dev.SNMPPort, dev.SNMPVersion, len(dev.SNMPCommunity), err)
		c.recordPollFailure(dev.ID)
		c.metrics.OnPollFailure(dev.ID, vendor, classifyPollErr(err))
		return
	}
	defer client.Close()

	// Poll system status
	status, err := client.GetSystemStatus(vendor)
	if err != nil {
		log.Printf("[SNMP] Poll failed for %s (%s:%d v%s community_len=%d vendor=%s): %v",
			dev.Name, dev.IPAddress, dev.SNMPPort, dev.SNMPVersion, len(dev.SNMPCommunity), vendor, err)
		c.recordPollFailure(dev.ID)
		c.metrics.OnPollFailure(dev.ID, vendor, classifyPollErr(err))
		return
	}

	// Success — reset circuit breaker, record last-successful-poll,
	// and update Prometheus gauges.
	c.recordPollSuccess(dev.ID)
	status.DeviceID = dev.ID
	status.Timestamp = time.Now()
	// AUDIT AL-M2: mark this as the authoritative full SNMP poll so the server's
	// alert engine trusts a 0 session_count from it as a genuine "idle" reading
	// (allowing SESSIONS_HIGH to auto-resolve) — unlike the supplementary SSH-perf
	// row. FortiGate's session OID is a core always-present scalar, so a
	// successful poll reliably carries a real session count.
	status.Source = relay.SystemStatusSourceSNMP

	// Compute-then-send: fetch interface stats BEFORE sending the status so
	// the device-total throughput (derived from per-interface counter deltas,
	// all vendors — see throughput.go) rides on this status row. On an
	// interface-poll error the status still goes out with 0 kbps — never drop
	// CPU/mem/status because the interface walk failed.
	ifaces, ifErr := client.GetInterfaceStats()
	if ifErr == nil {
		inKbps, outKbps := c.updateThroughput(dev.ID, ifaces, time.Now())
		status.NetworkInKbps = inKbps
		status.NetworkOutKbps = outKbps
	}

	// Cache the SNMP vitals so the SSH performance row can relay the same
	// cpu/mem/disk/session values (single, coherent source for alerting).
	c.cacheVitals(dev.ID, status, status.Timestamp)

	log.Printf("[SNMP] %s (%s) [device_id=%d]: CPU=%.1f%% Mem=%.1f%% Disk=%.1f%%/%dMB Sessions=%d Net=%.1f/%.1f kbps",
		dev.Name, dev.IPAddress, dev.ID, status.CPUUsage, status.MemoryUsage, status.DiskUsage, status.DiskTotal, status.SessionCount, status.NetworkInKbps, status.NetworkOutKbps)
	if err := c.sink.SendSystemStatuses([]relay.SystemStatus{*status}); err != nil {
		log.Printf("[SNMP] Failed to send system status for %s (device_id=%d): %v", dev.Name, dev.ID, err)
	}

	if ifErr != nil {
		log.Printf("[SNMP] Interface poll failed for %s: %v", dev.Name, ifErr)
		return
	}

	now := time.Now()
	for i := range ifaces {
		ifaces[i].DeviceID = dev.ID
		ifaces[i].Timestamp = now
	}
	if err := c.sink.SendInterfaceStats(ifaces); err != nil {
		log.Printf("[SNMP] Failed to send interface stats for %s: %v", dev.Name, err)
	}

	// Collect interface IP addresses (standard IP-MIB, vendor-neutral)
	ifAddrs, ifAddrErr := client.GetInterfaceAddresses()
	if ifAddrErr == nil && len(ifAddrs) > 0 {
		for i := range ifAddrs {
			ifAddrs[i].DeviceID = dev.ID
			ifAddrs[i].Timestamp = now
		}
		if err := c.sink.SendInterfaceAddresses(ifAddrs); err != nil {
			log.Printf("[SNMP] Failed to send interface addresses for %s: %v", dev.Name, err)
		}
		// Cache interface IPs for sFlow device resolution
		c.cacheInterfaceAddresses(dev.ID, ifAddrs)
	}

	// Collect VPN tunnel status (silently skip if device has no VPN), then —
	// for FortiGate only — the schema-v7 inventory of the base tunnel table.
	c.pollVPN(client, dev, vendor, now)

	// Collect hardware sensors (silently skip if device doesn't support it)
	sendMetric(
		func() ([]relay.HardwareSensor, error) { return client.GetHardwareSensors(vendor) },
		func(s *relay.HardwareSensor) { s.DeviceID = dev.ID; s.Timestamp = now },
		c.sink.SendHardwareSensors, dev.Name, "hardware sensors")

	// Collect processor stats (CPU cores, NP/SPU ASICs)
	sendMetric(
		func() ([]relay.ProcessorStats, error) { return client.GetProcessorStats(vendor) },
		func(p *relay.ProcessorStats) { p.DeviceID = dev.ID; p.Timestamp = now },
		c.sink.SendProcessorStats, dev.Name, "processor stats")

	// Collect HA cluster status (silently skip if standalone or unsupported)
	sendMetric(
		func() ([]relay.HAStatus, error) { return client.GetHAStatus(vendor) },
		func(h *relay.HAStatus) { h.DeviceID = dev.ID; h.Timestamp = now },
		c.sink.SendHAStatuses, dev.Name, "HA status")

	// Collect security stats (AV/IPS/WebFilter counters)
	secStats, secErr := client.GetSecurityStats(vendor)
	if secErr == nil && secStats != nil {
		secStats.DeviceID = dev.ID
		secStats.Timestamp = now
		if err := c.sink.SendSecurityStats([]relay.SecurityStats{*secStats}); err != nil {
			log.Printf("[SNMP] Failed to send security stats for %s: %v", dev.Name, err)
		}
	}

	// Collect SD-WAN health checks (silently skip if no SD-WAN configured)
	sendMetric(
		func() ([]relay.SDWANHealth, error) { return client.GetSDWANHealth(vendor) },
		func(s *relay.SDWANHealth) { s.DeviceID = dev.ID; s.Timestamp = now },
		c.sink.SendSDWANHealth, dev.Name, "SD-WAN health")

	// Collect license/contract info (silently skip if unsupported)
	sendMetric(
		func() ([]relay.LicenseInfo, error) { return client.GetLicenseInfo(vendor) },
		func(l *relay.LicenseInfo) { l.DeviceID = dev.ID; l.Timestamp = now },
		c.sink.SendLicenseInfo, dev.Name, "license info")

	// Collect filesystem usage (silently skip if unsupported). The relay gates
	// the send on schema v3, so a lagging server just doesn't receive it.
	sendMetric(
		func() ([]relay.DiskUsage, error) { return client.GetDiskUsage(vendor) },
		func(d *relay.DiskUsage) { d.DeviceID = dev.ID; d.Timestamp = now },
		c.sink.SendDiskUsage, dev.Name, "disk usage")

	// Collect system load average (silently skip if unsupported)
	sendMetric(
		func() ([]relay.LoadAverage, error) { return client.GetLoadAverage(vendor) },
		func(l *relay.LoadAverage) { l.DeviceID = dev.ID; l.Timestamp = now },
		c.sink.SendLoadAverage, dev.Name, "load average")

	// L2 topology (slow cadence — every topologyCycleInterval-th cycle). ARP
	// and FDB ride ONE send so the server ingests them as a single atomic
	// per-device snapshot. Skipped entirely below a negotiated schema v5 —
	// these are full-table walks, the costliest SNMP work in the poll.
	if collectTopology && c.sink.TopologySupported() {
		c.collectDeviceTopology(dev, client, vendor, now)
	}
}

// collectDeviceTopology walks the device's ARP/FDB/LLDP tables and relays the
// combined snapshot. Failures never fail the poll — topology is best-effort
// and most firewalls implement only a subset of these MIBs.
func (c *Collector) collectDeviceTopology(dev relay.DeviceInfo, client deviceSNMP, vendor string, now time.Time) {
	arp, arpErr := client.GetARPTable()
	if arpErr != nil {
		log.Printf("[SNMP] ARP walk failed for %s: %v", dev.Name, arpErr)
	}
	fdb, fdbErr := client.GetFDBTable()
	if fdbErr != nil {
		log.Printf("[SNMP] FDB walk failed for %s: %v", dev.Name, fdbErr)
	}

	// Record whether SNMP affirmatively produced empty ARP/FDB tables — the
	// SSH loop's supplements key off these (walk errors leave "don't send").
	c.snmpARPEmptyMu.Lock()
	if c.snmpARPEmpty == nil {
		c.snmpARPEmpty = make(map[uint]bool)
	}
	if c.snmpFDBEmpty == nil {
		c.snmpFDBEmpty = make(map[uint]bool)
	}
	c.snmpARPEmpty[dev.ID] = arpErr == nil && len(arp) == 0
	c.snmpFDBEmpty[dev.ID] = fdbErr == nil && len(fdb) == 0
	c.snmpARPEmptyMu.Unlock()

	entries, droppedCount := snmp.CapCombinedTopology(arp, fdb)
	if droppedCount > 0 {
		log.Printf("[SNMP] Topology snapshot for %s truncated: %d entries dropped (cap %d, FDB first)",
			dev.Name, droppedCount, snmp.MaxTopologyEntriesPerDevice)
	}
	if len(entries) > 0 {
		for i := range entries {
			entries[i].DeviceID = dev.ID
			entries[i].Timestamp = now
			entries[i].Source = "snmp"
		}
		if err := c.sink.SendTopologyEntries(entries); err != nil {
			log.Printf("[SNMP] Failed to send topology entries for %s: %v", dev.Name, err)
		}
	}

	sendMetric(
		func() ([]relay.TopologyNeighbor, error) { return client.GetTopologyNeighbors(vendor) },
		func(n *relay.TopologyNeighbor) { n.DeviceID = dev.ID; n.Timestamp = now },
		c.sink.SendTopologyNeighbors, dev.Name, "topology neighbors")
}

// snmpARPWasEmpty reports whether the last SNMP topology cycle for the device
// affirmatively returned an empty ARP table (see snmpARPEmpty field docs).
func (c *Collector) snmpARPWasEmpty(deviceID uint) bool {
	c.snmpARPEmptyMu.Lock()
	defer c.snmpARPEmptyMu.Unlock()
	return c.snmpARPEmpty[deviceID]
}

// snmpFDBWasEmpty is the FDB twin — FortiGates expose no BRIDGE-MIB over
// SNMP (live-verified), so this is true for effectively every FortiGate and
// gates the SSH bridge-FDB supplement.
func (c *Collector) snmpFDBWasEmpty(deviceID uint) bool {
	c.snmpARPEmptyMu.Lock()
	defer c.snmpARPEmptyMu.Unlock()
	return c.snmpFDBEmpty[deviceID]
}

// pruneSNMPARPFlags drops the ARP-empty flags of devices no longer assigned,
// so a device removed and later re-assigned can't inherit a stale flag and
// trigger the SSH ARP supplement before its first fresh topology cycle.
func (c *Collector) pruneSNMPARPFlags(devices []relay.DeviceInfo) {
	keep := make(map[uint]bool, len(devices))
	for _, d := range devices {
		keep[d.ID] = true
	}
	c.snmpARPEmptyMu.Lock()
	defer c.snmpARPEmptyMu.Unlock()
	for id := range c.snmpARPEmpty {
		if !keep[id] {
			delete(c.snmpARPEmpty, id)
		}
	}
	for id := range c.snmpFDBEmpty {
		if !keep[id] {
			delete(c.snmpFDBEmpty, id)
		}
	}
}

// pruneIfaceIPMap drops interface-IP→device-ID cache entries for devices no
// longer in the assigned list (AUDIT-237). resolveDeviceByIP reads this cache,
// so without pruning a decommissioned device's IP — reassigned to a NEW device
// — keeps resolving to the STALE device until the entry is overwritten or the
// process restarts, misattributing that device's flows/traps/syslog. The
// sibling device-ID-keyed caches (failCount, sshLastPoll, lastBackupAt,
// observedHostKeys) leak identically on device removal and are pruned here too.
func (c *Collector) pruneIfaceIPMap(devices []relay.DeviceInfo) {
	keep := make(map[uint]bool, len(devices))
	for _, d := range devices {
		keep[d.ID] = true
	}

	c.ifaceIPMu.Lock()
	for ip, id := range c.ifaceIPMap {
		if !keep[id] {
			delete(c.ifaceIPMap, ip)
		}
	}
	// Prune the shared-IP sets: drop decommissioned devices from each sharing
	// set and any IP no longer cached. When a set shrinks to a single device (or
	// none), the IP is no longer shared, so remove the ambiguity entirely — it
	// can then re-resolve authoritatively rather than staying "ambiguous" forever.
	for ip, set := range c.ifaceIPAmbiguous {
		if _, cached := c.ifaceIPMap[ip]; !cached {
			delete(c.ifaceIPAmbiguous, ip)
			continue
		}
		for id := range set {
			if !keep[id] {
				delete(set, id)
			}
		}
		if len(set) <= 1 {
			delete(c.ifaceIPAmbiguous, ip)
		}
	}
	c.ifaceIPMu.Unlock()

	c.failCountMu.Lock()
	for id := range c.failCount {
		if !keep[id] {
			delete(c.failCount, id)
		}
	}
	c.failCountMu.Unlock()

	c.sshLastPollMu.Lock()
	for id := range c.sshLastPoll {
		if !keep[id] {
			delete(c.sshLastPoll, id)
		}
	}
	c.sshLastPollMu.Unlock()

	c.cfgBackupMu.Lock()
	for id := range c.lastBackupAt {
		if !keep[id] {
			delete(c.lastBackupAt, id)
		}
	}
	c.cfgBackupMu.Unlock()

	c.observedHostKeysMu.Lock()
	for id := range c.observedHostKeys {
		if !keep[id] {
			delete(c.observedHostKeys, id)
		}
	}
	c.observedHostKeysMu.Unlock()
}

func (c *Collector) recordPollFailure(deviceID uint) {
	c.failCountMu.Lock()
	c.failCount[deviceID]++
	count := c.failCount[deviceID]
	c.failCountMu.Unlock()
	if count == 3 {
		log.Printf("[SNMP] Device %d: 3 consecutive failures — entering backoff mode", deviceID)
	}
}

// recordObservedHostKey stores the latest SSH host-key fingerprint seen for a
// device. Reported to the server on the next heartbeat for change detection.
func (c *Collector) recordObservedHostKey(deviceID uint, fingerprint string) {
	if fingerprint == "" {
		return
	}
	c.observedHostKeysMu.Lock()
	defer c.observedHostKeysMu.Unlock()
	if c.observedHostKeys == nil {
		c.observedHostKeys = make(map[uint]string)
	}
	c.observedHostKeys[deviceID] = fingerprint
}

// snapshotObservedHostKeys returns a copy of the observed-fingerprint map for
// the heartbeat. Re-sending the same fingerprints is harmless — the server
// treats a known key as a no-op — so the map is not cleared.
func (c *Collector) snapshotObservedHostKeys() map[uint]string {
	c.observedHostKeysMu.RLock()
	defer c.observedHostKeysMu.RUnlock()
	if len(c.observedHostKeys) == 0 {
		return nil
	}
	out := make(map[uint]string, len(c.observedHostKeys))
	for k, v := range c.observedHostKeys {
		out[k] = v
	}
	return out
}

func (c *Collector) recordPollSuccess(deviceID uint) {
	c.failCountMu.Lock()
	if c.failCount[deviceID] > 0 {
		c.failCount[deviceID] = 0
	}
	c.failCountMu.Unlock()

	// Observability: record the wall-clock instant of this successful
	// poll so /metrics publishes a non-zero
	// firewall_collector_last_successful_poll_timestamp for the device.
	// The duration itself is recorded by the deferred OnPollDuration
	// in pollDevice — we only update the timestamp here.
	c.lastSuccessfulPollMu.Lock()
	c.lastSuccessfulPoll[deviceID] = time.Now()
	c.lastSuccessfulPollMu.Unlock()
	c.metrics.MarkPollSucceeded(deviceID)
}

func (c *Collector) deviceRefreshLoop() {
	ticker := time.NewTicker(c.cfg.DeviceRefreshInterval)
	defer ticker.Stop()

	for {
		select {
		case <-c.stopChan:
			return
		case <-ticker.C:
			devices, tftpIP, err := c.relayClient.FetchDevicesAndConfig()
			if err != nil {
				log.Printf("[Devices] Refresh failed: %v", err)
				continue
			}

			c.deviceMu.Lock()
			c.devices = devices
			c.deviceMu.Unlock()
			c.setTFTPServerIP(tftpIP)
			c.applyTFTPAllowlist()
			c.pruneThroughputCache(devices)
			c.pruneSNMPARPFlags(devices)
			c.pruneIfaceIPMap(devices)

			names := make([]string, len(devices))
			for i, d := range devices {
				names[i] = fmt.Sprintf("%s(id=%d)", d.Name, d.ID)
			}
			log.Printf("[Devices] Refreshed: %d devices: %v", len(devices), names)

			if c.pingCollector != nil {
				c.pingCollector.UpdateDevices(devices)
			}
		}
	}
}

// findDeviceByID returns the full DeviceInfo from the known device list. Used
// by the syslog trigger consumer (which has the deviceID from resolveDeviceByIP
// but needs the full struct to call fetchConfigViaTFTP).
func (c *Collector) findDeviceByID(id uint) (relay.DeviceInfo, bool) {
	c.deviceMu.RLock()
	defer c.deviceMu.RUnlock()
	for _, d := range c.devices {
		if d.ID == id {
			return d, true
		}
	}
	return relay.DeviceInfo{}, false
}

// handleSyslogMessage is the unified entry point for both TCP and UDP syslog
// receivers. It always sends the message via relay (existing behavior) AND, if
// the message is a config-change event for the sending device's vendor,
// schedules a debounced backup for that device.
func (c *Collector) handleSyslogMessage(msg *relay.SyslogMessage, probeID uint) {
	if msg == nil {
		return
	}
	msg.ProbeID = probeID
	c.relayClient.SendSyslogMessage(msg)

	dev, ev, ok := c.configChangeFor(msg)
	if !ok {
		return
	}
	c.scheduleConfigBackup(dev, ev)
}

// configChangeFor resolves the device that sent msg and asks that device's
// vendor detector (syslog.DetectConfigChange) whether the line is a config
// commit. The device is resolved FIRST, and strictly by the packet's source
// IP, for two reasons:
//
// SECURITY (audit H1): the config-backup trigger drives an outbound SSH/TFTP
// fetch against the real firewall, so it must key off the actual source IP —
// never a body-supplied DeviceID, which an attacker sending crafted syslog
// could set to any device.
//
// Vendor-keyed detection: a FortiGate emits the same key=value body in its
// native framing, with `set format rfc5424`, or behind a BSD relay header, so
// the framing cannot say whose detector applies — the device's vendor can. A
// line from an unknown source, or from a device whose vendor has no detector
// (generic, non-FortiGate), is never a config change here, so a FortiOS event
// id in a line aimed at some other box cannot schedule a FortiOS backup
// against it (fetchConfigViaTFTP is additionally FortiGate-only).
func (c *Collector) configChangeFor(msg *relay.SyslogMessage) (relay.DeviceInfo, syslog.ConfigChangeEvent, bool) {
	if msg.SourceIP == "" {
		return relay.DeviceInfo{}, syslog.ConfigChangeEvent{}, false
	}
	deviceID := c.resolveDeviceByIP(msg.SourceIP)
	if deviceID == 0 {
		// Troubleshooting hint, framing-only (no body parsing): a FortiGate
		// whose syslog source is not its registered management IP (NAT, a
		// secondary interface) will never get syslog-triggered backups, and
		// nothing else would say so.
		if msg.Format == string(syslog.FormatFortiOSKV) && c.shouldLogUnresolvedFortiOS(msg.SourceIP, time.Now()) {
			log.Printf("[Syslog→Backup] FortiOS syslog from %s matches no registered device — syslog-triggered config backups disabled for it (check management/NAT IP)", msg.SourceIP)
		}
		return relay.DeviceInfo{}, syslog.ConfigChangeEvent{}, false
	}
	dev, ok := c.findDeviceByID(deviceID)
	if !ok {
		return relay.DeviceInfo{}, syslog.ConfigChangeEvent{}, false
	}
	ev, ok := syslog.DetectConfigChange(dev.Vendor, msg)
	if !ok {
		return relay.DeviceInfo{}, syslog.ConfigChangeEvent{}, false
	}
	return dev, ev, true
}

// unresolvedFortiOSLogEvery is how often the unresolved-FortiOS-source hint
// may repeat per source IP; unresolvedFortiOSLogMaxIPs bounds the map it
// keeps. When the map is full, entries older than the interval are evicted
// first; if none are, the hint is suppressed for new IPs rather than growing.
const (
	unresolvedFortiOSLogEvery  = 10 * time.Minute
	unresolvedFortiOSLogMaxIPs = 1024
)

// shouldLogUnresolvedFortiOS reports whether the hint for ip is due at now
// (first sighting, or unresolvedFortiOSLogEvery since the last one) and
// records it. Goroutine-safe (syslog workers run concurrently).
func (c *Collector) shouldLogUnresolvedFortiOS(ip string, now time.Time) bool {
	c.cfgBackupMu.Lock()
	defer c.cfgBackupMu.Unlock()
	if c.unresolvedFortiOSLogged == nil {
		c.unresolvedFortiOSLogged = map[string]time.Time{}
	}
	if last, ok := c.unresolvedFortiOSLogged[ip]; ok {
		if now.Sub(last) < unresolvedFortiOSLogEvery {
			return false
		}
		c.unresolvedFortiOSLogged[ip] = now
		return true
	}
	if len(c.unresolvedFortiOSLogged) >= unresolvedFortiOSLogMaxIPs {
		for k, t := range c.unresolvedFortiOSLogged {
			if now.Sub(t) >= unresolvedFortiOSLogEvery {
				delete(c.unresolvedFortiOSLogged, k)
			}
		}
		if len(c.unresolvedFortiOSLogged) >= unresolvedFortiOSLogMaxIPs {
			return false
		}
	}
	c.unresolvedFortiOSLogged[ip] = now
	return true
}

// configBackupDebounce is the production debounce window. Test code overrides
// via scheduleConfigBackupWith. Picked so a single CLI commit's flurry of
// per-attribute log lines (typically all within ~1s) collapses to one backup.
const configBackupDebounce = 60 * time.Second

// minBackupInterval throttles actual syslog-triggered config fetches to at most
// one per device per window, regardless of how many distinct (attacker-varied)
// cfgtids arrive. A legitimate operator committing repeatedly still gets the
// next backup after the window; a flood of forged cfgtids cannot fan out.
const minBackupInterval = 2 * time.Minute

// maxPendingConfigBackupsPerDevice bounds the live-timer map so a spoofed
// cfgtid flood can't grow it without limit. The cap scales with the fleet size.
const maxPendingConfigBackupsPerDevice = 4

// scheduleConfigBackup runs `fetchConfigViaTFTP` on the given device after the
// configBackupDebounce window, keyed on (deviceID, cfgtid). Production entry
// point — wraps scheduleConfigBackupWith to inject the actual TFTP fetch.
func (c *Collector) scheduleConfigBackup(dev relay.DeviceInfo, ev syslog.ConfigChangeEvent) {
	c.scheduleConfigBackupWith(dev, ev, configBackupDebounce, func() {
		// Per-device throttle: collapse cfgtid variance into one fetch per window.
		c.cfgBackupMu.Lock()
		if c.lastBackupAt == nil {
			c.lastBackupAt = map[uint]time.Time{}
		}
		if last, ok := c.lastBackupAt[dev.ID]; ok && time.Since(last) < minBackupInterval {
			c.cfgBackupMu.Unlock()
			log.Printf("[Syslog→Backup] throttled backup for %s (last fetch %v ago < %v)",
				dev.Name, time.Since(last).Round(time.Second), minBackupInterval)
			return
		}
		c.lastBackupAt[dev.ID] = time.Now()
		c.cfgBackupMu.Unlock()

		log.Printf("[Syslog→Backup] firing TFTP backup for %s (event=%s txn=%s path=%s)",
			dev.Name, ev.EventID, ev.TxnID, ev.Path)
		c.fetchConfigViaTFTP(dev, "", "syslog")
	})
}

// scheduleConfigBackupWith is the testable core. Two events with the same
// (deviceID, TxnID) within the debounce window collapse to a single fire of
// `action`. Different transaction ids are independent timers. If TxnID is
// empty (rare — some events don't carry one), the key degrades to
// "<deviceID>:_" so we still get one backup per device per debounce window.
func (c *Collector) scheduleConfigBackupWith(dev relay.DeviceInfo, ev syslog.ConfigChangeEvent, debounce time.Duration, action func()) {
	tid := ev.TxnID
	if tid == "" {
		tid = "_"
	}
	key := fmt.Sprintf("%d:%s", dev.ID, tid)

	c.cfgBackupMu.Lock()
	if c.cfgBackupTimers == nil {
		c.cfgBackupTimers = map[string]*time.Timer{}
	}
	existing, replacing := c.cfgBackupTimers[key]
	if replacing {
		existing.Stop()
	} else {
		// Bound the live-timer map so a spoofed-cfgtid flood can't grow it
		// without limit. Cap scales with the fleet; a legitimate device rarely
		// has more than one pending backup.
		c.deviceMu.RLock()
		limit := maxPendingConfigBackupsPerDevice * len(c.devices)
		c.deviceMu.RUnlock()
		if limit < maxPendingConfigBackupsPerDevice {
			limit = maxPendingConfigBackupsPerDevice
		}
		if len(c.cfgBackupTimers) >= limit {
			c.cfgBackupMu.Unlock()
			log.Printf("[Syslog→Backup] dropping backup for %s: pending-timer cap %d reached (possible spoofed-cfgtid flood)",
				dev.Name, limit)
			return
		}
	}
	c.cfgBackupTimers[key] = safego.AfterFunc(debounce, "cfgBackup:debounce:"+key, func() {
		c.cfgBackupMu.Lock()
		delete(c.cfgBackupTimers, key)
		c.cfgBackupMu.Unlock()
		action()
	})
	c.cfgBackupMu.Unlock()

	log.Printf("[Syslog→Backup] queued backup for %s in %v (event=%s txn=%s path=%s action=%s user=%s)",
		dev.Name, debounce, ev.EventID, ev.TxnID, ev.Path, ev.Action, ev.User)
}

// resolveDeviceByIP maps an sFlow agent IP to a device ID from the known device list
// and interface address cache.
func (c *Collector) resolveDeviceByIP(ip string) uint {
	// Empty = unknown source (e.g. a datagram whose UDP source wasn't captured).
	// Make the contract explicit so callers never accidentally match a device
	// whose IPAddress is also empty.
	if ip == "" {
		return 0
	}
	// Check management IPs first
	c.deviceMu.RLock()
	for _, d := range c.devices {
		if d.IPAddress == ip {
			c.deviceMu.RUnlock()
			return d.ID
		}
	}
	c.deviceMu.RUnlock()

	// Check interface IP cache
	c.ifaceIPMu.RLock()
	defer c.ifaceIPMu.RUnlock()
	if id, ok := c.ifaceIPMap[ip]; ok {
		return id
	}
	return 0
}

// resolveForBinding resolves ip for source-attribution binding. It returns
// (deviceID, sharers): a per-device-unique management IP or a singly-owned
// interface IP resolves to (id, nil) — AUTHORITATIVE; an interface IP the cache
// has seen from 2+ devices resolves to (0, <the sharing set>) — AMBIGUOUS, the
// device is unknowable but the set of devices legitimately sharing it is not
// (HA/CARP VIP, A-P synced interface). Management IPs win even if the same IP
// also appears ambiguously in an interface table.
func (c *Collector) resolveForBinding(ip string) (uint, map[uint]struct{}) {
	if ip == "" {
		return 0, nil
	}
	c.deviceMu.RLock()
	for _, d := range c.devices {
		if d.IPAddress == ip {
			c.deviceMu.RUnlock()
			return d.ID, nil
		}
	}
	c.deviceMu.RUnlock()

	c.ifaceIPMu.RLock()
	defer c.ifaceIPMu.RUnlock()
	if set, ok := c.ifaceIPAmbiguous[ip]; ok && len(set) > 1 {
		// Return a copy so the caller can read it without holding the lock.
		sharers := make(map[uint]struct{}, len(set))
		for id := range set {
			sharers[id] = struct{}{}
		}
		return 0, sharers
	}
	if id, ok := c.ifaceIPMap[ip]; ok {
		return id, nil
	}
	return 0, nil
}

// resolveDeviceByIPForBinding is the (deviceID, ambiguous) view of
// resolveForBinding. An ambiguous resolution must never by itself drive a reject
// (AUDIT-186 HA false-reject fix); the sharing set (resolveForBinding) is what
// lets binding still reject an outsider forging a cluster IP.
func (c *Collector) resolveDeviceByIPForBinding(ip string) (uint, bool) {
	id, sharers := c.resolveForBinding(ip)
	return id, sharers != nil
}

// acceptBoundSource is the sFlow source-attribution gate (AUDIT-186): sFlow
// attributes a sample by its in-band agent_address, not the UDP sender, so an
// allowlisted device could otherwise claim ANOTHER monitored device's identity.
// The check is deliberately ASYMMETRIC so it never breaks legitimate multi-homed
// or HA deployments. bindSFlowSample handles shared/HA cluster IPs upstream (via
// the sharing set) and calls this with fromSource = 0 whenever the source can't
// be uniquely attributed, so this gate only ever decides the unique-vs-unique
// case:
//
//   - fromSource resolves to a KNOWN, uniquely-attributable device that
//     disagrees with a KNOWN fromClaim -> a source/claim mismatch. Rejected in
//     strict mode (PROBE_STRICT_SOURCE_BINDING=true, the default); logged and
//     attributed-by-claim in warn mode. Returns false only in the strict case.
//   - fromSource is UNRESOLVABLE or AMBIGUOUS (0) -> the multi-homed FortiGate
//     egress IP that isn't cached, or an HA/CARP shared VIP. The binding cannot
//     be enforced, so warn and accept (attribute by claim) rather than drop a
//     real device.
//   - fromSource == fromClaim (or fromClaim is unknown) -> the normal case;
//     accept silently.
//
// TFTP does NOT use this gate — it binds to a collector-issued pending trigger
// instead (tftpUploadAllowed), which is NAT/hub-safe. path is "sFlow" for logs
// (and the lower-cased reject metric label). Returns true to accept.
func (c *Collector) acceptBoundSource(path string, fromSource, fromClaim uint, srcIP, claimIP string) bool {
	if fromSource == 0 {
		// Source not uniquely resolvable to a monitored device (unknown, or a
		// shared/ambiguous HA IP): can't enforce a binding we can't resolve.
		// Only note it when a real claim is being trusted.
		if fromClaim != 0 {
			log.Printf("[%s] source-binding: UDP source %q is not a uniquely-resolvable device (unknown or shared/HA); trusting claimed device %d (%q) — cannot enforce binding",
				path, srcIP, fromClaim, claimIP)
		}
		return true
	}
	if fromClaim != 0 && fromSource != fromClaim {
		strict := c.cfg == nil || c.cfg.StrictSourceBinding
		if strict {
			// A nonzero counter is far more often a topology/config issue (an
			// undeclared shared interface, a mislabeled device) than an attack —
			// word it as a mismatch, not an accusation.
			log.Printf("[%s] source-binding REJECT: UDP source %q resolves to device %d but the sample claims device %d (%q) — source/claim mismatch (possible forgery or misconfiguration), dropping (PROBE_STRICT_SOURCE_BINDING=true)",
				path, srcIP, fromSource, fromClaim, claimIP)
			c.metrics.IncSourceBindingReject(strings.ToLower(path))
			return false
		}
		log.Printf("[%s] source-binding WARN: UDP source %q resolves to device %d but the sample claims device %d (%q) — source/claim mismatch, attributing by claim (PROBE_STRICT_SOURCE_BINDING=false)",
			path, srcIP, fromSource, fromClaim, claimIP)
		return true
	}
	return true
}

// bindSFlowSample resolves and binds a flow/counter sample's claimed identity
// (its in-band agent_address = samplerAddress) to the real UDP source (AUDIT-186)
// and returns the device to attribute plus whether to keep the sample. Callers
// apply this BEFORE the flowdedup gate so a rejected (forged) sample never
// mutates the dedup key state.
//
// When the CLAIM is a shared/HA IP (an ambiguous cluster VIP), the sharing set
// tightens the guard: a source that is a MEMBER of the set is a legit HA member
// (accept); a KNOWN source that is NOT in the set is an outsider forging the
// cluster identity (reject strict); an unresolvable/ambiguous source can't be
// judged (accept + warn). Otherwise the standard unique-source-vs-unique-claim
// gate applies, and an ambiguous SOURCE resolves to device 0 so it never drives
// a reject.
func (c *Collector) bindSFlowSample(path, samplerAddress, sourceIP string) (uint, bool) {
	_, claimSharers := c.resolveForBinding(samplerAddress)
	srcDevice, _ := c.resolveForBinding(sourceIP)

	if claimSharers != nil {
		// The claim is a shared/HA cluster IP. resolveDeviceByIP gives the
		// last-writer member, which is always one of the sharing devices —
		// use it as the representative claim for logs/attribution.
		claimDevice := c.resolveDeviceByIP(samplerAddress)
		if srcDevice != 0 {
			if _, member := claimSharers[srcDevice]; member {
				log.Printf("[%s] source-binding: UDP source %q (device %d) is a member of shared cluster IP %q — accepting",
					path, sourceIP, srcDevice, samplerAddress)
				return claimDevice, true
			}
			// Known source that does NOT share the claimed cluster IP: an
			// outsider forging the cluster identity. Route through
			// acceptBoundSource for consistent strict-reject/warn handling.
			if !c.acceptBoundSource(path, srcDevice, claimDevice, sourceIP, samplerAddress) {
				return 0, false
			}
			return claimDevice, true
		}
		// Source unresolvable or itself ambiguous: cannot enforce; accept+warn.
		if !c.acceptBoundSource(path, 0, claimDevice, sourceIP, samplerAddress) {
			return 0, false
		}
		return claimDevice, true
	}

	// Non-ambiguous claim: standard unique-vs-unique gate. srcDevice is already 0
	// when the source is unknown or ambiguous, so it can never drive a reject.
	claimDevice, _ := c.resolveForBinding(samplerAddress)
	if !c.acceptBoundSource(path, srcDevice, claimDevice, sourceIP, samplerAddress) {
		return 0, false
	}
	// Attribute by the claim, preserving the historical behavior (and dedup key).
	return c.resolveDeviceByIP(samplerAddress), true
}

// sflowFlowSendDecision applies source binding (AUDIT-186) and THEN the
// dual-export dedup gate to a flow sample, in that order: a rejected sample is
// dropped by the binding check before it can mutate the flowdedup key state
// (which would let a forged sample suppress the victim's genuine flows). It sets
// sample.DeviceID and reports whether the sample should be relayed.
func (c *Collector) sflowFlowSendDecision(sample *relay.FlowSample, now time.Time) bool {
	deviceID, accept := c.bindSFlowSample("sFlow", sample.SamplerAddress, sample.SourceIP)
	if !accept {
		return false
	}
	if sample.DeviceID == 0 {
		sample.DeviceID = deviceID
	}
	if c.flowDedup.SuppressSFlowFlow(flowdedup.Key(sample.DeviceID, sample.SamplerAddress), now) {
		c.metrics.IncFlowDedupSuppressed("sflow")
		return false
	}
	return true
}

// tftpBackupWindow is how long a collector-initiated config backup stays
// "expected" after it is triggered. An upload for a device with a live pending
// trigger is accepted regardless of the WRQ source IP (NAT/hub-safe); one with
// no live trigger is treated as unsolicited. It is generous relative to the
// seconds-long SSH-command-to-upload latency so a slow firewall isn't missed,
// but short enough that a stale/forged upload window closes quickly.
const tftpBackupWindow = 5 * time.Minute

// registerPendingTFTP records that the collector has just initiated a config
// backup for deviceID, arming the WRQ handler to accept the resulting upload
// regardless of its (possibly NATed) source IP. It APPENDS a deadline (rather
// than replacing) so a benign double-trigger — the poll and syslog paths both
// firing for one device within the window — admits both legitimate uploads.
func (c *Collector) registerPendingTFTP(deviceID uint) {
	if deviceID == 0 {
		return
	}
	c.pendingTFTPMu.Lock()
	if c.pendingTFTP == nil {
		c.pendingTFTP = make(map[uint][]time.Time)
	}
	c.pendingTFTP[deviceID] = append(c.pendingTFTP[deviceID], time.Now().Add(tftpBackupWindow))
	c.pendingTFTPMu.Unlock()
}

// consumePendingTFTP reports whether deviceID has at least one live (unexpired)
// pending backup trigger, removing the earliest such trigger (so N registered
// triggers authorize N uploads within the window) and sweeping expired
// deadlines across all devices to bound the map.
func (c *Collector) consumePendingTFTP(deviceID uint) bool {
	now := time.Now()
	c.pendingTFTPMu.Lock()
	defer c.pendingTFTPMu.Unlock()

	// Sweep expired deadlines everywhere, keeping live ones in time order.
	for id, deadlines := range c.pendingTFTP {
		kept := deadlines[:0]
		for _, dl := range deadlines {
			if !now.After(dl) {
				kept = append(kept, dl)
			}
		}
		if len(kept) == 0 {
			delete(c.pendingTFTP, id)
		} else {
			c.pendingTFTP[id] = kept
		}
	}

	deadlines := c.pendingTFTP[deviceID]
	if len(deadlines) == 0 {
		return false
	}
	// All remaining deadlines are live post-sweep and were appended in time
	// order, so index 0 is the earliest — remove it (one trigger, one upload).
	if len(deadlines) == 1 {
		delete(c.pendingTFTP, deviceID)
	} else {
		c.pendingTFTP[deviceID] = deadlines[1:]
	}
	return true
}

// tftpUploadAllowed parses a TFTP WRQ filename and applies expectation-based
// binding (AUDIT-187). The device ID is derived entirely from the
// attacker-writable filename, so instead of trusting it, the handler binds it to
// a collector-issued PENDING TRIGGER — the collector composes every backup
// filename and drives the upload itself, so a genuine upload always has one:
//   - filename unparseable (deviceID 0) -> not allowed.
//   - claimed device has a LIVE pending trigger -> allowed, regardless of the
//     WRQ source IP. This is what makes a branch device SNATing through a
//     monitored NAT/hub work (its source IP is the hub's, not the branch's).
//   - claimed device has NO live pending trigger -> unsolicited (a forged
//     cross-device claim, or a stale upload past the window): NOT allowed in
//     strict mode; recorded + logged in warn mode.
//
// It returns the parsed (deviceID, triggerSource) and whether the upload may be
// recorded as a ConfigRevision. When allowed is false, the caller records
// nothing.
func (c *Collector) tftpUploadAllowed(filename string, clientAddr net.Addr) (uint, string, bool) {
	deviceID, triggerSource := parseUploadFilename(filename)
	if deviceID == 0 {
		log.Printf("[TFTP] Invalid filename %s - could not parse device ID", filename)
		return 0, triggerSource, false
	}
	if c.consumePendingTFTP(deviceID) {
		return deviceID, triggerSource, true
	}
	var clientIP string
	if clientAddr != nil {
		clientIP = clientAddr.String()
		if host, _, err := net.SplitHostPort(clientIP); err == nil {
			clientIP = host
		}
	}
	strict := c.cfg == nil || c.cfg.StrictSourceBinding
	if strict {
		log.Printf("[TFTP] source-binding REJECT: unsolicited upload claiming device %d (%q) from %s with no pending backup trigger — mismatch (possible forgery or misconfiguration), dropping (PROBE_STRICT_SOURCE_BINDING=true)",
			deviceID, filename, clientIP)
		c.metrics.IncSourceBindingReject("tftp")
		return deviceID, triggerSource, false
	}
	log.Printf("[TFTP] source-binding WARN: unsolicited upload claiming device %d (%q) from %s with no pending backup trigger — recording anyway (PROBE_STRICT_SOURCE_BINDING=false)",
		deviceID, filename, clientIP)
	return deviceID, triggerSource, true
}

// cacheInterfaceAddresses stores interface IPs for device resolution. The map is
// last-writer-wins (attribution tolerates that), but any IP reported by 2+
// DIFFERENT devices is additionally recorded in ifaceIPAmbiguous as the SET of
// devices that share it, so source-attribution binding accepts a legit HA
// member (source ∈ set) while still rejecting an outsider forging the cluster IP
// (AUDIT-186 HA fix). HA/CARP shared VIPs and A-P cluster synced interfaces
// legitimately appear in both members' interface tables.
func (c *Collector) cacheInterfaceAddresses(deviceID uint, addrs []relay.InterfaceAddress) {
	c.ifaceIPMu.Lock()
	defer c.ifaceIPMu.Unlock()
	if c.ifaceIPMap == nil {
		c.ifaceIPMap = make(map[string]uint)
	}
	for _, a := range addrs {
		if a.IPAddress != "" && a.IPAddress != "0.0.0.0" && a.IPAddress != "127.0.0.1" {
			if prev, ok := c.ifaceIPMap[a.IPAddress]; ok && prev != deviceID {
				// Same interface IP reported by two different devices: a shared
				// cluster/VIP address. Record BOTH the previous owner and this
				// device in the sharing set so binding can tell a member from an
				// outsider rather than picking the last poller and rejecting the
				// other healthy member.
				if c.ifaceIPAmbiguous == nil {
					c.ifaceIPAmbiguous = make(map[string]map[uint]struct{})
				}
				set, existed := c.ifaceIPAmbiguous[a.IPAddress]
				if !existed {
					set = make(map[uint]struct{})
					c.ifaceIPAmbiguous[a.IPAddress] = set
					log.Printf("[binding] interface IP %q now reported by 2+ devices (at least %d, %d) — treating as a shared/HA address (accept members, reject outsiders)",
						a.IPAddress, prev, deviceID)
				}
				set[prev] = struct{}{}
				set[deviceID] = struct{}{}
			}
			c.ifaceIPMap[a.IPAddress] = deviceID
		}
	}
}

// shutdownDrainTimeout caps how long c.stop() will wait for in-flight poll
// goroutines (SNMP + SSH) before proceeding. Exposed as a var so tests can
// override it; production value is 30s.
var shutdownDrainTimeout = 30 * time.Second

func (c *Collector) stop() {
	c.stopOnce.Do(func() {
		close(c.stopChan)

		// Bounded wait for in-flight poll goroutines. 30s is enough for
		// the slowest SSH command (10-min commandTimeout per audit, but
		// most return in seconds); 30s is the configured deadline for
		// an orderly drain. If they don't all finish, we still proceed
		// — better to ship a "slow shutdown" warning than hang forever.
		done := make(chan struct{})
		go func() {
			c.pollWg.Wait()
			c.sshPollWg.Wait()
			close(done)
		}()
		select {
		case <-done:
			log.Printf("[Collector] All poll goroutines drained")
		case <-time.After(shutdownDrainTimeout):
			log.Printf("[Collector] WARNING: poll goroutines did not drain within %v, proceeding with shutdown", shutdownDrainTimeout)
		}

		if c.trapReceiver != nil {
			c.trapReceiver.Stop()
			markListenerBound("snmp_trap", false)
			c.metrics.SetListenerBound("snmp_trap", false)
		}
		if c.syslogTCP != nil {
			c.syslogTCP.Stop()
			markListenerBound("syslog_tcp", false)
			c.metrics.SetListenerBound("syslog_tcp", false)
		}
		if c.syslogUDP != nil {
			c.syslogUDP.Stop()
			markListenerBound("syslog_udp", false)
			c.metrics.SetListenerBound("syslog_udp", false)
		}
		if c.sflowReceiver != nil {
			c.sflowReceiver.Stop()
			markListenerBound("sflow", false)
			c.metrics.SetListenerBound("sflow", false)
		}
		if c.netflowReceiver != nil {
			// Stop also persists the template/sampler caches (when a persist
			// path is set) so the next start decodes v9/IPFIX immediately.
			if err := c.netflowReceiver.Stop(); err != nil {
				log.Printf("[Collector] NetFlow shutdown error: %v", err)
			}
			markListenerBound("netflow", false)
			c.metrics.SetListenerBound("netflow", false)
		}
		if c.pingCollector != nil {
			c.pingCollector.Stop()
		}
		if c.tftpServer != nil {
			if err := c.tftpServer.Shutdown(); err != nil {
				log.Printf("[Collector] TFTP shutdown error: %v", err)
			}
			markListenerBound("tftp", false)
			c.metrics.SetListenerBound("tftp", false)
		}

		if c.relayClient != nil {
			c.relayClient.Stop()
		}

		// Stop the metrics server LAST so /metrics and /readyz are
		// reachable for the whole shutdown. Use a short bounded
		// context — there's no in-flight work to wait for, the http
		// server only serves scrapes.
		if c.metricsServer != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			if err := c.metricsServer.Stop(ctx); err != nil {
				log.Printf("[Collector] Metrics server shutdown error: %v", err)
			}
			cancel()
		}
	})
}

// isSSHToolSubcommand reports whether args[0] is the ssh-test subcommand.
// Only an exact first-arg match of "ssh-test" is supported: "ssh-test"
// must appear as os.Args[1]. Flags-then-subcommand forms (e.g. "--debug ssh-test")
// are explicitly rejected — main() only checks os.Args[1], so routing
// anything else would silently start the long-running collector and
// ignore the operator's intent to invoke the diagnostic tool.
func isSSHToolSubcommand(args []string) bool {
	return len(args) > 0 && args[0] == "ssh-test"
}

// normalizeServerURL checks PROBE_SERVER_URL before the collector starts and
// returns it in the form the relay concatenates endpoint paths onto:
// surrounding whitespace and trailing slashes removed. The variable has no
// built-in default, so an unset or malformed value must stop startup with a
// clear message instead of registering against nothing. It must be an
// absolute http:// or https:// URL with a host.
func normalizeServerURL(raw string) (string, error) {
	raw = strings.TrimRight(strings.TrimSpace(raw), "/")
	if raw == "" {
		return "", fmt.Errorf("environment variable is required (the base URL of your Firewall-Mon server, e.g. https://fwmon.example.com)")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("invalid URL %q: %v", raw, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("URL %q must use the http or https scheme", raw)
	}
	if u.Host == "" {
		return "", fmt.Errorf("URL %q has no host", raw)
	}
	return raw, nil
}

// setupLoggerWith configures the process-wide slog default logger to
// write into w (production passes os.Stderr; tests pass a *bytes.Buffer,
// which satisfies io.Writer) using the level/format chosen by the
// PROBE_LOG_LEVEL and PROBE_LOG_FORMAT environment variables.
//
// Level allow-list: debug | info | warn | warning | error. Anything else
// is silently clamped to info and a one-shot warning is written to
// os.Stderr (the production stderr, not buf — so test stderr capture
// can see it).
//
// Format allow-list: text | json. Unknown values are silently treated
// as text.
func setupLoggerWith(w io.Writer) {
	lvl := slog.LevelInfo
	levelStr := strings.ToLower(strings.TrimSpace(os.Getenv("PROBE_LOG_LEVEL")))
	switch levelStr {
	case "debug":
		lvl = slog.LevelDebug
	case "info", "":
		lvl = slog.LevelInfo
	case "warn", "warning":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		fmt.Fprintf(os.Stderr, "setupLoggerWith: unknown PROBE_LOG_LEVEL=%q, falling back to info\n", os.Getenv("PROBE_LOG_LEVEL"))
		lvl = slog.LevelInfo
	}

	handlerOpts := &slog.HandlerOptions{Level: lvl}
	var handler slog.Handler
	if strings.EqualFold(os.Getenv("PROBE_LOG_FORMAT"), "json") {
		handler = slog.NewJSONHandler(w, handlerOpts)
	} else {
		handler = slog.NewTextHandler(w, handlerOpts)
	}
	slog.SetDefault(slog.New(handler))
}
