package main

import (
	"errors"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"

	"firewall-collector/internal/relay"
	"firewall-collector/internal/snmp"

	"github.com/gosnmp/gosnmp"
)

// vpnFakeSNMP is fakeSNMP with a configurable VPN result and interface-walk
// failure, for the schema-v7 inventory tests.
type vpnFakeSNMP struct {
	fakeSNMP
	vpn    []relay.VPNStatus
	vpnErr error
	ifErr  error
}

func (f vpnFakeSNMP) GetVPNStatus(...string) ([]relay.VPNStatus, error) {
	return f.vpn, f.vpnErr
}
func (f vpnFakeSNMP) GetInterfaceStats() ([]relay.InterfaceStats, error) {
	if f.ifErr != nil {
		return nil, f.ifErr
	}
	return f.fakeSNMP.GetInterfaceStats()
}

func pollWith(t *testing.T, dev relay.DeviceInfo, f vpnFakeSNMP) *fakeSink {
	t.Helper()
	sink := &fakeSink{}
	c := newTestCollector(sink, func(string, int, string, string, *snmp.SNMPv3Config) (deviceSNMP, error) {
		return f, nil
	})
	c.pollDevice(dev, false)
	return sink
}

// A successful FortiGate base walk sends the rows AND an inventory of the
// `ipsec` (base-table) names only — dial-up and SSL-VPN rows are session
// listings, never part of it — deduplicated, stamped with the rows' timestamp,
// and every row tagged source=snmp.
func TestPollVPN_FortiGateInventoryFromBaseTable(t *testing.T) {
	sink := pollWith(t, validDevice(), vpnFakeSNMP{vpn: []relay.VPNStatus{
		{TunnelName: "site-a", TunnelType: "ipsec", Status: "up"},
		{TunnelName: "site-b", TunnelType: "ipsec", Status: "down"},
		{TunnelName: "site-a", TunnelType: "ipsec", Status: "up"}, // same name, second selector
		{TunnelName: "dialup-192.0.2.7", TunnelType: "ipsec-dialup", Status: "up"},
		{TunnelName: "sslvpn-alice", TunnelType: "sslvpn", Status: "up"},
	}})
	if len(sink.vpnStatuses) != 5 {
		t.Fatalf("rows sent = %d, want 5", len(sink.vpnStatuses))
	}
	for _, r := range sink.vpnStatuses {
		if r.Source != relay.VPNSourceSNMP || r.DeviceID != 1 || r.Timestamp.IsZero() {
			t.Errorf("row not stamped/tagged: %+v", r)
		}
	}
	if len(sink.vpnInventories) != 1 {
		t.Fatalf("inventories sent = %d, want 1", len(sink.vpnInventories))
	}
	inv := sink.vpnInventories[0]
	if inv.Source != relay.VPNSourceSNMP || inv.DeviceID != 1 {
		t.Errorf("inventory header = %+v", inv)
	}
	if !reflect.DeepEqual(inv.Tunnels, []string{"site-a", "site-b"}) {
		t.Errorf("inventory tunnels = %v, want [site-a site-b]", inv.Tunnels)
	}
	if !inv.TakenAt.Equal(sink.vpnStatuses[0].Timestamp) {
		t.Errorf("inventory taken_at %v != rows' timestamp %v", inv.TakenAt, sink.vpnStatuses[0].Timestamp)
	}
}

// An empty but successful base walk still sends an inventory — `[]`, which is
// how the server learns the device's last tunnel was deleted — and no rows.
func TestPollVPN_EmptyBaseWalkSendsEmptyInventory(t *testing.T) {
	sink := pollWith(t, validDevice(), vpnFakeSNMP{vpn: nil})
	if len(sink.vpnStatuses) != 0 {
		t.Errorf("rows sent = %d, want 0", len(sink.vpnStatuses))
	}
	if len(sink.vpnInventories) != 1 {
		t.Fatalf("inventories sent = %d, want 1", len(sink.vpnInventories))
	}
	if inv := sink.vpnInventories[0]; inv.Tunnels == nil || len(inv.Tunnels) != 0 {
		t.Errorf("empty listing tunnels = %#v, want non-nil []", inv.Tunnels)
	}
}

// A failed base walk (GetVPNStatus error) proves nothing: no rows, no
// inventory.
func TestPollVPN_BaseWalkErrorSendsNoInventory(t *testing.T) {
	sink := pollWith(t, validDevice(), vpnFakeSNMP{vpnErr: errors.New("walk timeout")})
	if len(sink.vpnStatuses) != 0 || len(sink.vpnInventories) != 0 {
		t.Errorf("rows=%d inventories=%d, want 0/0", len(sink.vpnStatuses), len(sink.vpnInventories))
	}
}

// An early return before the VPN step (interface walk failed) sends no
// inventory either.
func TestPollVPN_EarlyReturnSendsNoInventory(t *testing.T) {
	sink := pollWith(t, validDevice(), vpnFakeSNMP{
		vpn:   []relay.VPNStatus{{TunnelName: "site-a", TunnelType: "ipsec"}},
		ifErr: errors.New("ifTable walk failed"),
	})
	if len(sink.vpnInventories) != 0 {
		t.Errorf("inventories = %d, want 0 after an interface-walk early return", len(sink.vpnInventories))
	}
}

// A base-table row with no name means the column walk saw a row appear or
// vanish mid-way: the rows still go out, the inventory is skipped.
func TestPollVPN_EmptyTunnelNameSkipsInventory(t *testing.T) {
	sink := pollWith(t, validDevice(), vpnFakeSNMP{vpn: []relay.VPNStatus{
		{TunnelName: "site-a", TunnelType: "ipsec"},
		{TunnelName: "", TunnelType: "ipsec"},
	}})
	if len(sink.vpnStatuses) != 2 {
		t.Errorf("rows sent = %d, want 2", len(sink.vpnStatuses))
	}
	if len(sink.vpnInventories) != 0 {
		t.Errorf("inventories = %d, want 0 (incomplete listing)", len(sink.vpnInventories))
	}
}

// Only FortiGate's base table is a config-level listing; every other vendor's
// VPN source is a session/interface listing and sends no inventory.
func TestPollVPN_NonFortiGateSendsNoInventory(t *testing.T) {
	for _, vendor := range []string{"opnsense", "pfsense", "paloalto", "sonicwall", ""} {
		dev := validDevice()
		dev.Vendor = vendor
		sink := pollWith(t, dev, vpnFakeSNMP{vpn: []relay.VPNStatus{{TunnelName: "t", TunnelType: "ipsec"}}})
		if len(sink.vpnInventories) != 0 {
			t.Errorf("vendor %q: inventories = %d, want 0", vendor, len(sink.vpnInventories))
		}
		if len(sink.vpnStatuses) != 1 || sink.vpnStatuses[0].Source != relay.VPNSourceSNMP {
			t.Errorf("vendor %q: rows = %+v, want one snmp-tagged row", vendor, sink.vpnStatuses)
		}
	}
}

const (
	sshPhase1Complete = `config vpn ipsec phase1-interface
edit "HQ"
set interface "wan1"
set remote-gw 203.0.113.1
next
end`
	sshPhase2Complete = `config vpn ipsec phase2-interface
edit "HQ-p2"
set phase1name "HQ"
set src-subnet 10.0.1.0 255.255.255.0
set dst-subnet 10.0.2.0 255.255.255.0
next
edit "HQ-p2b"
set phase1name "HQ"
next
end`
)

func sshCollector() (*Collector, *fakeSink) {
	sink := &fakeSink{}
	return newTestCollector(sink, nil), sink
}

// A structurally complete config read sends the rows and an inventory of the
// phase2 names, all sharing ONE timestamp and tagged source=ssh_config.
func TestSSHVPN_CompleteReadSendsInventory(t *testing.T) {
	c, sink := sshCollector()
	c.sendVPNStatuses(validDevice(), sshPhase1Complete, sshPhase2Complete)
	if len(sink.vpnStatuses) != 2 {
		t.Fatalf("rows = %d, want 2", len(sink.vpnStatuses))
	}
	ts := sink.vpnStatuses[0].Timestamp
	for _, r := range sink.vpnStatuses {
		if r.Source != relay.VPNSourceSSHConfig || !r.Timestamp.Equal(ts) {
			t.Errorf("row not tagged / not sharing the cycle timestamp: %+v", r)
		}
	}
	if len(sink.vpnInventories) != 1 {
		t.Fatalf("inventories = %d, want 1", len(sink.vpnInventories))
	}
	inv := sink.vpnInventories[0]
	if inv.Source != relay.VPNSourceSSHConfig || !inv.TakenAt.Equal(ts) {
		t.Errorf("inventory header = %+v, want ssh_config at %v", inv, ts)
	}
	if !reflect.DeepEqual(inv.Tunnels, []string{"HQ-p2", "HQ-p2b"}) {
		t.Errorf("inventory tunnels = %v", inv.Tunnels)
	}
}

// An empty but complete config is a real "no tunnels": inventory [] and no rows.
func TestSSHVPN_EmptyButCompleteSendsEmptyInventory(t *testing.T) {
	c, sink := sshCollector()
	c.sendVPNStatuses(validDevice(), "config vpn ipsec phase1-interface\nend", "config vpn ipsec phase2-interface\nend")
	if len(sink.vpnStatuses) != 0 {
		t.Errorf("rows = %d, want 0", len(sink.vpnStatuses))
	}
	if len(sink.vpnInventories) != 1 || sink.vpnInventories[0].Tunnels == nil || len(sink.vpnInventories[0].Tunnels) != 0 {
		t.Fatalf("inventories = %+v, want one with tunnels []", sink.vpnInventories)
	}
}

// A truncated, failed or malformed read sends the rows it parsed (as before)
// but NO inventory — otherwise the tunnels it missed would read as deleted.
func TestSSHVPN_IncompleteReadSendsNoInventory(t *testing.T) {
	truncated := "config vpn ipsec phase2-interface\nedit \"HQ-p2\"\nset phase1name \"HQ\"\nnext\nedit \"HQ-p2b\""
	cases := map[string][2]string{
		"truncated phase2":   {sshPhase1Complete, truncated},
		"command fail":       {sshPhase1Complete, "Command fail. Return code -61"},
		"missing end":        {sshPhase1Complete, "config vpn ipsec phase2-interface\nedit \"HQ-p2\"\nnext"},
		"phase1 unknown act": {"Unknown action 0", sshPhase2Complete},
		"empty phase1":       {"", sshPhase2Complete},
	}
	for name, out := range cases {
		t.Run(name, func(t *testing.T) {
			c, sink := sshCollector()
			c.sendVPNStatuses(validDevice(), out[0], out[1])
			if len(sink.vpnInventories) != 0 {
				t.Errorf("inventories = %d, want 0", len(sink.vpnInventories))
			}
		})
	}
	// The rows of a truncated read still go out (unchanged behaviour).
	c, sink := sshCollector()
	c.sendVPNStatuses(validDevice(), sshPhase1Complete, truncated)
	if len(sink.vpnStatuses) == 0 {
		t.Error("truncated read: parsed rows must still be sent")
	}
}

// orderSink records the order of the VPN sends and can fail the row send, to
// pin "inventory after the rows' send was ATTEMPTED, whatever its outcome".
type orderSink struct {
	*fakeSink
	calls  []string
	vpnErr error
}

func (o *orderSink) SendVPNStatuses(s []relay.VPNStatus) error {
	o.calls = append(o.calls, "rows")
	_ = o.fakeSink.SendVPNStatuses(s)
	return o.vpnErr
}

func (o *orderSink) SendVPNInventory(inv relay.VPNInventory) error {
	o.calls = append(o.calls, "inventory")
	return o.fakeSink.SendVPNInventory(inv)
}

func TestVPNInventory_SentAfterRowsEvenWhenRowsFail(t *testing.T) {
	for _, rowsErr := range []error{nil, errors.New("send VPN statuses returned status 503 (buffered)")} {
		name := "rows ok"
		if rowsErr != nil {
			name = "rows failed"
		}
		t.Run("snmp/"+name, func(t *testing.T) {
			sink := &orderSink{fakeSink: &fakeSink{}, vpnErr: rowsErr}
			f := vpnFakeSNMP{vpn: []relay.VPNStatus{{TunnelName: "site-a", TunnelType: "ipsec"}}}
			c := newTestCollector(sink, func(string, int, string, string, *snmp.SNMPv3Config) (deviceSNMP, error) {
				return f, nil
			})
			c.pollDevice(validDevice(), false)
			if !reflect.DeepEqual(sink.calls, []string{"rows", "inventory"}) {
				t.Errorf("send order = %v, want [rows inventory]", sink.calls)
			}
		})
		t.Run("ssh/"+name, func(t *testing.T) {
			sink := &orderSink{fakeSink: &fakeSink{}, vpnErr: rowsErr}
			c := newTestCollector(sink, nil)
			c.sendVPNStatuses(validDevice(), sshPhase1Complete, sshPhase2Complete)
			if !reflect.DeepEqual(sink.calls, []string{"rows", "inventory"}) {
				t.Errorf("send order = %v, want [rows inventory]", sink.calls)
			}
		})
	}
}

// A phase2 line over bufio.Scanner's default 64 KiB used to stop the parse
// silently — later tunnels vanished while ConfigBlockComplete still said
// "complete", so they would read as deleted. With the 1 MiB buffer the later
// tunnel is parsed and listed; a line beyond 1 MiB is a scan error and
// suppresses the inventory.
func TestSSHVPN_LongLine(t *testing.T) {
	phase2 := func(comment string) string {
		return "config vpn ipsec phase2-interface\n" +
			"edit \"HQ-p2\"\nset phase1name \"HQ\"\nset comments \"" + comment + "\"\nnext\n" +
			"edit \"HQ-p2b\"\nset phase1name \"HQ\"\nnext\nend"
	}
	t.Run("over 64 KiB is parsed whole", func(t *testing.T) {
		c, sink := sshCollector()
		c.sendVPNStatuses(validDevice(), sshPhase1Complete, phase2(strings.Repeat("x", 100*1024)))
		if len(sink.vpnInventories) != 1 || !reflect.DeepEqual(sink.vpnInventories[0].Tunnels, []string{"HQ-p2", "HQ-p2b"}) {
			t.Fatalf("inventories = %+v, want one listing [HQ-p2 HQ-p2b]", sink.vpnInventories)
		}
	})
	t.Run("over 1 MiB suppresses the inventory", func(t *testing.T) {
		c, sink := sshCollector()
		c.sendVPNStatuses(validDevice(), sshPhase1Complete, phase2(strings.Repeat("x", 2<<20)))
		if len(sink.vpnInventories) != 0 {
			t.Fatalf("inventories = %d, want 0 (scan stopped early)", len(sink.vpnInventories))
		}
	})
}

// FortiOS 7.6 indexes fgVpnTunTable by two arcs (a live 7.6.8 walk had e2e-a
// at 5.1 and e2e-b at 6.1). Run such a walk through the REAL FortiGate parser
// and the poll path: both tunnels must be rows and both must be listed — the
// old last-arc key merged them, so the inventory named only one and the other
// read as deleted.
func TestPollVPN_FortiOS76TwoArcWalkListsBothTunnels(t *testing.T) {
	const b = ".1.3.6.1.4.1.12356.101.12.2.2.1."
	walk := []gosnmp.SnmpPDU{
		{Name: b + "2.5.1", Type: gosnmp.OctetString, Value: []byte("e2e-a")},
		{Name: b + "2.6.1", Type: gosnmp.OctetString, Value: []byte("e2e-b")},
		{Name: b + "3.5.1", Type: gosnmp.OctetString, Value: []byte("e2e-a")},
		{Name: b + "3.6.1", Type: gosnmp.OctetString, Value: []byte("e2e-b")},
		{Name: b + "4.5.1", Type: gosnmp.IPAddress, Value: "192.0.2.10"},
		{Name: b + "4.6.1", Type: gosnmp.IPAddress, Value: "192.0.2.11"},
		{Name: b + "20.5.1", Type: gosnmp.Integer, Value: 1},
		{Name: b + "20.6.1", Type: gosnmp.Integer, Value: 1},
	}
	fg := snmp.GetVendorProfile("fortigate")
	if fg == nil {
		t.Fatal("fortigate profile not registered")
	}
	sink := pollWith(t, validDevice(), vpnFakeSNMP{vpn: fg.ParseVPNStatus(walk)})
	if len(sink.vpnStatuses) != 2 {
		t.Fatalf("rows sent = %d, want 2: %+v", len(sink.vpnStatuses), sink.vpnStatuses)
	}
	if len(sink.vpnInventories) != 1 {
		t.Fatalf("inventories sent = %d, want 1", len(sink.vpnInventories))
	}
	got := append([]string(nil), sink.vpnInventories[0].Tunnels...)
	sort.Strings(got)
	if !reflect.DeepEqual(got, []string{"e2e-a", "e2e-b"}) {
		t.Errorf("inventory tunnels = %v, want [e2e-a e2e-b]", got)
	}
}

// readExecCapture loads a scrubbed FortiOS 7.6.8 exec-channel capture. The
// raw text (CRLF, banner, glued and trailing prompts) is passed as-is: for a
// LAB-FGT-02 hostname cleanOutput only trims lines and drops blank ones, which
// ConfigBlockComplete and the parsers do themselves; internal/ssh drives the
// same files through the exec channel and cleanOutput.
func readExecCapture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile("../../internal/ssh/testdata/" + name)
	if err != nil {
		t.Fatalf("read capture: %v", err)
	}
	return string(b)
}

// The real FortiOS 7.6.8 exec output makes an SSH inventory. Before 1.3.55
// every such read was judged incomplete and no ssh_config inventory was sent.
func TestSSHVPN_RealFortiOS76CapturesSendInventory(t *testing.T) {
	c, sink := sshCollector()
	c.sendVPNStatuses(validDevice(), readExecCapture(t, "fgt76-exec-phase1.txt"), readExecCapture(t, "fgt76-exec-phase2.txt"))
	if len(sink.vpnInventories) != 1 {
		t.Fatalf("inventories = %d, want 1", len(sink.vpnInventories))
	}
	inv := sink.vpnInventories[0]
	if inv.Source != relay.VPNSourceSSHConfig || !reflect.DeepEqual(inv.Tunnels, []string{"e2e-a", "e2e-b"}) {
		t.Errorf("inventory = %+v, want ssh_config [e2e-a e2e-b]", inv)
	}
	if len(sink.vpnStatuses) != 2 {
		t.Fatalf("rows = %d, want 2", len(sink.vpnStatuses))
	}
	want := map[string][3]string{
		"e2e-a": {"192.0.2.10", "10.255.1.0/24", "10.255.2.0/24"},
		"e2e-b": {"192.0.2.11", "10.255.3.0/24", "10.255.4.0/24"},
	}
	for _, r := range sink.vpnStatuses {
		w := want[r.TunnelName]
		if r.RemoteIP != w[0] || r.LocalSubnet != w[1] || r.RemoteSubnet != w[2] || r.Phase1Name != r.TunnelName {
			t.Errorf("row %s = %+v, want gw/local/remote %v", r.TunnelName, r, w)
		}
	}
}

// L6: the skip log names the condition that failed.
func TestSSHInventorySkipReason(t *testing.T) {
	scanErr := errors.New("token too long")
	cases := []struct {
		name       string
		p1, p2     string
		p1Err      error
		p2Err      error
		wantPrefix string
	}{
		{"complete", sshPhase1Complete, sshPhase2Complete, nil, nil, ""},
		{"p1 parse error", sshPhase1Complete, sshPhase2Complete, scanErr, nil, "phase1 parse error: token too long"},
		{"p2 parse error", sshPhase1Complete, sshPhase2Complete, nil, scanErr, "phase2 parse error: token too long"},
		{"phase1 incomplete", "config vpn ipsec phase1-interface\nedit \"HQ\"", sshPhase2Complete, nil, nil, "phase1 output is not a complete config listing"},
		{"phase2 incomplete", sshPhase1Complete, "Command fail. Return code -61", nil, nil, "phase2 output is not a complete config listing"},
	}
	for _, tc := range cases {
		if got := sshInventorySkipReason(tc.p1, tc.p2, tc.p1Err, tc.p2Err); got != tc.wantPrefix {
			t.Errorf("%s: reason = %q, want %q", tc.name, got, tc.wantPrefix)
		}
	}
}

// A poll whose dial-up walk failed still sends its base rows, but NO inventory:
// the server ends a dial-up session older than the device's last two SNMP
// inventories, so an inventory from a poll that could not see the sessions
// would end live ones (two such polls ended every session on the device).
func TestPollVPN_PartialDialupWalkSendsRowsButNoInventory(t *testing.T) {
	sink := pollWith(t, validDevice(), vpnFakeSNMP{
		vpn:    []relay.VPNStatus{{TunnelName: "site-a", TunnelType: "ipsec", Status: "up"}},
		vpnErr: &snmp.PartialVPNWalkError{Table: "dial-up", Err: errors.New("request timeout")},
	})
	if len(sink.vpnStatuses) != 1 {
		t.Fatalf("rows sent = %d, want 1 — the base rows of a partial walk are still good", len(sink.vpnStatuses))
	}
	if len(sink.vpnInventories) != 0 {
		t.Fatalf("inventories sent = %d, want 0 for a poll that could not see its dial-up sessions", len(sink.vpnInventories))
	}
}

// A hard failure (the base walk) still sends nothing at all.
func TestPollVPN_HardWalkErrorSendsNothing(t *testing.T) {
	sink := pollWith(t, validDevice(), vpnFakeSNMP{
		vpn:    []relay.VPNStatus{{TunnelName: "site-a", TunnelType: "ipsec"}},
		vpnErr: errors.New("failed to walk VPN tunnel table: request timeout"),
	})
	if len(sink.vpnStatuses) != 0 || len(sink.vpnInventories) != 0 {
		t.Fatalf("rows=%d inventories=%d, want 0/0", len(sink.vpnStatuses), len(sink.vpnInventories))
	}
}

// When the rows' send fails while carrying dial-up sessions, the inventory
// (never buffered) would reach the server without them and end those sessions.
// It is skipped. Without a dial-up row the inventory still goes out (pinned by
// TestVPNInventory_SentAfterRowsEvenWhenRowsFail), so deletions keep flowing.
func TestPollVPN_RowsFailedWithDialupSkipsInventory(t *testing.T) {
	sink := &orderSink{fakeSink: &fakeSink{}, vpnErr: errors.New("send VPN statuses returned status 503 (buffered)")}
	f := vpnFakeSNMP{vpn: []relay.VPNStatus{
		{TunnelName: "site-a", TunnelType: "ipsec"},
		{TunnelName: "dialup-192.0.2.7", TunnelType: "ipsec-dialup", Status: "up"},
	}}
	c := newTestCollector(sink, func(string, int, string, string, *snmp.SNMPv3Config) (deviceSNMP, error) {
		return f, nil
	})
	c.pollDevice(validDevice(), false)
	if !reflect.DeepEqual(sink.calls, []string{"rows"}) {
		t.Fatalf("send calls = %v, want [rows] — no inventory after a failed send that carried dial-up sessions", sink.calls)
	}
}
