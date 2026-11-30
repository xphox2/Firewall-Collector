package snmp

// Multi-arc index tests for the FortiGate VPN parsers (collector 1.3.55).
//
// FortiOS 7.6.8 indexes fgVpnTunTable by TWO arcs: a live walk listed tunnel
// e2e-a at <col>.5.1 and e2e-b at <col>.6.1. getIndexFromOID keeps only the
// last arc, so both keyed as 1 and the later tunnel overwrote the earlier one.
// The fixtures use LITERAL OIDs (see vendor_fortigate_test.go) so a wrong
// column constant cannot make them pass tautologically.

import (
	"sort"
	"testing"

	"firewall-collector/internal/relay"

	"github.com/gosnmp/gosnmp"
)

func TestOIDIndexSuffix(t *testing.T) {
	const base = ".1.3.6.1.4.1.12356.101.12.2.2.1.2"
	cases := []struct {
		name, oid string
		want      string
		ok        bool
	}{
		{"single arc", base + ".1", "1", true},
		{"zero arc", base + ".0", "0", true},
		{"two arcs (FortiOS 7.6)", base + ".5.1", "5.1", true},
		{"three arcs", base + ".1.20.3", "1.20.3", true},
		{"bare base", base, "", false},
		{"trailing dot", base + ".", "", false},
		{"trailing dot after an arc", base + ".5.", "", false},
		{"empty arc", base + ".5..1", "", false},
		{"non-numeric arc", base + ".x", "", false},
		{"non-numeric second arc", base + ".5.a", "", false},
		{"negative arc", base + ".-1", "", false},
		{"negative second arc", base + ".5.-1", "", false},
		{"plus sign", base + ".+1", "", false},
		{"string-prefix base", ".1.3.6.1.4.1.12356.101.12.2.2.1.21.5", "", false},
		{"other column", ".1.3.6.1.4.1.12356.101.12.2.2.1.3.5.1", "", false},
		{"empty oid", "", "", false},
	}
	for _, tc := range cases {
		got, ok := oidIndexSuffix(tc.oid, base)
		if got != tc.want || ok != tc.ok {
			t.Errorf("%s: oidIndexSuffix(%q) = (%q, %v), want (%q, %v)", tc.name, tc.oid, got, ok, tc.want, tc.ok)
		}
	}
	// The string-prefix case from the spec, on a short base.
	if got, ok := oidIndexSuffix(".1.21.5", ".1.2"); ok {
		t.Errorf("base .1.2 against .1.21.5 = (%q, true), want false", got)
	}
}

// fgTunPDU builds one fgVpnTunTable PDU at column col, index idx.
func fgTunPDU(col, idx string, typ gosnmp.Asn1BER, v interface{}) gosnmp.SnmpPDU {
	return gosnmp.SnmpPDU{Name: ".1.3.6.1.4.1.12356.101.12.2.2.1." + col + "." + idx, Type: typ, Value: v}
}

// fortiOS768TunWalk is the shape of the live FortiOS 7.6.8 walk: two tunnels
// at the two-arc indexes 5.1 and 6.1, column-major as a walk returns them,
// covering every column ParseVPNStatus reads plus the unread index column.
func fortiOS768TunWalk() []gosnmp.SnmpPDU {
	var pdus []gosnmp.SnmpPDU
	type tun struct {
		idx, p1, name, gw      string
		srcB, srcE, dstB, dstE string
		in, out                uint64
		status                 int
		uptime                 uint
	}
	tuns := []tun{
		{"5.1", "e2e-a", "e2e-a", "192.0.2.10", "10.255.1.0", "10.255.1.255", "10.255.2.0", "10.255.2.255", 1111, 2222, 2, 300},
		{"6.1", "e2e-b", "e2e-b", "192.0.2.11", "10.255.3.0", "10.255.3.255", "10.255.4.0", "10.255.4.255", 3333, 4444, 1, 0},
	}
	cols := []string{"1", "2", "3", "4", "8", "9", "11", "12", "18", "19", "20", "21"}
	for _, c := range cols {
		for _, tn := range tuns {
			switch c {
			case "1":
				pdus = append(pdus, fgTunPDU(c, tn.idx, gosnmp.Integer, 1))
			case "2":
				pdus = append(pdus, fgTunPDU(c, tn.idx, gosnmp.OctetString, []byte(tn.p1)))
			case "3":
				pdus = append(pdus, fgTunPDU(c, tn.idx, gosnmp.OctetString, []byte(tn.name)))
			case "4":
				pdus = append(pdus, fgTunPDU(c, tn.idx, gosnmp.IPAddress, tn.gw))
			case "8":
				pdus = append(pdus, fgTunPDU(c, tn.idx, gosnmp.IPAddress, tn.srcB))
			case "9":
				pdus = append(pdus, fgTunPDU(c, tn.idx, gosnmp.IPAddress, tn.srcE))
			case "11":
				pdus = append(pdus, fgTunPDU(c, tn.idx, gosnmp.IPAddress, tn.dstB))
			case "12":
				pdus = append(pdus, fgTunPDU(c, tn.idx, gosnmp.IPAddress, tn.dstE))
			case "18":
				pdus = append(pdus, fgTunPDU(c, tn.idx, gosnmp.Counter64, tn.in))
			case "19":
				pdus = append(pdus, fgTunPDU(c, tn.idx, gosnmp.Counter64, tn.out))
			case "20":
				pdus = append(pdus, fgTunPDU(c, tn.idx, gosnmp.Integer, tn.status))
			case "21":
				pdus = append(pdus, fgTunPDU(c, tn.idx, gosnmp.Gauge32, tn.uptime))
			}
		}
	}
	return pdus
}

func vpnByName(t *testing.T, rows []relay.VPNStatus) map[string]relay.VPNStatus {
	t.Helper()
	m := make(map[string]relay.VPNStatus, len(rows))
	for _, r := range rows {
		if _, dup := m[r.TunnelName]; dup {
			t.Fatalf("duplicate row for %q in %+v", r.TunnelName, rows)
		}
		m[r.TunnelName] = r
	}
	return m
}

func TestFortiGate_ParseVPNStatus_FortiOS768TwoArcIndex(t *testing.T) {
	rows := (&FortiGateProfile{}).ParseVPNStatus(fortiOS768TunWalk())
	if len(rows) != 2 {
		t.Fatalf("got %d rows, want 2 (5.1 and 6.1 must not collapse): %+v", len(rows), rows)
	}
	got := vpnByName(t, rows)
	want := map[string]relay.VPNStatus{
		"e2e-a": {Phase1Name: "e2e-a", RemoteIP: "192.0.2.10", LocalSubnet: "10.255.1.0 - 10.255.1.255", RemoteSubnet: "10.255.2.0 - 10.255.2.255", BytesIn: 1111, BytesOut: 2222, Status: "up", State: "active", TunnelUptime: 300},
		"e2e-b": {Phase1Name: "e2e-b", RemoteIP: "192.0.2.11", LocalSubnet: "10.255.3.0 - 10.255.3.255", RemoteSubnet: "10.255.4.0 - 10.255.4.255", BytesIn: 3333, BytesOut: 4444, Status: "down", State: "inactive", TunnelUptime: 0},
	}
	for name, w := range want {
		r, ok := got[name]
		if !ok {
			t.Errorf("tunnel %q missing; rows = %+v", name, rows)
			continue
		}
		if r.Phase1Name != w.Phase1Name || r.RemoteIP != w.RemoteIP || r.LocalSubnet != w.LocalSubnet ||
			r.RemoteSubnet != w.RemoteSubnet || r.BytesIn != w.BytesIn || r.BytesOut != w.BytesOut ||
			r.Status != w.Status || r.State != w.State || r.TunnelUptime != w.TunnelUptime || r.TunnelType != "ipsec" {
			t.Errorf("%s = %+v\nwant fields %+v (type ipsec)", name, r, w)
		}
	}
}

// Two phase2 selectors under ONE phase1 share the first arc (5.1 / 5.2):
// they are distinct rows too.
func TestFortiGate_ParseVPNStatus_TwoPhase2UnderOnePhase1(t *testing.T) {
	pdus := []gosnmp.SnmpPDU{
		fgTunPDU("2", "5.1", gosnmp.OctetString, []byte("hq")),
		fgTunPDU("2", "5.2", gosnmp.OctetString, []byte("hq")),
		fgTunPDU("3", "5.1", gosnmp.OctetString, []byte("hq-p2a")),
		fgTunPDU("3", "5.2", gosnmp.OctetString, []byte("hq-p2b")),
		fgTunPDU("4", "5.1", gosnmp.IPAddress, "198.51.100.9"),
		fgTunPDU("4", "5.2", gosnmp.IPAddress, "198.51.100.9"),
		fgTunPDU("8", "5.1", gosnmp.IPAddress, "10.1.0.0"),
		fgTunPDU("8", "5.2", gosnmp.IPAddress, "10.2.0.0"),
		fgTunPDU("20", "5.1", gosnmp.Integer, 2),
		fgTunPDU("20", "5.2", gosnmp.Integer, 1),
	}
	rows := (&FortiGateProfile{}).ParseVPNStatus(pdus)
	if len(rows) != 2 {
		t.Fatalf("got %d rows, want 2: %+v", len(rows), rows)
	}
	got := vpnByName(t, rows)
	if a := got["hq-p2a"]; a.Phase1Name != "hq" || a.LocalSubnet != "10.1.0.0" || a.Status != "up" {
		t.Errorf("hq-p2a = %+v", a)
	}
	if b := got["hq-p2b"]; b.Phase1Name != "hq" || b.LocalSubnet != "10.2.0.0" || b.Status != "down" {
		t.Errorf("hq-p2b = %+v", b)
	}
}

// Dial-up peers at two-arc indexes sharing the last arc stay distinct.
func TestFortiGate_ParseDialupVPNStatus_TwoArcIndex(t *testing.T) {
	const b = ".1.3.6.1.4.1.12356.101.12.2.1.1."
	pdus := []gosnmp.SnmpPDU{
		{Name: b + "2.1.1", Type: gosnmp.IPAddress, Value: "203.0.113.50"},
		{Name: b + "2.2.1", Type: gosnmp.IPAddress, Value: "203.0.113.51"},
		{Name: b + "5.1.1", Type: gosnmp.IPAddress, Value: "10.10.0.0"},
		{Name: b + "5.2.1", Type: gosnmp.IPAddress, Value: "10.20.0.0"},
		{Name: b + "6.1.1", Type: gosnmp.IPAddress, Value: "10.10.0.255"},
		{Name: b + "6.2.1", Type: gosnmp.IPAddress, Value: "10.20.0.255"},
		{Name: b + "9.1.1", Type: gosnmp.Counter64, Value: uint64(10)},
		{Name: b + "9.2.1", Type: gosnmp.Counter64, Value: uint64(20)},
	}
	rows := (&FortiGateProfile{}).ParseDialupVPNStatus(pdus)
	if len(rows) != 2 {
		t.Fatalf("got %d dial-up rows, want 2: %+v", len(rows), rows)
	}
	got := vpnByName(t, rows)
	if a := got["dialup-203.0.113.50"]; a.LocalSubnet != "10.10.0.0/24" || a.BytesIn != 10 {
		t.Errorf("peer .50 = %+v", a)
	}
	if c := got["dialup-203.0.113.51"]; c.LocalSubnet != "10.20.0.0/24" || c.BytesIn != 20 {
		t.Errorf("peer .51 = %+v", c)
	}
}

// SSL-VPN sessions at two-arc indexes sharing the last arc stay distinct.
func TestFortiGate_ParseSSLVPNTunnels_TwoArcIndex(t *testing.T) {
	const b = ".1.3.6.1.4.1.12356.101.12.2.4.1."
	pdus := []gosnmp.SnmpPDU{
		{Name: b + "3.1.1", Type: gosnmp.OctetString, Value: []byte("alice")},
		{Name: b + "3.2.1", Type: gosnmp.OctetString, Value: []byte("bob")},
		{Name: b + "4.1.1", Type: gosnmp.IPAddress, Value: "203.0.113.7"},
		{Name: b + "4.2.1", Type: gosnmp.IPAddress, Value: "203.0.113.8"},
		{Name: b + "7.1.1", Type: gosnmp.Counter64, Value: uint64(100)},
		{Name: b + "7.2.1", Type: gosnmp.Counter64, Value: uint64(300)},
	}
	rows := (&FortiGateProfile{}).ParseSSLVPNTunnels(pdus)
	if len(rows) != 2 {
		t.Fatalf("got %d SSL-VPN rows, want 2: %+v", len(rows), rows)
	}
	got := vpnByName(t, rows)
	names := make([]string, 0, len(got))
	for n := range got {
		names = append(names, n)
	}
	sort.Strings(names)
	if len(names) != 2 || names[0] != "sslvpn-alice" || names[1] != "sslvpn-bob" {
		t.Fatalf("names = %v, want [sslvpn-alice sslvpn-bob]", names)
	}
	if a := got["sslvpn-alice"]; a.RemoteIP != "203.0.113.7" || a.BytesIn != 100 {
		t.Errorf("alice = %+v", a)
	}
	if c := got["sslvpn-bob"]; c.RemoteIP != "203.0.113.8" || c.BytesIn != 300 {
		t.Errorf("bob = %+v", c)
	}
}

// getOrCreateVPN is generic: the string-keyed FortiGate parsers get the same
// pointer-identity contract the int-keyed vendors rely on.
func TestGetOrCreateVPN_StringKey(t *testing.T) {
	m := make(map[string]*relay.VPNStatus)
	a := getOrCreateVPN(m, "5.1")
	a.TunnelName = "e2e-a"
	if getOrCreateVPN(m, "5.1") != a {
		t.Error("same key returned a different pointer")
	}
	if getOrCreateVPN(m, "6.1") == a {
		t.Error("keys 5.1 and 6.1 share a row")
	}
}
