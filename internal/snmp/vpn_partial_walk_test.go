package snmp

import (
	"errors"
	"testing"

	"github.com/gosnmp/gosnmp"
)

// The server ends a FortiGate dial-up SESSION when the device's last two SNMP
// inventories were taken after the session's row. A dial-up walk that fails
// while the base walk succeeds used to be swallowed: the poll then looked, on
// the server, like "every dial-up peer was absent", and two such polls ended
// every live session. GetVPNStatus now reports it as a PartialVPNWalkError —
// WITH the base rows, which are still complete and must still be sent.

func fortigateWalk(t *testing.T, dialupErr error) (VendorProfile, func(string) ([]gosnmp.SnmpPDU, error)) {
	t.Helper()
	fg := GetVendorProfile("fortigate")
	if fg == nil {
		t.Fatal("no fortigate profile")
	}
	dp, ok := fg.(DialupVPNProvider)
	if !ok || dp.DialupVPNBaseOID() == "" {
		t.Fatal("fortigate profile has no dial-up table")
	}
	const b = ".1.3.6.1.4.1.12356.101.12.2.2.1."
	base := []gosnmp.SnmpPDU{
		{Name: b + "2.5.1", Type: gosnmp.OctetString, Value: []byte("site-a")},
		{Name: b + "3.5.1", Type: gosnmp.OctetString, Value: []byte("site-a")},
		{Name: b + "20.5.1", Type: gosnmp.Integer, Value: 2},
	}
	return fg, func(oid string) ([]gosnmp.SnmpPDU, error) {
		switch oid {
		case fg.VPNBaseOID():
			return base, nil
		case dp.DialupVPNBaseOID():
			return nil, dialupErr
		}
		return nil, nil
	}
}

func TestVPNStatusFromWalks_FailedDialupWalkIsPartialWithBaseRows(t *testing.T) {
	fg, walk := fortigateWalk(t, errors.New("request timeout"))
	rows, err := vpnStatusFromWalks(fg, walk)
	var partial *PartialVPNWalkError
	if !errors.As(err, &partial) {
		t.Fatalf("err = %v, want a *PartialVPNWalkError", err)
	}
	if partial.Table != "dial-up" {
		t.Errorf("table = %q, want dial-up", partial.Table)
	}
	if len(rows) != 1 || rows[0].TunnelName != "site-a" {
		t.Fatalf("rows = %+v, want the base-table row site-a — a partial walk must not lose the base rows", rows)
	}
}

func TestVPNStatusFromWalks_EmptyDialupTableIsComplete(t *testing.T) {
	fg, walk := fortigateWalk(t, nil)
	rows, err := vpnStatusFromWalks(fg, walk)
	if err != nil {
		t.Fatalf("err = %v, want nil — an empty dial-up table means no sessions, not a failure", err)
	}
	if len(rows) != 1 {
		t.Fatalf("rows = %d, want 1", len(rows))
	}
}

func TestVPNStatusFromWalks_FailedBaseWalkIsAHardError(t *testing.T) {
	fg := GetVendorProfile("fortigate")
	_, err := vpnStatusFromWalks(fg, func(string) ([]gosnmp.SnmpPDU, error) {
		return nil, errors.New("request timeout")
	})
	var partial *PartialVPNWalkError
	if err == nil || errors.As(err, &partial) {
		t.Fatalf("err = %v, want a hard (non-partial) error", err)
	}
}
