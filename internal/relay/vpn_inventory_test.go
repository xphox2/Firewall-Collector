package relay

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestSendVPNInventory_SchemaV7Gate pins the v7 gate: no POST below v7 (a
// server without /vpn-inventory would 404 and flap re-registration), one POST
// at v7, to the right path.
func TestSendVPNInventory_SchemaV7Gate(t *testing.T) {
	var calls int32
	var path atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		path.Store(r.URL.Path)
		_, _ = io.Copy(io.Discard, r.Body)
		_, _ = w.Write([]byte(`{"success":true}`))
	}))
	defer srv.Close()

	inv := VPNInventory{DeviceID: 3, Source: VPNSourceSNMP, TakenAt: time.Unix(1700000000, 0).UTC(), Tunnels: []string{"t1"}}

	if err := commandChannelClient(srv, 6).SendVPNInventory(inv); err != nil {
		t.Fatalf("SendVPNInventory@v6: %v", err)
	}
	if got := atomic.LoadInt32(&calls); got != 0 {
		t.Fatalf("schema 6: %d POST(s), want 0 (gate must suppress)", got)
	}

	if err := commandChannelClient(srv, 7).SendVPNInventory(inv); err != nil {
		t.Fatalf("SendVPNInventory@v7: %v", err)
	}
	if got := atomic.LoadInt32(&calls); got != 1 {
		t.Fatalf("schema 7: %d POST(s), want 1", got)
	}
	if p, _ := path.Load().(string); p != "/api/probes/7/vpn-inventory" {
		t.Errorf("POST path = %q, want /api/probes/7/vpn-inventory", p)
	}
}

// TestSendVPNInventory_WireContract pins the exact JSON body the server
// decodes, and that an empty listing is `[]` — never null, which the server
// rejects as "not a listing".
func TestSendVPNInventory_WireContract(t *testing.T) {
	var mu sync.Mutex
	var bodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies = append(bodies, string(b))
		mu.Unlock()
		_, _ = w.Write([]byte(`{"success":true}`))
	}))
	defer srv.Close()
	c := commandChannelClient(srv, 7)

	ts := time.Date(2026, 11, 29, 20, 45, 52, 0, time.UTC)
	if err := c.SendVPNInventory(VPNInventory{DeviceID: 9, Source: VPNSourceSSHConfig, TakenAt: ts, Tunnels: []string{"a", "b"}}); err != nil {
		t.Fatal(err)
	}
	if err := c.SendVPNInventory(VPNInventory{DeviceID: 9, Source: VPNSourceSNMP, TakenAt: ts}); err != nil { // nil Tunnels
		t.Fatal(err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(bodies) != 2 {
		t.Fatalf("got %d bodies, want 2", len(bodies))
	}
	want0 := `{"device_id":9,"source":"ssh_config","taken_at":"2026-11-29T20:45:52Z","tunnels":["a","b"]}`
	if bodies[0] != want0 {
		t.Errorf("body = %s\nwant   %s", bodies[0], want0)
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal([]byte(bodies[1]), &m); err != nil {
		t.Fatal(err)
	}
	if string(m["tunnels"]) != "[]" {
		t.Errorf("empty listing tunnels = %s, want [] (never null)", m["tunnels"])
	}
	if string(m["source"]) != `"snmp"` {
		t.Errorf("source = %s, want \"snmp\"", m["source"])
	}
}

// TestSendVPNInventory_NeverSpools: a failed inventory is DROPPED, never
// spilled — a listing replayed after a newer one would make the server treat
// tunnels from the newer listing as deleted.
func TestSendVPNInventory_NeverSpools(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	c := commandChannelClient(srv, 7)
	if err := c.SendVPNInventory(VPNInventory{DeviceID: 1, Source: VPNSourceSNMP, TakenAt: time.Now(), Tunnels: []string{}}); err == nil {
		t.Fatal("expected an error from a 500 response")
	}
	if c.metricQueue != nil {
		if raw, _ := c.metricQueue.Drain(10); len(raw) != 0 {
			t.Fatalf("VPN inventory was spooled (%d items) — must be dropped", len(raw))
		}
	}
}

// TestVPNStatus_SourceTagOnWire: the v7 row tag travels as `source`, and is
// omitted when empty (older rows / other paths stay byte-identical).
func TestVPNStatus_SourceTagOnWire(t *testing.T) {
	b, _ := json.Marshal(VPNStatus{TunnelName: "t", Source: VPNSourceSSHConfig})
	if !strings.Contains(string(b), `"source":"ssh_config"`) {
		t.Errorf("tagged row JSON %s lacks source", b)
	}
	b, _ = json.Marshal(VPNStatus{TunnelName: "t"})
	if strings.Contains(string(b), `"source"`) {
		t.Errorf("untagged row JSON %s must omit source", b)
	}
}

// TestRegister_V7FallsBackToV6AgainstV6Server pins the deploy order for v7:
// a 1.3.54 collector reaching a server that accepts only 1-6 takes the 426,
// re-registers as v6, and (gated) sends no inventory.
func TestRegister_V7FallsBackToV6AgainstV6Server(t *testing.T) {
	var mu sync.Mutex
	var advertised []int
	var inventoryPOSTs int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/vpn-inventory") {
			atomic.AddInt32(&inventoryPOSTs, 1)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		var body struct {
			SchemaVersion int `json:"schema_version"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		advertised = append(advertised, body.SchemaVersion)
		mu.Unlock()
		if body.SchemaVersion > 6 {
			w.Header().Set("X-Probe-Schema-Version-Supported", "1-6")
			w.WriteHeader(http.StatusUpgradeRequired)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"success":true,"probe_id":7,"probe_name":"p","approved":true,"schema_version":6}`))
	}))
	defer srv.Close()

	c := &Client{Config: Config{RegistrationKey: "k", ServerURL: srv.URL}, httpClient: srv.Client()}
	if err := c.Register(); err != nil {
		t.Fatalf("Register must fall back to v6 and succeed, got: %v", err)
	}
	mu.Lock()
	adv := append([]int(nil), advertised...)
	mu.Unlock()
	if len(adv) != 2 || adv[0] != 7 || adv[1] != 6 {
		t.Errorf("advertised versions = %v, want [7 6]", adv)
	}
	if got := c.negotiatedSchema.Load(); got != 6 {
		t.Errorf("negotiated schema = %d, want 6", got)
	}
	if err := c.SendVPNInventory(VPNInventory{DeviceID: 1, Source: VPNSourceSNMP, TakenAt: time.Now()}); err != nil {
		t.Fatalf("SendVPNInventory at v6: %v", err)
	}
	if n := atomic.LoadInt32(&inventoryPOSTs); n != 0 {
		t.Errorf("inventory POSTs at negotiated v6 = %d, want 0", n)
	}
}
