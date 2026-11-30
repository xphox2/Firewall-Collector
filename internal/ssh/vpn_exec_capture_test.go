package ssh

// Real FortiOS exec-channel output for the VPN config reads (collector
// 1.3.55). testdata/fgt76-exec-phase{1,2}.txt are scrubbed captures of
// `show vpn ipsec phase{1,2}-interface` from a FortiOS 7.6.8 HA lab VM over a
// non-PTY exec channel (hostname LAB-FGT-02, PSK and addresses replaced). They
// are CRLF, start with a firmware banner, carry the CLI prompt GLUED to the
// header line, and end with a bare prompt and no trailing newline. The old
// ConfigBlockComplete rejected every such listing, so no SSH VPN inventory was
// ever sent. These tests drive the real path: the exec channel (fake device)
// or cleanOutput, then ConfigBlockComplete, then the Checked parsers.

import (
	"os"
	"reflect"
	"strings"
	"testing"
)

const (
	capPrompt = "LAB-FGT-02(Primary) (Interim)# " // as captured, glued and trailing
	sec1      = "vpn ipsec phase1-interface"
	sec2      = "vpn ipsec phase2-interface"
)

func readCapture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatalf("read capture: %v", err)
	}
	s := string(b)
	// Pin the framing the fix depends on, so a re-captured or re-saved file
	// cannot quietly turn these tests into idealised-output tests.
	if !strings.Contains(s, "\r\n") || !strings.HasPrefix(s, "******WARNING") ||
		!strings.Contains(s, capPrompt+"config ") || !strings.HasSuffix(s, "\r\n"+capPrompt) {
		t.Fatalf("%s no longer has the real exec framing (CRLF, banner, glued prompt, bare trailing prompt)", name)
	}
	return s
}

func phase1Names(t *testing.T, out string) []string {
	t.Helper()
	tuns, err := ParseVPNPhase1Checked(out)
	if err != nil {
		t.Fatalf("ParseVPNPhase1Checked: %v", err)
	}
	names := []string{}
	for _, x := range tuns {
		names = append(names, x.Name)
	}
	return names
}

func phase2Names(t *testing.T, out string) []string {
	t.Helper()
	tuns, err := ParseVPNPhase2Checked(out)
	if err != nil {
		t.Fatalf("ParseVPNPhase2Checked: %v", err)
	}
	names := []string{}
	for _, x := range tuns {
		names = append(names, x.Name)
	}
	return names
}

// emptyListing keeps the capture's framing (banner, glued header, trailing
// prompt) around an empty block: what a box with no tunnels prints.
func emptyListing(t *testing.T, raw, section string) string {
	t.Helper()
	header := "config " + section + "\r\n"
	i := strings.Index(raw, header)
	j := strings.LastIndex(raw, "\r\nend\r\n")
	if i < 0 || j < 0 {
		t.Fatal("capture framing not found")
	}
	return raw[:i+len(header)] + raw[j+2:]
}

// The whole exec path: a fake device answers the two `show` commands with the
// captured bytes; GetVPNStatus (non-PTY Execute + cleanOutput) returns what
// the collector hands to sendVPNStatuses.
func TestFortiOS76Exec_GetVPNStatusIsComplete(t *testing.T) {
	d := startFakeDeviceWithReplies(t, modeNormal, map[string]string{
		"show vpn ipsec phase1-interface": readCapture(t, "fgt76-exec-phase1.txt"),
		"show vpn ipsec phase2-interface": readCapture(t, "fgt76-exec-phase2.txt"),
	})
	c := connectFake(t, d)
	defer c.Close()
	p1, p2, err := c.GetVPNStatus()
	if err != nil {
		t.Fatalf("GetVPNStatus: %v", err)
	}
	if !ConfigBlockComplete(p1, sec1) || !ConfigBlockComplete(p2, sec2) {
		t.Fatalf("real exec output judged incomplete:\nphase1=%q\nphase2=%q", p1, p2)
	}
	want := []string{"e2e-a", "e2e-b"}
	if got := phase1Names(t, p1); !reflect.DeepEqual(got, want) {
		t.Errorf("phase1 names = %v, want %v", got, want)
	}
	if got := phase2Names(t, p2); !reflect.DeepEqual(got, want) {
		t.Errorf("phase2 names = %v, want %v", got, want)
	}
	tuns, _ := ParseVPNPhase2Checked(p2)
	if len(tuns) == 2 && (tuns[0].Phase1Name != "e2e-a" || tuns[0].LocalSubnet != "10.255.1.0/24" || tuns[0].RemoteSubnet != "10.255.2.0/24" ||
		tuns[1].Phase1Name != "e2e-b" || tuns[1].LocalSubnet != "10.255.3.0/24" || tuns[1].RemoteSubnet != "10.255.4.0/24") {
		t.Errorf("phase2 detail = %+v", tuns)
	}
}

func TestFortiOS76Exec_CompletenessVariants(t *testing.T) {
	p1 := readCapture(t, "fgt76-exec-phase1.txt")
	p2 := readCapture(t, "fgt76-exec-phase2.txt")

	type tc struct {
		name    string
		out     string
		section string
		want    bool
		names   []string // when complete: the parsed tunnel names
	}
	cases := []tc{
		{"phase1 complete", p1, sec1, true, []string{"e2e-a", "e2e-b"}},
		{"phase2 complete", p2, sec2, true, []string{"e2e-a", "e2e-b"}},
		{"phase1 LF only", strings.ReplaceAll(p1, "\r\n", "\n"), sec1, true, []string{"e2e-a", "e2e-b"}},
		{"phase1 with trailing newline", p1 + "\r\n", sec1, true, []string{"e2e-a", "e2e-b"}},
		{"phase1 empty but complete", emptyListing(t, p1, sec1), sec1, true, []string{}},
		{"phase2 empty but complete", emptyListing(t, p2, sec2), sec2, true, []string{}},
		{"truncated mid-block", p1[:strings.Index(p1, `edit "e2e-b"`)+20], sec1, false, nil},
		{"truncated before the final end", p1[:strings.LastIndex(p1, "end\r\n")], sec1, false, nil},
		{"non-prompt trailing line", p1 + "\r\nsomething else", sec1, false, nil},
		{"trailing prompt of another host", strings.TrimSuffix(p1, capPrompt) + "OTHER-HOST # ", sec1, false, nil},
		{"trailing prompt with a command", p1 + "show system status", sec1, false, nil},
		{"second block after the prompt", p1 + "\r\n" + capPrompt + "config vpn ipsec phase1-interface\r\nend\r\n", sec1, false, nil},
		{"wrong section", p1, sec2, false, nil},
		{"command fail after the prompt", p1 + "\r\nCommand fail. Return code -61", sec1, false, nil},
	}
	for _, v := range []struct{ name, prompt string }{
		{"HOST #", "HOST # "},
		{"HOST (root) $", "HOST (root) $ "},
		{"FW- host (stripped by cleanOutput)", "FW-LAB-02 # "},
		{"FW- host with vdom", "FW-LAB-02 (root) # "},
	} {
		cases = append(cases, tc{"prompt " + v.name, strings.ReplaceAll(p1, capPrompt, v.prompt), sec1, true, []string{"e2e-a", "e2e-b"}})
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cleaned := cleanOutput(c.out)
			if got := ConfigBlockComplete(cleaned, c.section); got != c.want {
				t.Fatalf("ConfigBlockComplete(cleanOutput(..)) = %v, want %v\ncleaned=%q", got, c.want, cleaned)
			}
			// The raw (CRLF) text is judged the same way.
			if got := ConfigBlockComplete(c.out, c.section); got != c.want {
				t.Errorf("ConfigBlockComplete(raw) = %v, want %v", got, c.want)
			}
			if !c.want {
				return
			}
			var names []string
			if c.section == sec1 {
				names = phase1Names(t, cleaned)
			} else {
				names = phase2Names(t, cleaned)
			}
			if !reflect.DeepEqual(names, c.names) {
				t.Errorf("parsed names = %v, want %v", names, c.names)
			}
		})
	}

	// cleanOutput strips the bare FW- prompt but keeps the glued header: the
	// FW- variant is complete with no trailing prompt left to match.
	fw := cleanOutput(strings.ReplaceAll(p1, capPrompt, "FW-LAB-02 # "))
	if !strings.HasSuffix(fw, "\nend") || !strings.Contains(fw, "FW-LAB-02 # config "+sec1) {
		t.Errorf("cleanOutput on the FW- variant = %q, want the glued header kept and the trailing prompt stripped", fw)
	}
}

// The glued-prompt header is recognised only at depth 0 before any header: a
// config VALUE can never pose as a prompt, open a block or license a trailing
// line.
func TestConfigBlockComplete_GluedPromptCannotBeFaked(t *testing.T) {
	cases := []struct {
		name string
		out  string
		want bool
	}{
		{"glued header", "HOST # config vpn ipsec phase1-interface\nedit \"A\"\nnext\nend\nHOST #", true},
		{"glued header, several bare prompts", "HOST # config vpn ipsec phase1-interface\nend\nHOST #\nHOST #", true},
		{"glued-looking value inside a block", "config vpn ipsec phase1-interface\nedit \"A\"\nset comments \"x # config vpn ipsec phase1-interface\"\nnext\nend", true},
		{"glued-looking bare line inside a block", "config vpn ipsec phase1-interface\nedit \"A\"\nx # config vpn ipsec phase1-interface\nnext\nend", true},
		{"glued-looking line inside a glued block", "HOST # config vpn ipsec phase1-interface\nedit \"A\"\nHOST # config vpn ipsec phase1-interface\nnext\nend\nHOST #", true},
		{"value ending in # after the block", "config vpn ipsec phase1-interface\nend\nset comments \"x #\"", false},
		{"prompt-like line with no recorded prompt", "config vpn ipsec phase1-interface\nend\nHOST #", false},
		{"glued header after the block", "config vpn ipsec phase1-interface\nend\nHOST # config vpn ipsec phase1-interface", false},
		{"glued header after another header", "config vpn ipsec phase1-interface\nend\nHOST # config vpn ipsec phase1-interface\nend\nHOST #", false},
		{"bare sigil is not a prompt", "# config vpn ipsec phase1-interface\nend\n#", false},
		{"no sigil", "HOST config vpn ipsec phase1-interface\nend\nHOST", false},
		{"sigil not at the end of the prompt", "HOST #x config vpn ipsec phase1-interface\nend", false},
		{"glued wrong section", "HOST # config vpn ipsec phase2-interface\nend\nHOST #", false},
		{"glued header, truncated", "HOST # config vpn ipsec phase1-interface\nedit \"A\"\nnext", false},
		{"glued header, a different prompt after", "HOST # config vpn ipsec phase1-interface\nend\nHOST2 #", false},
		{"glued header, prompt then text", "HOST # config vpn ipsec phase1-interface\nend\nHOST #\nmore", false},
		{"glued header, unknown action", "HOST # config vpn ipsec phase1-interface\nend\nUnknown action 0\nHOST #", false},
		// A prompt glued onto a wrapper (multi-VDOM) opens the wrapper: the
		// listing is complete only when the wrapper closes too.
		{"glued vdom wrapper, complete", "HOST (global) # config vdom\nedit root\nconfig vpn ipsec phase1-interface\nedit \"A\"\nnext\nend\nnext\nend\nHOST (global) #", true},
		{"glued vdom wrapper, cut after the first inner end", "HOST (global) # config vdom\nedit root\nconfig vpn ipsec phase1-interface\nedit \"A\"\nnext\nend", false},
		{"glued vdom wrapper, no section inside", "HOST (global) # config vdom\nedit root\nnext\nend\nHOST (global) #", false},
		{"glued wrapper then a glued header inside", "HOST # config vdom\nedit root\nHOST # config vpn ipsec phase1-interface\nend\nend\nHOST #", false},
		// Only a FortiOS-shaped prompt may be glued: banner or warning text
		// that happens to contain the header is not one.
		{"banner text before the header", "WARNING: see the manual # config vpn ipsec phase1-interface\nend", false},
		{"prompt with tags", "LAB-FGT-02(Primary) (Interim)# config vpn ipsec phase1-interface\nend\nLAB-FGT-02(Primary) (Interim)#", true},
		{"prompt with a dotted hostname", "fw.lab.example # config vpn ipsec phase1-interface\nend\nfw.lab.example #", true},
	}
	for _, tc := range cases {
		if got := ConfigBlockComplete(tc.out, sec1); got != tc.want {
			t.Errorf("%s: ConfigBlockComplete = %v, want %v", tc.name, got, tc.want)
		}
	}
}
