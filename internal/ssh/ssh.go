package ssh

import (
	"context"
	"fmt"
	"log"
	"net"
	"os"
	"regexp"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

var (
	promptRegex         = regexp.MustCompile(`^(FW-|FGT-|FG-).*\s[\$#]\s*$`)
	promptWithVDOMRegex = regexp.MustCompile(`^(FW-|FGT-|FG-).*\((global|root)\)\s*[\$#]\s*$`)
	commandTimeout      = 10 * time.Minute
	// dialTimeout bounds the TCP connect; handshakeTimeout bounds the whole
	// SSH handshake + authentication that follows it. ssh.ClientConfig.Timeout
	// only covers the TCP connect, so without an explicit deadline a device that
	// accepts the socket but stalls the handshake would hold the connection open
	// forever. handshakeTimeout is a var so tests can shorten it.
	dialTimeout      = 30 * time.Second
	handshakeTimeout = 60 * time.Second
)

type FortiGateClient struct {
	host          string
	port          int
	username      string
	password      string
	keyFile       string
	keyPassphrase string
	client        *ssh.Client
	// observedHostKey is the SHA256 fingerprint of the SSH host key the device
	// presented on the last Connect, captured for server-side change detection.
	observedHostKey string
}

// ObservedHostKey returns the SHA256 fingerprint (e.g. "SHA256:...") of the SSH
// host key the device presented on the most recent Connect, or "" if not yet
// connected. The collector reports this to the server, which pins/compares it;
// the connection itself is never blocked on a key mismatch.
func (c *FortiGateClient) ObservedHostKey() string { return c.observedHostKey }

func NewFortiGateClient(host string, port int, username, password string) *FortiGateClient {
	return NewFortiGateClientWithKey(host, port, username, password, "", "")
}

func NewFortiGateClientWithKey(host string, port int, username, password, keyFile, keyPassphrase string) *FortiGateClient {
	if port == 0 {
		port = 22
	}
	return &FortiGateClient{
		host:          host,
		port:          port,
		username:      username,
		password:      password,
		keyFile:       keyFile,
		keyPassphrase: keyPassphrase,
	}
}

func (c *FortiGateClient) Connect() error {
	client, hostKey, err := dialSSH(c.host, c.port, c.username, c.password, c.keyFile, c.keyPassphrase)
	// Capture the observed host key even on failure: the callback runs during
	// the handshake, so a fingerprint may be recorded before a later dial step
	// errors.
	c.observedHostKey = hostKey
	if err != nil {
		return err
	}
	c.client = client
	return nil
}

// dialSSH establishes an SSH connection and returns the client plus the SHA256
// fingerprint of the host key the device presented. The host key is captured
// but never enforced for the connection itself: server-side pinning/alerting is
// authoritative (alert-only by design — see SSH host-key change detection).
// Shared by every vendor SSH client in this package.
func dialSSH(host string, port int, username, password, keyFile, keyPassphrase string) (*ssh.Client, string, error) {
	if port == 0 {
		port = 22
	}
	auth, err := sshAuthMethods(host, password, keyFile, keyPassphrase)
	if err != nil {
		return nil, "", err
	}
	var observedHostKey string
	config := &ssh.ClientConfig{
		User: username,
		Auth: auth,
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			observedHostKey = ssh.FingerprintSHA256(key)
			return nil
		},
	}
	addr := net.JoinHostPort(host, fmt.Sprint(port))
	// Dial and handshake separately: ClientConfig.Timeout is read only by
	// ssh.Dial, and bounds only the TCP connect even there.
	conn, err := net.DialTimeout("tcp", addr, dialTimeout)
	if err != nil {
		return nil, "", fmt.Errorf("ssh dial failed: %w", err)
	}
	// Deadline the handshake + auth, then clear it: per-command timeouts are
	// enforced by runCommandRaw, which closes this connection on expiry.
	_ = conn.SetDeadline(time.Now().Add(handshakeTimeout))
	sshConn, chans, reqs, err := ssh.NewClientConn(conn, addr, config) // closes conn on failure
	if err != nil {
		return nil, observedHostKey, fmt.Errorf("ssh dial failed: %w", err)
	}
	_ = conn.SetDeadline(time.Time{})
	return ssh.NewClient(sshConn, chans, reqs), observedHostKey, nil
}

func sshAuthMethods(host, password, keyFile, keyPassphrase string) ([]ssh.AuthMethod, error) {
	if keyFile != "" {
		signer, err := loadPrivateKey(keyFile, keyPassphrase)
		if err != nil {
			return nil, fmt.Errorf("load ssh key %q: %w", keyFile, err)
		}
		return []ssh.AuthMethod{ssh.PublicKeys(signer)}, nil
	}
	if password != "" {
		log.Printf("[SSH] WARNING: device %s using password auth (key file not configured) — password is sent plaintext during the SSH handshake before encryption (AUDIT-071)", host)
		return []ssh.AuthMethod{ssh.Password(password)}, nil
	}
	return nil, fmt.Errorf("ssh: no auth method configured for %s (set SSHKeyFile or SSHPassword)", host)
}

func loadPrivateKey(path, passphrase string) (ssh.Signer, error) {
	pemBytes, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read key file: %w", err)
	}
	if passphrase != "" {
		signer, err := ssh.ParsePrivateKeyWithPassphrase(pemBytes, []byte(passphrase))
		if err != nil {
			return nil, fmt.Errorf("parse encrypted key: %w", err)
		}
		return signer, nil
	}
	signer, err := ssh.ParsePrivateKey(pemBytes)
	if err != nil {
		return nil, fmt.Errorf("parse key: %w", err)
	}
	return signer, nil
}

func (c *FortiGateClient) Close() {
	if c.client != nil {
		c.client.Close()
	}
}

func (c *FortiGateClient) Execute(command string) (string, error) {
	return c.executeWith(command, false, commandTimeout)
}

// ExecuteRaw runs a command and returns the unfiltered combined output. Useful
// when a caller needs to see exactly what FortiOS printed (e.g. TFTP backup
// diagnostics) without cleanOutput's prompt/empty-line stripping.
func (c *FortiGateClient) ExecuteRaw(command string, timeout time.Duration) (string, error) {
	if timeout == 0 {
		timeout = commandTimeout
	}
	return c.executeRaw(command, false, timeout)
}

// ExecuteWithPty runs a command in a session that has a PTY allocated. Some
// FortiOS builds drop non-PTY channels before completing side-effecting
// `execute` commands (notably TFTP backup), so this variant is used for those.
// Returns raw output without cleanOutput stripping.
func (c *FortiGateClient) ExecuteWithPty(command string, timeout time.Duration) (string, error) {
	if timeout == 0 {
		timeout = commandTimeout
	}
	return c.executeRaw(command, true, timeout)
}

func (c *FortiGateClient) executeWith(command string, requestPty bool, timeout time.Duration) (string, error) {
	raw, err := c.executeRaw(command, requestPty, timeout)
	if err != nil {
		return "", err
	}
	return cleanOutput(raw), nil
}

func (c *FortiGateClient) executeRaw(command string, requestPty bool, timeout time.Duration) (string, error) {
	if c.client == nil {
		return "", fmt.Errorf("not connected")
	}
	return runCommandRaw(c.client, command, requestPty, timeout)
}

// runCommandRaw runs a single command over a fresh SSH session and returns the
// unfiltered combined output. Shared by every vendor SSH client in this package.
//
// The timeout covers the WHOLE exchange — opening the channel, the PTY request
// and the command itself — and on expiry it closes the entire SSH connection,
// not just the channel, so a stuck device can never pin a poll (and its TCP
// connection) forever. After a timeout the client is unusable; later commands
// fail fast and the caller's Close is a no-op.
//
// This does NOT free the device side of a command that never ends: measured on
// FortiOS 7.6, the CLI process of an exec channel survives both the channel
// close and the TCP close, still holding its admin-session slot. Every command
// sent must therefore terminate on its own (see processTopCommand).
func runCommandRaw(client *ssh.Client, command string, requestPty bool, timeout time.Duration) (string, error) {
	type result struct {
		out []byte
		err error
	}
	done := make(chan result, 1)
	go func() {
		out, err := runSession(client, command, requestPty)
		done <- result{out, err}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	select {
	case r := <-done:
		return string(r.out), r.err
	case <-ctx.Done():
		client.Close() // unblocks runSession; the device sees the TCP close
		return "", fmt.Errorf("command timed out after %v (connection closed): %s", timeout, command)
	}
}

func runSession(client *ssh.Client, command string, requestPty bool) ([]byte, error) {
	session, err := client.NewSession()
	if err != nil {
		return nil, fmt.Errorf("new session failed: %w", err)
	}
	defer session.Close()

	if requestPty {
		modes := ssh.TerminalModes{
			ssh.ECHO:          0,
			ssh.TTY_OP_ISPEED: 14400,
			ssh.TTY_OP_OSPEED: 14400,
		}
		if err := session.RequestPty("xterm", 80, 200, modes); err != nil {
			return nil, fmt.Errorf("request pty failed: %w", err)
		}
	}

	out, err := session.CombinedOutput(command)
	if err != nil {
		return out, fmt.Errorf("execute failed: %w", err)
	}
	return out, nil
}

func cleanOutput(output string) string {
	lines := strings.Split(output, "\n")
	cleaned := make([]string, 0, len(lines))

	for _, line := range lines {
		if strings.Contains(line, "--More--") {
			continue
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if isCLIPrompt(trimmed) {
			continue
		}
		cleaned = append(cleaned, trimmed)
	}
	return strings.Join(cleaned, "\n")
}

func isCLIPrompt(line string) bool {
	if strings.Contains(line, "--More--") {
		return false
	}
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return false
	}
	if isPromptLine(trimmed, "FW-") || isPromptLine(trimmed, "FGT-") || isPromptLine(trimmed, "FG-") {
		return true
	}
	return false
}

func isPromptLine(line, prefix string) bool {
	if !strings.HasPrefix(line, prefix) {
		return false
	}
	if promptWithVDOMRegex.MatchString(line) || promptRegex.MatchString(line) {
		return true
	}
	return false
}

func (c *FortiGateClient) GetConfigChecksum() (string, error) {
	output, err := c.Execute("diagnose sys csum")
	if err != nil {
		return "", err
	}

	lines := strings.Split(output, "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if strings.Contains(line, "image:") {
			parts := strings.Fields(line)
			for i, part := range parts {
				if part == "image:" && i+16 <= len(parts) {
					var checksumBuilder strings.Builder
					for j := 0; j < 16; j++ {
						checksumBuilder.WriteString(strings.TrimSpace(parts[i+1+j]))
					}
					checksum := checksumBuilder.String()
					if len(checksum) == 32 {
						return checksum, nil
					}
				}
			}
		}
	}

	return "", fmt.Errorf("could not parse checksum from output: %s", output)
}

func (c *FortiGateClient) GetConfig() (string, error) {
	// Capture the running config with a plain `show` (non-default settings only),
	// NOT `show full-configuration`. The server's change-detection normalizer
	// requires one consistent capture mode across all backups: `show
	// full-configuration` emits every device default and omits the per-admin
	// `config gui-dashboard` block, so it can never hash-match a `show` backup of
	// the same unchanged device — producing phantom config-change alerts. `show`
	// also matches the format `execute backup config` (the TFTP path) produces,
	// keeping both of the collector's capture paths consistent.
	out, err := c.Execute("show")
	if err != nil {
		return "", err
	}
	return trimToConfigHeader(out), nil
}

// trimToConfigHeader drops any capture cruft (an echoed command, a CLI prompt
// glued onto the first line) that precedes the FortiOS `#config-version=`
// header, so the stored config is restorable as-is. FortiGate's restore — GUI
// upload and `execute restore config` — requires the file to BEGIN with that
// header; a leading `FW-HERON # ` makes line 1 invalid and the restore is
// rejected. cleanOutput already drops pure-prompt lines and trailing prompts,
// but a prompt fused to the header line ("FW-HERON # #config-version=...")
// survives, which is exactly the artifact seen in real SSH captures. If no
// header is present the text is returned unchanged (server-side validation will
// flag it).
func trimToConfigHeader(out string) string {
	if i := strings.Index(out, "#config-version="); i > 0 {
		return out[i:]
	}
	return out
}

// processTopCommand is `diagnose sys top <delay> <max_lines> <iterations>`.
// The bare `diagnose sys top` is interactive: it refreshes until `q` is typed
// and never ends on a non-interactive channel. It used to burn the full
// 10-minute command timeout every poll, and the CLI process it started stayed
// alive on the FortiGate afterwards (even after the probe disconnected),
// holding an admin-session slot. One iteration of the default 20 lines returns
// a single snapshot and exits — verified on FortiOS 7.6.8 (about 4s, exit 0).
const processTopCommand = "diagnose sys top 1 20 1"

// processTopTimeout bounds GetProcessTop well below commandTimeout: one
// iteration took about 4s on a real device, so anything near 60s is a hang.
const processTopTimeout = 60 * time.Second

func (c *FortiGateClient) GetProcessTop() (string, error) {
	return c.executeWith(processTopCommand, false, processTopTimeout)
}

func (c *FortiGateClient) GetInterfaceList() (string, error) {
	return c.Execute("diagnose netlink interface list")
}

func (c *FortiGateClient) GetSensorInfo() (string, error) {
	return c.Execute("execute sensor list")
}

func (c *FortiGateClient) GetLicenseStatus() (string, error) {
	return c.Execute("get system status")
}

func (c *FortiGateClient) GetPerformanceStatus() (string, error) {
	return c.Execute("get system performance status")
}

func (c *FortiGateClient) GetVPNStatus() (string, string, error) {
	phase1, err := c.Execute("show vpn ipsec phase1-interface")
	if err != nil {
		return "", "", fmt.Errorf("phase1 failed: %w", err)
	}
	phase2, err := c.Execute("show vpn ipsec phase2-interface")
	if err != nil {
		return phase1, "", fmt.Errorf("phase2 failed: %w", err)
	}
	return phase1, phase2, nil
}

func (c *FortiGateClient) GetHAStatus() (string, error) {
	return c.Execute("get system ha status")
}

func (c *FortiGateClient) GetSystemSessionList() (string, error) {
	return c.Execute("get system session list")
}

// GetARPTable returns the FortiOS ARP cache (`get system arp`) — the SSH
// supplement for FortiGates whose SNMP agent exposes no ipNetToMedia table.
func (c *FortiGateClient) GetARPTable() (string, error) {
	return c.Execute("get system arp")
}

// GetBridgeList returns the FortiOS bridge (hardware/software switch)
// enumeration — the SSH supplement for the MAC forwarding table, since
// FortiGates expose no BRIDGE-MIB over SNMP (live-verified 2026-07-14).
func (c *FortiGateClient) GetBridgeList() (string, error) {
	return c.Execute("diagnose netlink brctl list")
}

// GetBridgeFDB returns one bridge's MAC host table with per-member-port
// attribution (`diagnose netlink brctl name host <bridge>`).
func (c *FortiGateClient) GetBridgeFDB(bridge string) (string, error) {
	return c.Execute("diagnose netlink brctl name host " + bridge)
}

func (c *FortiGateClient) BackupConfigTFTP(filename, tftpServerIP string) (string, error) {
	cmd := fmt.Sprintf("execute backup config tftp %s %s", filename, tftpServerIP)
	// Request a PTY: some FortiOS builds drop non-PTY channels before completing
	// the TFTP transfer side effect. 90s is enough for the firewall to either
	// finish or print a definitive failure (default TFTP retry budget is ~25s).
	return c.ExecuteWithPty(cmd, 90*time.Second)
}

func (c *FortiGateClient) BackupConfigSCP(filename, scpServerIP, username, password string) error {
	cmd := fmt.Sprintf("execute backup config scp %s %s %s %s", filename, scpServerIP, username, password)
	_, err := c.Execute(cmd)
	return err
}
