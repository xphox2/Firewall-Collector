package ssh

// Regression tests for the SSH session leak. No step of a poll may block
// without a deadline, and every timeout must tear down the whole connection so
// a stuck device can never pin a poll. (Tearing down the connection does NOT
// free the FortiGate's slot for a command that never ends — measured on
// FortiOS 7.6.8 — which is why the commands themselves must terminate; see
// TestGetProcessTop_UsesBoundedForm.)

import (
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// serverMode selects how the fake device misbehaves.
type serverMode int

const (
	modeNormal        serverMode = iota // run the command, echo it back, exit 0
	modeHangCommand                     // accept the channel and the exec, never finish
	modeNeverConfirm                    // never answer the channel-open request
	modeNeverReplyPty                   // accept the channel, never answer pty-req
)

type fakeDevice struct {
	t        *testing.T
	ln       net.Listener
	mode     serverMode
	mu       sync.Mutex
	commands []string
	closed   chan struct{} // closed when the client's TCP connection is gone
	// replies, when set, holds the exact bytes the device writes for a
	// command (e.g. a real FortiOS exec-channel capture); other commands
	// still get the "out:<cmd>" echo.
	replies map[string]string
}

func startFakeDevice(t *testing.T, mode serverMode) *fakeDevice {
	t.Helper()
	return startFakeDeviceWithReplies(t, mode, nil)
}

// startFakeDeviceWithReplies is startFakeDevice with canned per-command
// replies, fixed before the server goroutine starts (no data race).
func startFakeDeviceWithReplies(t *testing.T, mode serverMode, replies map[string]string) *fakeDevice {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) { return nil, nil },
	}
	cfg.AddHostKey(signer)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	d := &fakeDevice{t: t, ln: ln, mode: mode, closed: make(chan struct{}), replies: replies}
	t.Cleanup(func() { ln.Close() })

	go func() {
		nc, err := ln.Accept()
		if err != nil {
			return
		}
		defer nc.Close()
		conn, chans, reqs, err := ssh.NewServerConn(nc, cfg)
		if err != nil {
			close(d.closed)
			return
		}
		go ssh.DiscardRequests(reqs)
		go d.serveChannels(chans)
		conn.Wait() // returns once the client's TCP connection is closed
		close(d.closed)
	}()
	return d
}

func (d *fakeDevice) serveChannels(chans <-chan ssh.NewChannel) {
	for nch := range chans {
		if d.mode == modeNeverConfirm {
			continue // leave the open request unanswered, like a stuck sshd
		}
		ch, reqs, err := nch.Accept()
		if err != nil {
			return
		}
		go func() {
			for req := range reqs {
				switch req.Type {
				case "pty-req":
					if d.mode == modeNeverReplyPty {
						continue // stall the PTY request
					}
					req.Reply(true, nil)
				case "exec":
					cmd := string(req.Payload[4:])
					d.mu.Lock()
					d.commands = append(d.commands, cmd)
					d.mu.Unlock()
					req.Reply(true, nil)
					if d.mode == modeHangCommand {
						continue // interactive command: never ends
					}
					if r, ok := d.replies[cmd]; ok {
						ch.Write([]byte(r))
					} else {
						ch.Write([]byte("out:" + cmd + "\n"))
					}
					ch.SendRequest("exit-status", false, []byte{0, 0, 0, 0})
					ch.Close()
				default:
					req.Reply(false, nil)
				}
			}
		}()
	}
}

func (d *fakeDevice) port() int {
	_, p, _ := net.SplitHostPort(d.ln.Addr().String())
	n, _ := strconv.Atoi(p)
	return n
}

func (d *fakeDevice) seen() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.commands...)
}

// waitClosed asserts the device saw the probe's TCP connection go away.
func (d *fakeDevice) waitClosed(t *testing.T) {
	t.Helper()
	select {
	case <-d.closed:
	case <-time.After(5 * time.Second):
		t.Fatal("TCP connection still open on the device side — the poll would pin it forever")
	}
}

func connectFake(t *testing.T, d *fakeDevice) *FortiGateClient {
	t.Helper()
	c := NewFortiGateClient("127.0.0.1", d.port(), "probe", "pw")
	if err := c.Connect(); err != nil {
		t.Fatalf("connect: %v", err)
	}
	return c
}

func TestRunCommand_NormalPath_ConnectionStaysUsable(t *testing.T) {
	d := startFakeDevice(t, modeNormal)
	c := connectFake(t, d)

	for _, cmd := range []string{"get system status", "diagnose sys csum"} {
		out, err := c.ExecuteRaw(cmd, 5*time.Second)
		if err != nil {
			t.Fatalf("%s: %v", cmd, err)
		}
		if !strings.Contains(out, "out:"+cmd) {
			t.Fatalf("%s: unexpected output %q", cmd, out)
		}
	}
	c.Close()
	d.waitClosed(t)
}

// A command that never ends (the bare interactive `diagnose sys top`, a pager
// waiting for a key) must not leave the connection open: the timeout closes
// the TCP connection rather than only the channel.
func TestRunCommand_HungCommand_ClosesConnection(t *testing.T) {
	d := startFakeDevice(t, modeHangCommand)
	c := connectFake(t, d)

	start := time.Now()
	_, err := c.ExecuteRaw("diagnose sys top", 300*time.Millisecond)
	if err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("want timeout error, got %v", err)
	}
	if time.Since(start) > 3*time.Second {
		t.Fatalf("timeout not honoured: took %v", time.Since(start))
	}
	d.waitClosed(t) // without waiting for the caller's Close

	// The client is now unusable: the next command must fail fast, not hang.
	start = time.Now()
	if _, err := c.ExecuteRaw("get system status", time.Minute); err == nil {
		t.Fatal("command on a torn-down connection succeeded")
	}
	if time.Since(start) > 3*time.Second {
		t.Fatalf("command on a torn-down connection blocked for %v", time.Since(start))
	}
	c.Close() // must be a harmless no-op
}

// The old code opened the channel BEFORE starting its watchdog, so a device
// that never confirmed the channel open blocked NewSession forever.
func TestRunCommand_ChannelNeverConfirmed_TimesOutAndCloses(t *testing.T) {
	d := startFakeDevice(t, modeNeverConfirm)
	c := connectFake(t, d)

	done := make(chan error, 1)
	go func() {
		_, err := c.ExecuteRaw("get system status", 300*time.Millisecond)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "timed out") {
			t.Fatalf("want timeout error, got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("NewSession blocked past the command timeout")
	}
	d.waitClosed(t)
}

func TestRunCommand_PtyPathHonoursTimeout(t *testing.T) {
	// modeHangCommand: the PTY is granted, the command never ends.
	// modeNeverReplyPty: the PTY request itself is never answered — the old
	// code sent it before starting its watchdog, so it blocked forever.
	for name, mode := range map[string]serverMode{"hung command": modeHangCommand, "pty never answered": modeNeverReplyPty} {
		t.Run(name, func(t *testing.T) {
			d := startFakeDevice(t, mode)
			c := connectFake(t, d)
			done := make(chan error, 1)
			start := time.Now()
			go func() {
				_, err := c.ExecuteWithPty("execute backup config tftp f 10.0.0.1", 300*time.Millisecond)
				done <- err
			}()
			select {
			case err := <-done:
				if err == nil || !strings.Contains(err.Error(), "timed out") {
					t.Fatalf("want timeout error, got %v", err)
				}
				if time.Since(start) > 3*time.Second {
					t.Fatalf("timeout not honoured: took %v", time.Since(start))
				}
			case <-time.After(5 * time.Second):
				t.Fatal("PTY path blocked past the command timeout")
			}
			d.waitClosed(t)
		})
	}
}

// A device that accepts the TCP socket but never speaks SSH must not hold the
// dial open: ssh.ClientConfig.Timeout covers only the TCP connect.
func TestDial_HandshakeStall_Bounded(t *testing.T) {
	old := handshakeTimeout
	handshakeTimeout = 300 * time.Millisecond
	t.Cleanup(func() { handshakeTimeout = old })

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	peerClosed := make(chan struct{})
	go func() {
		nc, err := ln.Accept()
		if err != nil {
			return
		}
		defer nc.Close()
		buf := make([]byte, 1024)
		for { // never send a banner; read until the client hangs up
			if _, err := nc.Read(buf); err != nil {
				close(peerClosed)
				return
			}
		}
	}()

	_, p, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(p)
	c := NewFortiGateClient("127.0.0.1", port, "probe", "pw")
	start := time.Now()
	if err := c.Connect(); err == nil {
		t.Fatal("connect to a silent peer succeeded")
	}
	if time.Since(start) > 3*time.Second {
		t.Fatalf("handshake deadline not honoured: took %v", time.Since(start))
	}
	select {
	case <-peerClosed:
	case <-time.After(5 * time.Second):
		t.Fatal("stalled handshake left the TCP connection open")
	}
}

// The bare `diagnose sys top` never terminates on a non-interactive channel;
// the probe must send the bounded single-iteration form.
func TestGetProcessTop_UsesBoundedForm(t *testing.T) {
	d := startFakeDevice(t, modeNormal)
	c := connectFake(t, d)
	defer c.Close()

	if _, err := c.GetProcessTop(); err != nil {
		t.Fatal(err)
	}
	got := d.seen()
	if len(got) != 1 || got[0] != "diagnose sys top 1 20 1" {
		t.Fatalf("GetProcessTop sent %q, want the bounded single-iteration form", got)
	}
}
