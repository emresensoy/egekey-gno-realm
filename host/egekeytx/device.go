package main

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strings"
	"time"
)

// device is the EgeKey board's USB serial console, reached as a raw TCP stream (the owner's
// StebriTra bridge: socket://127.0.0.1:4820).
type device struct {
	conn net.Conn
	r    *bufio.Reader
}

func devicePort() string {
	if p := os.Getenv("EGEKEY_PORT"); p != "" {
		return p
	}
	return "socket://127.0.0.1:4820"
}

func openDevice() (*device, error) {
	port := devicePort()
	addr, ok := strings.CutPrefix(port, "socket://")
	if !ok {
		return nil, fmt.Errorf("EGEKEY_PORT %q: only socket://host:port is supported", port)
	}
	conn, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		return nil, fmt.Errorf("device link %s: %w", port, err)
	}
	d := &device{conn: conn, r: bufio.NewReaderSize(conn, 64<<10)}
	// End any partial line left on the console.
	if _, err := conn.Write([]byte("\n")); err != nil {
		conn.Close()
		return nil, err
	}
	return d, nil
}

func (d *device) Close() { d.conn.Close() }

// command sends one line and waits for the first reply line with one of the given prefixes.
// Other console output (logs) is copied to stderr when verbose.
func (d *device) command(line string, timeout time.Duration, prefixes ...string) (string, string, error) {
	if _, err := d.conn.Write([]byte(line + "\n")); err != nil {
		return "", "", err
	}
	deadline := time.Now().Add(timeout)
	for {
		d.conn.SetReadDeadline(deadline)
		s, err := d.r.ReadString('\n')
		if err != nil {
			return "", "", fmt.Errorf("waiting for the device: %w", err)
		}
		s = strings.TrimRight(s, "\r\n")
		for _, p := range prefixes {
			if rest, ok := strings.CutPrefix(s, p+" "); ok {
				return p, rest, nil
			}
		}
		if *verbose {
			fmt.Fprintln(os.Stderr, "device:", s)
		}
	}
}

type txInfo struct {
	State   string `json:"state"`
	KeyID   string `json:"key_id"`
	AuthID  string `json:"auth_id"`
	PubKey  string `json:"pubkey"`
	Address string `json:"address"`
}

func (d *device) txInfo() (*txInfo, error) {
	kind, rest, err := d.command("txinfo", 10*time.Second, "EGEKEY_TXINFO", "EGEKEY_ERR", "EGEKEY_BUSY")
	if err != nil {
		return nil, err
	}
	if kind != "EGEKEY_TXINFO" {
		return nil, fmt.Errorf("device: %s %s", kind, rest)
	}
	var info txInfo
	if err := json.Unmarshal([]byte(rest), &info); err != nil {
		return nil, fmt.Errorf("device txinfo: %w", err)
	}
	return &info, nil
}

// walletInfo reads the recovery-phrase wallet key (EGEKEY_WALLET); the fields match txInfo.
func (d *device) walletInfo() (*txInfo, error) {
	kind, rest, err := d.command("wallet", 10*time.Second, "EGEKEY_WALLET", "EGEKEY_ERR", "EGEKEY_BUSY")
	if err != nil {
		return nil, err
	}
	if kind != "EGEKEY_WALLET" {
		return nil, fmt.Errorf("device: %s %s", kind, rest)
	}
	var info txInfo
	if err := json.Unmarshal([]byte(rest), &info); err != nil {
		return nil, fmt.Errorf("device wallet: %w", err)
	}
	return &info, nil
}

func (d *device) expectChunk(line string, want int) error {
	kind, rest, err := d.command(line, 10*time.Second, "EGEKEY_CHUNK", "EGEKEY_ERR", "EGEKEY_BUSY")
	if err != nil {
		return err
	}
	var c struct {
		Have int `json:"have"`
	}
	if kind != "EGEKEY_CHUNK" || json.Unmarshal([]byte(rest), &c) != nil || c.Have != want {
		return fmt.Errorf("device upload: %s %s (want %d bytes received)", kind, rest, want)
	}
	return nil
}

type signResult struct {
	PayloadSHA256 string `json:"payload_sha256"`
	Key           string `json:"key"`
	PubKey        string `json:"pubkey"`
	Address       string `json:"address"`
	SigRS         string `json:"sig_rs"`
	SigDER        string `json:"sig_der"`
	SignMS        int    `json:"sign_ms"`
	LowSNorm      bool   `json:"low_s_normalized"`
}

// sign sends the sign payload and waits for the owner to approve or reject it on the device.
// Payloads above oneLine bytes go in chunks of chunk bytes (signbegin / signdata / signend), each
// one acknowledged by the device before the next is sent, so the device's receive buffer never
// holds more than one line. Both stay below SIGN_LINE_MAX (2048) in the firmware.
func (d *device) sign(payload []byte) (*signResult, error) {
	const oneLine, chunk = 512, 1024
	last := "sign " + hex.EncodeToString(payload)
	if len(payload) > oneLine {
		if err := d.expectChunk(fmt.Sprintf("signbegin %d", len(payload)), 0); err != nil {
			return nil, err
		}
		for at := 0; at < len(payload); at += chunk {
			end := min(at+chunk, len(payload))
			if err := d.expectChunk("signdata "+hex.EncodeToString(payload[at:end]), end); err != nil {
				return nil, err
			}
		}
		last = "signend"
	}
	kind, rest, err := d.command(last, 5*time.Minute,
		"EGEKEY_SIGNED", "EGEKEY_REJECTED", "EGEKEY_FAIL", "EGEKEY_ERR", "EGEKEY_BUSY")
	if err != nil {
		return nil, err
	}
	if kind != "EGEKEY_SIGNED" {
		return nil, fmt.Errorf("device: %s %s", kind, rest)
	}
	var res signResult
	if err := json.Unmarshal([]byte(rest), &res); err != nil {
		return nil, fmt.Errorf("device sign result: %w", err)
	}
	return &res, nil
}
