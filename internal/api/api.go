// Package api is the protocol between the shield CLI and the daemon: one
// JSON request and one JSON response per connection on a Unix socket.
package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"time"
)

const DefaultSocket = "/run/shield/shield.sock"

type Request struct {
	Cmd  string   `json:"cmd"`
	Args []string `json:"args,omitempty"`
}

type Response struct {
	OK    bool            `json:"ok"`
	Error string          `json:"error,omitempty"`
	Data  json.RawMessage `json:"data,omitempty"`
}

// ReadOnly lists the commands members of group `shield` may run.
// Everything else needs root.
var ReadOnly = map[string]bool{
	"status": true, "stats": true, "traffic": true, "top": true,
	"history": true, "blocks": true, "allowlist": true, "mitigation": true,
}

// IsReadOnly reports whether the request only reads. `mitigation` with
// arguments changes the state.
func IsReadOnly(r Request) bool {
	if r.Cmd == "mitigation" {
		return len(r.Args) == 0
	}
	return ReadOnly[r.Cmd]
}

// ErrNoDaemon means nothing listens on the socket.
var ErrNoDaemon = errors.New("shield daemon is not running (no socket)")

// Call sends one request and decodes the response data into out (if non-nil).
func Call(socket string, req Request, out any) error {
	c, err := net.DialTimeout("unix", socket, 2*time.Second)
	if err != nil {
		var ne *net.OpError
		if errors.As(err, &ne) {
			return fmt.Errorf("%w: %v", ErrNoDaemon, err)
		}
		return err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(30 * time.Second))
	if err := json.NewEncoder(c).Encode(req); err != nil {
		return err
	}
	var resp Response
	if err := json.NewDecoder(c).Decode(&resp); err != nil {
		return fmt.Errorf("read response: %w", err)
	}
	if !resp.OK {
		return errors.New(resp.Error)
	}
	if out != nil && len(resp.Data) > 0 {
		return json.Unmarshal(resp.Data, out)
	}
	return nil
}

type Status struct {
	Version          string   `json:"version"`
	Interface        string   `json:"interface"`
	Mode             string   `json:"mode"`
	XDPMode          string   `json:"xdp_mode"`
	FailMode         string   `json:"fail_mode"`
	State            string   `json:"state"`
	StateForced      bool     `json:"state_forced"`
	Learning         bool     `json:"learning"`
	UptimeSeconds    int64    `json:"uptime_seconds"`
	SynCookies       string   `json:"syn_cookies"`
	SynCookiesActive bool     `json:"syn_cookies_active"`
	Egress           string   `json:"egress"`
	Blocks           int      `json:"blocks"`
	TrackedSources   int      `json:"tracked_sources"`
	ConfigPath       string   `json:"config_path"`
	Warnings         []string `json:"warnings,omitempty"`
	RemoteAPI        string   `json:"remote_api,omitempty"` // listen address, if enabled
	Pterodactyl      *Ptero   `json:"pterodactyl,omitempty"`
}

// Ptero is the state of the Pterodactyl allocation sync.
type Ptero struct {
	Panel     string `json:"panel"`
	NodeUUID  string `json:"node_uuid"`
	NodeID    int    `json:"node_id,omitempty"`
	NodeName  string `json:"node_name,omitempty"`
	Ports     int    `json:"ports"` // synced allocation ports
	LastSync  string `json:"last_sync,omitempty"`
	LastError string `json:"last_error,omitempty"`
	FromCache bool   `json:"from_cache"` // ports come from the saved set; no sync yet
}

type Counter struct {
	Name    string  `json:"name"`
	Packets uint64  `json:"packets"`
	Bytes   uint64  `json:"bytes"`
	PPS     float64 `json:"pps"`
	BPS     float64 `json:"bps"` // bits per second
}

type Stats struct {
	Mode     string    `json:"mode"`
	Reasons  []Counter `json:"reasons"`
	TotalPPS float64   `json:"total_pps"`
	DropPPS  float64   `json:"drop_pps"` // would-drop in monitor mode
}

type PortTraffic struct {
	Proto string `json:"proto"`
	Port  int    `json:"port"` // 0 = all unlisted ports
	Name  string `json:"name"`
	Counter
}

type Traffic struct {
	In              []Counter     `json:"in"`
	Out             []Counter     `json:"out,omitempty"`
	EgressAvailable bool          `json:"egress_available"`
	Ports           []PortTraffic `json:"ports"`
}

type Source struct {
	Source         string  `json:"source"`
	PPS            float64 `json:"pps"`
	Packets        uint64  `json:"packets"`
	Bytes          uint64  `json:"bytes"`
	Drops          uint64  `json:"drops"`
	LastSeenSecAgo float64 `json:"last_seen_sec_ago"`
}

type Block struct {
	Prefix           string `json:"prefix"`
	Expires          string `json:"expires"` // RFC 3339, "" = until removed
	RemainingSeconds int64  `json:"remaining_seconds"`
}

type AllowEntry struct {
	Prefix string `json:"prefix"`
	Kind   string `json:"kind"`   // allow | proxy
	Origin string `json:"origin"` // config | runtime
}

type Mitigation struct {
	State           string             `json:"state"`
	Forced          bool               `json:"forced"`
	Learning        bool               `json:"learning"`
	LearningLeftSec int64              `json:"learning_left_sec"`
	Since           string             `json:"since"`
	Baseline        map[string]float64 `json:"baseline"`
	Current         map[string]float64 `json:"current"`
}

type HistoryPoint struct {
	Time    time.Time `json:"time"`
	PPS     float64   `json:"pps"`
	BPS     float64   `json:"bps"`
	DropPPS float64   `json:"drop_pps"`
	State   string    `json:"state"`
}
