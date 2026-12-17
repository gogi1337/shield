// Package cli implements the shield command-line client.
package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"os"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"shield/internal/api"
	"shield/internal/config"
)

// Run executes one client command and prints the result to w.
func Run(w io.Writer, socket, cmd string, args []string, asJSON bool) error {
	req := api.Request{Cmd: cmd, Args: args}
	var out any
	switch cmd {
	case "status":
		out = &api.Status{}
	case "stats":
		out = &api.Stats{}
	case "traffic":
		out = &api.Traffic{}
	case "top":
		out = &[]api.Source{}
	case "blocks":
		out = &[]api.Block{}
	case "allowlist":
		out = &[]api.AllowEntry{}
	case "mitigation":
		out = &api.Mitigation{}
	case "history":
		out = &[]api.HistoryPoint{}
	case "block", "unblock", "allow", "unallow", "reload", "off":
	default:
		return fmt.Errorf("unknown command %q (see `shield help`)", cmd)
	}
	if err := api.Call(socket, req, out); err != nil {
		return err
	}
	if asJSON && out != nil {
		e := json.NewEncoder(w)
		e.SetIndent("", "  ")
		return e.Encode(out)
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	defer tw.Flush()
	switch v := out.(type) {
	case *api.Status:
		printStatus(tw, v)
	case *api.Stats:
		printStats(tw, v)
	case *api.Traffic:
		printTraffic(tw, v)
	case *[]api.Source:
		fmt.Fprintln(tw, "SOURCE\tPPS\tPACKETS\tBYTES\tDROPS\tLAST SEEN")
		for _, s := range *v {
			fmt.Fprintf(tw, "%s\t%s\t%d\t%s\t%d\t%.0fs ago\n", s.Source, num(s.PPS), s.Packets, bytesH(float64(s.Bytes)), s.Drops, s.LastSeenSecAgo)
		}
	case *[]api.Block:
		if len(*v) == 0 {
			fmt.Fprintln(tw, "no blocks")
		} else {
			fmt.Fprintln(tw, "PREFIX\tEXPIRES\tREMAINING")
		}
		for _, b := range *v {
			if b.Expires == "" {
				fmt.Fprintf(tw, "%s\tnever\t-\n", b.Prefix)
			} else {
				fmt.Fprintf(tw, "%s\t%s\t%s\n", b.Prefix, b.Expires, time.Duration(b.RemainingSeconds)*time.Second)
			}
		}
	case *[]api.AllowEntry:
		fmt.Fprintln(tw, "PREFIX\tKIND\tORIGIN")
		for _, a := range *v {
			fmt.Fprintf(tw, "%s\t%s\t%s\n", a.Prefix, a.Kind, a.Origin)
		}
	case *api.Mitigation:
		printMitigation(tw, v)
	case *[]api.HistoryPoint:
		fmt.Fprintln(tw, "TIME\tPPS\tBITS/S\tDROP PPS\tSTATE")
		for _, h := range *v {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", h.Time.Local().Format("2006-01-02 15:04:05"), num(h.PPS), bitsH(h.BPS), num(h.DropPPS), h.State)
		}
	default:
		fmt.Fprintln(tw, "ok")
	}
	return nil
}

func printStatus(w io.Writer, s *api.Status) {
	state := s.State
	if s.StateForced {
		state += " (forced; `shield mitigation auto` to release)"
	}
	if s.Learning {
		state += " (learning)"
	}
	cookies := s.SynCookies
	if s.SynCookiesActive {
		cookies += ", active now"
	}
	rows := [][2]string{
		{"version", s.Version}, {"interface", s.Interface}, {"xdp mode", s.XDPMode},
		{"mode", s.Mode}, {"fail mode", s.FailMode}, {"state", state},
		{"syn cookies", cookies}, {"egress stats", s.Egress},
		{"blocks", fmt.Sprint(s.Blocks)}, {"tracked sources", fmt.Sprint(s.TrackedSources)},
		{"uptime", (time.Duration(s.UptimeSeconds) * time.Second).String()}, {"config", s.ConfigPath},
	}
	if s.RemoteAPI != "" {
		rows = append(rows, [2]string{"remote api", s.RemoteAPI})
	}
	if p := s.Pterodactyl; p != nil {
		sync := "never"
		if p.LastSync != "" {
			sync = p.LastSync
		}
		if p.LastError != "" {
			sync += " (last attempt failed: " + p.LastError + ")"
		}
		node := p.NodeUUID
		if p.NodeName != "" {
			node = fmt.Sprintf("%s (id %d)", p.NodeName, p.NodeID)
		}
		ports := fmt.Sprint(p.Ports)
		if p.FromCache {
			ports += " (saved set, waiting for first sync)"
		}
		rows = append(rows, [2]string{"pterodactyl", p.Panel}, [2]string{"  node", node},
			[2]string{"  allocation ports", ports}, [2]string{"  last sync", sync})
	}
	for _, r := range rows {
		fmt.Fprintf(w, "%s:\t%s\n", r[0], r[1])
	}
	for _, m := range s.Warnings {
		fmt.Fprintf(w, "warning:\t%s\n", m)
	}
}

func printStats(w io.Writer, s *api.Stats) {
	verb := "dropped"
	if s.Mode == "monitor" {
		verb = "would drop"
	}
	fmt.Fprintf(w, "total:\t%s pps\t(%s %s pps)\n", num(s.TotalPPS), verb, num(s.DropPPS))
	fmt.Fprintln(w, "REASON\tPPS\tPACKETS\tBYTES")
	for _, r := range s.Reasons {
		fmt.Fprintf(w, "%s\t%s\t%d\t%s\n", r.Name, num(r.PPS), r.Packets, bytesH(float64(r.Bytes)))
	}
}

func printTraffic(w io.Writer, t *api.Traffic) {
	fmt.Fprintln(w, "PROTO\tIN PPS\tIN BITS/S\tOUT PPS\tOUT BITS/S")
	for i, in := range t.In {
		outP, outB := "-", "-"
		if t.EgressAvailable && i < len(t.Out) {
			outP, outB = num(t.Out[i].PPS), bitsH(t.Out[i].BPS)
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", in.Name, num(in.PPS), bitsH(in.BPS), outP, outB)
	}
	fmt.Fprintln(w, "\nPORT\tSERVICE\tPPS\tBITS/S\tPACKETS")
	for _, p := range t.Ports {
		port := fmt.Sprintf("%s/%d", p.Proto, p.Port)
		if p.Port == 0 {
			port = p.Proto + "/*"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%d\n", port, p.Name, num(p.PPS), bitsH(p.BPS), p.Packets)
	}
}

func printMitigation(w io.Writer, m *api.Mitigation) {
	state := m.State
	if m.Forced {
		state += " (forced)"
	}
	fmt.Fprintf(w, "state:\t%s\n", state)
	if m.Since != "" {
		fmt.Fprintf(w, "since:\t%s\n", m.Since)
	}
	if m.Learning {
		fmt.Fprintf(w, "learning:\t%s left (only observing)\n", time.Duration(m.LearningLeftSec)*time.Second)
	}
	if len(m.Current) > 0 {
		fmt.Fprintln(w, "METRIC\tNOW\tBASELINE")
		for _, k := range slices.Sorted(maps.Keys(m.Current)) {
			fmt.Fprintf(w, "%s\t%s\t%s\n", k, num(m.Current[k]), num(m.Baseline[k]))
		}
	}
}

func num(v float64) string {
	switch {
	case v >= 1e9:
		return fmt.Sprintf("%.1fG", v/1e9)
	case v >= 1e6:
		return fmt.Sprintf("%.1fM", v/1e6)
	case v >= 1e4:
		return fmt.Sprintf("%.1fk", v/1e3)
	case v == float64(int64(v)):
		return fmt.Sprintf("%d", int64(v))
	default:
		return fmt.Sprintf("%.1f", v)
	}
}

func bitsH(v float64) string { return unit(v, "bit/s") }

func bytesH(v float64) string { return unit(v, "B") }

func unit(v float64, u string) string {
	for _, p := range []struct {
		f float64
		s string
	}{{1e9, "G"}, {1e6, "M"}, {1e3, "k"}} {
		if v >= p.f {
			return fmt.Sprintf("%.1f %s%s", v/p.f, p.s, u)
		}
	}
	return fmt.Sprintf("%.0f %s", v, u)
}

// SSHClientWarning returns a warning if the current SSH session's client
// address is not covered by the management allowlist in enforce mode.
func SSHClientWarning(allow []string, mode string) string {
	f := strings.Fields(os.Getenv("SSH_CLIENT"))
	if len(f) == 0 || mode != "enforce" {
		return ""
	}
	ip, err := netip.ParseAddr(f[0])
	if err != nil {
		return ""
	}
	ip = ip.Unmap()
	for _, a := range allow {
		if p, err := config.ParsePrefix(a); err == nil && p.Contains(ip) {
			return ""
		}
	}
	return fmt.Sprintf("your SSH session comes from %s, which is not in management.allow: enforce mode could cut it off", ip)
}
