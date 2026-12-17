package daemon

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

// XDP SYN-ACKs don't come from a socket, so the kernel would reject the
// client's ACK. The netfilter SYNPROXY target accepts it: it checks the
// cookie and opens the connection to the local socket. These rules are the
// setup from the kernel's xdp_synproxy selftest, limited to the cookie ports
// on the shield interface. While XDP cookies are off, SYNPROXY answers the
// SYNs itself (in-kernel cookies).
const nftTable = "shield"

const looseSysctl = "/proc/sys/net/netfilter/nf_conntrack_tcp_loose"

type netfilter struct {
	iface     string
	installed bool
	oldLoose  string // restored on removal; "" = we didn't change it
}

func nftRules(iface string, ports []int) string {
	ps := make([]string, len(ports))
	for i, p := range ports {
		ps[i] = strconv.Itoa(p)
	}
	set := strings.Join(ps, ", ")
	return fmt.Sprintf(`table inet %[1]s
delete table inet %[1]s
table inet %[1]s {
	set synports {
		type inet_service
		elements = { %[3]s }
	}
	chain pre {
		type filter hook prerouting priority raw; policy accept;
		iifname %[2]q tcp dport @synports tcp flags & (fin|syn|rst|ack) == syn notrack
	}
	chain in {
		type filter hook input priority filter; policy accept;
		iifname %[2]q tcp dport @synports ct state invalid,untracked synproxy mss 1460 wscale 7 timestamp sack-perm
		iifname %[2]q tcp dport @synports ct state invalid drop
	}
}
`, nftTable, iface, set)
}

func runNft(script string) error {
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("nft: %v: %s", err, strings.TrimSpace(out.String()))
	}
	return nil
}

// apply installs or replaces the SYNPROXY rules in one nft transaction.
// With no ports it removes them.
func (n *netfilter) apply(ports []int) error {
	if len(ports) == 0 {
		return n.remove()
	}
	if err := runNft(nftRules(n.iface, ports)); err != nil {
		return err
	}
	n.installed = true
	// The synproxy rule loads nf_conntrack, so the sysctl exists now. With
	// loose tracking conntrack would adopt the ACK as "established" and
	// SYNPROXY would never see it.
	cur, err := os.ReadFile(looseSysctl)
	if err != nil {
		return fmt.Errorf("read %s: %w", looseSysctl, err)
	}
	if v := strings.TrimSpace(string(cur)); v != "0" {
		if err := os.WriteFile(looseSysctl, []byte("0"), 0); err != nil {
			return fmt.Errorf("set %s=0: %w", looseSysctl, err)
		}
		if n.oldLoose == "" {
			n.oldLoose = v
		}
	}
	return nil
}

// remove deletes the table and restores the sysctl.
func (n *netfilter) remove() error {
	if !n.installed {
		return nil
	}
	if err := runNft(fmt.Sprintf("table inet %[1]s\ndelete table inet %[1]s\n", nftTable)); err != nil {
		return err
	}
	n.installed = false
	if n.oldLoose != "" {
		if err := os.WriteFile(looseSysctl, []byte(n.oldLoose), 0); err != nil {
			return err
		}
		n.oldLoose = ""
	}
	return nil
}
