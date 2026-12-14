package link

import (
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// Agent modes.
const (
	ModeHost    = "host"    // Only services on the agent's own machine.
	ModeGateway = "gateway" // Machines on the agent's network that the allow-list names.
)

const maxAllowRules = 256

// Rule allows a port range on an address prefix. Host-mode rules have no prefix.
type Rule struct {
	Prefix         netip.Prefix
	PortLo, PortHi int
}

// AllowList is the set of targets an agent may reach.
type AllowList []Rule

// ValidMode reports whether mode names an agent mode.
func ValidMode(mode string) bool { return mode == ModeHost || mode == ModeGateway }

// ParseAllowList reads one rule per line. Blank lines and # comments are ignored.
//
//	host mode:    22 | 5900-5905 | *
//	gateway mode: 192.168.10.0/24:22 | 10.0.0.5:3389 | [fd00::/64]:5900-5905 | 10.1.0.0/16:*
//	              *:* (any address, any port) = 0.0.0.0/0:* and [::/0]:*
//
// Even a rule for every address never lets an agent dial loopback,
// link-local, multicast or broadcast addresses (see Forbidden).
func ParseAllowList(mode, text string) (AllowList, error) {
	if !ValidMode(mode) {
		return nil, errors.New("unknown agent mode")
	}
	var list AllowList
	for number, line := range strings.Split(text, "\n") {
		if comment := strings.IndexByte(line, '#'); comment >= 0 {
			line = line[:comment]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if len(list) == maxAllowRules {
			return nil, fmt.Errorf("at most %d rules are allowed", maxAllowRules)
		}
		if mode == ModeGateway && strings.HasPrefix(line, "*:") {
			// Any address: both families.
			if len(list)+2 > maxAllowRules {
				return nil, fmt.Errorf("at most %d rules are allowed", maxAllowRules)
			}
			for _, every := range []string{"0.0.0.0/0", "[::/0]"} {
				rule, err := parseRule(mode, every+line[1:])
				if err != nil {
					return nil, fmt.Errorf("line %d: %w", number+1, err)
				}
				list = append(list, rule)
			}
			continue
		}
		rule, err := parseRule(mode, line)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", number+1, err)
		}
		list = append(list, rule)
	}
	return list, nil
}

func parseRule(mode, line string) (Rule, error) {
	var rule Rule
	ports := line
	if mode == ModeGateway {
		var address string
		if strings.HasPrefix(line, "[") {
			end := strings.Index(line, "]:")
			if end < 0 {
				return rule, errors.New("write IPv6 rules as [address/bits]:port")
			}
			address, ports = line[1:end], line[end+2:]
		} else {
			var found bool
			address, ports, found = strings.Cut(line, ":")
			if !found {
				return rule, errors.New("add a port, a port range or * after a colon")
			}
		}
		prefix, err := parsePrefix(address)
		if err != nil {
			return rule, err
		}
		// 0.0.0.0/0 and ::/0 start at the unspecified address but are
		// fine: Allows still refuses each forbidden target.
		if prefix.Bits() > 0 && Forbidden(prefix.Addr()) {
			return rule, errors.New("loopback, link-local, multicast and unspecified addresses are never allowed")
		}
		rule.Prefix = prefix
	}
	lo, hi, err := parsePorts(ports)
	if err != nil {
		return rule, err
	}
	rule.PortLo, rule.PortHi = lo, hi
	return rule, nil
}

func parsePrefix(value string) (netip.Prefix, error) {
	if strings.Contains(value, "/") {
		prefix, err := netip.ParsePrefix(value)
		if err != nil || prefix.Addr().Zone() != "" {
			return netip.Prefix{}, fmt.Errorf("%q is not an IP network", value)
		}
		return prefix.Masked(), nil
	}
	addr, err := netip.ParseAddr(value)
	if err != nil || addr.Zone() != "" {
		return netip.Prefix{}, fmt.Errorf("%q is not an IP address or network", value)
	}
	addr = addr.Unmap()
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

func parsePorts(value string) (int, int, error) {
	value = strings.TrimSpace(value)
	if value == "*" {
		return 1, 65535, nil
	}
	loText, hiText, isRange := strings.Cut(value, "-")
	lo, err := strconv.Atoi(strings.TrimSpace(loText))
	if err != nil || lo < 1 || lo > 65535 {
		return 0, 0, fmt.Errorf("%q is not a port", value)
	}
	hi := lo
	if isRange {
		hi, err = strconv.Atoi(strings.TrimSpace(hiText))
		if err != nil || hi < lo || hi > 65535 {
			return 0, 0, fmt.Errorf("%q is not a port range", value)
		}
	}
	return lo, hi, nil
}

// String writes the list back in its canonical form, one rule per line.
func (list AllowList) String() string {
	var b strings.Builder
	for _, rule := range list {
		if rule.Prefix.IsValid() {
			addr := rule.Prefix.String()
			if rule.Prefix.Bits() == rule.Prefix.Addr().BitLen() {
				addr = rule.Prefix.Addr().String()
			}
			if rule.Prefix.Addr().Is6() {
				addr = "[" + addr + "]"
			}
			b.WriteString(addr + ":")
		}
		switch {
		case rule.PortLo == 1 && rule.PortHi == 65535:
			b.WriteString("*")
		case rule.PortLo == rule.PortHi:
			b.WriteString(strconv.Itoa(rule.PortLo))
		default:
			b.WriteString(strconv.Itoa(rule.PortLo) + "-" + strconv.Itoa(rule.PortHi))
		}
		b.WriteByte('\n')
	}
	return strings.TrimSuffix(b.String(), "\n")
}

// AllowsPort reports whether a host-mode list allows a local port.
func (list AllowList) AllowsPort(port int) bool {
	for _, rule := range list {
		if !rule.Prefix.IsValid() && port >= rule.PortLo && port <= rule.PortHi {
			return true
		}
	}
	return false
}

// Allows reports whether a gateway-mode list allows an address and port.
func (list AllowList) Allows(addr netip.Addr, port int) bool {
	addr = addr.Unmap()
	if Forbidden(addr) {
		return false
	}
	for _, rule := range list {
		if rule.Prefix.IsValid() && rule.Prefix.Contains(addr) && port >= rule.PortLo && port <= rule.PortHi {
			return true
		}
	}
	return false
}

// Forbidden reports addresses a gateway agent never dials, whatever its list says.
func Forbidden(addr netip.Addr) bool {
	addr = addr.Unmap()
	return !addr.IsValid() || addr.IsUnspecified() || addr.IsLoopback() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsInterfaceLocalMulticast() || addr.IsMulticast() ||
		addr == netip.AddrFrom4([4]byte{255, 255, 255, 255})
}

// IsLocalHost reports whether a host-mode target names the agent's machine.
func IsLocalHost(host string) bool {
	switch strings.ToLower(strings.TrimSuffix(host, ".")) {
	case "", "localhost", "127.0.0.1", "::1":
		return true
	}
	return false
}

// ErrTarget is returned when a target is outside an agent's mode or list.
var ErrTarget = errors.New("target not allowed")

// CheckTarget is the server's early check. Host names in gateway mode are
// resolved and checked by the agent, which sees the network's own DNS.
func CheckTarget(mode string, list AllowList, host string, port int) error {
	if port < 1 || port > 65535 || len(host) > 253 {
		return ErrTarget
	}
	if mode == ModeHost {
		if !IsLocalHost(host) || !list.AllowsPort(port) {
			return ErrTarget
		}
		return nil
	}
	if addr, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		if !list.Allows(addr, port) {
			return ErrTarget
		}
		return nil
	}
	if !validHostName(host) || !list.anyPort(port) {
		return ErrTarget
	}
	return nil
}

func (list AllowList) anyPort(port int) bool {
	for _, rule := range list {
		if port >= rule.PortLo && port <= rule.PortHi {
			return true
		}
	}
	return false
}

func validHostName(host string) bool {
	host = strings.TrimSuffix(host, ".")
	if host == "" || strings.EqualFold(host, "localhost") || strings.HasSuffix(strings.ToLower(host), ".localhost") {
		return false
	}
	for label := range strings.SplitSeq(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return false
			}
		}
	}
	return true
}

const maxAgentNetworks = 64

// ParseNetworks reads the addresses an agent may connect from: one IP address
// or CIDR per line or separated by commas. Blank lines and # comments are
// ignored. An empty list allows any address.
func ParseNetworks(text string) ([]netip.Prefix, error) {
	var networks []netip.Prefix
	for number, line := range strings.Split(text, "\n") {
		if comment := strings.IndexByte(line, '#'); comment >= 0 {
			line = line[:comment]
		}
		for entry := range strings.FieldsFuncSeq(line, func(c rune) bool { return c == ',' || c == ' ' || c == '\t' || c == '\r' }) {
			if len(networks) == maxAgentNetworks {
				return nil, fmt.Errorf("at most %d addresses are allowed", maxAgentNetworks)
			}
			if ip, err := netip.ParseAddr(entry); err == nil && ip.Zone() == "" {
				ip = ip.Unmap()
				networks = append(networks, netip.PrefixFrom(ip, ip.BitLen()))
				continue
			}
			prefix, err := netip.ParsePrefix(entry)
			if err != nil || prefix.Addr().Is4In6() {
				return nil, fmt.Errorf("line %d: %q is not an IP address or CIDR", number+1, entry)
			}
			networks = append(networks, prefix.Masked())
		}
	}
	return networks, nil
}

// FormatNetworks writes networks one per line, single addresses without a prefix length.
func FormatNetworks(networks []netip.Prefix) string {
	lines := make([]string, 0, len(networks))
	for _, network := range networks {
		if network.IsSingleIP() {
			lines = append(lines, network.Addr().String())
		} else {
			lines = append(lines, network.String())
		}
	}
	return strings.Join(lines, "\n")
}

// NetworksAllow reports whether addr is in networks. An empty list allows any address.
func NetworksAllow(networks []netip.Prefix, addr netip.Addr) bool {
	if len(networks) == 0 {
		return true
	}
	addr = addr.WithZone("").Unmap()
	for _, network := range networks {
		if network.Contains(addr) {
			return true
		}
	}
	return false
}
