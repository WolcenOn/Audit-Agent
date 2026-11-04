package ports

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
)

type Port struct {
	Protocol string `json:"protocol"`
	Address  string `json:"address"`
	Port     int    `json:"port"`
}

func (p Port) ID() string {
	host := p.Address
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return fmt.Sprintf("%s:%s:%d", p.Protocol, host, p.Port)
}

// Collect returns TCP listeners from procfs without requiring external tools.
func Collect() ([]Port, error) {
	var out []Port
	for _, src := range []struct {
		path string
		ipv6 bool
	}{{"/proc/net/tcp", false}, {"/proc/net/tcp6", true}} {
		ps, err := collectTCP(src.path, src.ipv6)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return nil, err
		}
		out = append(out, ps...)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID() < out[j].ID() })
	return out, nil
}

func collectTCP(path string, ipv6 bool) ([]Port, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	s := bufio.NewScanner(f)
	first := true
	var out []Port
	for s.Scan() {
		if first {
			first = false
			continue
		}
		fields := strings.Fields(s.Text())
		if len(fields) < 4 || fields[3] != "0A" { // TCP_LISTEN
			continue
		}
		parts := strings.Split(fields[1], ":")
		if len(parts) != 2 {
			continue
		}
		port64, err := strconv.ParseUint(parts[1], 16, 16)
		if err != nil {
			continue
		}
		addr, err := decodeProcAddress(parts[0], ipv6)
		if err != nil {
			continue
		}
		out = append(out, Port{Protocol: "tcp", Address: addr, Port: int(port64)})
	}
	return out, s.Err()
}

func decodeProcAddress(raw string, ipv6 bool) (string, error) {
	b, err := hex.DecodeString(raw)
	if err != nil {
		return "", err
	}
	if !ipv6 {
		if len(b) != 4 {
			return "", fmt.Errorf("invalid IPv4 length")
		}
		// /proc/net/tcp stores IPv4 in little-endian byte order.
		b[0], b[3] = b[3], b[0]
		b[1], b[2] = b[2], b[1]
		return net.IP(b).String(), nil
	}
	if len(b) != 16 {
		return "", fmt.Errorf("invalid IPv6 length")
	}
	// Linux exposes tcp6 addresses as four little-endian 32-bit words.
	for i := 0; i < 16; i += 4 {
		b[i], b[i+3] = b[i+3], b[i]
		b[i+1], b[i+2] = b[i+2], b[i+1]
	}
	return net.IP(b).String(), nil
}
