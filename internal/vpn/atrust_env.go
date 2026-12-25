package vpn

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"net"
	"os"
	"runtime"
	"strings"
)

func atrustRandMAC() string {
	raw := make([]byte, 6)
	if _, err := rand.Read(raw); err != nil {
		return "02:00:00:00:00:01"
	}
	raw[0] = raw[0]&0xfe | 0x02
	return net.HardwareAddr(raw).String()
}

// An endpointStrategy entry is either a variable or a check whose result
// belongs to bindId. A gateway-supplied function is never executed locally.
type atrustEnvItem struct {
	Name   string `json:"name"`
	Type   string `json:"type"`
	BindID string `json:"bindId"`
}

func (item *atrustEnvItem) UnmarshalJSON(raw []byte) error {
	type entry atrustEnvItem
	if len(raw) > 0 && raw[0] == '"' {
		if err := json.Unmarshal(raw, &item.Name); err != nil {
			return err
		}
	} else if err := json.Unmarshal(raw, (*entry)(item)); err != nil {
		return err
	}
	if item.Type == "" {
		item.Type = "var"
	}
	if item.Name == "" || (item.Type == "fn" && item.BindID == "") || (item.Type != "fn" && item.Type != "var") {
		return errors.New("无效的终端检查项")
	}
	return nil
}

var atrustEnvAliases = map[string]string{
	"deviceId": "endpoint.device_id", "deviceName": "endpoint.os.hostname",
	"deviceOs": "endpoint.os.family", "deviceOsVersion": "endpoint.os.version",
	"mac": "endpoint.mac_addresses", "modelName": "endpoint.device_model",
	"subOs": "endpoint.os.sub_os",
}

// Only explicitly supported local facts can become report values. In
// particular, unknown security status and a measured false are distinct.
func atrustCollectEnv(deviceID string, macAddresses []string, items []atrustEnvItem) (map[string]any, []string) {
	want := make(map[string]bool)
	for _, item := range items {
		if item.Type != "fn" {
			want[item.Name] = true
			if name := atrustEnvAliases[item.Name]; name != "" {
				want[name] = true
			}
		}
	}
	env := map[string]any{
		"endpoint.device_id":   deviceID,
		"endpoint.device.type": "client",
	}
	if len(macAddresses) > 0 {
		env["endpoint.mac_addresses"] = macAddresses
	}
	if want["endpoint.os.hostname"] {
		if name, err := os.Hostname(); err == nil && name != "" {
			env["endpoint.os.hostname"] = name
		}
	}
	if want["endpoint.client_ips"] {
		if ips := atrustLocalIPs(); len(ips) > 0 {
			env["endpoint.client_ips"] = ips
		}
	}
	if want["endpoint.os.family"] {
		env["endpoint.os.family"] = atrustOSFamily()
	}
	if want["endpoint.os.arch"] {
		env["endpoint.os.arch"] = runtime.GOARCH
	}
	atrustPlatformEnv(want, env)
	for alias, name := range atrustEnvAliases {
		if value, ok := env[name]; ok && want[alias] {
			env[alias] = value
		}
	}
	failure := make([]string, 0)
	seen := make(map[string]bool)
	for _, item := range items {
		key := item.Name
		if item.Type == "fn" {
			key = item.BindID
		} else if _, ok := env[key]; ok {
			continue
		}
		if !seen[key] {
			seen[key] = true
			failure = append(failure, key)
		}
	}

	return env, failure
}

// Serialize each endpoint value once, under its nested path.
func atrustNestedEnv(env map[string]any) map[string]any {
	report := make(map[string]any)
	endpoint := make(map[string]any)
	for key, value := range env {
		if path, ok := strings.CutPrefix(key, "endpoint."); ok {
			parent := endpoint
			for {
				head, rest, more := strings.Cut(path, ".")
				if !more {
					parent[head] = value
					break
				}
				if parent[head] == nil {
					parent[head] = make(map[string]any)
				}
				parent = parent[head].(map[string]any)
				path = rest
			}
		} else {
			report[key] = value
		}
	}
	report["endpoint"] = endpoint
	return report
}

func atrustOSFamily() string {
	switch runtime.GOOS {
	case "windows":
		return "Windows"
	case "darwin":
		return "macOS"
	default:
		return "Linux"
	}
}

func atrustLocalIPs() []string {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	ips := make([]string, 0, 4)
	for _, iface := range interfaces {
		if iface.Flags&net.FlagLoopback != 0 || iface.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok || ipNet.IP == nil || ipNet.IP.IsLoopback() || ipNet.IP.IsLinkLocalUnicast() {
				continue
			}
			ips = append(ips, ipNet.IP.String())
		}
	}
	return ips
}
