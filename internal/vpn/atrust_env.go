package vpn

import (
	"crypto/rand"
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

const (
	atrustClientVersion    = "2.5.10.21"
	atrustUEMClientVersion = "2.5.10.21"
)

// atrustReportEnv returns the pre-login environment report expected by aTrust
// gateways. Gateways with a virtual network domain login policy check the
// endpoint.uem_client.version variable; older gateways tolerate the extra
// fields and still read the nested endpoint object.
func atrustReportEnv(deviceID string, macAddresses []string) (env map[string]any, failure []string) {
	hostname, _ := os.Hostname()
	family := atrustOSFamily()
	env = map[string]any{
		"endpoint": map[string]any{
			"device_id": deviceID,
			"device": map[string]any{
				"type": "client",
			},
			"mac_addresses": macAddresses,
		},
		"endpoint.os.hostname":                   hostname,
		"endpoint.device_model":                  hostname,
		"endpoint.device_id":                     deviceID,
		"endpoint.atrust_client.version":         atrustClientVersion,
		"endpoint.mac_addresses":                 macAddresses,
		"endpoint.client_ips":                    atrustLocalIPs(),
		"endpoint.domain_name":                   "",
		"endpoint.os.family":                     family,
		"endpoint.os.version":                    atrustOSVersion(),
		"endpoint.os.arch":                       runtime.GOARCH,
		"endpoint.device.type":                   "client",
		"endpoint.device_brand":                  "",
		"endpoint.os.sub_os":                     family,
		"endpoint.sandboxType":                   "WithUem",
		"endpoint.uem_client.version":            atrustUEMClientVersion,
		"endpoint.security.is_firewall_enabled":  false,
		"endpoint.security.is_antivirus_enabled": false,
		"endpoint.security.is_domain":            false,
		"endpoint.antivirus.is_latest":           false,
		"endpoint.uem_client.application.skip_check_sandbox_web_resource":          false,
		"endpoint.uem_client.application.skip_check_platform_sandbox_web_resource": false,
		"endpoint.uem_client.application.skip_check_virtualnet_web_resource":       false,
	}
	failure = []string{"endpoint.edr_agentid"}
	return env, failure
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

func atrustOSVersion() string {
	if runtime.GOOS == "windows" {
		return "10.0"
	}
	if data, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		if version := strings.TrimSpace(string(data)); version != "" {
			return version
		}
	}
	return runtime.GOOS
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
