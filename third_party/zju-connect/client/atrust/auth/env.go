package auth

import (
	"net"
	"os"
	"runtime"
	"strings"
)

// Client/component versions reported in the pre-login environment report. The
// gateway's endpoint policy only checks whether the UEM virtual network domain
// component is present; using the official module version keeps that check
// satisfied on gateways that require it.
const (
	atrustClientVersion    = "2.5.10.21"
	atrustUEMClientVersion = "2.5.10.21"
)

// buildReportEnv builds the official-client-shaped pre-login environment
// report. The flat endpoint.* keys are what endpointStrategy policies inspect;
// the nested endpoint object keeps compatibility with the browser-style report
// accepted by older gateways.
func buildReportEnv(deviceID string, macAddresses []string) (env map[string]interface{}, failure []string) {
	hostname, _ := os.Hostname()
	family := atrustOSFamily()
	env = map[string]interface{}{
		"endpoint": map[string]interface{}{
			"device_id": deviceID,
			"device": map[string]interface{}{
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
