package vpn

import "golang.org/x/sys/unix"

func atrustPlatformEnv(want map[string]bool, env map[string]any) {
	if want["endpoint.os.sub_os"] {
		env["endpoint.os.sub_os"] = atrustOSFamily()
	}
	for field, name := range map[string]string{"endpoint.os.version": "kern.osproductversion", "endpoint.device_model": "hw.model"} {
		if want[field] {
			if value, err := unix.Sysctl(name); err == nil && value != "" {
				env[field] = value
			}
		}
	}
}
