package vpn

import (
	"fmt"
	"runtime"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

func atrustPlatformEnv(want map[string]bool, env map[string]any) {
	if want["endpoint.os.version"] {
		major, minor, build := windows.RtlGetNtVersionNumbers()
		env["endpoint.os.version"] = fmt.Sprintf("%d.%d.%d", major, minor, build)
	}
	if want["endpoint.os.sub_os"] {
		env["endpoint.os.sub_os"] = atrustOSFamily()
	}
	if want["endpoint.device_model"] || want["endpoint.device_brand"] {
		key, err := registry.OpenKey(registry.LOCAL_MACHINE, `HARDWARE\DESCRIPTION\System\BIOS`, registry.QUERY_VALUE)
		if err == nil {
			defer key.Close()
			for field, name := range map[string]string{"endpoint.device_model": "SystemProductName", "endpoint.device_brand": "SystemManufacturer"} {
				if want[field] {
					if value, _, err := key.GetStringValue(name); err == nil && strings.TrimSpace(value) != "" {
						env[field] = strings.TrimSpace(value)
					}
				}
			}
		}
	}
	if want["endpoint.security.is_domain"] || want["endpoint.domain_name"] {
		var name *uint16
		var status uint32
		if windows.NetGetJoinInformation(nil, &name, &status) == nil {
			defer windows.NetApiBufferFree((*byte)(unsafe.Pointer(name)))
			switch status {
			case windows.NetSetupDomainName, windows.NetSetupUnjoined, windows.NetSetupWorkgroupName:
				joined := status == windows.NetSetupDomainName
				if want["endpoint.security.is_domain"] {
					env["endpoint.security.is_domain"] = joined
				}
				if want["endpoint.domain_name"] {
					if !joined {
						env["endpoint.domain_name"] = ""
					} else if name != nil {
						env["endpoint.domain_name"] = windows.UTF16PtrToString(name)
					}
				}
			}
		}
	}
	signatures := want["endpoint.antivirus.is_latest"] || want["endpoint.antivirus.out_of_date"]
	if want["endpoint.security.is_firewall_enabled"] || want["endpoint.security.is_antivirus_enabled"] || signatures {
		atrustSecurityCenterEnv(want, env, signatures)
	}
}

// Query only the requested booleans. Product names and paths never leave
// Windows Security Center. Unsupported versions and failed reads stay unknown.
func atrustSecurityCenterEnv(want map[string]bool, env map[string]any, signatures bool) {
	const (
		firewall  = 0x1 // WSC_SECURITY_PROVIDER_FIREWALL
		antivirus = 0x4 // WSC_SECURITY_PROVIDER_ANTIVIRUS
	)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	// S_FALSE means COM was already initialized and must also be balanced.
	if err := windows.CoInitializeEx(0, windows.COINIT_MULTITHREADED); err != nil && err != syscall.Errno(windows.S_FALSE) {
		return
	}
	defer windows.CoUninitialize()
	if want["endpoint.security.is_firewall_enabled"] {
		if enabled, _, ok := atrustWSCStatus(firewall, false); ok {
			env["endpoint.security.is_firewall_enabled"] = enabled
		}
	}
	if want["endpoint.security.is_antivirus_enabled"] || signatures {
		enabled, current, ok := atrustWSCStatus(antivirus, signatures)
		if ok && want["endpoint.security.is_antivirus_enabled"] {
			env["endpoint.security.is_antivirus_enabled"] = enabled
		}
		if current != nil && want["endpoint.antivirus.is_latest"] {
			env["endpoint.antivirus.is_latest"] = *current
		}
		if current != nil && want["endpoint.antivirus.out_of_date"] {
			env["endpoint.antivirus.out_of_date"] = !*current
		}
	}
}

// IWSCProductList and IWscProduct both inherit IDispatch. Use their typed
// methods from iwscapi.h, as the automation type library may not be registered.
type wscDispatch struct {
	queryInterface, addRef, release uintptr
	dispatch                        [4]uintptr
}

type wscProductList struct {
	vtbl *struct {
		wscDispatch
		initialize, count, item uintptr
	}
}

type wscProduct struct {
	vtbl *struct {
		wscDispatch
		name, state, signatureStatus uintptr
	}
}

var (
	wscCreateInstance = windows.NewLazySystemDLL("ole32.dll").NewProc("CoCreateInstance")
	wscListCLSID, _   = windows.GUIDFromString("{17072F7B-9ABE-4A74-A261-1EB76B55107A}")
	wscListIID, _     = windows.GUIDFromString("{722A338C-6E8E-4E72-AC27-1417FB0C81C2}")
)

// IWSCProductList can be initialized once per provider. Report signatures
// only for active products and only when all of their statuses are available.
func atrustWSCStatus(provider uint32, checkSignatures bool) (enabled bool, current *bool, ok bool) {
	var list *wscProductList
	hr, _, _ := wscCreateInstance.Call(uintptr(unsafe.Pointer(&wscListCLSID)), 0, windows.CLSCTX_INPROC_SERVER,
		uintptr(unsafe.Pointer(&wscListIID)), uintptr(unsafe.Pointer(&list)))
	if hr != 0 || list == nil {
		return false, nil, false
	}
	defer syscall.SyscallN(list.vtbl.release, uintptr(unsafe.Pointer(list)))
	hr, _, _ = syscall.SyscallN(list.vtbl.initialize, uintptr(unsafe.Pointer(list)), uintptr(provider))
	if hr != 0 {
		return false, nil, false
	}
	var count int32
	hr, _, _ = syscall.SyscallN(list.vtbl.count, uintptr(unsafe.Pointer(list)), uintptr(unsafe.Pointer(&count)))
	if hr != 0 || count < 0 {
		return false, nil, false
	}
	var status wscStatus
	for i := range count {
		var product *wscProduct
		hr, _, _ = syscall.SyscallN(list.vtbl.item, uintptr(unsafe.Pointer(list)), uintptr(i), uintptr(unsafe.Pointer(&product)))
		if hr != 0 || product == nil {
			return false, nil, false
		}
		state, signature := product.status(checkSignatures)
		if !status.add(state, signature) {
			return false, nil, false
		}
	}
	return status.enabled, status.current(), true
}

func (p *wscProduct) status(checkSignatures bool) (int32, int32) {
	defer syscall.SyscallN(p.vtbl.release, uintptr(unsafe.Pointer(p)))
	var state, signature int32
	hr, _, _ := syscall.SyscallN(p.vtbl.state, uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&state)))
	if hr != 0 {
		return -1, -1
	}
	if state != 0 || !checkSignatures {
		return state, -1
	}
	hr, _, _ = syscall.SyscallN(p.vtbl.signatureStatus, uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&signature)))
	if hr != 0 {
		return state, -1
	}
	return state, signature
}

type wscStatus struct {
	enabled, outdated, unknown bool
}

func (s *wscStatus) add(state, signature int32) bool {
	switch state {
	case 0: // WSC_SECURITY_PRODUCT_STATE_ON
		s.enabled = true
		s.outdated = s.outdated || signature == 0
		s.unknown = s.unknown || (signature != 0 && signature != 1)
	case 1, 2, 3: // off, snoozed or expired
	default:
		return false
	}
	return true
}

func (s wscStatus) current() *bool {
	if !s.enabled || s.unknown {
		return nil
	}
	current := !s.outdated
	return &current
}
