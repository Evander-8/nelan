package vpn

import (
	"encoding/json"
	"errors"
	"fmt"
)

// The virtual network resource is separate from the workspace resource.
// Domain IDs are opaque. A display name, list position or local forwarding
// preference cannot establish which isolation rules apply.
func checkATrustVirtualNet(raw json.RawMessage) error {
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	var data struct {
		Domains []struct {
			ID string `json:"domainId"`
		} `json:"domain"`
		Policy struct {
			Settings struct {
				DefaultDomain string `json:"defaultDomain"`
			} `json:"settings"`
		} `json:"policy"`
	}
	if json.Unmarshal(raw, &data) != nil {
		return errors.New("网关返回的虚拟网络域策略格式无效")
	}
	selected := data.Policy.Settings.DefaultDomain
	if len(data.Domains) == 0 && selected == "" {
		return nil
	}
	seen := make(map[string]bool, len(data.Domains))
	for _, domain := range data.Domains {
		if domain.ID == "" || seen[domain.ID] {
			return errors.New("虚拟网络域策略中的域标识为空或重复")
		}
		seen[domain.ID] = true
	}
	if !seen[selected] {
		return errors.New("虚拟网络域策略的默认域未出现在下发的网络域列表中")
	}
	// A valid assignment requires host-wide enforcement before exporting
	// the session. The local proxy's outbound filter covers only its own TCP.
	return fmt.Errorf("网关已分配 %d 个虚拟网络域，当前无法执行整机网络隔离，未建立隧道", len(data.Domains))
}
