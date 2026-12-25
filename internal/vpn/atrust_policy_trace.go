package vpn

import (
	"encoding/json"
	"os"
	"sort"
	"strings"
)

// A trace is opt-in and local to one login attempt. Only fixed labels and
// JSON types are recorded. In particular never serialize a gateway object,
// a user-defined key, a bind ID, a URL or a collected endpoint value.
type atrustPolicyTrace struct {
	file *os.File
}

func newATrustPolicyTrace() *atrustPolicyTrace {
	dir := os.Getenv("NELAN_ATRUST_TRACE_DIR")
	if dir == "" {
		return nil
	}
	f, err := os.CreateTemp(dir, "atrust-policy-*.jsonl")
	if err != nil {
		return nil
	}
	return &atrustPolicyTrace{file: f}
}

func (t *atrustPolicyTrace) record(step string, raw json.RawMessage, code int) {
	if t == nil {
		return
	}
	switch step {
	case "endpointStrategy", "reportEnv", "authCheck", "auth/accessCheck", "clientResource":
	default:
		return
	}
	var fields map[string]json.RawMessage
	_ = json.Unmarshal(raw, &fields)
	types := map[string]string{}
	budget := 192
	tracePolicyFields(fields, "", types, &budget)
	var checks []string
	// Ordinals are local to this response. They identify repeated checks
	// without recording custom names, binding IDs or stable fingerprints.
	type checkGroup struct {
		Source  string `json:"source"`
		Name    int    `json:"nameGroup"`
		Binding int    `json:"bindingGroup,omitempty"`
	}
	var groups []checkGroup
	if step == "endpointStrategy" {
		if items, err := atrustStrategyItems(raw); err == nil {
			names, bindings := map[string]int{}, map[string]int{}
			for _, item := range items[:min(len(items), 128)] {
				checks = append(checks, atrustCheckLabel(item))
				if names[item.Name] == 0 {
					names[item.Name] = len(names) + 1
				}
				if item.BindID != "" && bindings[item.BindID] == 0 {
					bindings[item.BindID] = len(bindings) + 1
				}
				source := "env"
				if item.fromReportItems {
					source = "reportItems"
				}
				groups = append(groups, checkGroup{source, names[item.Name], bindings[item.BindID]})
			}
		}
	}
	// Keep only known admission codes, never arbitrary numbers from a response.
	status := "other"
	switch code {
	case 0:
		status = "ok"
	case 73700002:
		status = "73700002"
	case 75500000:
		status = "75500000"
	}
	_ = json.NewEncoder(t.file).Encode(struct {
		Step   string            `json:"step"`
		Status string            `json:"status"`
		Fields map[string]string `json:"fields"`
		Checks []string          `json:"checks,omitempty"`
		Groups []checkGroup      `json:"groups,omitempty"`
	}{step, status, types, checks, groups})
}

func tracePolicyFields(fields map[string]json.RawMessage, prefix string, types map[string]string, budget *int) {
	if *budget <= 0 || strings.Count(prefix, ".") >= 7 {
		return
	}
	var keys []string
	for k := range fields {
		switch k {
		case "reportItems", "featureCenter", "uemVirtualNet", "domain", "domainId", "domainInfo",
			"netController", "settings", "clientOfflineCtl", "virtualDomainCtl",
			"outboundRules", "inboundRules", "priority", "ruleType", "destination", "process":
			keys = append(keys, k)
		case "env", "failure", "name", "type", "bindId", "args", "params", "param", "arguments", "result", "reason", "policyCode", "policyId", "nextService", "uemSpace", "sdpPolicy", "data", "code", "clientOption", "virtualNet", "virtualNetwork", "virtualNetworkDomain", "networkDomain", "netDomain", "domainList", "defaultDomain", "policy", "rules", "ruleList", "inbound", "outbound", "action", "enable", "protocol", "ports", "addresses", "version", "timing", "sandboxType", "endpoint", "device", "os", "security", "uem_client":
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		if *budget <= 0 {
			return
		}
		*budget--
		path := prefix + k
		raw := fields[k]
		if len(raw) == 0 {
			continue
		}
		switch raw[0] {
		case '{':
			types[path] = "object"
			var child map[string]json.RawMessage
			if json.Unmarshal(raw, &child) == nil {
				tracePolicyFields(child, path+".", types, budget)
			}
		case '[':
			types[path] = "array"
			var sample [1]map[string]json.RawMessage
			if json.Unmarshal(raw, &sample) == nil {
				tracePolicyFields(sample[0], path+"[].", types, budget)
			}
		case '"':
			types[path] = "string"
		case 'n':
			types[path] = "null"
		case 't', 'f':
			types[path] = "boolean"
		default:
			types[path] = "number"
		}
	}
}
