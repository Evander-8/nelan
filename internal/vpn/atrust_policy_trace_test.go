package vpn

import (
	"os"
	"strings"
	"testing"
)

func TestATrustPolicyTrace(t *testing.T) {
	t.Setenv("NELAN_ATRUST_TRACE_DIR", "")
	if newATrustPolicyTrace() != nil {
		t.Fatal("trace enabled by default")
	}
	t.Setenv("NELAN_ATRUST_TRACE_DIR", t.TempDir())
	trace := newATrustPolicyTrace()
	if trace == nil {
		t.Fatal("trace not opened")
	}
	s := atrustPwdSession{trace: trace}
	_, err := s.checkResponseData("endpointStrategy", []byte(`{"code":0,"data":{"env":[{"name":"endpoint.os.family","type":"var","params":{"private-key":"private-value"}},{"type":"fn","name":"private-name","bindId":"private-id","args":["private-arg"]}],"ticket":"private-ticket"}}`))
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.checkResponseData("authCheck", []byte(`{"code":73700002,"message":"private-message","data":{"reason":"private-reason","policyId":"private-policy"}}`))
	if err == nil {
		t.Fatal("trace swallowed rejection")
	}
	if err := s.checkResourceAdmission([]byte(`{"code":0,"data":{"uemSpace":{"data":{"rules":[{"action":"private-action","addresses":["private-address"]}]}},"appList":{"data":"private-app"}}}`)); err != nil {
		t.Fatal(err)
	}
	if err := trace.file.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(trace.file.Name())
	if err != nil {
		t.Fatal(err)
	}
	result := string(raw)
	if strings.Contains(result, "private") || strings.Contains(result, "ticket") || strings.Count(result, "\n") != 3 {
		t.Fatal("unexpected trace content")
	}
	for _, want := range []string{"endpoint.os.family", "73700002", "uemSpace.data.rules[].action", "env[].params"} {
		if !strings.Contains(result, want) {
			t.Errorf("missing %q", want)
		}
	}
}
