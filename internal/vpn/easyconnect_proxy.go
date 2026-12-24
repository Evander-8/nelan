package vpn

import (
	"net/http"
	"net/url"
	"strings"
	"sync"
)

// zju-connect clones http.DefaultTransport internally for resource and
// keepalive requests. It replaces DialContext but inherits the environment
// proxy. Install a selector once at process startup, before any HTTP clients
// run. Leave updates and other unrelated requests on their original proxy.
func ConfigureGatewayHTTP() {
	if tr, ok := http.DefaultTransport.(*http.Transport); ok && tr.Proxy != nil {
		http.DefaultTransport = easyConnectGateways.transport(tr)
	}
}

var easyConnectGateways gatewaySet

type gatewaySet struct {
	mu   sync.RWMutex
	refs map[string]int
}

// Multiple profiles may connect to the same authority at the same time.
func (s *gatewaySet) register(server string) func() {
	key := strings.ToLower(server)
	s.mu.Lock()
	if s.refs == nil {
		s.refs = make(map[string]int)
	}
	s.refs[key]++
	s.mu.Unlock()
	return sync.OnceFunc(func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.refs[key]--; s.refs[key] == 0 {
			delete(s.refs, key)
		}
	})
}

func (s *gatewaySet) transport(base *http.Transport) *http.Transport {
	tr := base.Clone()
	previous := tr.Proxy
	tr.Proxy = func(req *http.Request) (*url.URL, error) {
		if req.URL.Scheme == "https" {
			key := strings.ToLower(req.URL.Host)
			if req.URL.Port() == "" {
				key += ":443"
			}
			s.mu.RLock()
			active := s.refs[key] > 0
			s.mu.RUnlock()
			if active {
				return nil, nil
			}
		}
		return previous(req)
	}
	return tr
}
