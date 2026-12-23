package vpn

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/mythologyli/zju-connect/client/atrust/auth"
)

var atrustNonceState struct {
	sync.Mutex
	value uint64
}

func atrustNonce() string {
	atrustNonceState.Lock()
	defer atrustNonceState.Unlock()
	if atrustNonceState.value == 0 {
		atrustNonceState.value = uint64(time.Now().Unix()) % 2147483647
		if atrustNonceState.value == 0 {
			atrustNonceState.value = 1
		}
	}
	const (
		modulus           = uint64(2147483647)
		rejectionBoundary = uint64(0x7FFFFF00)
	)
	nonce := make([]byte, 0, 32)
	for len(nonce) < 32 {
		atrustNonceState.value = 48271 * atrustNonceState.value % modulus
		value := atrustNonceState.value - 1
		if value >= rejectionBoundary {
			continue
		}
		nonce = append(nonce, byte(value&0xFF))
	}
	return strings.ToUpper(fmt.Sprintf("%x", nonce))
}

func (s *atrustPwdSession) performAntiMITMRequest(ctx context.Context, ticket string) error {
	nonce := atrustNonce()
	payload := []byte(fmt.Sprintf("\n            {\n                \"nonce\": \"%s\",\n                \"ticket\": \"%s\"\n            }\n        ", nonce, ticket))
	params := auth.WithSharedParams(url.Values{"mobileId": {s.deviceID}})
	path := "/controller/v1/public/antiMITMRequest?" + params.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.baseURL+path, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	s.setHeaders(req, "application/json")
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return err
	}
	body, err := s.readBody(resp, "antiMITMRequest")
	if err != nil {
		return err
	}
	var re struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
		Data    struct {
			Nonce string `json:"nonce"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &re); err != nil {
		return err
	}
	if re.Data.Nonce != nonce {
		return fmt.Errorf("aTrust anti-MITM request nonce mismatch")
	}
	if re.Code == 10000004 {
		return fmt.Errorf("aTrust anti-MITM request denied: session not found")
	}
	if re.Code == 10000008 {
		return fmt.Errorf("aTrust anti-MITM request detected a MITM attack")
	}
	expected := atrustHMAC(s.signKey, body)
	actual := strings.TrimSpace(resp.Header.Get("X-Response-Sig"))
	if !strings.EqualFold(actual, expected) {
		return fmt.Errorf("aTrust anti-MITM response signature mismatch")
	}
	return nil
}
