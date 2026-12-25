package vpn

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/mythologyli/zju-connect/client/atrust/auth"
)

func atrustNonce() (string, error) {
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("生成 anti-MITM 随机挑战失败: %w", err)
	}
	return strings.ToUpper(hex.EncodeToString(nonce)), nil
}

func (s *atrustPwdSession) performAntiMITMRequest(ctx context.Context, ticket string) error {
	nonce, err := atrustNonce()
	if err != nil {
		return err
	}
	payload, err := json.Marshal(struct {
		Nonce  string `json:"nonce"`
		Ticket string `json:"ticket"`
	}{
		Nonce:  nonce,
		Ticket: ticket,
	})
	if err != nil {
		return err
	}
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
	expectedBytes, err := hex.DecodeString(atrustHMAC(s.signKey, body))
	if err != nil {
		return fmt.Errorf("aTrust anti-MITM response signature mismatch")
	}
	actualBytes, err := hex.DecodeString(strings.TrimSpace(resp.Header.Get("X-Response-Sig")))
	if err != nil || !hmac.Equal(actualBytes, expectedBytes) {
		return fmt.Errorf("aTrust anti-MITM response signature mismatch")
	}
	return nil
}
