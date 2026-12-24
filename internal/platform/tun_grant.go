package platform

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/netip"
	"slices"
	"strings"
)

// The reusable macOS grant covers one route set. Only its digest is stored
// in launchd's plist, never internal network addresses or login details.
// Reordering a gateway response does not invalidate the grant.
func tunGrant(prefixes []netip.Prefix) (string, error) {
	if len(prefixes) == 0 {
		return "", errors.New("请先连接接入点并启用有 IPv4 TCP 路由的应用")
	}
	canonical := make([]string, 0, len(prefixes))
	var addresses uint64
	for _, prefix := range prefixes {
		if !validRoutePrefix(prefix) || prefix != prefix.Masked() {
			return "", errors.New("不能为无效的 TUN 网段保存授权")
		}
		addresses += uint64(1) << (32 - prefix.Bits())
		// Limit even an explicitly approved grant to four /8s. A larger
		// plan can still be reviewed at the next one-time authorization.
		if addresses > 4<<24 {
			return "", errors.New("接管网段过大，无法保存授权，请使用单次授权")
		}
		canonical = append(canonical, prefix.String())
	}
	slices.Sort(canonical)
	sum := sha256.Sum256([]byte(strings.Join(canonical, "\n")))
	return hex.EncodeToString(sum[:]), nil
}

func validTUNGrant(grant string) bool {
	if len(grant) != 2*sha256.Size {
		return false
	}
	_, err := hex.DecodeString(grant)
	return err == nil && grant == strings.ToLower(grant)
}

func checkTUNGrant(grant string, prefixes []netip.Prefix) error {
	actual, err := tunGrant(prefixes)
	if err != nil {
		return err
	}
	if actual != grant {
		return errors.New("TUN 路由范围已变化，请更新授权")
	}
	return nil
}
