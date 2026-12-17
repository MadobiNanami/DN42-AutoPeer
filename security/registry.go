// 本文件实现基于 userdataDir/registry 本地 DN42 Registry 缓存的 ASN 存在性校验.
package security

import (
	"fmt"
	"os"
	"path/filepath"
)

// CheckASNInLocalRegistry 检查目标 ASN 是否存在于本地 DN42 Registry 缓存中; 若本地尚未同步 Registry 缓存目录则平滑放行.
func CheckASNInLocalRegistry(userdataDir string, asn int64) error {
	if err := ValidateDN42ASN(asn); err != nil {
		return err
	}
	if userdataDir == "" {
		return nil
	}

	// 兼容 registry/data/aut-num 与 registry/aut-num 两种常见本地镜像布局.
	candidates := []string{
		filepath.Join(userdataDir, "registry", "data", "aut-num"),
		filepath.Join(userdataDir, "registry", "aut-num"),
	}
	var activeDir string
	for _, dir := range candidates {
		info, err := os.Stat(dir)
		if err == nil && info.IsDir() {
			entries, readErr := os.ReadDir(dir)
			if readErr == nil && len(entries) > 0 {
				activeDir = dir
				break
			}
		}
	}
	if activeDir == "" {
		return nil
	}

	asnFile := filepath.Join(activeDir, fmt.Sprintf("AS%d", asn))
	if _, err := os.Stat(asnFile); err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("ASN AS%d was not found in local DN42 Registry cache", asn)
		}
		return fmt.Errorf("failed to inspect local DN42 Registry cache: %w", err)
	}
	return nil
}
