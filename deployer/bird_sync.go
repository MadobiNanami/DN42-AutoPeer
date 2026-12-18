// 本文件实现节点 BIRD 2 配置的本地镜像持久化、按改动参数定位原文并精确替换区间 (保留自定义内容) 以及原子同步至远端节点.
package deployer

import (
	"context"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"autopeer/postLog"
	"autopeer/sshclient"
)

// BirdSyncResult 记录管理员编辑节点参数后本地修改并同步至远端 BIRD 2 配置的结果.
type BirdSyncResult struct {
	BirdSynced      bool     `json:"birdSynced"`
	UpdatedFiles    []string `json:"updatedFiles"`
	BirdCheckOutput string   `json:"birdCheckOutput"`
}

// textReplacement 描述单次原文区间替换规则: 优先精确匹配 OldText 位置, 找不到时按 FallbackPattern 正则定位原文区间.
type textReplacement struct {
	FieldName       string
	OldText         string
	NewText         string
	FallbackPattern *regexp.Regexp
	InsertAfter     *regexp.Regexp
}

// GetNodeBirdMirrorDir 返回指定节点在本地 userdataDir 下的 BIRD 2 配置镜像目录路径.
func GetNodeBirdMirrorDir(userdataDir string, nodeID int64) string {
	if strings.TrimSpace(userdataDir) == "" || nodeID <= 0 {
		return ""
	}
	return filepath.Join(userdataDir, "nodes", fmt.Sprintf("node_%d", nodeID), "bird")
}

// SaveLocalBirdMirror 将已下发给远端节点的 BIRD 2 配置文件完整保存一份至本地镜像目录.
func SaveLocalBirdMirror(mirrorDir string, files map[string][]byte) error {
	if strings.TrimSpace(mirrorDir) == "" {
		return nil
	}
	for rel, content := range files {
		localPath := filepath.Join(mirrorDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(localPath), 0750); err != nil {
			return fmt.Errorf("failed to create local bird mirror directory for %s: %w", rel, err)
		}
		if err := os.WriteFile(localPath, content, 0640); err != nil {
			return fmt.Errorf("failed to write local bird mirror file %s: %w", rel, err)
		}
	}
	return nil
}

// RemoveLocalBirdMirror 删除指定节点在本地存储的 BIRD 2 配置镜像目录.
func RemoveLocalBirdMirror(userdataDir string, nodeID int64) error {
	if strings.TrimSpace(userdataDir) == "" || nodeID <= 0 {
		return nil
	}
	nodeDir := filepath.Join(userdataDir, "nodes", fmt.Sprintf("node_%d", nodeID))
	if err := os.RemoveAll(nodeDir); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("failed to remove local bird mirror directory: %w", err)
	}
	return nil
}

// IsBirdConfigChanged 判断新旧节点参数中是否存在会影响 BIRD 2 配置文件内容的字段变更.
func IsBirdConfigChanged(oldParams, newParams BirdNodeParams) bool {
	return effectiveRouterID(oldParams) != effectiveRouterID(newParams) ||
		oldParams.DN42ASN != newParams.DN42ASN ||
		strings.TrimSpace(oldParams.LocalDN42IPv4) != strings.TrimSpace(newParams.LocalDN42IPv4) ||
		strings.TrimSpace(oldParams.LocalDN42IPv6) != strings.TrimSpace(newParams.LocalDN42IPv6) ||
		mapDN42RegionCode(oldParams.Region) != mapDN42RegionCode(newParams.Region) ||
		!stringSlicesEqual(oldParams.OwnNetsV4, newParams.OwnNetsV4) ||
		!stringSlicesEqual(oldParams.OwnNetsV6, newParams.OwnNetsV6) ||
		!stringSlicesEqual(oldParams.IntraNetsV4, newParams.IntraNetsV4) ||
		!stringSlicesEqual(oldParams.IntraNetsV6, newParams.IntraNetsV6) ||
		!stringSlicesEqual(oldParams.RPKIServers, newParams.RPKIServers)
}

func effectiveRouterID(p BirdNodeParams) string {
	if id := strings.TrimSpace(p.RouterID); id != "" {
		return id
	}
	return strings.TrimSpace(p.LocalDN42IPv4)
}

func stringSlicesEqual(a, b []string) bool {
	if len(a) == 0 && len(b) == 0 {
		return true
	}
	return reflect.DeepEqual(a, b)
}

// SyncNodeBirdChanges 读取本地镜像配置, 按修改的参数定位原文区间并替换, 本地落盘后再原子同步至远端并执行 bird -p 预检与热重载.
func (d *Deployer) SyncNodeBirdChanges(ctx context.Context, sshCfg sshclient.ConnectConfig, mirrorDir string, oldParams, newParams BirdNodeParams) (*BirdSyncResult, error) {
	if !IsBirdConfigChanged(oldParams, newParams) {
		return &BirdSyncResult{BirdSynced: false, UpdatedFiles: []string{}}, nil
	}

	filePatches, err := d.buildBirdFilePatches(oldParams, newParams)
	if err != nil {
		return nil, err
	}
	if len(filePatches) == 0 {
		return &BirdSyncResult{BirdSynced: false, UpdatedFiles: []string{}}, nil
	}

	exec, err := d.dial(ctx, sshCfg)
	if err != nil {
		return nil, err
	}
	defer exec.Close()

	// 先对本地镜像文件执行精确区间定位与替换, 同时记录旧字节以便远端预检失败时双端回滚.
	oldLocalContents := make(map[string][]byte, len(filePatches))
	newLocalContents := make(map[string][]byte, len(filePatches))
	hadLocalFile := make(map[string]bool, len(filePatches))
	var oldRenderedFallback map[string][]byte

	relPaths := make([]string, 0, len(filePatches))
	for rel := range filePatches {
		relPaths = append(relPaths, rel)
	}
	sort.Strings(relPaths)

	for _, rel := range relPaths {
		var (
			baseBytes []byte
			readErr   error
		)
		if mirrorDir != "" {
			localPath := filepath.Join(mirrorDir, filepath.FromSlash(rel))
			baseBytes, readErr = os.ReadFile(localPath)
			if readErr == nil {
				hadLocalFile[rel] = true
			}
		} else {
			readErr = os.ErrNotExist
		}

		// 若历史节点尚无本地镜像文件, 先尝试从远端 /etc/bird 拉取当前原文件; 拉取失败则以旧参数渲染回退.
		if readErr != nil {
			remotePath := path.Join("/etc/bird", rel)
			if remoteRaw, _, catErr := exec.Run(ctx, fmt.Sprintf("cat %s 2>/dev/null", remotePath)); catErr == nil && strings.TrimSpace(remoteRaw) != "" {
				baseBytes = []byte(remoteRaw)
			} else {
				if oldRenderedFallback == nil {
					oldRenderedFallback, err = d.RenderBirdConfigs(oldParams)
					if err != nil {
						return nil, fmt.Errorf("failed to build fallback baseline for %s: %w", rel, err)
					}
				}
				baseBytes = oldRenderedFallback[rel]
			}
		}

		oldLocalContents[rel] = append([]byte(nil), baseBytes...)

		patched, patchErr := applyTextReplacements(string(baseBytes), filePatches[rel])
		if patchErr != nil {
			return nil, fmt.Errorf("failed to patch local bird config %s: %w", rel, patchErr)
		}
		if patched != string(baseBytes) {
			newLocalContents[rel] = []byte(patched)
		}
	}

	if len(newLocalContents) == 0 {
		return &BirdSyncResult{BirdSynced: true, UpdatedFiles: []string{}, BirdCheckOutput: "no file content changes required"}, nil
	}

	updatedPaths := make([]string, 0, len(newLocalContents))
	for rel := range newLocalContents {
		updatedPaths = append(updatedPaths, rel)
	}
	sort.Strings(updatedPaths)

	// 1. 先写入本地镜像文件.
	rollbackLocal := func() {
		if mirrorDir == "" {
			return
		}
		for _, rel := range updatedPaths {
			localPath := filepath.Join(mirrorDir, filepath.FromSlash(rel))
			if hadLocalFile[rel] {
				_ = os.WriteFile(localPath, oldLocalContents[rel], 0640)
			} else {
				_ = os.Remove(localPath)
			}
		}
	}
	if mirrorDir != "" {
		if err := SaveLocalBirdMirror(mirrorDir, newLocalContents); err != nil {
			rollbackLocal()
			return nil, err
		}
	}

	// 2. 远端仅备份本次被修改的文件, 再 SFTP 同步新内容.
	remoteBakDir := fmt.Sprintf("/tmp/autopeer_bird_sync_%d", time.Now().UTC().UnixNano())
	for _, rel := range updatedPaths {
		remotePath := path.Join("/etc/bird", rel)
		bakPath := path.Join(remoteBakDir, rel)
		_, _, _ = exec.Run(ctx, fmt.Sprintf("mkdir -p %s && if [ -f %s ]; then cp -a %s %s; fi", path.Dir(bakPath), remotePath, remotePath, bakPath))
	}

	rollbackBoth := func() {
		for _, rel := range updatedPaths {
			remotePath := path.Join("/etc/bird", rel)
			bakPath := path.Join(remoteBakDir, rel)
			_, _, _ = exec.Run(ctx, fmt.Sprintf("if [ -f %s ]; then cp -a %s %s; fi", bakPath, bakPath, remotePath))
		}
		_, _, _ = exec.Run(ctx, fmt.Sprintf("rm -rf %s", remoteBakDir))
		rollbackLocal()
	}

	for _, rel := range updatedPaths {
		remotePath := path.Join("/etc/bird", rel)
		if err := exec.MkdirAll(path.Dir(remotePath)); err != nil {
			rollbackBoth()
			return nil, fmt.Errorf("failed to ensure remote directory for %s: %w", remotePath, err)
		}
		if err := exec.WriteFile(remotePath, newLocalContents[rel], 0644); err != nil {
			rollbackBoth()
			return nil, fmt.Errorf("failed to sync updated bird file %s: %w", remotePath, err)
		}
	}

	// 3. 远端执行 bird -p 预检, 失败时回滚远端与本地镜像.
	checkOut, checkErrOut, checkErr := exec.Run(ctx, "bird -p -c /etc/bird/bird.conf 2>&1")
	combinedCheck := strings.TrimSpace(strings.TrimSpace(checkOut) + " " + strings.TrimSpace(checkErrOut))
	if combinedCheck == "" && checkErr == nil {
		combinedCheck = "bird configuration syntax check passed"
	}
	if checkErr != nil {
		postLog.Warning(fmt.Sprintf("bird edit sync pre-check failed on node %s, rolling back: %s", newParams.Name, combinedCheck))
		rollbackBoth()
		return &BirdSyncResult{
			BirdSynced:      false,
			UpdatedFiles:    updatedPaths,
			BirdCheckOutput: combinedCheck,
		}, fmt.Errorf("bird configuration pre-check failed: %s", combinedCheck)
	}

	// 4. 清理远端临时备份并热重载 BIRD 2.
	_, _, _ = exec.Run(ctx, fmt.Sprintf("rm -rf %s", remoteBakDir))
	if reloadOut, reloadErrOut, reloadErr := exec.Run(ctx, "birdc configure 2>&1"); reloadErr != nil {
		startCmd := BuildStartBirdCommand(newParams.InitSystem, newParams.BirdService)
		startOut, startErrOut, startErr := exec.Run(ctx, startCmd)
		if startErr != nil {
			detail := strings.TrimSpace(strings.Join([]string{reloadOut, reloadErrOut, startOut, startErrOut}, " "))
			return &BirdSyncResult{
				BirdSynced:      false,
				UpdatedFiles:    updatedPaths,
				BirdCheckOutput: detail,
			}, fmt.Errorf("bird config synced and validated but reload failed: %s", detail)
		}
	}

	return &BirdSyncResult{
		BirdSynced:      true,
		UpdatedFiles:    updatedPaths,
		BirdCheckOutput: combinedCheck,
	}, nil
}

// applyTextReplacements 按顺序在原文中定位每条修改的精确字节区间并完成替换.
func applyTextReplacements(content string, patches []textReplacement) (string, error) {
	current := content
	for _, p := range patches {
		if p.OldText == p.NewText {
			continue
		}
		// 1. 优先精确匹配原文位置.
		if p.OldText != "" {
			if idx := strings.Index(current, p.OldText); idx >= 0 {
				current = current[:idx] + p.NewText + current[idx+len(p.OldText):]
				continue
			}
		}
		// 2. 原文因空白或格式微调未字面命中时, 通过指令级正则定位原文区间并替换.
		if p.FallbackPattern != nil {
			if loc := p.FallbackPattern.FindStringIndex(current); loc != nil {
				current = current[:loc[0]] + p.NewText + current[loc[1]:]
				continue
			}
		}
		// 3. 当某可选指令原本不存在、本次由空变为非空时, 定位锚点位置并在其后插入.
		if p.NewText != "" && p.InsertAfter != nil {
			if loc := p.InsertAfter.FindStringIndex(current); loc != nil {
				insertBlock := p.NewText
				if !strings.HasPrefix(insertBlock, "\n") {
					insertBlock = "\n" + insertBlock
				}
				current = current[:loc[1]] + insertBlock + current[loc[1]:]
				continue
			}
		}
		// 4. 若目标是删除一段已不存在的旧指令, 视为幂等完成.
		if p.NewText == "" {
			continue
		}
		return "", fmt.Errorf("could not locate target span for %s in local config", p.FieldName)
	}
	return current, nil
}

// buildBirdFilePatches 根据新旧节点参数差异, 按配置文件构造精确的原文替换列表.
func (d *Deployer) buildBirdFilePatches(oldParams, newParams BirdNodeParams) (map[string][]textReplacement, error) {
	patches := make(map[string][]textReplacement)
	addPatch := func(rel string, p textReplacement) {
		patches[rel] = append(patches[rel], p)
	}

	// 1. bird.conf -> router id
	oldRID, newRID := effectiveRouterID(oldParams), effectiveRouterID(newParams)
	if oldRID != newRID {
		addPatch("bird.conf", textReplacement{
			FieldName:       "routerId",
			OldText:         fmt.Sprintf("router id %s;", oldRID),
			NewText:         fmt.Sprintf("router id %s;", newRID),
			FallbackPattern: regexp.MustCompile(`(?m)^router id\s+[^;]+;`),
		})
	}

	// 2. common.conf -> is_intra_net4 / is_intra_net6
	if !stringSlicesEqual(oldParams.IntraNetsV4, newParams.IntraNetsV4) {
		addPatch("common.conf", textReplacement{
			FieldName:       "intraNetsV4",
			OldText:         renderIntraNetFunc("is_intra_net4", oldParams.IntraNetsV4),
			NewText:         renderIntraNetFunc("is_intra_net4", newParams.IntraNetsV4),
			FallbackPattern: regexp.MustCompile(`(?s)function is_intra_net4\(\)\s*\{[^}]*\}`),
		})
	}
	if !stringSlicesEqual(oldParams.IntraNetsV6, newParams.IntraNetsV6) {
		addPatch("common.conf", textReplacement{
			FieldName:       "intraNetsV6",
			OldText:         renderIntraNetFunc("is_intra_net6", oldParams.IntraNetsV6),
			NewText:         renderIntraNetFunc("is_intra_net6", newParams.IntraNetsV6),
			FallbackPattern: regexp.MustCompile(`(?s)function is_intra_net6\(\)\s*\{[^}]*\}`),
		})
	}

	// 3. dn42/defs.conf -> DN42_OWNAS / DN42_OWNIP / DN42_OWNIPv6 / DN42_REGION / DN42_OWNNETSET / DN42_OWNNETSETv6
	if oldParams.DN42ASN != newParams.DN42ASN {
		addPatch("dn42/defs.conf", textReplacement{
			FieldName:       "dn42Asn",
			OldText:         fmt.Sprintf("define DN42_OWNAS       = %d;", oldParams.DN42ASN),
			NewText:         fmt.Sprintf("define DN42_OWNAS       = %d;", newParams.DN42ASN),
			FallbackPattern: regexp.MustCompile(`(?m)^define\s+DN42_OWNAS\s*=\s*[^;]+;`),
		})
	}

	oldV4, newV4 := strings.TrimSpace(oldParams.LocalDN42IPv4), strings.TrimSpace(newParams.LocalDN42IPv4)
	if oldV4 != newV4 {
		addPatch("dn42/defs.conf", buildDefinePatch("localDn42Ipv4", "DN42_OWNIP", "define DN42_OWNIP       = ", oldV4, newV4, regexp.MustCompile(`(?m)^define\s+DN42_OWNAS\s*=\s*[^;]+;`)))
		if (oldV4 == "") != (newV4 == "") {
			addPatch("kernel.conf", buildKernelPrefsrcPatch("localDn42Ipv4", "DN42_OWNIP", oldV4 != "", newV4 != ""))
			addPatch("dn42/ibgp.conf", buildIBGPRouterIDPatch(oldV4 != "", newV4 != ""))
		}
	}

	oldV6, newV6 := strings.TrimSpace(oldParams.LocalDN42IPv6), strings.TrimSpace(newParams.LocalDN42IPv6)
	if oldV6 != newV6 {
		addPatch("dn42/defs.conf", buildDefinePatch("localDn42Ipv6", "DN42_OWNIPv6", "define DN42_OWNIPv6     = ", oldV6, newV6, regexp.MustCompile(`(?m)^define\s+DN42_OWN(?:IP|AS)\s*=\s*[^;]+;`)))
		if (oldV6 == "") != (newV6 == "") {
			addPatch("kernel.conf", buildKernelPrefsrcPatch("localDn42Ipv6", "DN42_OWNIPv6", oldV6 != "", newV6 != ""))
		}
	}

	oldRegion, newRegion := mapDN42RegionCode(oldParams.Region), mapDN42RegionCode(newParams.Region)
	if oldRegion != newRegion {
		oldStr, newStr := "", ""
		if oldRegion > 0 {
			oldStr = strconv.Itoa(oldRegion)
		}
		if newRegion > 0 {
			newStr = strconv.Itoa(newRegion)
		}
		addPatch("dn42/defs.conf", buildDefinePatch("region", "DN42_REGION", "define DN42_REGION      = ", oldStr, newStr, regexp.MustCompile(`(?m)^define\s+DN42_OWN(?:IPv6|IP|AS)\s*=\s*[^;]+;`)))
	}

	if !stringSlicesEqual(oldParams.OwnNetsV4, newParams.OwnNetsV4) {
		addPatch("dn42/defs.conf", buildNetSetPatch("dn42OwnNetsV4", "DN42_OWNNETSET", "define DN42_OWNNETSET   = ", oldParams.OwnNetsV4, newParams.OwnNetsV4))
		addPatch("dn42/defs.conf", textReplacement{
			FieldName:       "is_self_dn42_net",
			OldText:         renderSelfNetFunc("is_self_dn42_net", "DN42_OWNNETSET", len(oldParams.OwnNetsV4) > 0),
			NewText:         renderSelfNetFunc("is_self_dn42_net", "DN42_OWNNETSET", len(newParams.OwnNetsV4) > 0),
			FallbackPattern: regexp.MustCompile(`(?s)function is_self_dn42_net\(\)\s*\{[^}]*\}`),
		})
		addPatch("dn42/static.conf", buildStaticProtoPatch("dn42OwnNetsV4", "dn42_static_v4", "ipv4", "dn42_table_v4", oldParams.OwnNetsV4, newParams.OwnNetsV4))
	}

	if !stringSlicesEqual(oldParams.OwnNetsV6, newParams.OwnNetsV6) {
		addPatch("dn42/defs.conf", buildNetSetPatch("dn42OwnNetsV6", "DN42_OWNNETSETv6", "define DN42_OWNNETSETv6 = ", oldParams.OwnNetsV6, newParams.OwnNetsV6))
		addPatch("dn42/defs.conf", textReplacement{
			FieldName:       "is_self_dn42_net_v6",
			OldText:         renderSelfNetFunc("is_self_dn42_net_v6", "DN42_OWNNETSETv6", len(oldParams.OwnNetsV6) > 0),
			NewText:         renderSelfNetFunc("is_self_dn42_net_v6", "DN42_OWNNETSETv6", len(newParams.OwnNetsV6) > 0),
			FallbackPattern: regexp.MustCompile(`(?s)function is_self_dn42_net_v6\(\)\s*\{[^}]*\}`),
		})
		addPatch("dn42/static.conf", buildStaticProtoPatch("dn42OwnNetsV6", "dn42_static_v6", "ipv6", "dn42_table_v6", oldParams.OwnNetsV6, newParams.OwnNetsV6))
	}

	// 4. dn42/rpki.conf -> protocol rpki blocks
	if !stringSlicesEqual(oldParams.RPKIServers, newParams.RPKIServers) {
		oldBlock, err := d.renderRPKISection(oldParams.RPKIServers)
		if err != nil {
			return nil, err
		}
		newBlock, err := d.renderRPKISection(newParams.RPKIServers)
		if err != nil {
			return nil, err
		}
		addPatch("dn42/rpki.conf", textReplacement{
			FieldName:       "rpkiServers",
			OldText:         oldBlock,
			NewText:         newBlock,
			FallbackPattern: regexp.MustCompile(`(?s)(?:#[^\n]*RTR[^\n]*\n)?protocol rpki [\s\S]*\}`),
			InsertAfter:     regexp.MustCompile(`(?m)^roa6 table dn42_roa_v6;`),
		})
	}

	return patches, nil
}

func renderCIDRSet(nets []string) string {
	parts := make([]string, len(nets))
	for i, n := range nets {
		parts[i] = strings.TrimSpace(n) + "+"
	}
	return "[ " + strings.Join(parts, ", ") + " ]"
}

func renderIntraNetFunc(fnName string, nets []string) string {
	if len(nets) == 0 {
		return fmt.Sprintf("function %s() {\n    return false;\n}", fnName)
	}
	return fmt.Sprintf("function %s() {\n    return net ~ %s;\n}", fnName, renderCIDRSet(nets))
}

func renderSelfNetFunc(fnName, constName string, hasNets bool) string {
	if hasNets {
		return fmt.Sprintf("function %s() {\n    return net ~ %s;\n}", fnName, constName)
	}
	return fmt.Sprintf("function %s() {\n    return false;\n}", fnName)
}

func buildDefinePatch(fieldName, constName, prefix, oldVal, newVal string, insertAfter *regexp.Regexp) textReplacement {
	oldLine, newLine := "", ""
	if oldVal != "" {
		oldLine = prefix + oldVal + ";"
	}
	if newVal != "" {
		newLine = prefix + newVal + ";"
	}
	return textReplacement{
		FieldName:       fieldName,
		OldText:         oldLine,
		NewText:         newLine,
		FallbackPattern: regexp.MustCompile(fmt.Sprintf(`(?m)^define\s+%s\s*=\s*[^;]+;`, regexp.QuoteMeta(constName))),
		InsertAfter:     insertAfter,
	}
}

func buildNetSetPatch(fieldName, constName, prefix string, oldNets, newNets []string) textReplacement {
	oldLine, newLine := "", ""
	if len(oldNets) > 0 {
		oldLine = prefix + renderCIDRSet(oldNets) + ";"
	}
	if len(newNets) > 0 {
		newLine = prefix + renderCIDRSet(newNets) + ";"
	}
	return textReplacement{
		FieldName:       fieldName,
		OldText:         oldLine,
		NewText:         newLine,
		FallbackPattern: regexp.MustCompile(fmt.Sprintf(`(?m)^define\s+%s\s*=\s*\[[^\]]*\];`, regexp.QuoteMeta(constName))),
		InsertAfter:     regexp.MustCompile(`(?m)^define\s+DN42_(?:OWNNETSET|REGION|OWNIPv6|OWNIP|OWNAS)\s*=\s*[^;]+;`),
	}
}

func buildStaticProtoPatch(fieldName, protoName, af, tableName string, oldNets, newNets []string) textReplacement {
	render := func(nets []string) string {
		if len(nets) == 0 {
			return ""
		}
		var b strings.Builder
		b.WriteString(fmt.Sprintf("protocol static %s {\n", protoName))
		for _, n := range nets {
			b.WriteString(fmt.Sprintf("    route %s reject;\n", strings.TrimSpace(n)))
		}
		b.WriteString(fmt.Sprintf("\n    %s {\n        table %s;\n        import all;\n        export none;\n    };\n}", af, tableName))
		return b.String()
	}
	return textReplacement{
		FieldName:       fieldName,
		OldText:         render(oldNets),
		NewText:         render(newNets),
		FallbackPattern: regexp.MustCompile(fmt.Sprintf(`(?s)protocol static %s\s*\{.*?\n\}`, regexp.QuoteMeta(protoName))),
		InsertAfter:     regexp.MustCompile(`(?m)^# =+\s*$`),
	}
}

func buildKernelPrefsrcPatch(fieldName, constName string, hadIP, hasIP bool) textReplacement {
	line := fmt.Sprintf("                krt_prefsrc = %s;\n", constName)
	oldText, newText := "", ""
	if hadIP {
		oldText = line
	}
	if hasIP {
		newText = line
	}
	anchor := `if is_valid_dn42_network\(\) \|\| is_self_dn42_net\(\) then \{`
	if constName == "DN42_OWNIPv6" {
		anchor = `if is_valid_dn42_network_v6\(\) \|\| is_self_dn42_net_v6\(\) then \{`
	}
	return textReplacement{
		FieldName:       fieldName,
		OldText:         oldText,
		NewText:         newText,
		FallbackPattern: regexp.MustCompile(fmt.Sprintf(`(?m)^[ \t]*krt_prefsrc\s*=\s*%s;\n?`, regexp.QuoteMeta(constName))),
		InsertAfter:     regexp.MustCompile(anchor),
	}
}

func buildIBGPRouterIDPatch(hadIPv4, hasIPv4 bool) textReplacement {
	line := "    router id DN42_OWNIP;\n"
	oldText, newText := "", ""
	if hadIPv4 {
		oldText = line
	}
	if hasIPv4 {
		newText = line
	}
	return textReplacement{
		FieldName:       "ibgpRouterId",
		OldText:         oldText,
		NewText:         newText,
		FallbackPattern: regexp.MustCompile(`(?m)^[ \t]*router id DN42_OWNIP;\n?`),
		InsertAfter:     regexp.MustCompile(`template bgp dn42_ibgp \{`),
	}
}

func (d *Deployer) renderRPKISection(servers []string) (string, error) {
	rawRPKI := servers
	if len(rawRPKI) == 0 {
		rawRPKI = d.defaultRPKIServers
	}
	rpkiList, err := parseRPKIServers(rawRPKI)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	if len(rpkiList) > 0 {
		for idx, srv := range rpkiList {
			if idx > 0 {
				b.WriteString("\n\n")
			}
			refresh := srv.Refresh
			if refresh == 0 {
				refresh = 600
			}
			retry := srv.Retry
			if retry == 0 {
				retry = 300
			}
			expire := srv.Expire
			if expire == 0 {
				expire = 7200
			}
			b.WriteString(fmt.Sprintf(`protocol rpki dn42_rpki_%d {
    roa4 { table dn42_roa; };
    roa6 { table dn42_roa_v6; };
    remote "%s" port %d;
    refresh %d;
    retry %d;
    expire %d;
}`, idx, srv.Host, srv.Port, refresh, retry, expire))
		}
		return b.String(), nil
	}

	return `# Default redundant RTR servers
protocol rpki dn42_rpki_primary {
    roa4 { table dn42_roa; };
    roa6 { table dn42_roa_v6; };
    remote "rpki.akae.re" port 8082;
    refresh 600;
    retry 300;
    expire 7200;
}

protocol rpki dn42_rpki_backup {
    roa4 { table dn42_roa; };
    roa6 { table dn42_roa_v6; };
    remote "rpki.dn42.milu.moe" port 8082;
    refresh 600;
    retry 300;
    expire 7200;
}`, nil
}
