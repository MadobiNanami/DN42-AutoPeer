// 本文件实现 /api/v1/utils/sshKey/* 工具接口, 提供多算法 SSH 密钥生成、托管落盘与自定义私钥合规校验.
package server

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"autopeer/database"
	"autopeer/postLog"
	"autopeer/security"
	"autopeer/sshclient"
)

// handleSSHKeyAlgorithms 处理 GET /api/v1/utils/sshKey/algorithms 请求, 返回支持的 SSH 密钥算法及参数范围.
func (s *Server) handleSSHKeyAlgorithms(w http.ResponseWriter, _ *http.Request) {
	defaultAlgo, algorithms := sshclient.GetSupportedAlgorithms()
	writeSuccess(w, "", map[string]any{
		"defaultAlgorithm": defaultAlgo,
		"algorithms":       algorithms,
	})
}

// handleSSHKeyGenerate 处理 POST /api/v1/utils/sshKey/generate 请求, 支持无状态生成返回或安全托管至 userdataDir/ssh_keys/.
func (s *Server) handleSSHKeyGenerate(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	var req struct {
		Algorithm     string `json:"algorithm"`
		Bits          int    `json:"bits"`
		Curve         string `json:"curve"`
		Comment       string `json:"comment"`
		SaveAsManaged bool   `json:"saveAsManaged"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	keyInfo, err := sshclient.GenerateKeyPair(sshclient.GenerateKeyRequest{
		Algorithm: req.Algorithm,
		Bits:      req.Bits,
		Curve:     req.Curve,
		Comment:   req.Comment,
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if !req.SaveAsManaged {
		s.recordAudit(user.ID, "sshkey.generate", "sshkey", 0, true, fmt.Sprintf("algo=%s managed=false", keyInfo.Algorithm))
		writeSuccess(w, "ssh key pair generated", map[string]any{
			"algorithm":   keyInfo.Algorithm,
			"fingerprint": keyInfo.Fingerprint,
			"publicKey":   keyInfo.PublicKey,
			"privateKey":  keyInfo.PrivateKey,
		})
		return
	}

	keyID, relPath, err := sshclient.SavePrivateKeyToDisk(s.cfg.UserdataDir, keyInfo.PrivateKey)
	if err != nil {
		postLog.Error(fmt.Sprintf("failed to save managed ssh key to disk: %v", err))
		writeError(w, http.StatusInternalServerError, "failed to store managed ssh key")
		return
	}

	saved, err := s.db.CreateSSHKey(&database.SSHKey{
		KeyID:          keyID,
		Algorithm:      keyInfo.Algorithm,
		Fingerprint:    keyInfo.Fingerprint,
		PublicKey:      keyInfo.PublicKey,
		PrivateKeyPath: relPath,
		Comment:        strings.TrimSpace(req.Comment),
	})
	if err != nil {
		_ = sshclient.RemovePrivateKeyFromDisk(s.cfg.UserdataDir, relPath)
		postLog.Error(fmt.Sprintf("failed to record managed ssh key metadata: %v", err))
		writeError(w, http.StatusInternalServerError, "failed to record managed ssh key metadata")
		return
	}

	s.recordAudit(user.ID, "sshkey.generate", "sshkey", saved.ID, true, fmt.Sprintf("algo=%s managed=true keyId=%s", keyInfo.Algorithm, keyID))
	postLog.Info(fmt.Sprintf("managed ssh key generated: keyId=%s algo=%s fingerprint=%s", keyID, keyInfo.Algorithm, keyInfo.Fingerprint))

	writeSuccess(w, "managed ssh key generated", map[string]any{
		"algorithm":   keyInfo.Algorithm,
		"fingerprint": keyInfo.Fingerprint,
		"publicKey":   keyInfo.PublicKey,
		"sshKeyId":    keyID,
	})
}

// handleSSHKeyValidate 处理 POST /api/v1/utils/sshKey/validate 请求, 校验自定义私钥格式与强度并提取公钥和 SHA256 指纹.
func (s *Server) handleSSHKeyValidate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		PrivateKey string `json:"privateKey"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	keyInfo, err := sshclient.ValidatePrivateKey(req.PrivateKey)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	writeSuccess(w, "ssh private key is valid", map[string]any{
		"valid":       true,
		"algorithm":   keyInfo.Algorithm,
		"fingerprint": keyInfo.Fingerprint,
		"publicKey":   keyInfo.PublicKey,
	})
}

// handleSSHKeyList 处理 GET /api/v1/utils/sshKey/list 请求, 返回全部托管 SSH 密钥元数据 (绝不返回私钥).
func (s *Server) handleSSHKeyList(w http.ResponseWriter, _ *http.Request) {
	keys, err := s.db.ListSSHKeys()
	if err != nil {
		postLog.Error(fmt.Sprintf("failed to list managed ssh keys: %v", err))
		writeError(w, http.StatusInternalServerError, "failed to load managed ssh keys")
		return
	}

	items := make([]map[string]any, 0, len(keys))
	for _, k := range keys {
		nodeNames := k.NodeNames
		if nodeNames == nil {
			nodeNames = []string{}
		}
		items = append(items, map[string]any{
			"sshKeyId":    k.KeyID,
			"algorithm":   k.Algorithm,
			"fingerprint": k.Fingerprint,
			"publicKey":   k.PublicKey,
			"comment":     k.Comment,
			"nodeName":    k.NodeName,
			"nodeNames":   nodeNames,
			"createdAt":   k.CreatedAt.UTC().Format(time.RFC3339),
		})
	}

	writeSuccess(w, "", map[string]any{
		"keys": items,
	})
}

// handleSSHKeyImport 处理 POST /api/v1/utils/sshKey/import 请求, 校验外部私钥强度后以 0600 权限落盘并登记为托管密钥.
func (s *Server) handleSSHKeyImport(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	var req struct {
		PrivateKey string `json:"privateKey"`
		Comment    string `json:"comment"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	comment := strings.TrimSpace(req.Comment)
	if err := security.ValidateSSHKeyComment(comment); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	keyInfo, err := sshclient.ValidatePrivateKey(req.PrivateKey)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	keyID, relPath, err := sshclient.SavePrivateKeyToDisk(s.cfg.UserdataDir, keyInfo.PrivateKey)
	if err != nil {
		postLog.Error(fmt.Sprintf("failed to persist imported ssh key: %v", err))
		writeError(w, http.StatusInternalServerError, "failed to store imported ssh key")
		return
	}

	saved, err := s.db.CreateSSHKey(&database.SSHKey{
		KeyID:          keyID,
		Algorithm:      keyInfo.Algorithm,
		Fingerprint:    keyInfo.Fingerprint,
		PublicKey:      keyInfo.PublicKey,
		PrivateKeyPath: relPath,
		Comment:        comment,
	})
	if err != nil {
		_ = sshclient.RemovePrivateKeyFromDisk(s.cfg.UserdataDir, relPath)
		postLog.Error(fmt.Sprintf("failed to record imported ssh key metadata: %v", err))
		writeError(w, http.StatusInternalServerError, "failed to record imported ssh key metadata")
		return
	}

	s.recordAudit(user.ID, "sshkey.import", "sshkey", saved.ID, true, fmt.Sprintf("algo=%s keyId=%s", keyInfo.Algorithm, keyID))
	postLog.Info(fmt.Sprintf("managed ssh key imported: keyId=%s algo=%s fingerprint=%s", keyID, keyInfo.Algorithm, keyInfo.Fingerprint))

	writeSuccess(w, "ssh private key imported", map[string]any{
		"sshKeyId":    keyID,
		"algorithm":   keyInfo.Algorithm,
		"fingerprint": keyInfo.Fingerprint,
		"publicKey":   keyInfo.PublicKey,
		"comment":     comment,
	})
}

// handleSSHKeyDelete 处理 DELETE /api/v1/utils/sshKey/delete 请求, 删除托管密钥元数据与本地私钥文件, 并将引用它的节点 SSH Key 配置置空 (绝不删除节点).
func (s *Server) handleSSHKeyDelete(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	sshKeyID := strings.TrimSpace(r.URL.Query().Get("sshKeyId"))
	if sshKeyID == "" {
		var req struct {
			SSHKeyID string `json:"sshKeyId"`
		}
		if err := decodeJSONBody(r, &req); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		sshKeyID = strings.TrimSpace(req.SSHKeyID)
	}
	if sshKeyID == "" {
		writeError(w, http.StatusBadRequest, "sshKeyId is required")
		return
	}
	if err := security.CheckSafeInput("sshKeyId", sshKeyID); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	keyPath, detachedNodes, err := s.db.DeleteSSHKeyByKeyID(sshKeyID)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "managed ssh key not found")
			return
		}
		postLog.Error(fmt.Sprintf("failed to delete managed ssh key (keyId=%s): %v", sshKeyID, err))
		writeError(w, http.StatusInternalServerError, "failed to delete managed ssh key")
		return
	}

	if rmErr := sshclient.RemovePrivateKeyFromDisk(s.cfg.UserdataDir, keyPath); rmErr != nil {
		postLog.Warning(fmt.Sprintf("managed ssh key metadata deleted (keyId=%s) but disk cleanup failed: %v", sshKeyID, rmErr))
	}

	s.recordAudit(user.ID, "sshkey.delete", "sshkey", 0, true, fmt.Sprintf("keyId=%s detachedNodes=%d", sshKeyID, detachedNodes))
	postLog.Info(fmt.Sprintf("managed ssh key deleted: keyId=%s detachedNodes=%d", sshKeyID, detachedNodes))

	writeSuccess(w, "managed ssh key deleted", map[string]any{
		"detachedNodes": detachedNodes,
	})
}
