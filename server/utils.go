// 本文件实现 /api/v1/utils/sshKey/* 工具接口, 提供多算法 SSH 密钥生成、托管落盘与自定义私钥合规校验.
package server

import (
	"fmt"
	"net/http"
	"strings"

	"autopeer/database"
	"autopeer/postLog"
	"autopeer/sshclient"
)

// handleSSHKeyAlgorithms 处理 GET /api/v1/utils/sshKey/algorithms 请求, 返回支持的 SSH 密钥算法及参数范围.
func (s *Server) handleSSHKeyAlgorithms(w http.ResponseWriter, _ *http.Request) {
	defaultAlgo, algorithms := sshclient.SupportedAlgorithms()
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
