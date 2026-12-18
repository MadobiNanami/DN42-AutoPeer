// 本文件实现多算法 OpenSSH 密钥对生成、私钥合规性与强度校验以及 0600 权限本地托管落盘管理.
package sshclient

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"autopeer/security"

	"github.com/google/uuid"
	"golang.org/x/crypto/ssh"
)

// AlgorithmOption 描述单个受支持 SSH 密钥算法及其参数范围.
type AlgorithmOption struct {
	Name            string   `json:"name"`
	SupportedBits   []int    `json:"supportedBits,omitempty"`
	SupportedCurves []string `json:"supportedCurves,omitempty"`
	DefaultBits     int      `json:"defaultBits,omitempty"`
	DefaultCurve    string   `json:"defaultCurve,omitempty"`
}

// GenerateKeyRequest 生成 OpenSSH 密钥对的参数.
type GenerateKeyRequest struct {
	Algorithm string
	Bits      int
	Curve     string
	Comment   string
}

// KeyInfo 表示生成或校验后的 SSH 密钥标准化结果.
type KeyInfo struct {
	Algorithm   string
	Fingerprint string
	PublicKey   string
	PrivateKey  string
}

// GetSupportedAlgorithms 返回服务端支持的 SSH 密钥算法清单及推荐默认算法.
func GetSupportedAlgorithms() (string, []AlgorithmOption) {
	return "ed25519", []AlgorithmOption{
		{
			Name: "ed25519",
		},
		{
			Name:            "ecdsa",
			SupportedCurves: []string{"P256", "P384", "P521"},
			DefaultCurve:    "P256",
		},
		{
			Name:          "rsa",
			SupportedBits: []int{2048, 3072, 4096},
			DefaultBits:   4096,
		},
	}
}

// GenerateKeyPair 按指定算法与安全参数生成标准 OpenSSH 格式公私钥对.
func GenerateKeyPair(req GenerateKeyRequest) (*KeyInfo, error) {
	algo := strings.ToLower(strings.TrimSpace(req.Algorithm))
	if algo == "" {
		algo = "ed25519"
	}
	comment := strings.TrimSpace(req.Comment)
	if err := security.ValidateSSHKeyComment(comment); err != nil {
		return nil, err
	}

	var (
		privKey        crypto.PrivateKey
		pubKey         ssh.PublicKey
		normalizedAlgo string
	)

	switch algo {
	case "ed25519":
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("failed to generate ed25519 key: %w", err)
		}
		sshPub, err := ssh.NewPublicKey(pub)
		if err != nil {
			return nil, fmt.Errorf("failed to convert ed25519 public key: %w", err)
		}
		privKey = priv
		pubKey = sshPub
		normalizedAlgo = "ed25519"

	case "ecdsa":
		curveName := strings.ToUpper(strings.TrimSpace(req.Curve))
		if curveName == "" {
			curveName = "P256"
		}
		var curve elliptic.Curve
		switch curveName {
		case "P256":
			curve = elliptic.P256()
		case "P384":
			curve = elliptic.P384()
		case "P521":
			curve = elliptic.P521()
		default:
			return nil, fmt.Errorf("unsupported ecdsa curve: %s (allowed: P256, P384, P521)", curveName)
		}
		priv, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("failed to generate ecdsa key: %w", err)
		}
		sshPub, err := ssh.NewPublicKey(&priv.PublicKey)
		if err != nil {
			return nil, fmt.Errorf("failed to convert ecdsa public key: %w", err)
		}
		privKey = priv
		pubKey = sshPub
		normalizedAlgo = "ecdsa-" + strings.ToLower(curveName)

	case "rsa":
		bits := req.Bits
		if bits == 0 {
			bits = 4096
		}
		if bits != 2048 && bits != 3072 && bits != 4096 {
			return nil, fmt.Errorf("unsupported rsa key size: %d (allowed: 2048, 3072, 4096)", bits)
		}
		priv, err := rsa.GenerateKey(rand.Reader, bits)
		if err != nil {
			return nil, fmt.Errorf("failed to generate rsa key: %w", err)
		}
		sshPub, err := ssh.NewPublicKey(&priv.PublicKey)
		if err != nil {
			return nil, fmt.Errorf("failed to convert rsa public key: %w", err)
		}
		privKey = priv
		pubKey = sshPub
		normalizedAlgo = fmt.Sprintf("rsa-%d", bits)

	default:
		return nil, fmt.Errorf("unsupported ssh key algorithm: %s (allowed: ed25519, ecdsa, rsa)", algo)
	}

	pemBlock, err := ssh.MarshalPrivateKey(privKey, comment)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal openssh private key: %w", err)
	}
	privatePEM := string(pem.EncodeToMemory(pemBlock))

	authorizedLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pubKey)))
	if comment != "" {
		authorizedLine = authorizedLine + " " + comment
	}

	return &KeyInfo{
		Algorithm:   normalizedAlgo,
		Fingerprint: ssh.FingerprintSHA256(pubKey),
		PublicKey:   authorizedLine,
		PrivateKey:  privatePEM,
	}, nil
}

// ValidatePrivateKey 严格校验自定义 OpenSSH/PEM 私钥格式、算法与密钥强度, 拒绝 DSA 及弱密钥并提取公钥与指纹.
func ValidatePrivateKey(privateKeyPEM string) (*KeyInfo, error) {
	trimmed := strings.TrimSpace(privateKeyPEM)
	if trimmed == "" {
		return nil, errors.New("ssh private key must not be empty")
	}
	if len(trimmed) > 32*1024 {
		return nil, errors.New("ssh private key exceeds maximum allowed size")
	}

	rawKey, err := ssh.ParseRawPrivateKey([]byte(trimmed))
	if err != nil {
		var passErr *ssh.PassphraseMissingError
		if errors.As(err, &passErr) {
			return nil, errors.New("passphrase-protected ssh private keys are not supported")
		}
		return nil, fmt.Errorf("invalid ssh private key: %w", err)
	}

	var normalizedAlgo string
	switch k := rawKey.(type) {
	case *ed25519.PrivateKey:
		normalizedAlgo = "ed25519"
	case ed25519.PrivateKey:
		normalizedAlgo = "ed25519"
	case *ecdsa.PrivateKey:
		switch k.Curve {
		case elliptic.P256():
			normalizedAlgo = "ecdsa-p256"
		case elliptic.P384():
			normalizedAlgo = "ecdsa-p384"
		case elliptic.P521():
			normalizedAlgo = "ecdsa-p521"
		default:
			return nil, errors.New("unsupported ecdsa curve: only P256, P384, and P521 are allowed")
		}
	case *rsa.PrivateKey:
		bits := k.N.BitLen()
		if bits < 2048 {
			return nil, fmt.Errorf("rsa key size %d bits is too weak (minimum 2048 bits)", bits)
		}
		normalizedAlgo = fmt.Sprintf("rsa-%d", bits)
	default:
		return nil, errors.New("unsupported or insecure ssh private key algorithm (only ed25519, ecdsa, and rsa >= 2048 are allowed)")
	}

	signer, err := ssh.NewSignerFromKey(rawKey)
	if err != nil {
		return nil, fmt.Errorf("failed to construct ssh signer from private key: %w", err)
	}

	pubKey := signer.PublicKey()
	return &KeyInfo{
		Algorithm:   normalizedAlgo,
		Fingerprint: ssh.FingerprintSHA256(pubKey),
		PublicKey:   strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pubKey))),
		PrivateKey:  trimmed + "\n",
	}, nil
}

// SavePrivateKeyToDisk 将私钥以严格 0600 权限落盘至 userdataDir/ssh_keys/ 下, 返回生成的 keyID 与相对文件名.
func SavePrivateKeyToDisk(userdataDir, privateKeyPEM string) (string, string, error) {
	keysDir := filepath.Join(userdataDir, "ssh_keys")
	if err := os.MkdirAll(keysDir, 0700); err != nil {
		return "", "", fmt.Errorf("failed to ensure ssh_keys directory: %w", err)
	}
	if err := os.Chmod(keysDir, 0700); err != nil {
		return "", "", fmt.Errorf("failed to set ssh_keys directory mode: %w", err)
	}

	keyID := uuid.NewString()
	relName := keyID + ".key"
	fullPath := filepath.Join(keysDir, relName)

	f, err := os.OpenFile(fullPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return "", "", fmt.Errorf("failed to create ssh key file: %w", err)
	}
	if _, err := f.WriteString(strings.TrimSpace(privateKeyPEM) + "\n"); err != nil {
		_ = f.Close()
		_ = os.Remove(fullPath)
		return "", "", fmt.Errorf("failed to write ssh key file: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(fullPath)
		return "", "", fmt.Errorf("failed to close ssh key file: %w", err)
	}
	if err := os.Chmod(fullPath, 0600); err != nil {
		_ = os.Remove(fullPath)
		return "", "", fmt.Errorf("failed to enforce 0600 mode on ssh key file: %w", err)
	}

	return keyID, relName, nil
}

// ResolveManagedKeyPath 将相对私钥路径安全解析为位于 userdataDir/ssh_keys/ 内的绝对路径, 拦截目录穿越.
func ResolveManagedKeyPath(userdataDir, relPath string) (string, error) {
	cleaned := filepath.Base(strings.TrimSpace(relPath))
	if cleaned == "" || cleaned == "." || cleaned == ".." || cleaned != strings.TrimSpace(relPath) {
		return "", errors.New("invalid managed ssh key path")
	}
	keysDir, err := filepath.Abs(filepath.Join(userdataDir, "ssh_keys"))
	if err != nil {
		return "", fmt.Errorf("failed to resolve ssh_keys directory: %w", err)
	}
	fullPath := filepath.Join(keysDir, cleaned)
	if !strings.HasPrefix(fullPath, keysDir+string(filepath.Separator)) {
		return "", errors.New("ssh key path escapes ssh_keys directory")
	}
	return fullPath, nil
}

// RemovePrivateKeyFromDisk 安全删除位于 userdataDir/ssh_keys/ 内的托管私钥文件 (文件不存在时忽略错误).
func RemovePrivateKeyFromDisk(userdataDir, relPath string) error {
	if strings.TrimSpace(relPath) == "" {
		return nil
	}
	fullPath, err := ResolveManagedKeyPath(userdataDir, relPath)
	if err != nil {
		return err
	}
	if err := os.Remove(fullPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("failed to remove managed ssh key file: %w", err)
	}
	return nil
}
