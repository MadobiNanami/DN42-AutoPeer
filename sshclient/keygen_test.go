// 本文件包含 SSH 密钥多算法生成、弱密钥拦截与 0600 落盘存储的单元测试.
package sshclient

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"os"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// TestGenerateAndValidateKeyPairs 验证 ed25519、ecdsa 与 rsa 密钥对生成、校验、弱密钥拦截及 0600 落盘权限.
func TestGenerateAndValidateKeyPairs(t *testing.T) {
	cases := []GenerateKeyRequest{
		{Algorithm: "ed25519", Comment: "autopeer-ed"},
		{Algorithm: "ecdsa", Curve: "P384", Comment: "autopeer-ec"},
		{Algorithm: "rsa", Bits: 2048, Comment: "autopeer-rsa"},
	}

	for _, req := range cases {
		info, err := GenerateKeyPair(req)
		if err != nil {
			t.Fatalf("GenerateKeyPair(%+v) failed: %v", req, err)
		}
		if !strings.HasPrefix(info.Fingerprint, "SHA256:") || info.PublicKey == "" || info.PrivateKey == "" {
			t.Fatalf("incomplete generated key info: %+v", info)
		}

		validated, err := ValidatePrivateKey(info.PrivateKey)
		if err != nil {
			t.Fatalf("ValidatePrivateKey failed for %s: %v", req.Algorithm, err)
		}
		if validated.Fingerprint != info.Fingerprint || validated.Algorithm != info.Algorithm {
			t.Fatalf("validated key mismatch: got=%+v want=%+v", validated, info)
		}
	}

	// 拒绝低于 2048 位的弱 RSA 私钥.
	weakRSA, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatalf("failed to generate test weak rsa key: %v", err)
	}
	weakPEM, err := ssh.MarshalPrivateKey(weakRSA, "")
	if err != nil {
		t.Fatalf("failed to marshal weak rsa key: %v", err)
	}
	if _, err := ValidatePrivateKey(string(pem.EncodeToMemory(weakPEM))); err == nil {
		t.Fatalf("expected weak 1024-bit RSA key to be rejected")
	}

	// 验证落盘权限强制为 0600 且拦截路径穿越.
	userdataDir := t.TempDir()
	generated, err := GenerateKeyPair(GenerateKeyRequest{Algorithm: "ed25519"})
	if err != nil {
		t.Fatalf("failed to generate key for disk test: %v", err)
	}
	_, relPath, err := SavePrivateKeyToDisk(userdataDir, generated.PrivateKey)
	if err != nil {
		t.Fatalf("SavePrivateKeyToDisk failed: %v", err)
	}
	fullPath, err := ResolveManagedKeyPath(userdataDir, relPath)
	if err != nil {
		t.Fatalf("ResolveManagedKeyPath failed: %v", err)
	}
	stat, err := os.Stat(fullPath)
	if err != nil {
		t.Fatalf("saved key file missing: %v", err)
	}
	if stat.Mode().Perm() != 0600 {
		t.Fatalf("expected ssh key file mode 0600, got %o", stat.Mode().Perm())
	}
	if _, err := ResolveManagedKeyPath(userdataDir, "../escape.key"); err == nil {
		t.Fatalf("expected path traversal to be rejected")
	}
	if err := RemovePrivateKeyFromDisk(userdataDir, relPath); err != nil {
		t.Fatalf("RemovePrivateKeyFromDisk failed: %v", err)
	}
}
