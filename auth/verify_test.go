// 本文件测试注册邮箱验证码、ASN 挑战码生命周期、本地 DN42 Registry RPSL 解析以及 OpenPGP 签名与指纹强校验逻辑.
package auth

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/clearsign"
)

// TestChallengeStoreRegisterAndASNFlows 验证注册验证码和 ASN 邮箱挑战的校验、重放拦截与失败锁定.
func TestChallengeStoreRegisterAndASNFlows(t *testing.T) {
	store := NewChallengeStore()
	store.SetResendCooldown(0)

	ch, err := store.CreateRegisterCode(10, "alice@dn42.example", true)
	if err != nil || len(ch.Code) != 6 {
		t.Fatalf("CreateRegisterCode unexpected: ch=%+v err=%v", ch, err)
	}

	if err := store.VerifyRegisterCode(10, "000000"); !errors.Is(err, ErrChallengeMismatch) {
		t.Fatalf("expected ErrChallengeMismatch for wrong code, got %v", err)
	}
	if err := store.VerifyRegisterCode(10, ch.Code); err != nil {
		t.Fatalf("expected valid code to pass, got %v", err)
	}
	if err := store.VerifyRegisterCode(10, ch.Code); !errors.Is(err, ErrChallengeNotFound) {
		t.Fatalf("expected replayed code to fail with ErrChallengeNotFound, got %v", err)
	}

	// 验证连续错误 5 次触发锁定.
	ch2, _ := store.CreateRegisterCode(11, "bob@dn42.example", false)
	for i := 0; i < 4; i++ {
		if err := store.VerifyRegisterCode(11, "999999"); !errors.Is(err, ErrChallengeMismatch) {
			t.Fatalf("attempt %d expected mismatch, got %v", i+1, err)
		}
	}
	if err := store.VerifyRegisterCode(11, "999999"); !errors.Is(err, ErrChallengeLocked) {
		t.Fatalf("5th failure expected ErrChallengeLocked, got %v", err)
	}
	if err := store.VerifyRegisterCode(11, ch2.Code); !errors.Is(err, ErrChallengeNotFound) {
		t.Fatalf("expected locked challenge to be purged, got %v", err)
	}
}

// TestLocalRegistryLookupAndPGPVerification 验证本地 DN42 Registry 解析与 OpenPGP Clearsign/Detached 签名核验.
func TestLocalRegistryLookupAndPGPVerification(t *testing.T) {
	// 生成测试用 OpenPGP 密钥对.
	entity, err := openpgp.NewEntity("Alice DN42", "test", "alice@dn42.example", nil)
	if err != nil {
		t.Fatalf("openpgp.NewEntity failed: %v", err)
	}
	otherEntity, err := openpgp.NewEntity("Mallory", "rogue", "mallory@evil.example", nil)
	if err != nil {
		t.Fatalf("openpgp.NewEntity(other) failed: %v", err)
	}

	fp := strings.ToUpper(hex.EncodeToString(entity.PrimaryKey.Fingerprint))
	var pubBuf bytes.Buffer
	w, _ := armor.Encode(&pubBuf, openpgp.PublicKeyType, nil)
	_ = entity.Serialize(w)
	_ = w.Close()
	armoredPub := pubBuf.String()

	var roguePubBuf bytes.Buffer
	rw, _ := armor.Encode(&roguePubBuf, openpgp.PublicKeyType, nil)
	_ = otherEntity.Serialize(rw)
	_ = rw.Close()
	roguePub := roguePubBuf.String()

	// 构造本地 DN42 Registry 镜像目录.
	tmp := t.TempDir()
	for _, sub := range []string{"aut-num", "mntner", "person"} {
		if err := os.MkdirAll(filepath.Join(tmp, "registry", "data", sub), 0750); err != nil {
			t.Fatalf("mkdir registry failed: %v", err)
		}
	}
	_ = os.WriteFile(filepath.Join(tmp, "registry", "data", "aut-num", "AS4242423100"), []byte(
		"aut-num: AS4242423100\nas-name: ALICE-NET\nadmin-c: ALICE-DN42\ntech-c: ALICE-DN42\nmnt-by: ALICE-MNT\n",
	), 0640)
	_ = os.WriteFile(filepath.Join(tmp, "registry", "data", "mntner", "ALICE-MNT"), []byte(
		"mntner: ALICE-MNT\nauth: pgp-fingerprint "+fp+"\n",
	), 0640)
	_ = os.WriteFile(filepath.Join(tmp, "registry", "data", "person", "ALICE-DN42"), []byte(
		"person: Alice\ne-mail: noc@alice.dn42.example\ncontact: ops@alice.dn42.example\n",
	), 0640)

	resolver := NewDN42RegistryResolver(tmp)
	info, err := resolver.LookupASN(context.Background(), 4242423100)
	if err != nil {
		t.Fatalf("LookupASN failed: %v", err)
	}
	if info.GetPrimaryMntner() != "ALICE-MNT" || len(info.Emails) != 2 || len(info.PGPFingerprints) != 1 || info.PGPFingerprints[0] != fp {
		t.Fatalf("unexpected parsed registry info: %+v", info)
	}

	challengeText := "DN42-AutoPeer ASN Verification\nASN: AS4242423100\nChallenge: deadbeef"

	// 1. Clearsigned 正确签名应通过校验.
	var csBuf bytes.Buffer
	csWriter, err := clearsign.Encode(&csBuf, entity.PrivateKey, nil)
	if err != nil {
		t.Fatalf("clearsign.Encode failed: %v", err)
	}
	_, _ = csWriter.Write([]byte(challengeText))
	_ = csWriter.Close()

	matchedFP, err := VerifyPGPSignature(context.Background(), challengeText, csBuf.String(), armoredPub, info.PGPFingerprints, nil)
	if err != nil || matchedFP != fp {
		t.Fatalf("expected valid clearsigned signature to pass, got fp=%s err=%v", matchedFP, err)
	}

	// 2. Detached 正确签名应通过校验.
	var detBuf bytes.Buffer
	if err := openpgp.ArmoredDetachSign(&detBuf, entity, strings.NewReader(challengeText), nil); err != nil {
		t.Fatalf("ArmoredDetachSign failed: %v", err)
	}
	matchedFP, err = VerifyPGPSignature(context.Background(), challengeText, detBuf.String(), armoredPub, info.PGPFingerprints, nil)
	if err != nil || matchedFP != fp {
		t.Fatalf("expected valid detached signature to pass, got fp=%s err=%v", matchedFP, err)
	}

	// 3. 未在 Registry 登记的伪造密钥签名应被拒绝.
	var rogueDet bytes.Buffer
	_ = openpgp.ArmoredDetachSign(&rogueDet, otherEntity, strings.NewReader(challengeText), nil)
	if _, err := VerifyPGPSignature(context.Background(), challengeText, rogueDet.String(), roguePub, info.PGPFingerprints, nil); err == nil {
		t.Fatalf("expected rogue PGP key not in registry to be rejected")
	}

	// 4. 篡改挑战内容后应被拒绝.
	if _, err := VerifyPGPSignature(context.Background(), challengeText+" tampered", csBuf.String(), armoredPub, info.PGPFingerprints, nil); err == nil {
		t.Fatalf("expected mismatched challenge text to be rejected")
	}
}
