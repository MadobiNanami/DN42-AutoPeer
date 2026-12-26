// 本文件测试 email 包的 HTML 模板变量替换 (含 verivacation_code 与 XSS 转义)、路径穿越拦截及本地回环 SMTP 投递流程.
package email

import (
	"bufio"
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"autopeer/config"
	"autopeer/global"
)

// TestRenderRegisterAndBindASNTemplates 验证 register.html 与 bindasn.html 的动态变量替换与 HTML 转义.
func TestRenderRegisterAndBindASNTemplates(t *testing.T) {
	regHTML, err := RenderTemplate("register.html", map[string]string{
		"site_name":         "DN42-AutoPeer",
		"username":          "<script>alice</script>",
		"verivacation_code": "839201",
		"expire_minutes":    "15",
		"domain":            "peer.dn42.example",
	})
	if err != nil {
		t.Fatalf("RenderTemplate(register.html) failed: %v", err)
	}
	if !strings.Contains(regHTML, "839201") {
		t.Fatalf("expected verification code in rendered register.html")
	}
	if strings.Contains(regHTML, "<script>") || !strings.Contains(regHTML, "&lt;script&gt;alice&lt;/script&gt;") {
		t.Fatalf("expected HTML escaping for username in register.html")
	}

	asnHTML, err := RenderTemplate("bindasn.html", map[string]string{
		"site_name":         "DN42-AutoPeer",
		"username":          "alice",
		"asn":               "4242421234",
		"mntner":            "ALICE-MNT",
		"verivacation_code": "445566",
		"expire_minutes":    "15",
		"domain":            "peer.dn42.example",
	})
	if err != nil {
		t.Fatalf("RenderTemplate(bindasn.html) failed: %v", err)
	}
	if !strings.Contains(asnHTML, "AS4242421234") || !strings.Contains(asnHTML, "ALICE-MNT") || !strings.Contains(asnHTML, "445566") {
		t.Fatalf("rendered bindasn.html missing expected fields")
	}

	changeHTML, err := RenderTemplate("changeemail.html", map[string]string{
		"site_name":         "DN42-AutoPeer",
		"username":          "alice",
		"email":             "new@dn42.example",
		"verification_code": "112233",
		"expire_minutes":    "15",
		"domain":            "peer.dn42.example",
	})
	if err != nil {
		t.Fatalf("RenderTemplate(changeemail.html) failed: %v", err)
	}

	sw := global.GetSoftwareInfo()
	for name, body := range map[string]string{
		"register.html":    regHTML,
		"bindasn.html":     asnHTML,
		"changeemail.html": changeHTML,
	} {
		if !strings.Contains(body, "Powered by") ||
			!strings.Contains(body, sw.Name) ||
			!strings.Contains(body, sw.Developer) ||
			!strings.Contains(body, "&copy;") {
			t.Fatalf("%s missing Powered by or copyright footer: %s", name, body)
		}
	}

	// 拒绝路径穿越模板名.
	if _, err := RenderTemplate("../sender.go", nil); err == nil {
		t.Fatalf("expected path traversal template name to be rejected")
	}
}

// TestDeliverViaLocalMockSMTP 启动本地回环模拟 SMTP 服务端, 验证完整 SMTP 协议握手与 HTML 投递.
func TestDeliverViaLocalMockSMTP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen mock SMTP: %v", err)
	}
	defer func() { _ = ln.Close() }()

	received := make(chan string, 1)
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		rw := bufio.NewReadWriter(bufio.NewReader(conn), bufio.NewWriter(conn))
		writeLine := func(s string) {
			_, _ = rw.WriteString(s + "\r\n")
			_ = rw.Flush()
		}
		writeLine("220 mock.smtp.local ESMTP")
		var dataBuf strings.Builder
		inData := false
		for {
			line, readErr := rw.ReadString('\n')
			if readErr != nil {
				break
			}
			if inData {
				if strings.TrimRight(line, "\r\n") == "." {
					inData = false
					writeLine("250 OK")
					received <- dataBuf.String()
					continue
				}
				dataBuf.WriteString(line)
				continue
			}
			upper := strings.ToUpper(strings.TrimSpace(line))
			switch {
			case strings.HasPrefix(upper, "EHLO"), strings.HasPrefix(upper, "HELO"):
				writeLine("250-mock.smtp.local")
				writeLine("250 OK")
			case strings.HasPrefix(upper, "MAIL FROM:"):
				writeLine("250 OK")
			case strings.HasPrefix(upper, "RCPT TO:"):
				writeLine("250 OK")
			case upper == "DATA":
				inData = true
				writeLine("354 End data with <CR><LF>.<CR><LF>")
			case upper == "QUIT":
				writeLine("221 Bye")
				return
			default:
				writeLine("250 OK")
			}
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port := 0
	for _, c := range portStr {
		port = port*10 + int(c-'0')
	}

	cfg := &config.Config{
		SiteName: "MyDN42-Peer",
		SMTP: config.SMTPConfig{
			Enabled:     true,
			Host:        host,
			Port:        port,
			FromAddress: "noreply@dn42.example",
			Encryption:  "none",
		},
	}

	sender := NewSender(cfg)
	if err := sender.SendRegistrationVerification(context.Background(), "alice@dn42.example", "alice", "123456", 15, cfg.GetEffectiveSiteName(), "peer.dn42.example"); err != nil {
		t.Fatalf("SendRegistrationVerification failed: %v", err)
	}

	msg := <-received
	if !strings.Contains(msg, "MyDN42-Peer") || !strings.Contains(msg, "To: <alice@dn42.example>") || !strings.Contains(msg, "Content-Type: text/html") {
		t.Fatalf("unexpected raw SMTP message: %s", msg)
	}
}

// TestNewPeerRequestNotificationTemplateAndGate 验证 newpeer.html 模板渲染、HTML 转义及依赖统一 SMTP 启用状态的前置校验.
func TestNewPeerRequestNotificationTemplateAndGate(t *testing.T) {
	cfg := &config.Config{
		SiteName: "Nanami DN42",
		Domain:   "https://peer.dn42.example",
		SMTP: config.SMTPConfig{
			Enabled:              false,
			Host:                 "smtp.dn42.example",
			Port:                 587,
			FromAddress:          "noreply@dn42.example",
			NotifyNewPeerRequest: true,
			NotifyNewPeerEmail:   "noc@dn42.example",
		},
	}

	sender := NewSender(cfg)
	if sender.IsEnabled() {
		t.Fatalf("expected sender.IsEnabled() == false when SMTP.Enabled is false")
	}
	if _, ok := sender.CanNotifyNewPeerRequest(); ok {
		t.Fatalf("expected CanNotifyNewPeerRequest() == false when SMTP is disabled")
	}

	cfg.SMTP.Enabled = true
	if !sender.IsEnabled() {
		t.Fatalf("expected sender.IsEnabled() == true when SMTP is enabled and configured")
	}
	target, ok := sender.CanNotifyNewPeerRequest()
	if !ok || target != "noc@dn42.example" {
		t.Fatalf("expected CanNotifyNewPeerRequest() == (noc@dn42.example, true), got (%q, %t)", target, ok)
	}

	var capturedTo, capturedSubject, capturedHTML string
	sender.SetSendHook(func(_ context.Context, _ config.SMTPConfig, to, subject, htmlBody string) error {
		capturedTo = to
		capturedSubject = subject
		capturedHTML = htmlBody
		return nil
	})

	err := sender.SendNewPeerRequestNotification(context.Background(), target, NewPeerRequestNotification{
		PeerID:              42,
		Username:            "<b>alice</b>",
		ASN:                 4242422026,
		NodeName:            "jp-tyo-01",
		NodeRegion:          "AP-JP",
		IfName:              "dn42_2026",
		LocalWGPort:         22026,
		WGEndpoint:          "198.51.100.42:51820",
		WGPubKey:            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		PeerIPv4:            "172.22.42.2",
		PeerIPv6:            "fd42:2026::2",
		PeerLinkLocal:       "fe80::2026",
		MTU:                 1420,
		PersistentKeepalive: 25,
		MPBGP:               true,
		ExtendedNextHop:     true,
		CreatedAt:           time.Date(2026, 12, 26, 11, 30, 0, 0, time.UTC),
	}, cfg.GetEffectiveSiteName(), cfg.GetBaseURL())
	if err != nil {
		t.Fatalf("SendNewPeerRequestNotification failed: %v", err)
	}

	if capturedTo != "noc@dn42.example" {
		t.Fatalf("unexpected recipient: %q", capturedTo)
	}
	if !strings.Contains(capturedSubject, "AS4242422026") || !strings.Contains(capturedSubject, "jp-tyo-01") {
		t.Fatalf("unexpected subject: %q", capturedSubject)
	}
	if strings.Contains(capturedHTML, "<b>alice</b>") || !strings.Contains(capturedHTML, "&lt;b&gt;alice&lt;/b&gt;") {
		t.Fatalf("expected escaped username in newpeer.html")
	}
	sw := global.GetSoftwareInfo()
	for _, want := range []string{
		"#42",
		"AS4242422026",
		"jp-tyo-01",
		"AP-JP",
		"dn42_2026",
		"22026",
		"198.51.100.42:51820",
		"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"172.22.42.2",
		"fd42:2026::2",
		"fe80::2026",
		"1420",
		"25s",
		"MP-BGP: Enabled",
		"Extended Next Hop: Enabled",
		"Powered by",
		sw.Name,
	} {
		if !strings.Contains(capturedHTML, want) {
			t.Fatalf("rendered newpeer.html missing %q", want)
		}
	}
}
