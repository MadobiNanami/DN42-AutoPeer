// 本文件实现严格仅使用公私钥认证 (PublicKey Auth) 的 SSH 命令执行与 SFTP 文件传输客户端.
package sshclient

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path"
	"strconv"
	"strings"
	"time"

	"autopeer/security"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

// Executor 定义远程节点 SSH 命令执行与 SFTP 文件写入的统一抽象接口, 便于 deployer 复用与测试注入.
type Executor interface {
	Run(ctx context.Context, cmd string) (stdout string, stderr string, err error)
	WriteFile(remotePath string, data []byte, perm os.FileMode) error
	MkdirAll(remotePath string) error
	Close() error
}

// ConnectConfig 描述建立仅公钥认证 SSH 连接所需的目标节点参数.
type ConnectConfig struct {
	Host        string
	Port        int
	User        string
	KeyFilePath string
	Timeout     time.Duration
}

// DialFunc 定义根据节点连接参数建立 Executor 的工厂函数类型.
type DialFunc func(ctx context.Context, cfg ConnectConfig) (Executor, error)

// TestSSHResult 节点 SSH 连通性与基础路由工具环境自检结果.
type TestSSHResult struct {
	BirdVersion     string `json:"birdVersion"`
	WGInstalled     bool   `json:"wgInstalled"`
	BirdDirWritable bool   `json:"birdDirWritable"`
	LatencyMs       int64  `json:"latencyMs"`
}

// Client 封装单个远程节点的 SSH 与 SFTP 会话 (严禁密码登录).
type Client struct {
	sshClient  *ssh.Client
	sftpClient *sftp.Client
}

// Dial 使用本地 0600 托管私钥建立仅公钥认证的 SSH 与 SFTP 连接.
func Dial(ctx context.Context, cfg ConnectConfig) (Executor, error) {
	if err := security.ValidateSSHHost(cfg.Host); err != nil {
		return nil, err
	}
	if err := security.ValidateSSHPort(cfg.Port); err != nil {
		return nil, err
	}
	if err := security.ValidateSSHUser(cfg.User); err != nil {
		return nil, err
	}
	if strings.TrimSpace(cfg.KeyFilePath) == "" {
		return nil, errors.New("ssh private key path is required")
	}

	keyBytes, err := os.ReadFile(cfg.KeyFilePath)
	if err != nil {
		return nil, fmt.Errorf("failed to read managed ssh private key: %w", err)
	}
	if _, err := ValidatePrivateKey(string(keyBytes)); err != nil {
		return nil, fmt.Errorf("managed ssh private key failed security check: %w", err)
	}
	signer, err := ssh.ParsePrivateKey(keyBytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse ssh private key signer: %w", err)
	}

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 12 * time.Second
	}

	// 严格仅注册 ssh.PublicKeys 认证方式, 严禁密码或交互式口令回退.
	sshCfg := &ssh.ClientConfig{
		User:            cfg.User,
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         timeout,
	}

	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	dialer := &net.Dialer{Timeout: timeout}
	rawConn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("failed to dial ssh target %s: %w", addr, err)
	}

	conn, chans, reqs, err := ssh.NewClientConn(rawConn, addr, sshCfg)
	if err != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("ssh public-key handshake failed for %s: %w", addr, err)
	}

	sshCli := ssh.NewClient(conn, chans, reqs)
	sftpCli, err := sftp.NewClient(sshCli)
	if err != nil {
		_ = sshCli.Close()
		return nil, fmt.Errorf("failed to open sftp subsystem on %s: %w", addr, err)
	}

	return &Client{
		sshClient:  sshCli,
		sftpClient: sftpCli,
	}, nil
}

// Run 在远程节点执行单条受控命令并返回标准输出与标准错误.
func (c *Client) Run(ctx context.Context, cmd string) (string, string, error) {
	session, err := c.sshClient.NewSession()
	if err != nil {
		return "", "", fmt.Errorf("failed to create ssh session: %w", err)
	}
	defer session.Close()

	var stdoutBuf, stderrBuf bytes.Buffer
	session.Stdout = &stdoutBuf
	session.Stderr = &stderrBuf

	done := make(chan error, 1)
	go func() {
		done <- session.Run(cmd)
	}()

	select {
	case <-ctx.Done():
		_ = session.Signal(ssh.SIGKILL)
		_ = session.Close()
		return stdoutBuf.String(), stderrBuf.String(), ctx.Err()
	case runErr := <-done:
		return strings.TrimSpace(stdoutBuf.String()), strings.TrimSpace(stderrBuf.String()), runErr
	}
}

// MkdirAll 通过 SFTP 在远程节点递归创建目标目录.
func (c *Client) MkdirAll(remotePath string) error {
	if err := c.sftpClient.MkdirAll(remotePath); err != nil {
		return fmt.Errorf("sftp mkdir %s failed: %w", remotePath, err)
	}
	return nil
}

// WriteFile 通过 SFTP 将文件内容写入远程路径并设置指定权限.
func (c *Client) WriteFile(remotePath string, data []byte, perm os.FileMode) error {
	parent := path.Dir(remotePath)
	if parent != "" && parent != "." && parent != "/" {
		if err := c.sftpClient.MkdirAll(parent); err != nil {
			return fmt.Errorf("sftp mkdir %s failed: %w", parent, err)
		}
	}

	f, err := c.sftpClient.OpenFile(remotePath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
	if err != nil {
		return fmt.Errorf("sftp open %s failed: %w", remotePath, err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return fmt.Errorf("sftp write %s failed: %w", remotePath, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("sftp close %s failed: %w", remotePath, err)
	}
	if err := c.sftpClient.Chmod(remotePath, perm); err != nil {
		return fmt.Errorf("sftp chmod %s failed: %w", remotePath, err)
	}
	return nil
}

// Close 依次关闭 SFTP 子系统与底层 SSH 连接.
func (c *Client) Close() error {
	var firstErr error
	if c.sftpClient != nil {
		if err := c.sftpClient.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if c.sshClient != nil {
		if err := c.sshClient.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// TestNodeConnectivity 使用固定安全探针指令检测远端 BIRD 版本、WireGuard 安装状态、/etc/bird 可写性与往返延迟.
func TestNodeConnectivity(ctx context.Context, exec Executor) (*TestSSHResult, error) {
	start := time.Now()
	birdOut, birdErrOut, birdErr := exec.Run(ctx, "bird --version 2>&1")
	latency := time.Since(start).Milliseconds()

	version := strings.TrimSpace(birdOut)
	if version == "" {
		version = strings.TrimSpace(birdErrOut)
	}
	if birdErr != nil && version == "" {
		version = "not installed"
	}

	_, _, wgErr := exec.Run(ctx, "command -v wg >/dev/null 2>&1")
	_, _, dirErr := exec.Run(ctx, "test -d /etc/bird && test -w /etc/bird")

	return &TestSSHResult{
		BirdVersion:     version,
		WGInstalled:     wgErr == nil,
		BirdDirWritable: dirErr == nil,
		LatencyMs:       latency,
	}, nil
}
