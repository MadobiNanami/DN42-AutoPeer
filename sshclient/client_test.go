// 本文件包含 SSH 连通性检测与命令探测解析逻辑的单元测试.
package sshclient

import (
	"context"
	"errors"
	"os"
	"testing"
)

type stubExecutor struct {
	outputs map[string]struct {
		out string
		err error
	}
}

func (s *stubExecutor) Run(_ context.Context, cmd string) (string, string, error) {
	if res, ok := s.outputs[cmd]; ok {
		return res.out, "", res.err
	}
	return "", "", errors.New("unexpected command")
}

func (s *stubExecutor) WriteFile(_ string, _ []byte, _ os.FileMode) error { return nil }
func (s *stubExecutor) MkdirAll(_ string) error                           { return nil }
func (s *stubExecutor) Close() error                                      { return nil }

// TestTestNodeConnectivity 验证远程节点 BIRD 版本、WG 安装状态与 /etc/bird 写权限探针解析.
func TestTestNodeConnectivity(t *testing.T) {
	exec := &stubExecutor{
		outputs: map[string]struct {
			out string
			err error
		}{
			"bird --version 2>&1":                    {out: "BIRD version 2.16.1"},
			"command -v wg >/dev/null 2>&1":          {out: ""},
			"test -d /etc/bird && test -w /etc/bird": {out: ""},
		},
	}

	res, err := TestNodeConnectivity(context.Background(), exec)
	if err != nil {
		t.Fatalf("TestNodeConnectivity failed: %v", err)
	}
	if res.BirdVersion != "BIRD version 2.16.1" || !res.WGInstalled || !res.BirdDirWritable {
		t.Fatalf("unexpected connectivity result: %+v", res)
	}
}
