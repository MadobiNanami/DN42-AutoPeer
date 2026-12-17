// 本文件存储应用程序的构建与发行元数据 (SoftwareInfo), 支持在编译期通过 ldflags 注入构建时间与提交哈希.
package global

import (
	"strings"
	"sync"
)

// SoftwareInfoStr 应用程序元信息结构.
type SoftwareInfoStr struct {
	Name         string // 软件名称
	Version      string // 语义化版本号
	Developer    string // 开发者
	BuildVer     int16  // 内部构建号
	Notes        string // 软件说明备注
	BuildType    string // 构建类型: release / pre-release / debug
	ServerHoster string // 服务端托管者名称
	BuildTime    string // 编译构建时间 (UTC)
	CommitHash   string // Git 提交短哈希
}

var softwareInfoMu sync.RWMutex

// SoftwareInfo 当前应用程序的全局构建与运行信息.
var SoftwareInfo = SoftwareInfoStr{
	Name:         "DN42-AutoPeer",
	Version:      "0.0.1",
	Developer:    "MadobiNanami",
	BuildVer:     1,
	Notes:        "An automatically peering system for DN42 network",
	BuildType:    "debug",
	ServerHoster: "Server Hoster",
	BuildTime:    "unknown",
	CommitHash:   "dev",
}

// SetBuildInfo 在程序启动阶段写入由编译参数注入的提交哈希与构建时间.
// commitHash: Git 提交哈希; buildTime: 构建时间戳字符串.
func SetBuildInfo(commitHash, buildTime string) {
	softwareInfoMu.Lock()
	defer softwareInfoMu.Unlock()
	if h := strings.TrimSpace(commitHash); h != "" {
		SoftwareInfo.CommitHash = h
	}
	if t := strings.TrimSpace(buildTime); t != "" {
		SoftwareInfo.BuildTime = t
	}
}

// ApplyServerMetadata 使用配置文件中的站点展示信息覆盖默认软件信息.
// name: 服务名称; hoster: 托管者名称; notes: 站点备注说明.
func ApplyServerMetadata(name, hoster, notes string) {
	softwareInfoMu.Lock()
	defer softwareInfoMu.Unlock()
	if v := strings.TrimSpace(name); v != "" {
		SoftwareInfo.Name = v
	}
	if v := strings.TrimSpace(hoster); v != "" {
		SoftwareInfo.ServerHoster = v
	}
	if v := strings.TrimSpace(notes); v != "" {
		SoftwareInfo.Notes = v
	}
}

// GetSoftwareInfo 线程安全地返回当前软件信息的副本.
func GetSoftwareInfo() SoftwareInfoStr {
	softwareInfoMu.RLock()
	defer softwareInfoMu.RUnlock()
	return SoftwareInfo
}

// FullVersion 返回拼接后的完整版本标识字符串 (如 0.1.0.debug.dev).
func (s SoftwareInfoStr) FullVersion() string {
	parts := []string{s.Version}
	if s.BuildType != "" {
		parts = append(parts, s.BuildType)
	}
	if s.CommitHash != "" {
		parts = append(parts, s.CommitHash)
	}
	return strings.Join(parts, ".")
}
