// 本文件集中管理服务端运行时全局变量与线程安全的读写访问器.
package global

import (
	"sync"
	"time"

	"autopeer/config"
)

// StatusFlags 记录服务端的全局运行状态标志.
type StatusFlags struct {
	Debug  bool // 是否开启调试模式
	Online bool // 服务是否完成初始化并处于在线状态
}

var stateMu sync.RWMutex

var (
	// ConfigPath 当前加载的配置文件路径.
	ConfigPath = "config.json"
	// CurrentConfig 当前生效的服务端配置对象.
	CurrentConfig *config.Config
	// Is 全局运行状态标志集合.
	Is = StatusFlags{
		Debug:  false,
		Online: false,
	}
	// StartTime 服务进程启动时间 (UTC).
	StartTime = time.Now().UTC()
)

// InitRuntime 初始化全局配置路径、生效配置与运行状态标志.
// configPath: 配置文件路径; cfg: 已加载的配置对象.
func InitRuntime(configPath string, cfg *config.Config) {
	stateMu.Lock()
	defer stateMu.Unlock()
	if configPath != "" {
		ConfigPath = configPath
	}
	CurrentConfig = cfg
	StartTime = time.Now().UTC()
	if cfg != nil {
		Is.Debug = cfg.Debug
	}
}

// GetConfig 线程安全地返回当前生效的服务端配置指针.
func GetConfig() *config.Config {
	stateMu.RLock()
	defer stateMu.RUnlock()
	return CurrentConfig
}

// SetOnline 线程安全地更新服务在线状态标志.
// online: 服务是否已就绪在线.
func SetOnline(online bool) {
	stateMu.Lock()
	defer stateMu.Unlock()
	Is.Online = online
}

// GetStatus 线程安全地返回当前服务状态标志快照.
func GetStatus() StatusFlags {
	stateMu.RLock()
	defer stateMu.RUnlock()
	return Is
}
