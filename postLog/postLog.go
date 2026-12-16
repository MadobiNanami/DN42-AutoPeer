// 本文件实现日志输出核心, 支持等级过滤, 彩色控制台输出与客户端广播.
package postLog

import (
	"fmt"
	"sync"
	"time"
)

// 日志等级与调试开关.
var (
	loggerMutex sync.Mutex // 保护调试开关与日志数据库连接
	isDebug     bool       // 是否输出调试日志
)

// 日志等级.
const (
	DEBUG = iota
	INFO
	WARNING
	ERROR
	FATAL
)

// 各日志等级的名称与显示颜色.
var levelNames = []string{"DEBUG", "INFO", "WARNING", "ERROR", "FATAL"}
var levelColors = []int{34, 27, 220, 196, 124}

// colorOut_256 为文本添加 256 色前景色.
func colorOut_256(s string, foreColor int) string {
	return fmt.Sprintf("\033[38;5;%dm%s\033[m", foreColor, s)
}

// getSystemTime 返回带毫秒的当前时间字符串.
func getSystemTime() string {
	now := time.Now()
	return now.Format("2006-01-02 15:04:05.000")
}

// SetDebugMode 设置是否输出 DEBUG 级别日志.
func SetDebugMode(debug bool) {
	loggerMutex.Lock()
	defer loggerMutex.Unlock()
	isDebug = debug
}

// PostLog 按指定等级输出日志, 同时写入广播历史.
func PostLog(message string, level int) {
	timeNow := getSystemTime()

	idx := level
	if idx < 0 || idx >= len(levelNames) {
		idx = INFO
	}

	loggerMutex.Lock()

	if idx == DEBUG && !isDebug {
		loggerMutex.Unlock()
		return
	}

	levelDisplay := colorOut_256(levelNames[idx], levelColors[idx])
	db := logsDB

	loggerMutex.Unlock()

	fmt.Printf("[%s - %s] %s\n", timeNow, levelDisplay, message)
	insertLogToDB(db, level, message, timeNow)

	if broadcaster != nil {
		broadcaster.AddToHistory(LogMessage{
			Level:     level,
			Content:   message,
			Timestamp: timeNow,
		})
		broadcaster.Broadcast(LogMessage{
			Level:     level,
			Content:   message,
			Timestamp: timeNow,
		})
	}
}

// Debug 输出调试日志.
func Debug(message string) {
	PostLog(message, DEBUG)
}

// Info 输出普通信息日志.
func Info(message string) {
	PostLog(message, INFO)
}

// Warning 输出警告日志.
func Warning(message string) {
	PostLog(message, WARNING)
}

// Error 输出错误日志.
func Error(message string) {
	PostLog(message, ERROR)
}

// Fatal 输出致命错误日志.
func Fatal(message string) {
	PostLog(message, FATAL)
}
