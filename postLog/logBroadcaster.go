// 本文件实现日志广播器, 管理客户端订阅与历史日志.
package postLog

import (
	"sync"
)

// LogMessage 推送给客户端的日志消息.
type LogMessage struct {
	Level     int    `json:"level"`
	Content   string `json:"content"`
	Timestamp string `json:"timestamp"`
}

// Client 日志订阅客户端.
type Client struct {
	ID       string
	Messages chan LogMessage
}

// LogBroadcaster 日志广播器.
type LogBroadcaster struct {
	mu       sync.RWMutex
	clients  map[string]chan LogMessage
	history  []LogMessage
	historyM sync.RWMutex
}

// broadcaster 全局日志广播器.
var broadcaster *LogBroadcaster

// InitLogBroadcaster 初始化全局日志广播器.
func InitLogBroadcaster() {
	broadcaster = &LogBroadcaster{
		clients: make(map[string]chan LogMessage),
		history: make([]LogMessage, 0),
	}
}

// GetLogBroadcaster 返回全局日志广播器.
func GetLogBroadcaster() *LogBroadcaster {
	return broadcaster
}

// AddClient 注册客户端并返回其接收通道.
func (lb *LogBroadcaster) AddClient(id string) chan LogMessage {
	lb.mu.Lock()
	defer lb.mu.Unlock()

	ch := make(chan LogMessage, 100)
	lb.clients[id] = ch
	return ch
}

// RemoveClient 注销客户端并关闭其接收通道.
func (lb *LogBroadcaster) RemoveClient(id string) {
	lb.mu.Lock()
	defer lb.mu.Unlock()

	if ch, exists := lb.clients[id]; exists {
		close(ch)
		delete(lb.clients, id)
	}
}

// Broadcast 向所有客户端推送日志.
func (lb *LogBroadcaster) Broadcast(msg LogMessage) {
	lb.mu.RLock()
	defer lb.mu.RUnlock()

	for _, ch := range lb.clients {
		select {
		case ch <- msg:
		default:
		}
	}
}

// GetHistory 返回历史日志副本.
func (lb *LogBroadcaster) GetHistory() []LogMessage {
	lb.historyM.RLock()
	defer lb.historyM.RUnlock()

	result := make([]LogMessage, len(lb.history))
	copy(result, lb.history)
	return result
}

// AddToHistory 追加历史日志, 最多保留最近 100 条.
func (lb *LogBroadcaster) AddToHistory(msg LogMessage) {
	lb.historyM.Lock()
	defer lb.historyM.Unlock()

	lb.history = append(lb.history, msg)
	if len(lb.history) > 100 {
		lb.history = lb.history[1:]
	}
}

// SendHistory 将历史日志推送给指定客户端.
func (lb *LogBroadcaster) SendHistory(clientCh chan LogMessage) {
	history := lb.GetHistory()
	for _, msg := range history {
		select {
		case clientCh <- msg:
		default:
		}
	}
}
