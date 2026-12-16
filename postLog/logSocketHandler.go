// 本文件实现通过 WebSocket 向客户端推送日志的处理器.
package postLog

import (
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/gorilla/websocket"
)

// upgrader 将 HTTP 连接升级为 WebSocket 连接.
var upgrader = websocket.Upgrader{
	ReadBufferSize:  1024,
	WriteBufferSize: 1024,
	CheckOrigin: func(r *http.Request) bool {
		return true
	},
}

// LogSocketHandler 日志推送 WebSocket 处理器.
type LogSocketHandler struct {
	broadcaster *LogBroadcaster
}

// NewLogSocketHandler 创建日志推送处理器.
func NewLogSocketHandler(b *LogBroadcaster) *LogSocketHandler {
	return &LogSocketHandler{
		broadcaster: b,
	}
}

// Handle 处理日志推送的 WebSocket 连接.
func (h *LogSocketHandler) Handle(w http.ResponseWriter, r *http.Request) {
	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		Error(fmt.Sprintf("failed to upgrade connection: %v", err))
		return
	}
	defer conn.Close()

	clientID := conn.RemoteAddr().String() + "-" + time.Now().Format("20060102150405")
	clientCh := h.broadcaster.AddClient(clientID)
	defer h.broadcaster.RemoveClient(clientID)

	h.broadcaster.SendHistory(clientCh)

	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			msg := <-clientCh
			data, err := json.Marshal(msg)
			if err != nil {
				Error(fmt.Sprintf("failed to marshal log message: %v", err))
				return
			}
			if err := conn.WriteMessage(websocket.TextMessage, data); err != nil {
				return
			}
		}
	}()

	for {
		_, _, err := conn.ReadMessage()
		if err != nil {
			return
		}
	}
}
