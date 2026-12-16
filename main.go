// 本文件为 DN42-AutoPeer 服务端程序入口, 负责加载配置、校验 userdataDir、初始化日志与多态数据库并启动 HTTP 服务.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"autopeer/auth"
	"autopeer/config"
	"autopeer/database"
	_ "autopeer/database/mysql"
	_ "autopeer/database/sqlite"
	"autopeer/postLog"
	"autopeer/server"
)

// main 按初始化顺序加载配置、检查数据目录、执行数据库自检并启动 HTTP 服务.
func main() {
	configPath := flag.String("config", "config.json", "服务端配置文件路径")
	flag.Parse()

	postLog.InitLogBroadcaster()

	cfg, err := config.Load(*configPath)
	if err != nil {
		postLog.Fatal(fmt.Sprintf("加载配置失败 (%s): %v", *configPath, err))
		os.Exit(1)
	}
	postLog.SetDebugMode(cfg.Debug)

	if err := config.EnsureUserdataDir(cfg); err != nil {
		postLog.Fatal(fmt.Sprintf("检查或初始化 userdataDir 失败: %v", err))
		os.Exit(1)
	}
	postLog.Info(fmt.Sprintf("userdataDir 初始化完成: %s", cfg.UserdataDir))

	if err := postLog.InitLogsDatabase(cfg.LogsDBPath()); err != nil {
		postLog.Fatal(fmt.Sprintf("初始化日志数据库失败: %v", err))
		os.Exit(1)
	}

	dbCtrl, err := database.NewController(cfg)
	if err != nil {
		postLog.Fatal(fmt.Sprintf("数据库初始化失败: %v", err))
		os.Exit(1)
	}
	defer func() {
		if closeErr := dbCtrl.Close(); closeErr != nil {
			postLog.Error(fmt.Sprintf("关闭数据库连接失败: %v", closeErr))
		}
	}()

	tokenMgr := auth.NewTokenManager(cfg.Auth.JWTSecret, time.Duration(cfg.Auth.TokenExpireHours)*time.Hour)
	oauthClient := auth.NewKioubitClient(cfg.OAuth.Kioubit, nil)
	apiServer := server.New(cfg, dbCtrl, tokenMgr, oauthClient)

	httpServer := &http.Server{
		Addr:              cfg.ListenAddr(),
		Handler:           apiServer.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	go func() {
		postLog.Info(fmt.Sprintf("DN42-AutoPeer HTTP 服务已启动, 监听地址: %s", cfg.ListenAddr()))
		if serveErr := httpServer.ListenAndServe(); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			postLog.Fatal(fmt.Sprintf("HTTP 服务异常退出: %v", serveErr))
			os.Exit(1)
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	sig := <-sigCh
	postLog.Info(fmt.Sprintf("收到退出信号 (%s), 正在优雅关闭服务...", sig))

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := httpServer.Shutdown(ctx); err != nil {
		postLog.Error(fmt.Sprintf("关闭 HTTP 服务失败: %v", err))
	}
	postLog.Info("DN42-AutoPeer 服务已停止")
}
