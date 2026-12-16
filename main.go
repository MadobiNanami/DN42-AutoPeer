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
	configPath := flag.String("config", "config.json", "path to server configuration file")
	flag.Parse()

	postLog.InitLogBroadcaster()

	cfg, err := config.Load(*configPath)
	if err != nil {
		postLog.Fatal(fmt.Sprintf("failed to load config (%s): %v", *configPath, err))
		os.Exit(1)
	}
	postLog.SetDebugMode(cfg.Debug)

	if err := config.EnsureUserdataDir(cfg); err != nil {
		postLog.Fatal(fmt.Sprintf("failed to check or initialize userdataDir: %v", err))
		os.Exit(1)
	}
	postLog.Info(fmt.Sprintf("userdataDir initialized: %s", cfg.UserdataDir))

	if err := postLog.InitLogsDatabase(cfg.LogsDBPath()); err != nil {
		postLog.Fatal(fmt.Sprintf("failed to initialize logs database: %v", err))
		os.Exit(1)
	}

	dbCtrl, err := database.NewController(cfg)
	if err != nil {
		postLog.Fatal(fmt.Sprintf("failed to initialize database: %v", err))
		os.Exit(1)
	}
	defer func() {
		if closeErr := dbCtrl.Close(); closeErr != nil {
			postLog.Error(fmt.Sprintf("failed to close database connection: %v", closeErr))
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
		postLog.Info(fmt.Sprintf("DN42-AutoPeer HTTP server started on %s", cfg.ListenAddr()))
		if serveErr := httpServer.ListenAndServe(); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			postLog.Fatal(fmt.Sprintf("HTTP server exited unexpectedly: %v", serveErr))
			os.Exit(1)
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	sig := <-sigCh
	postLog.Info(fmt.Sprintf("received signal (%s), shutting down gracefully...", sig))

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := httpServer.Shutdown(ctx); err != nil {
		postLog.Error(fmt.Sprintf("failed to shutdown HTTP server: %v", err))
	}
	postLog.Info("DN42-AutoPeer server stopped")
}
