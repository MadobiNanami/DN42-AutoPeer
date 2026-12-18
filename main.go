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
	"autopeer/global"
	"autopeer/postLog"
	"autopeer/server"
	"autopeer/web"
)

// CommitHash 与 BuildTime 在编译阶段通过 -ldflags 注入.
var (
	CommitHash string
	BuildTime  string
)

// main 按初始化顺序加载配置、写入全局信息、检查数据目录、执行数据库自检并启动 HTTP 服务.
func main() {
	global.SetBuildInfo(CommitHash, BuildTime)

	configPath := flag.String("c", "config.json", "path to server configuration file")
	flag.StringVar(configPath, "config", "config.json", "path to server configuration file")
	flag.Parse()

	postLog.InitLogBroadcaster()

	cfg, err := config.Load(*configPath)
	if err != nil {
		postLog.Fatal(fmt.Sprintf("failed to load config (%s): %v", *configPath, err))
		os.Exit(1)
	}

	global.InitRuntime(*configPath, cfg)
	global.ApplyServerMetadata(cfg.GetEffectiveSiteName(), cfg.Server.Hoster, cfg.Server.Notes)
	postLog.SetDebugMode(cfg.Debug)

	sw := global.GetSoftwareInfo()
	postLog.Info(fmt.Sprintf("%s %s starting...", sw.Name, sw.GetFullVersion()))
	postLog.Info(fmt.Sprintf("build time: %s, hoster: %s", sw.BuildTime, sw.ServerHoster))

	if err := config.EnsureUserdataDir(cfg); err != nil {
		postLog.Fatal(fmt.Sprintf("failed to check or initialize userdataDir: %v", err))
		os.Exit(1)
	}
	postLog.Info(fmt.Sprintf("userdataDir initialized: %s", cfg.UserdataDir))

	if err := postLog.InitLogsDatabase(cfg.GetLogsDBPath()); err != nil {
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

	appCtx, appCancel := context.WithCancel(context.Background())
	defer appCancel()

	tokenMgr := auth.NewTokenManager(cfg.Auth.JWTSecret, time.Duration(cfg.Auth.TokenExpireHours)*time.Hour)
	tokenMgr.StartCleaner(appCtx, 10*time.Minute)

	oauthRegistry := auth.NewOAuthRegistry(auth.ProviderKioubit)
	oauthRegistry.Register(auth.NewKioubitClient(cfg.OAuth.Kioubit, cfg.GetOAuthCallbackURL(), nil))

	apiServer := server.New(cfg, dbCtrl, tokenMgr, oauthRegistry)
	apiServer.SetStaticHandler(web.ServeStatic)
	apiServer.GetMonitor().Start(appCtx, 60*time.Second, time.Hour)

	httpServer := &http.Server{
		Addr:              cfg.GetListenAddr(),
		Handler:           apiServer.GetHandler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	go func() {
		global.SetOnline(true)
		postLog.Info(fmt.Sprintf("%s HTTP server started on %s", sw.Name, cfg.GetListenAddr()))
		if serveErr := httpServer.ListenAndServe(); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			global.SetOnline(false)
			postLog.Fatal(fmt.Sprintf("HTTP server exited unexpectedly: %v", serveErr))
			os.Exit(1)
		}
	}()

	// 退出信号处理
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	sig := <-sigCh
	global.SetOnline(false)
	postLog.Info(fmt.Sprintf("received signal (%s), shutting down gracefully...", sig))

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := httpServer.Shutdown(ctx); err != nil {
		postLog.Error(fmt.Sprintf("failed to shutdown HTTP server: %v", err))
	}
	postLog.Info(fmt.Sprintf("%s server stopped", sw.Name))
}
