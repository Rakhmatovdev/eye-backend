package main

import (
	"context"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"intelligence-platform/internal/accesscontrol"
	"intelligence-platform/internal/ai"
	"intelligence-platform/internal/alerts"
	"intelligence-platform/internal/analytics"
	"intelligence-platform/internal/audit"
	"intelligence-platform/internal/auth"
	"intelligence-platform/internal/cases"
	"intelligence-platform/internal/entities"
	"intelligence-platform/internal/events"
	"intelligence-platform/internal/military"
	"intelligence-platform/internal/monitoring"
	"intelligence-platform/internal/realtime"
	"intelligence-platform/internal/remoteagent"
	"intelligence-platform/internal/security"
	"intelligence-platform/internal/seed"
	"intelligence-platform/internal/sensors"
	"intelligence-platform/internal/users"
	"intelligence-platform/pkg/config"
	"intelligence-platform/pkg/database"
	"intelligence-platform/pkg/email"
	"intelligence-platform/pkg/logger"
	mw "intelligence-platform/pkg/middleware"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

func main() {
	// 1. Init logger
	log, err := zap.NewDevelopment()
	if err != nil {
		panic(err)
	}
	defer log.Sync()
	// pkg/errors.Internal logs through the global logger.
	zap.ReplaceGlobals(log)

	// 2. Load config
	cfg, err := config.Load()
	if err != nil {
		log.Fatal("Failed to load config", zap.Error(err))
	}

	startTime := time.Now()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// 3. Connect MongoDB
	db, err := database.NewMongoDatabase(ctx, cfg.MongoURI, cfg.DBName, log)
	if err != nil {
		log.Fatal("Failed to connect to MongoDB", zap.Error(err))
	}
	defer func() {
		disconnectCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = db.Client().Disconnect(disconnectCtx)
	}()

	// 3a. Rate limiters: shared Mongo-backed store so login-lockout/
	// forgot-password state survives restarts and is consistent across
	// replicas, instead of the in-memory default (which remains the
	// fallback used before this call and by unit tests).
	mw.SetAttemptStore(mw.NewMongoAttemptStore(db))

	// 3b. Ensure indexes and seed data
	seedCfg := seed.Config{
		IsProduction:  cfg.IsProduction(),
		SeedDemoUsers: cfg.SeedDemoUsers,
		AdminPassword: cfg.SeedAdminPassword,
	}
	if err := seed.Run(ctx, db, log, seedCfg); err != nil {
		log.Fatal("Failed to seed database", zap.Error(err))
	}

	// 4. Init Services
	rbacSvc := accesscontrol.NewRBACService(db, log)
	emailSender := email.NewSender(email.Config{
		SMTPHost:     cfg.SMTPHost,
		SMTPPort:     cfg.SMTPPort,
		SMTPUsername: cfg.SMTPUsername,
		SMTPPassword: cfg.SMTPPassword,
		SMTPFrom:     cfg.SMTPFrom,
	}, log)
	authSvc := auth.NewService(db, cfg.JWTSecret, cfg.JWTRefreshSecret, log, cfg.IsDevelopment(), emailSender, cfg.AppBaseURL)
	usersSvc := users.NewService(db, log)
	auditSvc := audit.NewService(db, log)
	entitiesSvc := entities.NewService(db, log)
	eventsSvc := events.NewService(db, log)
	casesSvc := cases.NewService(db, log)
	securitySvc := security.NewService(db, log)
	sensorsSvc := sensors.NewService(db, log)
	militarySvc := military.NewService(db, log)
	aiSvc := ai.NewService(db, log, ai.Config{
		Provider:        cfg.AIProvider,
		OllamaURL:       cfg.OllamaURL,
		OllamaModel:     cfg.OllamaModel,
		AnthropicAPIKey: cfg.AnthropicAPIKey,
		AnthropicModel:  cfg.AnthropicModel,
	})
	monitoringSvc := monitoring.NewService()
	monitoringHist := monitoring.NewHistory(monitoring.HistoryCapacity)
	agentSvc := remoteagent.NewService(db, log)
	alertsSvc := alerts.NewService(db, log)
	analyticsSvc := analytics.NewService(db, log)

	// 5. Init Hub & WebSocket
	wsHub := realtime.NewHub(log)
	go wsHub.Run()
	go realtime.StartBroadcaster(wsHub)
	go monitoring.StartSampler(monitoringSvc, monitoringHist)
	go alerts.StartEvaluator(db, wsHub, log)

	// 6. Init Handlers
	authHandler := auth.NewHandler(authSvc, auditSvc)
	usersHandler := users.NewHandler(usersSvc)
	rbacHandler := accesscontrol.NewHandler(rbacSvc)
	auditHandler := audit.NewHandler(auditSvc)
	entitiesHandler := entities.NewHandler(entitiesSvc)
	eventsHandler := events.NewHandler(eventsSvc)
	casesHandler := cases.NewHandler(casesSvc)
	securityHandler := security.NewHandler(securitySvc)
	sensorsHandler := sensors.NewHandler(sensorsSvc)
	militaryHandler := military.NewHandler(militarySvc)
	aiHandler := ai.NewHandler(aiSvc)
	monitoringHandler := monitoring.NewHandler(monitoringSvc, monitoringHist)
	agentHandler := remoteagent.NewHandler(agentSvc)
	alertsHandler := alerts.NewHandler(alertsSvc)
	analyticsHandler := analytics.NewHandler(analyticsSvc)

	// 7. Setup Router
	if cfg.IsProduction() {
		gin.SetMode(gin.ReleaseMode)
	} else {
		gin.SetMode(gin.DebugMode)
	}
	r := gin.New()
	r.Use(gin.Recovery())
	r.Use(logger.Middleware(log))
	r.Use(mw.SecurityHeaders())
	r.Use(mw.BodySizeLimit(1 << 20)) // 1 MiB — largest legit body is an AI chat history
	// Loopback/private-LAN origins are only auto-allowed outside production.
	r.Use(mw.CORS(cfg.CORSOrigins, !cfg.IsProduction()))

	// Public routes
	v1 := r.Group("/api/v1")
	{
		authGroup := v1.Group("/auth")
		{
			authGroup.POST("/login", authHandler.Login)
			authGroup.POST("/refresh", authHandler.Refresh)
			authGroup.POST("/forgot-password", authHandler.ForgotPassword)
			authGroup.POST("/reset-password", authHandler.ResetPassword)
		}
	}

	// GET /health — public, no auth required (deploy/monitoring probe).
	r.GET("/health", func(c *gin.Context) {
		pingCtx, cancel := context.WithTimeout(c.Request.Context(), 2*time.Second)
		defer cancel()

		dbStatus := "ok"
		httpStatus := http.StatusOK
		if err := db.Client().Ping(pingCtx, nil); err != nil {
			dbStatus = "down"
			httpStatus = http.StatusServiceUnavailable
		}

		c.JSON(httpStatus, gin.H{
			"status":         "ok",
			"db":             dbStatus,
			"uptime_seconds": int64(time.Since(startTime).Seconds()),
		})
	})

	// Authenticated routes
	authMW := mw.Auth(cfg.JWTSecret)
	v1Auth := r.Group("/api/v1", authMW, audit.Middleware(auditSvc))
	{
		v1Auth.POST("/auth/logout", authHandler.Logout)
		v1Auth.GET("/auth/me", authHandler.Me)
		v1Auth.POST("/auth/change-password", authHandler.ChangePassword)
		v1Auth.POST("/auth/mfa/enroll", authHandler.EnrollMFA)
		v1Auth.POST("/auth/mfa/verify", authHandler.VerifyMFA)
		v1Auth.POST("/auth/mfa/disable", authHandler.DisableMFA)

		// Users
		userAdminMW := mw.RequireRole("admin")
		v1Auth.GET("/users", userAdminMW, usersHandler.List)
		v1Auth.POST("/users", userAdminMW, usersHandler.Create)
		v1Auth.GET("/users/:id", usersHandler.GetByID)
		v1Auth.PATCH("/users/:id", userAdminMW, usersHandler.Update)
		v1Auth.DELETE("/users/:id", userAdminMW, usersHandler.Delete)
		v1Auth.POST("/users/:id/suspend", userAdminMW, usersHandler.Suspend)
		v1Auth.POST("/users/:id/activate", userAdminMW, usersHandler.Activate)

		// RBAC
		v1Auth.GET("/roles", rbacHandler.ListRoles)
		v1Auth.POST("/roles", userAdminMW, rbacHandler.CreateRole)
		v1Auth.GET("/permissions", rbacHandler.ListPermissions)
		v1Auth.POST("/roles/:id/permissions", userAdminMW, rbacHandler.AssignPermissions)

		// Audit Logs — admin only: they expose every user's actions and IPs.
		v1Auth.GET("/audit", userAdminMW, auditHandler.List)
		v1Auth.GET("/audit/export", userAdminMW, auditHandler.Export)

		// Entities & Relationships
		v1Auth.GET("/entities", entitiesHandler.ListEntities)
		v1Auth.POST("/entities", entitiesHandler.CreateEntity)
		v1Auth.GET("/entities/:id", entitiesHandler.GetEntity)
		v1Auth.PUT("/entities/:id", entitiesHandler.UpdateEntity)
		v1Auth.DELETE("/entities/:id", entitiesHandler.DeleteEntity)
		v1Auth.POST("/entities/relationship", entitiesHandler.CreateRelationship)
		v1Auth.DELETE("/entities/relationship/:id", entitiesHandler.DeleteRelationship)
		v1Auth.POST("/graph/expand", entitiesHandler.Expand)
		v1Auth.POST("/graph/path", entitiesHandler.FindPath)
		v1Auth.GET("/entities/:id/report", entitiesHandler.GetReport)

		// Graph analytics (canonical GET forms; POST /graph/path above kept
		// working for existing callers)
		v1Auth.GET("/graph/shortest-path", entitiesHandler.ShortestPath)
		v1Auth.GET("/graph/common-neighbors", entitiesHandler.CommonNeighbors)
		v1Auth.GET("/graph/stats", entitiesHandler.GraphStats)

		// Timeline (Time Analysis) — time-stamped events tied to entities
		v1Auth.GET("/timeline", eventsHandler.List)
		v1Auth.POST("/timeline", eventsHandler.Create)

		// Surveillance sensor/camera network (static routes before :id)
		v1Auth.GET("/sensors/detections", sensorsHandler.Detections)
		v1Auth.GET("/sensors/stats", sensorsHandler.Stats)
		v1Auth.GET("/sensors", sensorsHandler.List)
		v1Auth.GET("/sensors/:id", sensorsHandler.Get)
		v1Auth.POST("/sensors", userAdminMW, sensorsHandler.Create)
		v1Auth.PUT("/sensors/:id", userAdminMW, sensorsHandler.Update)
		v1Auth.DELETE("/sensors/:id", userAdminMW, sensorsHandler.Delete)

		// Military COP (Common Operating Picture)
		v1Auth.GET("/military/units", militaryHandler.Units)
		v1Auth.GET("/military/threats", militaryHandler.Threats)
		v1Auth.GET("/military/missions", militaryHandler.Missions)
		v1Auth.GET("/military/stats", militaryHandler.Stats)
		// Admin management (CRUD)
		v1Auth.POST("/military/units", userAdminMW, militaryHandler.CreateUnit)
		v1Auth.PUT("/military/units/:id", userAdminMW, militaryHandler.UpdateUnit)
		v1Auth.DELETE("/military/units/:id", userAdminMW, militaryHandler.DeleteUnit)
		v1Auth.POST("/military/threats", userAdminMW, militaryHandler.CreateThreat)
		v1Auth.PUT("/military/threats/:id", userAdminMW, militaryHandler.UpdateThreat)
		v1Auth.DELETE("/military/threats/:id", userAdminMW, militaryHandler.DeleteThreat)
		v1Auth.POST("/military/missions", userAdminMW, militaryHandler.CreateMission)
		v1Auth.PUT("/military/missions/:id", userAdminMW, militaryHandler.UpdateMission)
		v1Auth.DELETE("/military/missions/:id", userAdminMW, militaryHandler.DeleteMission)

		// AI analyst assistant (local Ollama / Claude / simulated)
		v1Auth.POST("/ai/chat", aiHandler.Chat)
		v1Auth.GET("/ai/history", aiHandler.History)

		// Cases
		v1Auth.GET("/cases", casesHandler.List)
		v1Auth.POST("/cases", casesHandler.Create)
		v1Auth.GET("/cases/:id", casesHandler.Get)
		v1Auth.PATCH("/cases/:id", casesHandler.Update)
		v1Auth.DELETE("/cases/:id", casesHandler.Delete)
		v1Auth.GET("/cases/:id/entities", casesHandler.GetEntities)
		v1Auth.POST("/cases/:id/entities", casesHandler.AddEntity)
		v1Auth.DELETE("/cases/:id/entities/:entity_id", casesHandler.RemoveEntity)
		v1Auth.GET("/cases/:id/report", casesHandler.GetReport)

		// Security (SIEM)
		v1Auth.GET("/security/dashboard", securityHandler.GetDashboard)
		v1Auth.GET("/security/incidents", securityHandler.ListIncidents)
		v1Auth.GET("/security/incidents/:id", securityHandler.GetIncident)
		v1Auth.POST("/security/incidents/:id/resolve", securityHandler.ResolveIncident)
		v1Auth.PATCH("/security/incidents/:id/status", securityHandler.UpdateIncidentStatus)
		v1Auth.POST("/security/incidents/:id/assign", securityHandler.AssignIncident)
		v1Auth.GET("/security/vulnerabilities", securityHandler.ListVulnerabilities)
		v1Auth.PATCH("/security/vulnerabilities/:id", securityHandler.UpdateVulnerabilityStatus)
		v1Auth.GET("/security/network-map", securityHandler.GetAttackMap)
		v1Auth.GET("/security/blocklist", securityHandler.ListBlocklist)
		v1Auth.POST("/security/blocklist", securityHandler.AddToBlocklist)
		v1Auth.DELETE("/security/blocklist/:id", securityHandler.RemoveFromBlocklist)

		// Monitoring
		v1Auth.GET("/monitoring/metrics", monitoringHandler.GetMetrics)
		v1Auth.GET("/monitoring/metrics/history", monitoringHandler.GetMetricsHistory)
		v1Auth.GET("/monitoring/services", monitoringHandler.GetServices)
		v1Auth.GET("/monitoring/data-sources", monitoringHandler.GetDataSources)

		// Remote Agents
		v1Auth.GET("/agents", agentHandler.ListAgents)
		v1Auth.GET("/agents/:id", agentHandler.GetAgent)
		v1Auth.POST("/agents/:id/command", agentHandler.CreateCommand)
		v1Auth.GET("/agents/:id/commands", agentHandler.ListCommands)

		// Watchlist + Alerts engine
		v1Auth.GET("/watchlist", alertsHandler.ListWatchlist)
		v1Auth.POST("/watchlist", alertsHandler.AddWatchlist)
		v1Auth.DELETE("/watchlist/:id", alertsHandler.DeleteWatchlist)
		v1Auth.GET("/alerts", alertsHandler.ListAlerts)
		v1Auth.PATCH("/alerts/:id/ack", alertsHandler.AckAlert)
		// Alert rules — admin only (static routes before /alerts/:id/ack would
		// collide if ordered after it; gin's router handles this fine either
		// way, but /alerts/rules is registered here for readability).
		v1Auth.GET("/alerts/rules", userAdminMW, alertsHandler.ListRules)
		v1Auth.POST("/alerts/rules", userAdminMW, alertsHandler.CreateRule)
		v1Auth.PUT("/alerts/rules/:id", userAdminMW, alertsHandler.UpdateRule)
		v1Auth.DELETE("/alerts/rules/:id", userAdminMW, alertsHandler.DeleteRule)

		// AI pattern detection — computed server-side, on request
		v1Auth.GET("/analytics/patterns", analyticsHandler.GetPatterns)
	}

	// WebSocket handler — requires a valid access token via ?token= query
	// param (WS clients can't set an Authorization header on the upgrade
	// request); invalid/missing token is rejected with 401 before upgrade.
	r.GET("/ws", mw.WSAuth(cfg.JWTSecret), wsHub.ServeWS)

	srv := &http.Server{
		Addr:    ":" + cfg.Port,
		Handler: r,
	}

	go func() {
		log.Info("Starting API server", zap.String("port", cfg.Port))
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatal("ListenAndServe failed", zap.Error(err))
		}
	}()

	<-ctx.Done()
	log.Info("Shutting down API server gracefully...")

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := srv.Shutdown(shutdownCtx); err != nil {
		log.Fatal("Server shutdown failed", zap.Error(err))
	}

	log.Info("Server stopped")
}
