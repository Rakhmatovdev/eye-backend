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
	"intelligence-platform/internal/attachments"
	"intelligence-platform/internal/audit"
	"intelligence-platform/internal/auth"
	"intelligence-platform/internal/cases"
	"intelligence-platform/internal/collaboration"
	"intelligence-platform/internal/entities"
	"intelligence-platform/internal/events"
	"intelligence-platform/internal/field"
	"intelligence-platform/internal/flightdrone"
	"intelligence-platform/internal/forensics"
	"intelligence-platform/internal/integrations"
	"intelligence-platform/internal/jobs"
	"intelligence-platform/internal/migrations"
	"intelligence-platform/internal/military"
	"intelligence-platform/internal/monitoring"
	"intelligence-platform/internal/operations"
	"intelligence-platform/internal/osint"
	"intelligence-platform/internal/pentest"
	"intelligence-platform/internal/projects"
	"intelligence-platform/internal/realtime"
	"intelligence-platform/internal/remoteagent"
	"intelligence-platform/internal/savedsearch"
	"intelligence-platform/internal/security"
	"intelligence-platform/internal/seed"
	"intelligence-platform/internal/sensors"
	"intelligence-platform/internal/telecom"
	"intelligence-platform/internal/users"
	"intelligence-platform/internal/workflow"
	"intelligence-platform/internal/workspace"
	"intelligence-platform/pkg/config"
	"intelligence-platform/pkg/database"
	"intelligence-platform/pkg/email"
	"intelligence-platform/pkg/logger"
	mw "intelligence-platform/pkg/middleware"
	"intelligence-platform/pkg/telemetry"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

var buildVersion = "development"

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
	if err = migrations.Apply(ctx, db); err != nil {
		log.Fatal("Schema migration failed", zap.Error(err))
	}
	if err := savedsearch.EnsureIndexes(ctx, db); err != nil {
		log.Fatal("Failed to ensure saved search indexes", zap.Error(err))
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
	jobsSvc, err := jobs.New(db, entitiesSvc, log)
	if err != nil {
		log.Fatal("Failed to initialize job artifacts", zap.Error(err))
	}
	if err := jobsSvc.EnsureIndexes(ctx); err != nil {
		log.Fatal("Failed to ensure job indexes", zap.Error(err))
	}
	jobsStopped := make(chan struct{})
	go func() { defer close(jobsStopped); jobsSvc.Run(ctx) }()
	eventsSvc := events.NewService(db, log)
	casesSvc := cases.NewService(db, log)
	projectsSvc := projects.NewService(db, log)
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
	operationsSvc, err := operations.New(db, cfg.BackupDir, cfg.BackupKey, log)
	if err != nil {
		log.Fatal("Operations initialization", zap.Error(err))
	}
	operationsSvc.SetAI(aiSvc)
	operationsSvc.SetVersion(buildVersion)
	if err = operationsSvc.EnsureIndexes(ctx); err != nil {
		log.Fatal("Operations indexes", zap.Error(err))
	}
	operationsStopped := make(chan struct{})
	go func() { defer close(operationsStopped); operationsSvc.Run(ctx) }()
	operationsHandler := operations.NewHandler(operationsSvc)
	requestMetrics := monitoring.NewRequestMetrics()
	monitoringHist := monitoring.NewHistory(monitoring.HistoryCapacity)
	agentSvc := remoteagent.NewService(db, log)
	alertsSvc := alerts.NewService(db, log)
	analyticsSvc := analytics.NewService(db, log)
	attachSvc, err := attachments.NewService(db, log)
	if err != nil {
		log.Fatal("Failed to open attachments GridFS bucket", zap.Error(err))
	}
	attachSvc.ConfigureTextExtraction(attachments.TextExtractionConfig{
		TesseractPath: cfg.TesseractPath,
		PDFToTextPath: cfg.PDFToTextPath,
		Languages:     cfg.OCRLanguages,
	})
	if err := attachSvc.EnsureTextIndexes(ctx); err != nil {
		log.Fatal("Attachment text indexes", zap.Error(err))
	}
	savedSearchSvc := savedsearch.NewService(db, log)

	// 5. Init Hub & WebSocket
	// The WS upgrader's CheckOrigin must share the same allowlist as CORS/CSRF
	// (see pkg/middleware/cors.go's IsAllowedOrigin) — auth now rides on an
	// implicitly-attached cookie rather than an explicit `?token=`, so an open
	// CheckOrigin would let any site open an authenticated WebSocket.
	realtime.ConfigureOrigins(cfg.CORSOrigins, !cfg.IsProduction())
	wsHub := realtime.NewHub(log)
	go wsHub.Run()
	go realtime.StartBroadcaster(wsHub)
	go monitoring.StartSampler(monitoringSvc, monitoringHist)
	go alerts.StartEvaluator(db, wsHub, log)
	// pentest needs the hub (manually-triggered scans start immediately and
	// stream live over WS), so it's constructed here rather than with the
	// other services above.
	pentestSvc := pentest.NewService(db, wsHub, log)
	go pentest.StartScanner(db, wsHub, log)

	// 6. Init Handlers
	authHandler := auth.NewHandler(authSvc, auditSvc, cfg.IsProduction())
	usersHandler := users.NewHandler(usersSvc)
	rbacHandler := accesscontrol.NewHandler(rbacSvc)
	auditHandler := audit.NewHandler(auditSvc)
	entitiesHandler := entities.NewHandler(entitiesSvc)
	jobsHandler := jobs.NewHandler(jobsSvc)
	integrationsSvc, err := integrations.New(db, jobsSvc, cfg.JWTSecret)
	if err != nil {
		log.Fatal("Integration credentials", zap.Error(err))
	}
	if err = integrationsSvc.EnsureIndexes(ctx); err != nil {
		log.Fatal("Integration indexes", zap.Error(err))
	}
	integrationsHandler := integrations.NewHandler(integrationsSvc)
	integrationsStopped := make(chan struct{})
	go func() { defer close(integrationsStopped); integrationsSvc.RunScheduler(ctx) }()
	eventsHandler := events.NewHandler(eventsSvc)
	casesHandler := cases.NewHandler(casesSvc)
	projectsHandler := projects.NewHandler(projectsSvc)
	securityHandler := security.NewHandler(securitySvc)
	sensorsHandler := sensors.NewHandler(sensorsSvc)
	militaryHandler := military.NewHandler(militarySvc)
	aiHandler := ai.NewHandler(aiSvc)
	monitoringHandler := monitoring.NewHandler(monitoringSvc, monitoringHist, db)
	configured := func(value string) string {
		if value == "" {
			return "not_configured"
		}
		return "configured"
	}
	integrationStatus := map[string]string{"AI": configured(cfg.AIProvider), "SMTP": configured(cfg.SMTPHost), "Telegram": configured(cfg.TelegramBotToken), "OCR": configured(cfg.TesseractPath), "Sensors": "simulated"}
	if cfg.AIProvider == "off" {
		integrationStatus["AI"] = "not_configured"
	}
	agentHandler := remoteagent.NewHandler(agentSvc)
	alertsHandler := alerts.NewHandler(alertsSvc)
	analyticsHandler := analytics.NewHandler(analyticsSvc)
	pentestHandler := pentest.NewHandler(pentestSvc)
	attachHandler := attachments.NewHandler(attachSvc)

	// Forensics (Crypto + Voice)
	cryptoSvc := forensics.NewCryptoForensicsService(db, log)
	_ = cryptoSvc.EnsureIndexes(ctx)
	voiceSvc := forensics.NewVoiceForensicsService(db, log)
	forensicsHandler := forensics.NewHandler(cryptoSvc, voiceSvc)

	// Telecom & BTS
	telecomSvc := telecom.NewTelecomService(db, log)
	_ = telecomSvc.EnsureIndexes(ctx)
	telecomHandler := telecom.NewHandler(telecomSvc)

	// War Room (Multiplayer Investigation)
	warroomSvc := collaboration.NewWarRoomService(db, log)
	_ = warroomSvc.EnsureIndexes(ctx)
	warroomHandler := collaboration.NewHandler(warroomSvc)

	// Flight & Drone Telemetry
	flightDroneSvc := flightdrone.NewFlightDroneService(db, log)
	_ = flightDroneSvc.EnsureIndexes(ctx)
	flightDroneHandler := flightdrone.NewHandler(flightDroneSvc)

	// Deep OSINT
	osintSvc := osint.NewOSINTService(db, log)
	osintHandler := osint.NewHandler(osintSvc)

	// Field Officer & Offline Sync
	fieldSvc := field.NewFieldOfficerService(db, log)
	fieldHandler := field.NewHandler(fieldSvc)

	workflowSvc := workflow.NewService(db, casesSvc, log)
	workflowHandler := workflow.NewHandler(workflowSvc)
	workspaceSvc := workspace.NewService(db, casesSvc, attachSvc, log)
	workspaceSvc.SetAI(aiSvc)
	workspaceSvc.ConfigureDelivery(workspace.DeliveryConfig{Email: emailSender, TelegramBotToken: cfg.TelegramBotToken, AppBaseURL: cfg.AppBaseURL})
	if err := workspaceSvc.EnsureIndexes(ctx); err != nil {
		log.Fatal("Workspace indexes", zap.Error(err))
	}
	workspaceStopped := make(chan struct{})
	go func() { defer close(workspaceStopped); workspaceSvc.Run(ctx) }()
	workspaceHandler := workspace.NewHandler(workspaceSvc)
	savedSearchHandler := savedsearch.NewHandler(savedSearchSvc)

	// 7. Setup Router
	if cfg.IsProduction() {
		gin.SetMode(gin.ReleaseMode)
	} else {
		gin.SetMode(gin.DebugMode)
	}
	r := gin.New()
	r.Use(telemetry.Middleware())
	r.Use(requestMetrics.Middleware())
	r.Use(gin.Recovery())
	r.Use(logger.Middleware(log))
	r.Use(mw.SecurityHeaders())
	// 1 MiB — largest legit JSON body is an AI chat history — except the two
	// file-upload routes, which need real headroom for actual attachments.
	r.Use(mw.BodySizeLimit(1<<20, map[string]int64{
		"/api/v1/entities/:id/attachments": attachments.MaxUploadBodyBytes,
		"/api/v1/cases/:id/attachments":    attachments.MaxUploadBodyBytes,
		"/api/v1/entities/import/preview":  6 << 20,
		"/api/v1/entities/import/inspect":  6 << 20,
	}))
	// Loopback/private-LAN origins are only auto-allowed outside production.
	r.Use(mw.CORS(cfg.CORSOrigins, !cfg.IsProduction()))
	// High-performance gzip response compression with zero-alloc sync.Pool.
	// Automatically reduces large payloads (graph views, entity exports, CDRs) by up to 80%.
	r.Use(mw.Gzip())
	// Global IP-based rate limit: 300 requests per minute per client IP.
	// This is a defence-in-depth layer on top of the per-endpoint login-lockout
	// and forgot-password throttles (pkg/middleware/rate_limit.go).
	// Exempt /health so monitoring probes are never throttled.
	r.Use(mw.GlobalRateLimit(300, time.Minute))

	// Public routes
	// csrfProtect guards these too, not just the authenticated group below:
	// login/forgot-password/reset-password don't need a cookie to attack
	// (forced/login CSRF), so they need the same Origin/Content-Type gate
	// even though they're pre-auth.
	csrfProtect := mw.CSRFProtect(cfg.CORSOrigins, !cfg.IsProduction())
	v1 := r.Group("/api/v1")
	{
		authGroup := v1.Group("/auth", csrfProtect)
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
		status := "ok"
		httpStatus := http.StatusOK
		if err := db.Client().Ping(pingCtx, nil); err != nil {
			dbStatus = "down"
			status = "degraded"
			httpStatus = http.StatusServiceUnavailable
		}

		c.JSON(httpStatus, gin.H{
			"status":         status,
			"db":             dbStatus,
			"uptime_seconds": int64(time.Since(startTime).Seconds()),
		})
	})

	// Authenticated routes
	authMW := mw.Auth(cfg.JWTSecret)
	activeSessionMW := mw.ActiveSession(authSvc)
	v1Auth := r.Group("/api/v1", authMW, activeSessionMW, csrfProtect, audit.Middleware(auditSvc), accesscontrol.CorePermissions(rbacSvc))
	{
		v1Auth.POST("/auth/logout", authHandler.Logout)
		v1Auth.GET("/auth/me", authHandler.Me)
		v1Auth.POST("/auth/change-password", authHandler.ChangePassword)
		v1Auth.POST("/auth/mfa/enroll", authHandler.EnrollMFA)
		v1Auth.POST("/auth/mfa/verify", authHandler.VerifyMFA)
		v1Auth.POST("/auth/mfa/disable", authHandler.DisableMFA)
		v1Auth.GET("/auth/sessions", authHandler.ListSessions)
		v1Auth.POST("/auth/sessions/revoke-others", authHandler.RevokeOtherSessions)
		v1Auth.DELETE("/auth/sessions/:id", authHandler.RevokeSession)

		// Users
		userAdminMW := mw.RequireRole("admin")
		v1Auth.GET("/integrations", userAdminMW, integrationsHandler.List)
		v1Auth.GET("/integrations/gateways", userAdminMW, integrationsHandler.ListGateways)
		v1Auth.POST("/integrations/gateways/preview", userAdminMW, integrationsHandler.PreviewGateway)
		operationsHandler.Register(v1Auth, userAdminMW)
		v1Auth.POST("/integrations", userAdminMW, integrationsHandler.Create)
		v1Auth.PATCH("/integrations/:id", userAdminMW, integrationsHandler.Enabled)
		v1Auth.POST("/integrations/:id/rotate-token", userAdminMW, integrationsHandler.Rotate)
		v1Auth.POST("/integrations/:id/sync", userAdminMW, integrationsHandler.Pull)
		v1Auth.PUT("/integrations/:id/schedule", userAdminMW, integrationsHandler.Schedule)
		v1Auth.GET("/integrations/:id/runs", userAdminMW, integrationsHandler.Runs)
		v1Auth.GET("/users", userAdminMW, usersHandler.List)
		v1Auth.POST("/users", userAdminMW, usersHandler.Create)
		v1Auth.GET("/users/:id", usersHandler.GetByID)
		v1Auth.PATCH("/users/:id", userAdminMW, usersHandler.Update)
		v1Auth.DELETE("/users/:id", userAdminMW, usersHandler.Delete)
		v1Auth.POST("/users/:id/suspend", userAdminMW, usersHandler.Suspend)
		v1Auth.POST("/users/:id/activate", userAdminMW, usersHandler.Activate)

		// RBAC & ABAC
		v1Auth.GET("/roles", rbacHandler.ListRoles)
		v1Auth.POST("/roles", userAdminMW, rbacHandler.CreateRole)
		v1Auth.GET("/permissions", rbacHandler.ListPermissions)
		v1Auth.POST("/roles/:id/permissions", userAdminMW, rbacHandler.AssignPermissions)
		v1Auth.POST("/security/abac/evaluate", rbacHandler.EvaluateABAC)

		// Audit Logs — admin only: they expose every user's actions and IPs.
		v1Auth.GET("/audit", userAdminMW, auditHandler.List)
		v1Auth.GET("/audit/export", userAdminMW, auditHandler.Export)
		v1Auth.GET("/audit/verify", userAdminMW, auditHandler.Verify)

		// Entities & Relationships
		v1Auth.GET("/entities", entitiesHandler.ListEntities)
		v1Auth.GET("/entities/quality", userAdminMW, entitiesHandler.QualityOverview)
		v1Auth.GET("/entity-merges", userAdminMW, entitiesHandler.MergeHistory)
		v1Auth.POST("/entity-merges/:id/undo", userAdminMW, entitiesHandler.UndoMerge)
		v1Auth.POST("/entities/:id/merge", userAdminMW, entitiesHandler.MergeEntity)
		v1Auth.POST("/entities", entitiesHandler.CreateEntity)
		v1Auth.GET("/entities/export.csv", entitiesHandler.ExportCSV)
		entityRead := entitiesHandler.Access(false)
		entityWrite := entitiesHandler.Access(true)
		v1Auth.GET("/entities/:id", entityRead, entitiesHandler.GetEntity)
		v1Auth.GET("/entities/:id/resolution-candidates", entityRead, entitiesHandler.ResolutionCandidates)
		v1Auth.PUT("/entities/:id", entityWrite, entitiesHandler.UpdateEntity)
		v1Auth.DELETE("/entities/:id", entityWrite, entitiesHandler.DeleteEntity)
		v1Auth.POST("/entities/relationship", entitiesHandler.CreateRelationship)
		v1Auth.DELETE("/entities/relationship/:id", entitiesHandler.DeleteRelationship)
		v1Auth.POST("/entities/import/preview", userAdminMW, entitiesHandler.PreviewImport)
		v1Auth.POST("/entities/import/inspect", userAdminMW, entitiesHandler.InspectImport)
		v1Auth.GET("/entities/import/profiles", userAdminMW, entitiesHandler.ImportProfiles)
		v1Auth.POST("/entities/import/profiles", userAdminMW, entitiesHandler.SaveImportProfile)
		v1Auth.DELETE("/entities/import/profiles/:profileId", userAdminMW, entitiesHandler.DeleteImportProfile)
		v1Auth.POST("/entities/import/jobs", userAdminMW, jobsHandler.SubmitImport)
		v1Auth.POST("/entities/export/jobs", userAdminMW, jobsHandler.SubmitExport)
		v1Auth.GET("/jobs/:id", jobsHandler.Get)
		v1Auth.GET("/jobs", jobsHandler.List)
		v1Auth.POST("/jobs/:id/cancel", jobsHandler.Cancel)
		v1Auth.GET("/jobs/:id/download", userAdminMW, jobsHandler.Download)
		v1Auth.GET("/entities/:id/attachments", entityRead, attachHandler.List(attachments.SubjectEntity))
		v1Auth.GET("/entities/:id/attachments/search-text", entityRead, attachHandler.SearchText(attachments.SubjectEntity))
		v1Auth.POST("/entities/:id/attachments", entityWrite, attachHandler.Upload(attachments.SubjectEntity))
		v1Auth.GET("/entities/:id/attachments/:attachmentId/verify", entityRead, attachHandler.Verify(attachments.SubjectEntity))
		v1Auth.GET("/entities/:id/attachments/:attachmentId/text", entityRead, attachHandler.Text(attachments.SubjectEntity))
		v1Auth.POST("/entities/:id/attachments/:attachmentId/extract-text", entityWrite, attachHandler.ExtractText(attachments.SubjectEntity))
		v1Auth.GET("/entities/:id/attachments/:attachmentId", entityRead, attachHandler.Download(attachments.SubjectEntity))
		v1Auth.DELETE("/entities/:id/attachments/:attachmentId", entityWrite, attachHandler.Delete(attachments.SubjectEntity))
		v1Auth.POST("/graph/expand", entitiesHandler.Expand)
		v1Auth.POST("/graph/path", entitiesHandler.FindPath)
		v1Auth.GET("/entities/:id/report", entityRead, entitiesHandler.GetReport)
		v1Auth.GET("/entities/:id/report/pdf", entityRead, entitiesHandler.GetReportPDF)
		v1Auth.GET("/entities/:id/report/csv", entityRead, entitiesHandler.GetReportCSV)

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
		v1Auth.POST("/sensors/lpr/recognize", sensorsHandler.RecognizePlate)
		v1Auth.POST("/sensors/face/match", sensorsHandler.MatchFace)
		v1Auth.GET("/sensors", sensorsHandler.List)
		v1Auth.GET("/sensors/:id", sensorsHandler.Get)
		v1Auth.GET("/sensors/:id/stream", sensorsHandler.Stream)
		v1Auth.GET("/sensors/:id/snapshot", sensorsHandler.Snapshot)
		v1Auth.POST("/sensors/:id/ingest", sensorsHandler.Ingest)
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
		v1Auth.POST("/ai/proposals/:proposalId/decision", aiHandler.ReviewProposal)

		// Cases
		v1Auth.GET("/cases", casesHandler.List)
		v1Auth.GET("/cases/page", casesHandler.Page)
		v1Auth.POST("/cases", casesHandler.Create)
		v1Auth.GET("/cases/export.csv", casesHandler.ExportCSV)
		caseRead := casesHandler.Access(false)
		caseWrite := casesHandler.Access(true)
		v1Auth.GET("/cases/:id", caseRead, casesHandler.Get)
		v1Auth.PATCH("/cases/:id", caseWrite, casesHandler.Update)
		v1Auth.POST("/cases/:id/ai/agents/run", caseWrite, aiHandler.RunSpecialistAgent)
		v1Auth.GET("/cases/:id/ai/proposals", caseRead, aiHandler.ListProposals)
		v1Auth.DELETE("/cases/:id", caseWrite, casesHandler.Delete)
		v1Auth.GET("/cases/:id/entities", caseRead, casesHandler.GetEntities)
		v1Auth.POST("/cases/:id/entities", caseWrite, casesHandler.AddEntity)
		v1Auth.DELETE("/cases/:id/entities/:entity_id", caseWrite, casesHandler.RemoveEntity)
		v1Auth.GET("/cases/:id/report", caseRead, casesHandler.GetReport)
		v1Auth.GET("/cases/:id/report/pdf", caseRead, casesHandler.GetReportPDF)
		v1Auth.GET("/cases/:id/report/csv", caseRead, casesHandler.GetReportCSV)
		v1Auth.GET("/cases/:id/attachments", caseRead, attachHandler.List(attachments.SubjectCase))
		v1Auth.GET("/cases/:id/attachments/search-text", caseRead, attachHandler.SearchText(attachments.SubjectCase))
		v1Auth.POST("/cases/:id/attachments", caseWrite, attachHandler.Upload(attachments.SubjectCase))
		v1Auth.GET("/cases/:id/attachments/:attachmentId/verify", caseRead, attachHandler.Verify(attachments.SubjectCase))
		v1Auth.GET("/cases/:id/attachments/:attachmentId/text", caseRead, attachHandler.Text(attachments.SubjectCase))
		v1Auth.POST("/cases/:id/attachments/:attachmentId/extract-text", caseWrite, attachHandler.ExtractText(attachments.SubjectCase))
		v1Auth.GET("/cases/:id/attachments/:attachmentId", caseRead, attachHandler.Download(attachments.SubjectCase))
		v1Auth.DELETE("/cases/:id/attachments/:attachmentId", caseWrite, attachHandler.Delete(attachments.SubjectCase))
		v1Auth.GET("/cases/:id/tasks", caseRead, workflowHandler.List)
		v1Auth.POST("/cases/:id/tasks", workflowHandler.Create)
		v1Auth.PATCH("/cases/:id/tasks/:taskId", workflowHandler.Update)
		v1Auth.POST("/cases/:id/tasks/:taskId/transition", workflowHandler.Transition)

		workspaceHandler.Register(v1Auth)

		// Projects (groups multiple Cases)
		v1Auth.GET("/projects", projectsHandler.List)
		v1Auth.POST("/projects", projectsHandler.Create)
		v1Auth.GET("/projects/:id", projectsHandler.Get)
		v1Auth.PATCH("/projects/:id", projectsHandler.Update)
		v1Auth.DELETE("/projects/:id", projectsHandler.Delete)
		v1Auth.GET("/projects/:id/cases", projectsHandler.GetCases)
		v1Auth.POST("/projects/:id/cases", projectsHandler.AddCase)
		v1Auth.DELETE("/projects/:id/cases/:case_id", projectsHandler.RemoveCase)
		v1Auth.GET("/projects/:id/members", projectsHandler.ListMembers)
		v1Auth.GET("/projects/:id/member-candidates", projectsHandler.ListMemberCandidates)
		v1Auth.POST("/projects/:id/members", projectsHandler.AddMember)
		v1Auth.DELETE("/projects/:id/members/:user_id", projectsHandler.RemoveMember)

		// Security (SIEM)
		v1Auth.GET("/security/dashboard", securityHandler.GetDashboard)
		v1Auth.GET("/security/incidents", securityHandler.ListIncidents)
		v1Auth.GET("/security/incidents/:id", securityHandler.GetIncident)
		v1Auth.POST("/security/incidents/:id/resolve", userAdminMW, securityHandler.ResolveIncident)
		v1Auth.PATCH("/security/incidents/:id/status", userAdminMW, securityHandler.UpdateIncidentStatus)
		v1Auth.POST("/security/incidents/:id/assign", userAdminMW, securityHandler.AssignIncident)
		v1Auth.GET("/security/vulnerabilities", securityHandler.ListVulnerabilities)
		v1Auth.PATCH("/security/vulnerabilities/:id", userAdminMW, securityHandler.UpdateVulnerabilityStatus)
		v1Auth.GET("/security/network-map", securityHandler.GetAttackMap)
		v1Auth.GET("/security/blocklist", securityHandler.ListBlocklist)
		v1Auth.POST("/security/blocklist", userAdminMW, securityHandler.AddToBlocklist)
		v1Auth.DELETE("/security/blocklist/:id", userAdminMW, securityHandler.RemoveFromBlocklist)

		// Monitoring
		v1Auth.GET("/monitoring/operations", userAdminMW, monitoring.OperationsHandler(db, requestMetrics, integrationStatus))
		v1Auth.GET("/monitoring/metrics", monitoringHandler.GetMetrics)
		v1Auth.GET("/monitoring/metrics/history", monitoringHandler.GetMetricsHistory)
		v1Auth.GET("/monitoring/services", monitoringHandler.GetServices)
		v1Auth.GET("/monitoring/data-sources", monitoringHandler.GetDataSources)

		// Remote Agents
		v1Auth.GET("/agents", agentHandler.ListAgents)
		v1Auth.GET("/agents/:id", agentHandler.GetAgent)
		v1Auth.POST("/agents/:id/command", userAdminMW, agentHandler.CreateCommand)
		v1Auth.GET("/agents/:id/commands", agentHandler.ListCommands)

		// Watchlist + Alerts engine
		v1Auth.GET("/watchlist", alertsHandler.ListWatchlist)
		v1Auth.GET("/saved-searches", savedSearchHandler.List)
		v1Auth.POST("/saved-searches", savedSearchHandler.Create)
		v1Auth.DELETE("/saved-searches/:id", savedSearchHandler.Delete)
		v1Auth.PATCH("/saved-searches/:id/alerts", savedSearchHandler.SetAlerts)
		v1Auth.POST("/watchlist", alertsHandler.AddWatchlist)
		v1Auth.DELETE("/watchlist/:id", alertsHandler.DeleteWatchlist)
		v1Auth.GET("/alerts", alertsHandler.ListAlerts)
		v1Auth.PATCH("/alerts/:id/ack", alertsHandler.AckAlert)
		v1Auth.PATCH("/alerts/:id/state", alertsHandler.ChangeAlertState)
		v1Auth.PATCH("/alerts/:id/assign", alertsHandler.AssignAlert)
		// Alert rules — admin only (static routes before /alerts/:id/ack would
		// collide if ordered after it; gin's router handles this fine either
		// way, but /alerts/rules is registered here for readability).
		v1Auth.GET("/alerts/rules", userAdminMW, alertsHandler.ListRules)
		v1Auth.POST("/alerts/rules", userAdminMW, alertsHandler.CreateRule)
		v1Auth.PUT("/alerts/rules/:id", userAdminMW, alertsHandler.UpdateRule)
		v1Auth.DELETE("/alerts/rules/:id", userAdminMW, alertsHandler.DeleteRule)

		// AI pattern detection — computed server-side, on request
		v1Auth.GET("/analytics/patterns", analyticsHandler.GetPatterns)

		// Pentest / red-team simulation — internal-only, synthetic scans
		// against our own documented attack surface (see internal/pentest
		// package doc). Read is available to any authenticated user;
		// triggering a scan or changing a finding's status is admin-only.
		v1Auth.GET("/pentest/dashboard", pentestHandler.GetDashboard)
		v1Auth.GET("/pentest/scans", pentestHandler.ListScans)
		v1Auth.GET("/pentest/scans/:id", pentestHandler.GetScan)
		v1Auth.POST("/pentest/scans", userAdminMW, pentestHandler.CreateScan)
		v1Auth.POST("/pentest/dependency-scan", userAdminMW, pentestHandler.CreateDependencyAuditScan)
		v1Auth.GET("/pentest/findings", pentestHandler.ListFindings)
		v1Auth.PATCH("/pentest/findings/:id/status", userAdminMW, pentestHandler.UpdateFindingStatus)
		// Passive header check is the only pentest route that makes a real
		// outbound network call — admin-only, same as triggering a scan.
		v1Auth.POST("/pentest/passive-check", userAdminMW, pentestHandler.PassiveCheck)
		v1Auth.GET("/pentest/whitehat-audit", pentestHandler.WhiteHatAudit)
		v1Auth.POST("/pentest/whitehat-audit", userAdminMW, pentestHandler.WhiteHatAudit)

		// Crypto & Voice Forensics
		v1Auth.GET("/forensics/crypto/trace", forensicsHandler.TraceCrypto)
		v1Auth.POST("/forensics/crypto/ingest", userAdminMW, forensicsHandler.IngestCryptoTxs)
		v1Auth.POST("/forensics/crypto/seed-demo", userAdminMW, forensicsHandler.SeedScenario)
		v1Auth.POST("/forensics/voice/keyword-scan", forensicsHandler.ScanKeywords)
		v1Auth.POST("/forensics/voice/match-voiceprint", forensicsHandler.MatchVoiceprint)

		// Telecom CDR & BTS Triangulation
		v1Auth.POST("/telecom/cdr/ingest", userAdminMW, telecomHandler.IngestCDR)
		v1Auth.POST("/telecom/seed-demo", userAdminMW, telecomHandler.SeedDemo)
		v1Auth.POST("/telecom/bts/geofence-dump", telecomHandler.GeoFenceDump)
		v1Auth.GET("/telecom/anomalies/sim-swaps", telecomHandler.SIMSwaps)
		v1Auth.GET("/telecom/contacts/top", telecomHandler.TopContacts)

		// War Room / Detective Corkboard
		v1Auth.GET("/cases/:id/warroom/board", warroomHandler.GetBoard)
		v1Auth.PUT("/cases/:id/warroom/board", caseWrite, warroomHandler.SaveBoard)
		v1Auth.GET("/cases/:id/warroom/presence", warroomHandler.GetPresence)
		v1Auth.POST("/cases/:id/warroom/presence", warroomHandler.UpdatePresence)

		// Flight ADS-B & Drone Telemetry
		v1Auth.POST("/telemetry/flights/ingest", userAdminMW, flightDroneHandler.IngestADSB)
		v1Auth.POST("/telemetry/flights/seed-demo", userAdminMW, flightDroneHandler.SeedDemo)
		v1Auth.GET("/telemetry/flights/live", flightDroneHandler.LiveFlights)

		// Deep OSINT Profiler
		v1Auth.POST("/osint/profile", osintHandler.Profile)

		// Field Officer & Offline Sync
		v1Auth.POST("/field/fast-check", fieldHandler.FastCheck)
		v1Auth.GET("/field/sync-bundle", fieldHandler.SyncBundle)
	}

	// WebSocket handler uses the HttpOnly access cookie and verifies the live
	// server-side session before upgrading, so revoked sessions cannot retain
	// a WebSocket connection on a newly attempted handshake.
	r.GET("/ws", mw.WSAuth(cfg.JWTSecret), activeSessionMW, wsHub.ServeWS)
	r.POST("/api/integrations/:id/ingest", integrationsHandler.Webhook)

	srv := &http.Server{
		Addr:              ":" + cfg.Port,
		Handler:           r,
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       60 * time.Second,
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
	select {
	case <-operationsStopped:
	case <-time.After(10 * time.Second):
		log.Warn("Operations shutdown timed out")
	}
	select {
	case <-integrationsStopped:
	case <-time.After(5 * time.Second):
		log.Warn("Integration scheduler shutdown timed out")
	}
	select {
	case <-jobsStopped:
	case <-time.After(15 * time.Second):
		log.Warn("Job worker shutdown timed out")
	}
	select {
	case <-workspaceStopped:
	case <-time.After(5 * time.Second):
		log.Warn("Workspace reminder shutdown timed out")
	}
}
