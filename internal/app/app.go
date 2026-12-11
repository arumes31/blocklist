package app

import (
	"blocklist/internal/config"
	"blocklist/internal/repository"
	"blocklist/internal/service"
	"context"
	"fmt"

	"github.com/hibiken/asynq"
)

// Interfaces for App dependencies to allow mocking in tests
type WebhookServiceI interface {
	Close()
}

type GeoUpdaterI interface {
	Start()
	Close()
}

type SchedulerI interface {
	Start()
	Stop()
}

type App struct {
	Config                *config.Config
	RedisRepo             *repository.RedisRepository
	PgRepo                *repository.PostgresRepository
	AuthService           *service.AuthService
	IPService             *service.IPService
	WebhookService        *service.WebhookService
	MailService           *service.MailService
	ExternalSourceService *service.ExternalSourceService
	AccountLabels         *service.AccountLabels
	GeoUpdater            GeoUpdaterI
	Scheduler             SchedulerI
	RedisOpts             asynq.RedisClientOpt
}

func Bootstrap(cfg *config.Config) (*App, error) {
	retention := cfg.LogRetentionPolicy()
	if err := retention.Validate(); err != nil {
		return nil, fmt.Errorf("invalid log retention configuration: %w", err)
	}
	// Initialize Repositories
	redisRepo := repository.NewRedisRepository(cfg.RedisHost, cfg.RedisPort, cfg.RedisPassword, cfg.RedisDB)
	if err := redisRepo.GetClient().Ping(context.Background()).Err(); err != nil {
		return nil, fmt.Errorf("failed to connect to Redis: %w", err)
	}

	pgRepo, err := repository.NewPostgresRepository(cfg.PostgresURL, cfg.PostgresReadURL, cfg.AuditLogLimitPerIP, retention)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to Postgres: %w", err)
	}
	totpKey := cfg.TOTPEncryptionKey
	if totpKey == "" {
		totpKey = cfg.SecretKey
	}
	if err := pgRepo.SetTOTPKey(totpKey); err != nil {
		return nil, err
	}

	// Initialize Services
	authService := service.NewAuthService(pgRepo, redisRepo)
	ipService := service.NewIPService(cfg, redisRepo, pgRepo)

	redisOpts := asynq.RedisClientOpt{
		Addr:     fmt.Sprintf("%s:%d", cfg.RedisHost, cfg.RedisPort),
		Password: cfg.RedisPassword,
		DB:       cfg.RedisDB,
	}

	webhookService := service.NewWebhookService(pgRepo, cfg, redisOpts)
	geoUpdater := service.NewGeoIPService(cfg, redisOpts)
	scheduler := service.NewSchedulerService(redisRepo, pgRepo, cfg)
	mailService := service.NewMailService(cfg)
	externalSourceService := service.NewExternalSourceService(pgRepo, ipService)
	accountLabels := service.NewAccountLabels(pgRepo)

	// Link dependencies
	ipService.SetWebhookService(webhookService)
	ipService.SetMailService(mailService)
	ipService.SetAccountLabels(accountLabels)
	scheduler.SetIPService(ipService)
	scheduler.SetExternalSourceService(externalSourceService)

	return &App{
		Config:                cfg,
		RedisRepo:             redisRepo,
		PgRepo:                pgRepo,
		AuthService:           authService,
		IPService:             ipService,
		WebhookService:        webhookService,
		MailService:           mailService,
		ExternalSourceService: externalSourceService,
		AccountLabels:         accountLabels,
		GeoUpdater:            geoUpdater,
		Scheduler:             scheduler,
		RedisOpts:             redisOpts,
	}, nil
}

func (a *App) Close() {
	if a.Scheduler != nil {
		a.Scheduler.Stop()
	}
	if a.WebhookService != nil {
		a.WebhookService.Close()
	}
	if a.GeoUpdater != nil {
		a.GeoUpdater.Close()
	}
	if a.PgRepo != nil {
		_ = a.PgRepo.Close()
	}
	if a.RedisRepo != nil {
		_ = a.RedisRepo.Close()
	}
}
