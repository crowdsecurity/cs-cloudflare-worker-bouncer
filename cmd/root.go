package cmd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/crowdsecurity/crowdsec/pkg/apiclient"
	"github.com/crowdsecurity/crowdsec/pkg/models"
	csbouncer "github.com/crowdsecurity/go-cs-bouncer"
	"github.com/crowdsecurity/go-cs-lib/version"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	io_prometheus_client "github.com/prometheus/client_model/go"
	log "github.com/sirupsen/logrus"
	"golang.org/x/sync/errgroup"

	"github.com/crowdsecurity/crowdsec-cloudflare-worker-bouncer/pkg/cfg"
	cf "github.com/crowdsecurity/crowdsec-cloudflare-worker-bouncer/pkg/cloudflare"
	"github.com/crowdsecurity/crowdsec-cloudflare-worker-bouncer/pkg/metrics"
)

const (
	DEFAULT_CONFIG_PATH = "/etc/crowdsec/bouncers/crowdsec-cloudflare-worker-bouncer.yaml"
	name                = "crowdsec-cloudflare-worker-bouncer"
)

type metricsHandler struct {
	cfManagers []*cf.CloudflareAccountManager
}

func getLabelValue(labels []*io_prometheus_client.LabelPair, key string) string {

	for _, label := range labels {
		if label.GetName() == key {
			return label.GetValue()
		}
	}

	return ""
}

func (m *metricsHandler) metricsUpdater(met *models.RemediationComponentsMetrics, updateInterval time.Duration) {
	for _, manager := range m.cfManagers {
		err := manager.UpdateMetrics()
		if err != nil {
			log.Errorf("unable to update metrics for account %s: %s", manager.AccountCfg.Name, err)
		}
	}

	promMetrics, err := prometheus.DefaultGatherer.Gather()

	if err != nil {
		log.Errorf("unable to gather prometheus metrics: %s", err)
		return
	}

	met.Metrics = append(met.Metrics, &models.DetailedMetrics{
		Meta: &models.MetricsMeta{
			UtcNowTimestamp:   new(time.Now().Unix()),
			WindowSizeSeconds: new(int64(updateInterval.Seconds())),
		},
		Items: make([]*models.MetricsDetailItem, 0),
	})

	for _, metricFamily := range promMetrics {
		for _, metric := range metricFamily.GetMetric() {
			switch metricFamily.GetName() {
			case metrics.ActiveDecisionsMetricName:
				//We send the absolute value, as it makes no sense to try to sum them crowdsec side
				labels := metric.GetLabel()
				value := metric.GetGauge().GetValue()
				origin := getLabelValue(labels, "origin")
				ipType := getLabelValue(labels, "ip_type")
				account := getLabelValue(labels, "account")
				remediation := getLabelValue(labels, "remediation")
				log.Debugf("Sending active decisions for %s %s %s %s| current value: %f", origin, ipType, remediation, account, value)
				met.Metrics[0].Items = append(met.Metrics[0].Items, &models.MetricsDetailItem{
					Name:  new("active_decisions"),
					Value: new(value),
					Labels: map[string]string{
						"origin":      origin,
						"ip_type":     ipType,
						"account":     account,
						"remediation": remediation,
					},
					Unit: new("ip"),
				})
			case metrics.BlockedRequestMetricName:
				labels := metric.GetLabel()
				value := metric.GetGauge().GetValue()
				origin := getLabelValue(labels, "origin")
				ipType := getLabelValue(labels, "ip_type")
				account := getLabelValue(labels, "account")
				remediation := getLabelValue(labels, "remediation")
				key := origin + ipType + account + remediation
				log.Debugf("Sending dropped bytes for %s %s %s %s %f | current value: %f | previous value: %f\n", origin, ipType, remediation, account, value-metrics.LastBlockedRequestValue[key], value, metrics.LastBlockedRequestValue[key])
				met.Metrics[0].Items = append(met.Metrics[0].Items, &models.MetricsDetailItem{
					Name:  new("dropped"),
					Value: new(value - metrics.LastBlockedRequestValue[key]),
					Labels: map[string]string{
						"origin":      origin,
						"ip_type":     ipType,
						"account":     account,
						"remediation": remediation,
					},
					Unit: new("request"),
				})
				metrics.LastBlockedRequestValue[key] = value
			case metrics.ProcessedRequestMetricName:
				labels := metric.GetLabel()
				value := metric.GetGauge().GetValue()
				ipType := getLabelValue(labels, "ip_type")
				account := getLabelValue(labels, "account")
				key := ipType + account
				log.Debugf("Sending processed packets for %s %s %f | current value: %f | previous value: %f\n", ipType, account, value-metrics.LastProcessedRequestValue[key], value, metrics.LastProcessedRequestValue[key])
				met.Metrics[0].Items = append(met.Metrics[0].Items, &models.MetricsDetailItem{
					Name:  new("processed"),
					Value: new(value - metrics.LastProcessedRequestValue[key]),
					Labels: map[string]string{
						"ip_type": ipType,
						"account": account,
					},
					Unit: new("request"),
				})
				metrics.LastProcessedRequestValue[key] = value
			}
		}
	}
}

// computeMetricsHandler is a pass-through. UpdateMetrics is driven solely by
// metricsUpdater on the csbouncer push schedule; polling AE from the scrape
// path too would give two callers one shared lastMetricsPoll cursor and couple
// scrape latency to AE API latency.
func (*metricsHandler) computeMetricsHandler(next http.Handler) http.Handler {
	return next
}

func cleanUp(managers []*cf.CloudflareAccountManager, c context.CancelFunc, ctx context.Context) {
	var g errgroup.Group
	c()
	<-ctx.Done()
	for _, m := range managers {
		manager := m
		manager.Ctx = context.Background()
		g.Go(func() error {
			return manager.CleanUpExistingWorkers()
		})
	}
	if err := g.Wait(); err != nil {
		log.Fatal(err)
	}
}

// errSignalShutdown is the cause of the shutdown requested by SIGTERM or SIGINT.
var errSignalShutdown = errors.New("signal shutdown")

// shutdownError returns nil when ctx was canceled because of a termination signal,
// which is a normal stop, and ctx.Err() for any other reason.
func shutdownError(ctx context.Context) error {
	if errors.Is(context.Cause(ctx), errSignalShutdown) {
		log.Info("Received shutdown signal, exiting gracefully")
		return nil
	}
	return ctx.Err()
}

func HandleSignals(ctx context.Context) error {
	signalChan := make(chan os.Signal, 1)
	signal.Notify(signalChan, syscall.SIGTERM, syscall.SIGINT, os.Interrupt)

	select {
	case s := <-signalChan:
		switch s {
		case syscall.SIGTERM, syscall.SIGINT:
			return errSignalShutdown
		}
	case <-ctx.Done():
		return ctx.Err()
	}
	return nil
}

func normalizeDecisions(decisions []*models.Decision) []*models.Decision {
	for i := range decisions {
		*decisions[i].Value = strings.ToLower(*decisions[i].Value)
		*decisions[i].Scope = strings.ToLower(*decisions[i].Scope)
		*decisions[i].Type = strings.ToLower(*decisions[i].Type)
	}
	return decisions
}

func getConfigFromPath(configPath string) (*cfg.BouncerConfig, error) {
	configBytes, err := cfg.MergedConfig(configPath)
	if err != nil {
		return nil, fmt.Errorf("unable to read config file: %w", err)
	}

	conf, err := cfg.NewConfig(bytes.NewReader(configBytes))
	if err != nil {
		return nil, fmt.Errorf("unable to parse config: %w", err)
	}
	return conf, nil
}

func CloudflareManagersFromConfig(ctx context.Context, config cfg.CloudflareConfig) ([]*cf.CloudflareAccountManager, error) {
	cfManagers := make([]*cf.CloudflareAccountManager, 0, len(config.Accounts))
	for _, accountCfg := range config.Accounts {
		manager, err := cf.NewCloudflareManager(ctx, accountCfg, &config.Worker)
		if err != nil {
			return nil, fmt.Errorf("unable to create cloudflare manager: %w", err)
		}
		cfManagers = append(cfManagers, manager)
	}
	return cfManagers, nil
}

func handleConfigTokens(configTokens, configOutputPath, configPath string) error {
	cfgTokenString, err := cfg.ConfigTokens(configTokens, configPath)
	if err != nil {
		return err
	}
	if configOutputPath != "" {
		err := os.WriteFile(configOutputPath, []byte(cfgTokenString), 0o664)
		if err != nil {
			return err
		}
		log.Printf("Config successfully generated in %s", configOutputPath)
	} else {
		fmt.Fprint(os.Stdout, cfgTokenString)
	}
	return nil
}

func deployInfraForManagers(g *errgroup.Group, cfManagers []*cf.CloudflareAccountManager, deleteOnly, setupAutonomous bool, crowdSecConfig cfg.CrowdSecConfig, cronSchedule string) {
	for _, cfManager := range cfManagers {
		manager := cfManager
		g.Go(func() error {
			err := manager.CleanUpExistingWorkers()
			if err != nil {
				return fmt.Errorf("unable to cleanup existing workers: %w for account %s", err, manager.AccountCfg.Name)
			}
			if deleteOnly {
				return nil
			}
			if err := manager.DeployInfra(); err != nil {
				return fmt.Errorf("unable to deploy infra: %w for account %s", err, manager.AccountCfg.Name)
			}
			log.Infof("Successfully deployed infra for account %s", manager.AccountCfg.Name)

			// Deploy decisions sync worker if autonomous setup (-S flag)
			if setupAutonomous {
				log.Infof("Autonomous setup mode, deploying decisions sync worker for account %s", manager.AccountCfg.Name)
				if err := manager.DeployDecisionsSyncWorker(crowdSecConfig, cronSchedule); err != nil {
					return fmt.Errorf("unable to deploy decisions sync worker: %w for account %s", err, manager.AccountCfg.Name)
				}
				// Setup Turnstile widgets (without rotation, as there's no long-running process)
				if _, err := manager.SetupTurnstile(); err != nil {
					return fmt.Errorf("unable to setup turnstile: %w for account %s", err, manager.AccountCfg.Name)
				}
			}

			return nil
		})
	}
}

// ExecuteOptions holds configuration options for the Execute function.
type ExecuteOptions struct {
	ConfigTokens     *string
	ConfigOutputPath *string
	ConfigPath       *string
	Ver              *bool
	TestConfig       *bool
	ShowConfig       *bool
	DeleteOnly       *bool
	SetupOnly        *bool
	SetupAutonomous  *bool
}

func Execute(opts ExecuteOptions) error {
	if opts.Ver != nil && *opts.Ver {
		fmt.Fprint(os.Stdout, version.FullString())
		return nil
	}

	if opts.ConfigPath == nil || *opts.ConfigPath == "" {
		opts.ConfigPath = new(string)
		*opts.ConfigPath = DEFAULT_CONFIG_PATH
	}

	if opts.ConfigTokens != nil && *opts.ConfigTokens != "" {
		outputPath := ""
		if opts.ConfigOutputPath != nil {
			outputPath = *opts.ConfigOutputPath
		}
		return handleConfigTokens(*opts.ConfigTokens, outputPath, *opts.ConfigPath)
	}

	conf, err := getConfigFromPath(*opts.ConfigPath)
	if err != nil {
		return err
	}
	if opts.ShowConfig != nil && *opts.ShowConfig {
		fmt.Fprintf(os.Stdout, "%+v", conf)
		return nil
	}

	csLAPI := &csbouncer.StreamBouncer{
		APIKey:         conf.CrowdSecConfig.CrowdSecLAPIKey,
		APIUrl:         conf.CrowdSecConfig.CrowdSecLAPIUrl,
		TickerInterval: conf.CrowdSecConfig.CrowdsecUpdateFrequencyYAML,
		UserAgent:      fmt.Sprintf("%s/%s", name, version.String()),
		Opts: apiclient.DecisionsStreamOpts{
			Scopes:                 "ip,range,as,country",
			ScenariosNotContaining: strings.Join(conf.CrowdSecConfig.ExcludeScenariosContaining, ","),
			ScenariosContaining:    strings.Join(conf.CrowdSecConfig.IncludeScenariosContaining, ","),
			Origins:                strings.Join(conf.CrowdSecConfig.OnlyIncludeDecisionsFrom, ","),
		},
		CertPath: conf.CrowdSecConfig.CertPath,
		KeyPath:  conf.CrowdSecConfig.KeyPath,
		CAPath:   conf.CrowdSecConfig.CAPath,
	}

	if (opts.TestConfig != nil && *opts.TestConfig) || (opts.SetupOnly == nil || !*opts.SetupOnly) || (opts.DeleteOnly == nil || !*opts.DeleteOnly) {
		if err := csLAPI.Init(); err != nil {
			return fmt.Errorf("unable to initialize crowdsec bouncer: %w", err)
		}
	}

	if opts.TestConfig != nil && *opts.TestConfig {
		log.Info("config is valid")
		return nil
	}

	rootCtx := context.Background()
	g, ctx := errgroup.WithContext(rootCtx)
	cfManagers, err := CloudflareManagersFromConfig(ctx, conf.CloudflareConfig)
	if err != nil {
		return err
	}

	isDeleteOnly := opts.DeleteOnly != nil && *opts.DeleteOnly
	isSetupAutonomous := opts.SetupAutonomous != nil && *opts.SetupAutonomous
	deployInfraForManagers(g, cfManagers, isDeleteOnly, isSetupAutonomous, conf.CrowdSecConfig, conf.CloudflareConfig.DecisionsSyncWorker.Cron)
	if err := g.Wait(); err != nil {
		return err
	}
	if opts.DeleteOnly != nil && *opts.DeleteOnly {
		return nil
	}
	log.Info("Successfully deployed infra for all accounts")
	if (opts.SetupOnly != nil && *opts.SetupOnly) || (opts.SetupAutonomous != nil && *opts.SetupAutonomous) {
		return nil
	}

	g, ctx = errgroup.WithContext(context.Background())
	ctx, cancel := context.WithCancel(ctx)
	for i, manager := range cfManagers {
		cfManagers[i].Ctx = ctx
		m := manager
		g.Go(func() error {
			if err := m.HandleTurnstile(); err != nil {
				return fmt.Errorf("unable to handle turnstile: %w", err)
			}
			return nil
		})
	}

	defer cleanUp(cfManagers, cancel, ctx)

	g.Go(func() error {
		return HandleSignals(ctx)
	})

	mHandler := metricsHandler{
		cfManagers: cfManagers,
	}

	metricsProvider, err := csbouncer.NewMetricsProvider(csLAPI.APIClient, name, mHandler.metricsUpdater, log.StandardLogger())
	if err != nil {
		return fmt.Errorf("unable to create metrics provider: %w", err)
	}

	g.Go(func() error {
		return metricsProvider.Run(ctx)
	})

	prometheus.MustRegister(csbouncer.TotalLAPICalls, csbouncer.TotalLAPIError, metrics.CloudflareAPICallsByAccount, metrics.TotalKeysByAccount,
		metrics.TotalActiveDecisions, metrics.TotalBlockedRequests, metrics.TotalProcessedRequests, metrics.AverageLatencyMs,
		metrics.TotalErrors)
	if conf.PrometheusConfig.Enabled {
		g.Go(func() error {
			http.Handle("/metrics", mHandler.computeMetricsHandler(promhttp.Handler()))
			return http.ListenAndServe(net.JoinHostPort(conf.PrometheusConfig.ListenAddress, conf.PrometheusConfig.ListenPort), nil)
		})
	}

	// Process decisions from CrowdSec LAPI
	g.Go(func() error {
		if err := csLAPI.Run(ctx); err != nil {
			return fmt.Errorf("crowdsec bouncer error: %w", err)
		}
		return errors.New("crowdsec bouncer stopped")
	})

	for {
		select {
		case <-ctx.Done():
			if err := shutdownError(ctx); err != nil {
				log.Warnf("context done: %s", err)
				return err
			}
			return nil
		case streamDecision := <-csLAPI.Stream:
			if streamDecision == nil {
				return errors.New("stream decision is nil")
			}
			streamDecision.Deleted = normalizeDecisions(streamDecision.Deleted)
			streamDecision.New = normalizeDecisions(streamDecision.New)
			if len(streamDecision.Deleted) > 0 {
				log.Infof("Received %d deleted decisions", len(streamDecision.Deleted))
			}
			if len(streamDecision.New) > 0 {
				log.Infof("Received %d new decisions", len(streamDecision.New))
			}
			mg := errgroup.Group{}
			for _, m := range cfManagers {
				manager := m
				mg.Go(func() error {
					if err := manager.ProcessDeletedDecisions(streamDecision.Deleted); err != nil {
						log.Errorf("account %s, unable to process deleted decisions: %s", manager.AccountCfg.Name, err)
						log.Error("The internal cache of the bouncer is now likely out of sync, and likely needs a restart")
						log.Error("If this error persists, please open an issue on https://github.com/crowdsecurity/cs-cloudflare-worker-bouncer/issues")
						return nil
					}
					if err := manager.ProcessNewDecisions(streamDecision.New); err != nil {
						log.Errorf("account %s, unable to process new decisions: %s", manager.AccountCfg.Name, err)
						log.Error("The internal cache of the bouncer is now likely out of sync, and likely needs a restart")
						log.Error("If this error persists, please open an issue on https://github.com/crowdsecurity/cs-cloudflare-worker-bouncer/issues")
						return nil
					}
					return nil
				})
			}
			if err := mg.Wait(); err != nil {
				if errors.Is(err, context.Canceled) {
					return nil
				}
				return err
			}
		}
	}
}
