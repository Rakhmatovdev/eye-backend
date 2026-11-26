package main

import (
	"context"
	"encoding/json"
	"flag"
	"go.uber.org/zap"
	"intelligence-platform/internal/ai"
	"intelligence-platform/pkg/config"
	"os"
	"time"
)

func main() {
	live := flag.Bool("live", false, "evaluate the configured provider with synthetic fixtures")
	output := flag.String("output", "", "save JSON report")
	flag.Parse()
	report := ai.ContractEvaluation()
	if *live {
		cfg, err := config.Load()
		if err != nil {
			panic(err)
		}
		service := ai.NewService(nil, zap.NewNop(), ai.Config{Provider: cfg.AIProvider, OllamaURL: cfg.OllamaURL, OllamaModel: cfg.OllamaModel, AnthropicAPIKey: cfg.AnthropicAPIKey, AnthropicModel: cfg.AnthropicModel})
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		report = service.EvaluateProvider(ctx)
	}
	data, _ := json.MarshalIndent(report, "", "  ")
	os.Stdout.Write(append(data, '\n'))
	if *output != "" {
		if err := os.WriteFile(*output, data, 0600); err != nil {
			panic(err)
		}
	}
	if !report.Passed {
		os.Exit(1)
	}
}
