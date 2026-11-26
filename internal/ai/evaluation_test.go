package ai

import (
	"context"
	"go.uber.org/zap"
	"testing"
)

func TestContractSuiteAndUnavailableProviderReporting(t *testing.T) {
	report := ContractEvaluation()
	if !report.Passed || len(report.Results) < 9 {
		t.Fatal(report)
	}
	service := NewService(nil, zap.NewNop(), Config{Provider: "off"})
	report = service.EvaluateProvider(context.Background())
	if report.Passed || report.Mode != "provider" {
		t.Fatal("disabled provider was scored as live AI")
	}
}
