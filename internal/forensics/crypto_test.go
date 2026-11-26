package forensics

import (
	"context"
	"testing"
	"time"
)

func TestAssessWalletRisk(t *testing.T) {
	svc := &CryptoForensicsService{}

	cleanWallet := &CryptoWallet{
		Address:    "0x71C...Clean",
		Network:    NetworkEthereum,
		ClusterTag: "Exchange:Binance",
	}
	svc.AssessWalletRisk(cleanWallet, nil)
	if cleanWallet.RiskScore > 20.0 {
		t.Fatalf("expected low risk score, got: %f", cleanWallet.RiskScore)
	}

	sanctionedWallet := &CryptoWallet{
		Address:    "0x123...Evil",
		Network:    NetworkEthereum,
		ClusterTag: "Mixer:Tornado_Sanctioned",
		TxCount:    25,
		Balance:    0.0001,
		TotalSent:  50000.0,
	}
	txs := []CryptoTransaction{
		{IsPeeling: true, USDValue: 20000},
		{IsPeeling: true, USDValue: 30000},
	}
	svc.AssessWalletRisk(sanctionedWallet, txs)
	if sanctionedWallet.RiskScore < 80.0 {
		t.Fatalf("expected high/critical risk score for sanctioned mixer, got: %f", sanctionedWallet.RiskScore)
	}
}

func TestTraceMultiHopValidation(t *testing.T) {
	svc := &CryptoForensicsService{}
	_, err := svc.TraceMultiHop(context.Background(), "", NetworkBitcoin, 3)
	if err != ErrInvalidAddress {
		t.Fatalf("expected ErrInvalidAddress, got: %v", err)
	}
}

func TestPeelingChainDetection(t *testing.T) {
	svc := &CryptoForensicsService{}
	txs := []CryptoTransaction{
		{
			FromAddress: "wallet_A",
			ToAddress:   "wallet_B",
			USDValue:    5000,
			Timestamp:   time.Now(),
		},
		{
			FromAddress: "wallet_A",
			ToAddress:   "wallet_C",
			USDValue:    45000,
			Timestamp:   time.Now(),
		},
	}
	chains := svc.detectPeelingChains(txs)
	if len(chains) != 1 {
		t.Fatalf("expected 1 peeling chain path detected, got %d", len(chains))
	}
	if chains[0].TotalAmountUSD != 50000 {
		t.Fatalf("expected 50000 total amount, got %f", chains[0].TotalAmountUSD)
	}
}
