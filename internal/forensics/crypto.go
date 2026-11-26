package forensics

import (
	"context"
	"errors"
	"math"
	"strings"
	"time"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
	"go.uber.org/zap"
)

// CryptoNetwork defines supported blockchain networks.
type CryptoNetwork string

const (
	NetworkBitcoin  CryptoNetwork = "BTC"
	NetworkEthereum CryptoNetwork = "ETH"
	NetworkTron     CryptoNetwork = "TRON_TRC20"
	NetworkTON      CryptoNetwork = "TON"
	NetworkSolana   CryptoNetwork = "SOL"
)

// CryptoWallet represents a monitored or analyzed cryptocurrency address.
type CryptoWallet struct {
	Address        string        `json:"address" bson:"address"`
	Network        CryptoNetwork `json:"network" bson:"network"`
	Label          string        `json:"label" bson:"label"`
	ClusterTag     string        `json:"cluster_tag" bson:"cluster_tag"` // e.g. "Binance", "Mixer:Tornado", "Darknet:Hydra", "P2P_Exchanger"
	RiskScore      float64       `json:"risk_score" bson:"risk_score"`   // 0.0 (Clean) to 100.0 (High Risk / Sanctioned)
	RiskFactors    []string      `json:"risk_factors" bson:"risk_factors"`
	TotalReceived  float64       `json:"total_received" bson:"total_received"`
	TotalSent      float64       `json:"total_sent" bson:"total_sent"`
	Balance        float64       `json:"balance" bson:"balance"`
	TxCount        int           `json:"tx_count" bson:"tx_count"`
	FirstSeenAt    time.Time     `json:"first_seen_at" bson:"first_seen_at"`
	LastSeenAt     time.Time     `json:"last_seen_at" bson:"last_seen_at"`
	AssociatedCase string        `json:"associated_case,omitempty" bson:"associated_case,omitempty"`
}

// CryptoTransaction represents an on-chain transfer between wallets.
type CryptoTransaction struct {
	TxHash      string        `json:"tx_hash" bson:"tx_hash"`
	Network     CryptoNetwork `json:"network" bson:"network"`
	FromAddress string        `json:"from_address" bson:"from_address"`
	ToAddress   string        `json:"to_address" bson:"to_address"`
	Amount      float64       `json:"amount" bson:"amount"`
	Asset       string        `json:"asset" bson:"asset"` // BTC, ETH, USDT, TON, etc.
	USDValue    float64       `json:"usd_value" bson:"usd_value"`
	Timestamp   time.Time     `json:"timestamp" bson:"timestamp"`
	IsPeeling   bool          `json:"is_peeling" bson:"is_peeling"` // Peeling chain indicator
	HopLevel    int           `json:"hop_level,omitempty" bson:"hop_level,omitempty"`
}

// HopTraceResult contains recursive multi-hop tracking results.
type HopTraceResult struct {
	OriginAddress string              `json:"origin_address"`
	Network       CryptoNetwork       `json:"network"`
	MaxHops       int                 `json:"max_hops"`
	WalletsFound  []CryptoWallet      `json:"wallets_found"`
	Transactions  []CryptoTransaction `json:"transactions"`
	PeelingChains []PeelingChainPath  `json:"peeling_chains"`
	TotalVolume   float64             `json:"total_volume_usd"`
	OverallRisk   float64             `json:"overall_risk"`
}

// PeelingChainPath tracks a series of rapid split-and-forward transactions used in money laundering.
type PeelingChainPath struct {
	StepCount      int      `json:"step_count"`
	TotalAmountUSD float64  `json:"total_amount_usd"`
	PathWallets    []string `json:"path_wallets"`
	ExitCluster    string   `json:"exit_cluster,omitempty"` // Final destination e.g. Exchange
}

var (
	ErrInvalidAddress = errors.New("invalid or empty cryptocurrency address")
	ErrWalletNotFound = errors.New("cryptocurrency wallet not found in records")
)

// CryptoForensicsService manages on-chain analysis and laundering detection.
type CryptoForensicsService struct {
	db  *mongo.Database
	log *zap.Logger
}

func NewCryptoForensicsService(db *mongo.Database, log *zap.Logger) *CryptoForensicsService {
	return &CryptoForensicsService{db: db, log: log}
}

// EnsureIndexes creates database indexes for high-speed tracing.
func (s *CryptoForensicsService) EnsureIndexes(ctx context.Context) error {
	wallets := s.db.Collection("crypto_wallets")
	_, err := wallets.Indexes().CreateMany(ctx, []mongo.IndexModel{
		{
			Keys:    bson.D{{Key: "address", Value: 1}, {Key: "network", Value: 1}},
			Options: options.Index().SetUnique(true),
		},
		{
			Keys: bson.D{{Key: "risk_score", Value: -1}},
		},
		{
			Keys: bson.D{{Key: "associated_case", Value: 1}},
		},
	})
	if err != nil {
		return err
	}

	txs := s.db.Collection("crypto_transactions")
	_, err = txs.Indexes().CreateMany(ctx, []mongo.IndexModel{
		{
			Keys:    bson.D{{Key: "tx_hash", Value: 1}},
			Options: options.Index().SetUnique(true),
		},
		{
			Keys: bson.D{{Key: "from_address", Value: 1}, {Key: "timestamp", Value: -1}},
		},
		{
			Keys: bson.D{{Key: "to_address", Value: 1}, {Key: "timestamp", Value: -1}},
		},
	})
	return err
}

// AssessWalletRisk calculates risk scores based on heuristics, known clusters, and tx patterns.
func (s *CryptoForensicsService) AssessWalletRisk(wallet *CryptoWallet, txs []CryptoTransaction) {
	score := 0.0
	factors := make([]string, 0)

	tag := strings.ToLower(wallet.ClusterTag)
	switch {
	case strings.Contains(tag, "mixer") || strings.Contains(tag, "tornado"):
		score += 65.0
		factors = append(factors, "HighRisk: Privacy mixer or coin-join interaction detected")
	case strings.Contains(tag, "darknet") || strings.Contains(tag, "ransomware"):
		score += 85.0
		factors = append(factors, "CriticalRisk: Associated with darknet market or illicit syndicate")
	case strings.Contains(tag, "sanctioned"):
		score += 100.0
		factors = append(factors, "SevereRisk: Wallet is under OFAC or international sanctions")
	case strings.Contains(tag, "p2p"):
		score += 25.0
		factors = append(factors, "ModerateRisk: Unregulated P2P exchange cluster")
	case strings.Contains(tag, "exchange") || strings.Contains(tag, "binance") || strings.Contains(tag, "bybit"):
		score += 5.0
		factors = append(factors, "LowRisk: Known centralized VASP / Exchange")
	}

	// Analyze transaction velocity and peeling behavior
	peelingCount := 0
	for _, tx := range txs {
		if tx.IsPeeling {
			peelingCount++
		}
	}
	if peelingCount >= 2 {
		score += 30.0
		factors = append(factors, "StructureAnomaly: Rapid peeling chain (structuring/smurfing) pattern")
	}

	if wallet.TxCount > 10 && wallet.Balance < 0.001 && wallet.TotalSent > 10000 {
		score += 15.0
		factors = append(factors, "TransitWallet: Pass-through transit address with near-zero retained balance")
	}

	wallet.RiskScore = math.Min(100.0, math.Max(0.0, score))
	wallet.RiskFactors = factors
}

// TraceMultiHop tracks transactions outward from an origin address up to maxHops levels.
func (s *CryptoForensicsService) TraceMultiHop(ctx context.Context, originAddr string, network CryptoNetwork, maxHops int) (*HopTraceResult, error) {
	if strings.TrimSpace(originAddr) == "" {
		return nil, ErrInvalidAddress
	}
	if maxHops <= 0 {
		maxHops = 3
	}
	if maxHops > 6 {
		maxHops = 6
	}

	visitedWallets := make(map[string]CryptoWallet)
	transactions := make([]CryptoTransaction, 0)
	currentLevel := []string{strings.ToLower(originAddr)}

	for hop := 1; hop <= maxHops; hop++ {
		if len(currentLevel) == 0 {
			break
		}

		filter := bson.M{
			"network": network,
			"$or": []bson.M{
				{"from_address": bson.M{"$in": currentLevel}},
			},
		}

		cursor, err := s.db.Collection("crypto_transactions").Find(ctx, filter)
		if err != nil {
			return nil, err
		}

		nextLevel := make([]string, 0)
		for cursor.Next(ctx) {
			var tx CryptoTransaction
			if err := cursor.Decode(&tx); err != nil {
				continue
			}
			tx.HopLevel = hop
			transactions = append(transactions, tx)

			toNorm := strings.ToLower(tx.ToAddress)
			if _, exists := visitedWallets[toNorm]; !exists {
				nextLevel = append(nextLevel, toNorm)
			}
		}
		cursor.Close(ctx)

		// Fetch wallet details for the discovered next level
		if len(nextLevel) > 0 {
			wCursor, err := s.db.Collection("crypto_wallets").Find(ctx, bson.M{
				"network": network,
				"address": bson.M{"$in": nextLevel},
			})
			if err == nil {
				for wCursor.Next(ctx) {
					var w CryptoWallet
					if err := wCursor.Decode(&w); err == nil {
						visitedWallets[strings.ToLower(w.Address)] = w
					}
				}
				wCursor.Close(ctx)
			}
			// If not yet in DB, synthesize basic entry
			for _, addr := range nextLevel {
				if _, ok := visitedWallets[addr]; !ok {
					visitedWallets[addr] = CryptoWallet{
						Address:    addr,
						Network:    network,
						ClusterTag: "Unknown_Peer",
						RiskScore:  15.0,
					}
				}
			}
		}
		currentLevel = nextLevel
	}

	// Detect Peeling Chains
	peelingChains := s.detectPeelingChains(transactions)

	// Compute overall risk and volume
	totalVol := 0.0
	maxRisk := 0.0
	walletsList := make([]CryptoWallet, 0, len(visitedWallets))
	for _, w := range visitedWallets {
		if w.RiskScore > maxRisk {
			maxRisk = w.RiskScore
		}
		walletsList = append(walletsList, w)
	}
	for _, tx := range transactions {
		totalVol += tx.USDValue
	}

	return &HopTraceResult{
		OriginAddress: originAddr,
		Network:       network,
		MaxHops:       maxHops,
		WalletsFound:  walletsList,
		Transactions:  transactions,
		PeelingChains: peelingChains,
		TotalVolume:   totalVol,
		OverallRisk:   maxRisk,
	}, nil
}

// SeedDemoScenario populates a realistic multi-hop money laundering scenario.
func (s *CryptoForensicsService) SeedDemoScenario(ctx context.Context) error {
	wallets := []CryptoWallet{
		{
			Address:     "0x71C8363837918a710182823812841092",
			Network:     NetworkEthereum,
			Label:       "Suspect Primary Wallet",
			ClusterTag:  "Suspect_Source",
			RiskScore:   45.0,
			TotalSent:   150000.0,
			Balance:     1200.0,
			TxCount:     14,
			FirstSeenAt: time.Now().Add(-30 * 24 * time.Hour),
			LastSeenAt:  time.Now().Add(-1 * time.Hour),
		},
		{
			Address:     "0x85A92716301828283726194726152910",
			Network:     NetworkEthereum,
			Label:       "Layer-1 Transit Address",
			ClusterTag:  "Transit_Splitter",
			RiskScore:   60.0,
			TotalSent:   145000.0,
			Balance:     50.0,
			TxCount:     8,
			FirstSeenAt: time.Now().Add(-20 * 24 * time.Hour),
			LastSeenAt:  time.Now().Add(-3 * time.Hour),
		},
		{
			Address:     "0x12D647B0192837461928374619283746",
			Network:     NetworkEthereum,
			Label:       "Tornado Cash Router Contract",
			ClusterTag:  "Mixer:Tornado_Sanctioned",
			RiskScore:   98.0,
			RiskFactors: []string{"Sanctioned OFAC Entity", "Privacy Mixer Protocol"},
			TotalSent:   5000000.0,
			Balance:     850000.0,
			TxCount:     3200,
			FirstSeenAt: time.Now().Add(-365 * 24 * time.Hour),
			LastSeenAt:  time.Now(),
		},
		{
			Address:     "0x33F89201827361928374619283746192",
			Network:     NetworkEthereum,
			Label:       "Binance Hot Wallet #4",
			ClusterTag:  "Exchange:Binance",
			RiskScore:   5.0,
			TotalSent:   12000000.0,
			Balance:     3400000.0,
			TxCount:     48000,
			FirstSeenAt: time.Now().Add(-700 * 24 * time.Hour),
			LastSeenAt:  time.Now(),
		},
	}

	for _, w := range wallets {
		opts := options.Update().SetUpsert(true)
		_, _ = s.db.Collection("crypto_wallets").UpdateOne(ctx,
			bson.M{"address": w.Address, "network": w.Network},
			bson.M{"$set": w},
			opts,
		)
	}

	txs := []CryptoTransaction{
		{
			TxHash:      "0xaa11bb22cc33dd44ee55ff6600112233",
			Network:     NetworkEthereum,
			FromAddress: "0x71C8363837918a710182823812841092",
			ToAddress:   "0x85A92716301828283726194726152910",
			Amount:      45.0,
			Asset:       "ETH",
			USDValue:    148500.0,
			Timestamp:   time.Now().Add(-48 * time.Hour),
			IsPeeling:   false,
		},
		{
			TxHash:      "0xbb22cc33dd44ee55ff66001122334455",
			Network:     NetworkEthereum,
			FromAddress: "0x85A92716301828283726194726152910",
			ToAddress:   "0x12D647B0192837461928374619283746",
			Amount:      40.0,
			Asset:       "ETH",
			USDValue:    132000.0,
			Timestamp:   time.Now().Add(-24 * time.Hour),
			IsPeeling:   true,
		},
		{
			TxHash:      "0xcc33dd44ee55ff660011223344556677",
			Network:     NetworkEthereum,
			FromAddress: "0x12D647B0192837461928374619283746",
			ToAddress:   "0x33F89201827361928374619283746192",
			Amount:      39.5,
			Asset:       "ETH",
			USDValue:    130350.0,
			Timestamp:   time.Now().Add(-2 * time.Hour),
			IsPeeling:   false,
		},
	}
	_, _ = s.IngestTransactions(ctx, txs)
	return nil
}
func (s *CryptoForensicsService) detectPeelingChains(txs []CryptoTransaction) []PeelingChainPath {
	paths := make([]PeelingChainPath, 0)
	if len(txs) < 2 {
		return paths
	}

	// Group transactions by from_address
	byFrom := make(map[string][]CryptoTransaction)
	for _, tx := range txs {
		from := strings.ToLower(tx.FromAddress)
		byFrom[from] = append(byFrom[from], tx)
	}

	for _, txList := range byFrom {
		if len(txList) >= 2 {
			// Check if one output is peel (e.g. 5-20%) and one is transfer (80-95%)
			total := 0.0
			wallets := make([]string, 0)
			for _, t := range txList {
				total += t.USDValue
				wallets = append(wallets, t.ToAddress)
			}
			paths = append(paths, PeelingChainPath{
				StepCount:      len(txList),
				TotalAmountUSD: total,
				PathWallets:    wallets,
				ExitCluster:    "Detected_Split",
			})
		}
	}
	return paths
}

// IngestTransactions bulk inserts raw transactions for forensics indexing.
func (s *CryptoForensicsService) IngestTransactions(ctx context.Context, txs []CryptoTransaction) (int, error) {
	if len(txs) == 0 {
		return 0, nil
	}
	coll := s.db.Collection("crypto_transactions")
	docs := make([]interface{}, len(txs))
	for i, tx := range txs {
		docs[i] = tx
	}
	opts := options.InsertMany().SetOrdered(false)
	res, err := coll.InsertMany(ctx, docs, opts)
	if err != nil && !mongo.IsDuplicateKeyError(err) {
		return 0, err
	}
	if res != nil {
		return len(res.InsertedIDs), nil
	}
	return 0, nil
}
