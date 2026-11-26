package operations

import (
	"context"
	"fmt"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"io"
	"os"
	"strings"
)

type RecoveryResult struct {
	Database    string      `json:"database"`
	Source      string      `json:"source_database"`
	Documents   int         `json:"documents"`
	Collections int         `json:"collections"`
	TTLPaused   bool        `json:"ttl_paused"`
	DeferredTTL []TTLPolicy `json:"deferred_ttl"`
}
type TTLPolicy struct {
	Collection string `json:"collection"`
	Index      string `json:"index"`
	Seconds    int64  `json:"seconds"`
}

// RecoverFile does not depend on a surviving source DB or backup job catalogue.
// Only a fresh explicitly named recovery database is accepted. It never drops a
// user-selected database, including on failure; partial data remains reviewable.
func RecoverFile(ctx context.Context, client *mongo.Client, path, key, targetName string) (RecoveryResult, error) {
	out := RecoveryResult{Database: targetName, TTLPaused: true}
	if !strings.HasPrefix(targetName, "koz_recovered_") || len(targetName) > 64 {
		return out, ErrInvalid
	}
	for _, r := range targetName {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_') {
			return out, ErrInvalid
		}
	}
	f, err := os.Open(path)
	if err != nil {
		return out, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBackupBytes+(3<<20)))
	if err != nil {
		return out, err
	}
	if len(data) >= maxBackupBytes+(3<<20) {
		return out, ErrIntegrity
	}
	s := &Service{key: key}
	archive, manifest, err := s.decodeArchive(data)
	if err != nil {
		return out, err
	}
	if manifest.Database == targetName {
		return out, ErrInvalid
	}
	out.Source = manifest.Database
	for _, row := range manifest.Collections {
		for _, spec := range row.Indexes {
			value := spec.Lookup("expireAfterSeconds")
			if value.Type == 0 {
				continue
			}
			seconds, ok := value.Int64OK()
			if !ok {
				if n, valid := value.Int32OK(); valid {
					seconds = int64(n)
					ok = true
				}
			}
			if !ok {
				if n, valid := value.DoubleOK(); valid {
					seconds = int64(n)
					ok = true
				}
			}
			name, valid := spec.Lookup("name").StringValueOK()
			if !ok || !valid {
				return out, ErrIntegrity
			}
			out.DeferredTTL = append(out.DeferredTTL, TTLPolicy{row.Name, name, seconds})
		}
	}
	target := client.Database(targetName)
	collections, err := target.ListCollectionNames(ctx, bson.M{})
	if err != nil {
		return out, err
	}
	if len(collections) > 0 {
		return out, fmt.Errorf("recovery target must be empty; no overwrite is allowed")
	}
	// Claim this namespace so another recovery invocation cannot also pass the
	// initial empty-database check. The guard is retained for operator review.
	if err = target.CreateCollection(ctx, "recovery_guard"); err != nil {
		return out, err
	}
	out.Documents, err = restoreArchive(ctx, target, archive, manifest)
	out.Collections = len(manifest.Collections)
	return out, err
}
func ActivateRecoveryTTL(ctx context.Context, client *mongo.Client, result *RecoveryResult) error {
	if !strings.HasPrefix(result.Database, "koz_recovered_") {
		return ErrInvalid
	}
	for _, policy := range result.DeferredTTL {
		if err := client.Database(result.Database).RunCommand(ctx, bson.D{{Key: "collMod", Value: policy.Collection}, {Key: "index", Value: bson.M{"name": policy.Index, "expireAfterSeconds": policy.Seconds}}}).Err(); err != nil {
			return err
		}
	}
	result.TTLPaused = false
	return nil
}
