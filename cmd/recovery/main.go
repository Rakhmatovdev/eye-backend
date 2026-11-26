package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
	"intelligence-platform/internal/operations"
	"os"
	"time"
)

func main() {
	archive := flag.String("archive", "", "encrypted .kzb archive")
	target := flag.String("target", "", "fresh koz_recovered_* database")
	activate := flag.Bool("activate-ttl", false, "activate archived TTL cleanup after the restored data passes hash verification")
	flag.Parse()
	uri, key := os.Getenv("RECOVERY_MONGO_URI"), os.Getenv("BACKUP_KEY")
	if uri == "" || *archive == "" || *target == "" {
		fmt.Fprintln(os.Stderr, "Set RECOVERY_MONGO_URI and BACKUP_KEY; supply -archive and -target koz_recovered_...")
		os.Exit(2)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	client, err := mongo.Connect(ctx, options.Client().ApplyURI(uri))
	if err != nil {
		panic(err)
	}
	defer client.Disconnect(context.Background())
	result, err := operations.RecoverFile(ctx, client, *archive, key, *target)
	if err == nil && *activate {
		err = operations.ActivateRecoveryTTL(ctx, client, &result)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	data, _ := json.MarshalIndent(result, "", "  ")
	fmt.Println(string(data))
	if result.TTLPaused {
		fmt.Println("TTL cleanup is paused. Review restored data and archived index policies before explicitly promoting this recovery database.")
	} else {
		fmt.Println("Archived TTL cleanup policies are active. Review restored data before explicitly promoting this recovery database.")
	}
}
