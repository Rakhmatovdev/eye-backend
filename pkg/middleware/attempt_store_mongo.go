package middleware

import (
	"context"
	"time"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
)

// epoch is a sentinel "far in the past" instant used in place of a missing
// window_end/lock_until when a rate_limits document doesn't exist yet, so
// aggregation-pipeline comparisons ($gt/$lt against "now") behave the same
// as an absent field.
var epoch = time.Unix(0, 0)

// mongoAttemptDoc mirrors the shape of a document in the `rate_limits`
// collection: {_id: "<kind>|<key>", kind, key, count, window_end,
// lock_until, expires_at}. expires_at powers the TTL index (see
// EnsureIndexes) so expired records are reclaimed by Mongo itself — no
// application-level purge sweep is needed for this store.
type mongoAttemptDoc struct {
	Count     int       `bson:"count"`
	WindowEnd time.Time `bson:"window_end"`
	LockUntil time.Time `bson:"lock_until"`
}

// MongoAttemptStore is the shared, multi-instance AttemptStore
// implementation backing the login-lockout and forgot-password throttles in
// production: state lives in MongoDB instead of a single process's memory,
// so it survives restarts and is consistent across replicas. Writes use
// aggregation-pipeline updates so the "start a new window if the old one
// expired, otherwise increment" logic is evaluated atomically by the
// server, not read-then-written by the app (which would race across
// concurrent instances).
type MongoAttemptStore struct {
	col *mongo.Collection
}

// NewMongoAttemptStore returns a Mongo-backed AttemptStore using the
// `rate_limits` collection. Call EnsureIndexes once at startup (done from
// internal/seed) so the TTL index exists.
func NewMongoAttemptStore(db *mongo.Database) *MongoAttemptStore {
	return &MongoAttemptStore{col: db.Collection("rate_limits")}
}

// EnsureIndexes creates the TTL index (`expires_at`, expireAfterSeconds: 0)
// that reclaims expired rate-limit records without an application-level
// sweep.
func EnsureIndexes(ctx context.Context, db *mongo.Database) error {
	_, err := db.Collection("rate_limits").Indexes().CreateOne(ctx, mongo.IndexModel{
		Keys:    bson.D{{Key: "expires_at", Value: 1}},
		Options: options.Index().SetExpireAfterSeconds(0),
	})
	return err
}

func (m *MongoAttemptStore) Increment(ctx context.Context, kind, key string, window time.Duration) (AttemptRecord, error) {
	now := time.Now()
	newWindowEnd := now.Add(window)

	pipeline := mongo.Pipeline{
		// Determine whether the existing window (if any) is still active.
		{{Key: "$set", Value: bson.D{
			{Key: "_window_active", Value: bson.M{"$and": bson.A{
				bson.M{"$ne": bson.A{bson.M{"$ifNull": bson.A{"$window_end", nil}}, nil}},
				bson.M{"$gt": bson.A{"$window_end", now}},
			}}},
		}}},
		// Increment within the active window, or start a fresh one.
		{{Key: "$set", Value: bson.D{
			{Key: "kind", Value: kind},
			{Key: "key", Value: key},
			{Key: "count", Value: bson.M{"$cond": bson.A{
				"$_window_active",
				bson.M{"$add": bson.A{bson.M{"$ifNull": bson.A{"$count", 0}}, 1}},
				1,
			}}},
			{Key: "window_end", Value: bson.M{"$cond": bson.A{"$_window_active", "$window_end", newWindowEnd}}},
		}}},
		// TTL field: keep the record alive at least until its window ends
		// and, if it's locked, until the lock ends too.
		{{Key: "$set", Value: bson.D{
			{Key: "expires_at", Value: bson.M{"$cond": bson.A{
				bson.M{"$gt": bson.A{bson.M{"$ifNull": bson.A{"$lock_until", epoch}}, "$window_end"}},
				"$lock_until",
				"$window_end",
			}}},
		}}},
		{{Key: "$unset", Value: bson.A{"_window_active"}}},
	}

	opts := options.FindOneAndUpdate().SetUpsert(true).SetReturnDocument(options.After)
	res := m.col.FindOneAndUpdate(ctx, bson.M{"_id": recordKey(kind, key)}, pipeline, opts)

	var doc mongoAttemptDoc
	if err := res.Decode(&doc); err != nil {
		return AttemptRecord{}, err
	}
	return AttemptRecord{Count: doc.Count, WindowEnd: doc.WindowEnd, LockUntil: doc.LockUntil}, nil
}

func (m *MongoAttemptStore) Get(ctx context.Context, kind, key string) (AttemptRecord, bool, error) {
	var doc mongoAttemptDoc
	err := m.col.FindOne(ctx, bson.M{"_id": recordKey(kind, key)}).Decode(&doc)
	if err == mongo.ErrNoDocuments {
		return AttemptRecord{}, false, nil
	}
	if err != nil {
		return AttemptRecord{}, false, err
	}
	return AttemptRecord{Count: doc.Count, WindowEnd: doc.WindowEnd, LockUntil: doc.LockUntil}, true, nil
}

func (m *MongoAttemptStore) Lock(ctx context.Context, kind, key string, until time.Time) error {
	pipeline := mongo.Pipeline{
		{{Key: "$set", Value: bson.D{
			{Key: "kind", Value: kind},
			{Key: "key", Value: key},
			{Key: "lock_until", Value: until},
			{Key: "count", Value: 0},
			{Key: "window_end", Value: bson.M{"$cond": bson.A{
				bson.M{"$gt": bson.A{until, bson.M{"$ifNull": bson.A{"$window_end", epoch}}}},
				until,
				"$window_end",
			}}},
		}}},
		{{Key: "$set", Value: bson.D{
			{Key: "expires_at", Value: "$window_end"},
		}}},
	}
	opts := options.Update().SetUpsert(true)
	_, err := m.col.UpdateOne(ctx, bson.M{"_id": recordKey(kind, key)}, pipeline, opts)
	return err
}

func (m *MongoAttemptStore) Reset(ctx context.Context, kind, key string) error {
	_, err := m.col.DeleteOne(ctx, bson.M{"_id": recordKey(kind, key)})
	return err
}
