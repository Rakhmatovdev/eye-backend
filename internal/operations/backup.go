package operations

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/google/uuid"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
	"go.mongodb.org/mongo-driver/mongo/readconcern"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"time"
)

const maxBackupBytes = 64 << 20
const maxBackupDocuments = 100000

type collectionManifest struct {
	Name    string     `json:"name"`
	Entry   string     `json:"entry"`
	Count   int        `json:"count"`
	Bytes   int        `json:"bytes"`
	SHA256  string     `json:"sha256"`
	Indexes []bson.Raw `json:"indexes"`
}
type backupManifest struct {
	Version     int                  `json:"version"`
	Database    string               `json:"database"`
	At          time.Time            `json:"at"`
	Collections []collectionManifest `json:"collections"`
}

func (s *Service) cipher() (cipher.AEAD, error) {
	if len(s.key) < 32 {
		return nil, ErrDisabled
	}
	key := sha256.Sum256([]byte("koz-backup-v1:" + s.key))
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
func (s *Service) seal(data []byte) ([]byte, error) {
	a, err := s.cipher()
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, a.NonceSize())
	if _, err = rand.Read(nonce); err != nil {
		return nil, err
	}
	header := []byte("KOZBKP1")
	out := append(header, nonce...)
	return a.Seal(out, nonce, data, header), nil
}
func (s *Service) open(data []byte) ([]byte, error) {
	a, err := s.cipher()
	if err != nil {
		return nil, err
	}
	n := a.NonceSize()
	if len(data) < 7+n || string(data[:7]) != "KOZBKP1" {
		return nil, ErrIntegrity
	}
	plain, err := a.Open(nil, data[7:7+n], data[7+n:], data[:7])
	if err != nil {
		return nil, ErrIntegrity
	}
	return plain, nil
}
func (s *Service) inventory(ctx context.Context) ([]string, error) {
	names, err := s.db.ListCollectionNames(ctx, bson.M{"type": "collection"})
	if err != nil {
		return nil, err
	}
	out := []string{}
	for _, name := range names {
		if strings.HasPrefix(name, "system.") || strings.HasPrefix(name, "operational_") || name == "recovery_guard" {
			continue
		}
		out = append(out, name)
	}
	sort.Strings(out)
	if len(out) > 128 {
		return nil, fmt.Errorf("backup supports at most 128 collections")
	}
	return out, nil
}
func (s *Service) createBackup(ctx context.Context, j *Job) error {
	names, err := s.inventory(ctx)
	if err != nil {
		return err
	}
	manifest := backupManifest{Version: 1, Database: s.db.Name(), At: time.Now().UTC(), Collections: []collectionManifest{}}
	for _, name := range names {
		indexes, err := s.db.Collection(name).Indexes().List(ctx)
		if err != nil {
			return err
		}
		row := collectionManifest{Name: name, Entry: base64.RawURLEncoding.EncodeToString([]byte(name)) + ".bson", Indexes: []bson.Raw{}}
		if err = indexes.All(ctx, &row.Indexes); err != nil {
			return err
		}
		manifest.Collections = append(manifest.Collections, row)
	}
	session, err := s.db.Client().StartSession()
	if err != nil {
		return err
	}
	defer session.EndSession(ctx)
	if err = session.StartTransaction(options.Transaction().SetReadConcern(readconcern.Snapshot())); err != nil {
		return fmt.Errorf("snapshot backup requires a replica set: %w", err)
	}
	defer session.AbortTransaction(context.Background())
	var archive bytes.Buffer
	zw := zip.NewWriter(&archive)
	total, documents := 0, 0
	err = mongo.WithSession(ctx, session, func(sc mongo.SessionContext) error {
		for i := range manifest.Collections {
			row := &manifest.Collections[i]
			writer, err := zw.Create(row.Entry)
			if err != nil {
				return err
			}
			hash := sha256.New()
			cursor, err := s.db.Collection(row.Name).Find(sc, bson.M{}, options.Find().SetSort(bson.D{{Key: "_id", Value: 1}}).SetBatchSize(100))
			if err != nil {
				return err
			}
			for cursor.Next(sc) {
				raw := cursor.Current
				total += len(raw)
				documents++
				if total > maxBackupBytes || documents > maxBackupDocuments {
					cursor.Close(sc)
					return fmt.Errorf("backup limit exceeded: 64 MiB / 100000 documents")
				}
				if _, err = io.MultiWriter(writer, hash).Write(raw); err != nil {
					cursor.Close(sc)
					return err
				}
				row.Count++
				row.Bytes += len(raw)
			}
			err = cursor.Err()
			cursor.Close(sc)
			if err != nil {
				return err
			}
			row.SHA256 = hex.EncodeToString(hash.Sum(nil))
		}
		return nil
	})
	if err != nil {
		return err
	}
	current, err := s.inventory(ctx)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(names, current) {
		return fmt.Errorf("collection inventory changed during backup; retry")
	}
	writer, err := zw.Create("manifest.json")
	if err != nil {
		return err
	}
	if err = json.NewEncoder(writer).Encode(manifest); err != nil {
		return err
	}
	if err = zw.Close(); err != nil {
		return err
	}
	if archive.Len() > maxBackupBytes+2<<20 {
		return ErrInvalid
	}
	sealed, err := s.seal(archive.Bytes())
	if err != nil {
		return err
	}
	target := filepath.Join(s.root, j.ID+".kzb")
	temp := target + ".tmp"
	if err = os.WriteFile(temp, sealed, 0600); err != nil {
		return err
	}
	defer os.Remove(temp)
	if err = os.Rename(temp, target); err != nil {
		return err
	}
	hash := sha256.Sum256(sealed)
	j.Size = int64(len(sealed))
	j.SHA256 = hex.EncodeToString(hash[:])
	j.Documents = documents
	j.Collections = len(manifest.Collections)
	return nil
}
func (s *Service) readArchive(ctx context.Context, id string) (*zip.Reader, backupManifest, error) {
	var manifest backupManifest
	if !validBackupID(id) {
		return nil, manifest, ErrInvalid
	}
	var job Job
	if err := s.db.Collection("operational_jobs").FindOne(ctx, bson.M{"_id": id, "kind": "backup", "status": "completed"}).Decode(&job); err != nil {
		return nil, manifest, err
	}
	f, err := os.Open(filepath.Join(s.root, id+".kzb"))
	if err != nil {
		return nil, manifest, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBackupBytes+(3<<20)))
	if err != nil {
		return nil, manifest, err
	}
	if len(data) >= maxBackupBytes+(3<<20) {
		return nil, manifest, ErrIntegrity
	}
	hash := sha256.Sum256(data)
	if hex.EncodeToString(hash[:]) != job.SHA256 {
		return nil, manifest, ErrIntegrity
	}
	reader, manifest, err := s.decodeArchive(data)
	if err == nil && manifest.Database != s.db.Name() {
		err = ErrIntegrity
	}
	return reader, manifest, err
}
func (s *Service) decodeArchive(data []byte) (*zip.Reader, backupManifest, error) {
	var manifest backupManifest
	plain, err := s.open(data)
	if err != nil {
		return nil, manifest, err
	}
	reader, err := zip.NewReader(bytes.NewReader(plain), int64(len(plain)))
	if err != nil {
		return nil, manifest, ErrIntegrity
	}
	if len(reader.File) > 129 {
		return nil, manifest, ErrIntegrity
	}
	entry, err := reader.Open("manifest.json")
	if err != nil {
		return nil, manifest, ErrIntegrity
	}
	defer entry.Close()
	if err = json.NewDecoder(io.LimitReader(entry, 2<<20)).Decode(&manifest); err != nil {
		return nil, manifest, ErrIntegrity
	}
	if manifest.Version != 1 || manifest.Database == "" || len(manifest.Collections) > 128 {
		return nil, manifest, ErrIntegrity
	}
	return reader, manifest, nil
}
func (s *Service) verifyBackup(ctx context.Context, j *Job) error {
	archive, manifest, err := s.readArchive(ctx, j.BackupID)
	if err != nil {
		return err
	}
	targetName := "koz_restore_check_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if targetName == s.db.Name() {
		return ErrInvalid
	}
	target := s.db.Client().Database(targetName)
	defer func() {
		clean, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = target.Drop(clean)
	}()
	documents, err := restoreArchive(ctx, target, archive, manifest)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	j.Documents = documents
	j.Collections = len(manifest.Collections)
	j.VerifiedAt = &now
	_, err = s.db.Collection("operational_jobs").UpdateByID(ctx, j.BackupID, bson.M{"$set": bson.M{"verified_at": now}})
	return err
}

func restoreArchive(ctx context.Context, target *mongo.Database, archive *zip.Reader, manifest backupManifest) (int, error) {
	total, documents := 0, 0
	seen := map[string]bool{}
	for _, row := range manifest.Collections {
		if row.Name == "" || strings.HasPrefix(row.Name, "system.") || strings.HasPrefix(row.Name, "operational_") || seen[row.Name] || row.Entry != base64.RawURLEncoding.EncodeToString([]byte(row.Name))+".bson" {
			return 0, ErrIntegrity
		}
		seen[row.Name] = true
		if err := target.CreateCollection(ctx, row.Name); err != nil {
			return 0, err
		}
		r, err := archive.Open(row.Entry)
		if err != nil {
			return 0, ErrIntegrity
		}
		raw, err := io.ReadAll(io.LimitReader(r, int64(maxBackupBytes-total+1)))
		r.Close()
		if err != nil {
			return 0, err
		}
		total += len(raw)
		sum := sha256.Sum256(raw)
		if total > maxBackupBytes || len(raw) != row.Bytes || hex.EncodeToString(sum[:]) != row.SHA256 {
			return 0, ErrIntegrity
		}
		count := 0
		batch := []interface{}{}
		for offset := 0; offset < len(raw); {
			if len(raw)-offset < 4 {
				return 0, ErrIntegrity
			}
			size := int(binary.LittleEndian.Uint32(raw[offset : offset+4]))
			if size < 5 || size > len(raw)-offset {
				return 0, ErrIntegrity
			}
			doc := bson.Raw(raw[offset : offset+size])
			if doc.Validate() != nil {
				return 0, ErrIntegrity
			}
			batch = append(batch, doc)
			offset += size
			count++
			documents++
			if documents > maxBackupDocuments {
				return 0, ErrIntegrity
			}
			if len(batch) >= 100 {
				if _, err = target.Collection(row.Name).InsertMany(ctx, batch); err != nil {
					return 0, err
				}
				batch = nil
			}
		}
		if len(batch) > 0 {
			if _, err = target.Collection(row.Name).InsertMany(ctx, batch); err != nil {
				return 0, err
			}
		}
		if count != row.Count {
			return 0, ErrIntegrity
		}
		// Preserve index definitions, but suppress TTL deletion in the disposable
		// verification database so restored record hashes remain verifiable.
		indexes := bson.A{}
		for _, spec := range row.Indexes {
			var index bson.M
			if bson.Unmarshal(spec, &index) != nil {
				return 0, ErrIntegrity
			}
			if index["name"] == "_id_" {
				continue
			}
			delete(index, "v")
			delete(index, "ns")
			delete(index, "expireAfterSeconds")
			indexes = append(indexes, index)
		}
		if len(indexes) > 0 {
			if err = target.RunCommand(ctx, bson.D{{Key: "createIndexes", Value: row.Name}, {Key: "indexes", Value: indexes}}).Err(); err != nil {
				return 0, err
			}
		}
		cursor, err := target.Collection(row.Name).Find(ctx, bson.M{}, options.Find().SetSort(bson.D{{Key: "_id", Value: 1}}))
		if err != nil {
			return 0, err
		}
		restoredHash := sha256.New()
		restoredCount := 0
		for cursor.Next(ctx) {
			restoredHash.Write(cursor.Current)
			restoredCount++
		}
		err = cursor.Err()
		cursor.Close(ctx)
		if err != nil {
			return 0, err
		}
		if restoredCount != row.Count || hex.EncodeToString(restoredHash.Sum(nil)) != row.SHA256 {
			return 0, ErrIntegrity
		}
	}
	return documents, nil
}
