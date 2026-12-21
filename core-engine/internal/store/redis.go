package store

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/miragegate/miragegate/core-engine/internal/model"
)

// RedisStore is the optional cold+hot tier used when STORE_DRIVER=redis.
// It mirrors the SQLiteStore contract: actors/events/bundles/settings are
// persisted in Redis (RDB/AOF provides durability) while the in-process
// HotCache keeps the sliding-window correlation state fast.
type RedisStore struct {
	rdb *redis.Client
	hot *HotCache
}

// NewRedis parses a redis:// (or rediss://, unix://) URL and pings the server.
func NewRedis(rawURL string, window time.Duration) (*RedisStore, error) {
	opts, err := parseRedisURL(rawURL)
	if err != nil {
		return nil, err
	}
	rdb := redis.NewClient(opts)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := rdb.Ping(ctx).Err(); err != nil {
		rdb.Close()
		return nil, fmt.Errorf("store: redis ping: %w", err)
	}
	return &RedisStore{rdb: rdb, hot: NewHotCache(window)}, nil
}

// parseRedisURL accepts redis://[:pass@]host[:port][/db], rediss:// and
// unix:///path, plus bare host:port.
func parseRedisURL(raw string) (*redis.Options, error) {
	if raw == "" {
		return nil, errors.New("store: empty REDIS_URL")
	}
	if !strings.Contains(raw, "://") {
		raw = "redis://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("store: parse REDIS_URL: %w", err)
	}
	opts := &redis.Options{}
	switch u.Scheme {
	case "redis", "rediss":
		opts.Addr = u.Host
		if u.Scheme == "rediss" {
			opts.TLSConfig = &tls.Config{}
		}
		pass := passwordFromURL(u)
		if pass != "" {
			opts.Password = pass
		}
		if u.User != nil && u.User.Username() != "" && pass == "" {
			opts.Username = u.User.Username()
		}
		if db := strings.Trim(u.Path, "/"); db != "" {
			n, err := strconv.Atoi(db)
			if err != nil {
				return nil, fmt.Errorf("store: invalid redis db index %q", db)
			}
			opts.DB = n
		}
	case "unix":
		opts.Network = "unix"
		opts.Addr = u.Path
	default:
		return nil, fmt.Errorf("store: unsupported REDIS_URL scheme %q", u.Scheme)
	}
	if opts.Addr == "" {
		return nil, errors.New("store: REDIS_URL missing host")
	}
	return opts, nil
}

func passwordFromURL(u *url.URL) string {
	if u.User == nil {
		return ""
	}
	p, _ := u.User.Password()
	return p
}

func (s *RedisStore) actorKey(k string) string  { return "mg:actor:" + k }
func (s *RedisStore) bundleKey(k string) string { return "mg:bundle:" + k }

func (s *RedisStore) UpsertActor(a *model.Actor) error {
	payload, err := json.Marshal(a)
	if err != nil {
		return err
	}
	ctx := context.Background()
	pipe := s.rdb.Pipeline()
	pipe.Set(ctx, s.actorKey(a.Key), payload, 0)
	pipe.SAdd(ctx, "mg:actors", a.Key)
	_, err = pipe.Exec(ctx)
	return err
}

func (s *RedisStore) GetActor(key string) (*model.Actor, bool) {
	data, err := s.rdb.Get(context.Background(), s.actorKey(key)).Bytes()
	if err != nil {
		return nil, false
	}
	var a model.Actor
	if err := json.Unmarshal(data, &a); err != nil {
		return nil, false
	}
	return &a, true
}

func (s *RedisStore) ListActors() ([]model.Actor, error) {
	ctx := context.Background()
	keys, err := s.rdb.SMembers(ctx, "mg:actors").Result()
	if err != nil {
		return nil, err
	}
	out := make([]model.Actor, 0, len(keys))
	for _, k := range keys {
		data, err := s.rdb.Get(ctx, s.actorKey(k)).Bytes()
		if err != nil {
			continue
		}
		var a model.Actor
		if err := json.Unmarshal(data, &a); err != nil {
			continue
		}
		out = append(out, a)
	}
	// highest score first, mirroring the SQLite ordering
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j].Score > out[j-1].Score; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out, nil
}

func (s *RedisStore) AddEvent(actorKey string, e model.RequestEvent) error {
	if e.ID == "" {
		e.ID = model.NewID()
	}
	payload, err := json.Marshal(e)
	if err != nil {
		return err
	}
	ctx := context.Background()
	pipe := s.rdb.Pipeline()
	listKey := "mg:events:" + actorKey
	pipe.RPush(ctx, listKey, payload)
	pipe.LTrim(ctx, listKey, -500, -1) // bounded sliding window
	_, err = pipe.Exec(ctx)
	return err
}

func (s *RedisStore) RecentEvents(actorKey string, limit int) ([]model.RequestEvent, error) {
	if limit <= 0 {
		limit = 100
	}
	data, err := s.rdb.LRange(context.Background(), "mg:events:"+actorKey, int64(-limit), -1).Result()
	if err != nil {
		return nil, err
	}
	var out []model.RequestEvent
	for i := len(data) - 1; i >= 0; i-- { // newest first
		var e model.RequestEvent
		if err := json.Unmarshal([]byte(data[i]), &e); err != nil {
			continue
		}
		out = append(out, e)
	}
	return out, nil
}

// PruneEventsBefore deletes events older than cutoff from every per-actor
// list. Bundles are untouched (append-only forensic artifacts).
func (s *RedisStore) PruneEventsBefore(cutoff time.Time) (int64, error) {
	ctx := context.Background()
	var deleted int64
	var cursor uint64
	for {
		keys, next, err := s.rdb.Scan(ctx, cursor, "mg:events:*", 200).Result()
		if err != nil {
			return deleted, err
		}
		for _, key := range keys {
			items, err := s.rdb.LRange(ctx, key, 0, -1).Result()
			if err != nil {
				continue
			}
			kept := make([]interface{}, 0, len(items))
			for _, item := range items {
				var e model.RequestEvent
				if json.Unmarshal([]byte(item), &e) == nil && e.Timestamp.Before(cutoff) {
					deleted++
					continue
				}
				kept = append(kept, item)
			}
			pipe := s.rdb.Pipeline()
			pipe.Del(ctx, key)
			for _, item := range kept {
				s, ok := item.(string)
				if ok {
					pipe.RPush(ctx, key, s)
				}
			}
			_, _ = pipe.Exec(ctx)
		}
		cursor = next
		if cursor == 0 {
			break
		}
	}
	return deleted, nil
}

func (s *RedisStore) SaveBundle(b *model.EvidenceBundle) error {
	payload, err := json.Marshal(b)
	if err != nil {
		return err
	}
	ctx := context.Background()
	pipe := s.rdb.Pipeline()
	pipe.Set(ctx, s.bundleKey(b.BundleID), payload, 0)
	pipe.SAdd(ctx, "mg:bundles", b.BundleID)
	_, err = pipe.Exec(ctx)
	return err
}

func (s *RedisStore) GetBundle(id string) (*model.EvidenceBundle, bool) {
	data, err := s.rdb.Get(context.Background(), s.bundleKey(id)).Bytes()
	if err != nil {
		return nil, false
	}
	var b model.EvidenceBundle
	if err := json.Unmarshal(data, &b); err != nil {
		return nil, false
	}
	return &b, true
}

func (s *RedisStore) ListBundles() ([]model.EvidenceBundle, error) {
	ctx := context.Background()
	ids, err := s.rdb.SMembers(ctx, "mg:bundles").Result()
	if err != nil {
		return nil, err
	}
	out := make([]model.EvidenceBundle, 0, len(ids))
	for _, id := range ids {
		data, err := s.rdb.Get(ctx, s.bundleKey(id)).Bytes()
		if err != nil {
			continue
		}
		var b model.EvidenceBundle
		if err := json.Unmarshal(data, &b); err != nil {
			continue
		}
		out = append(out, b)
	}
	return out, nil
}

func (s *RedisStore) GetSetting(key string) (string, bool) {
	v, err := s.rdb.HGet(context.Background(), "mg:settings", key).Result()
	if err != nil {
		return "", false
	}
	return v, true
}

func (s *RedisStore) SetSetting(key, value string) error {
	return s.rdb.HSet(context.Background(), "mg:settings", key, value).Err()
}

// ── auth: users ──────────────────────────────────────────────────────────

func (s *RedisStore) userKey(username string) string { return "mg:user:" + username }

func (s *RedisStore) CreateUser(username, passwordHash string) error {
	u := model.UserRecord{
		Username:     username,
		PasswordHash: passwordHash,
		CreatedAt:    time.Now().UTC(),
	}
	payload, err := json.Marshal(u)
	if err != nil {
		return err
	}
	ctx := context.Background()
	pipe := s.rdb.Pipeline()
	pipe.SetNX(ctx, s.userKey(username), payload, 0)
	pipe.SAdd(ctx, "mg:users", username)
	_, err = pipe.Exec(ctx)
	return err
}

func (s *RedisStore) GetUser(username string) (*model.UserRecord, bool) {
	data, err := s.rdb.Get(context.Background(), s.userKey(username)).Bytes()
	if err != nil {
		return nil, false
	}
	var u model.UserRecord
	if err := json.Unmarshal(data, &u); err != nil {
		return nil, false
	}
	return &u, true
}

func (s *RedisStore) CountUsers() (int, error) {
	return int(s.rdb.SCard(context.Background(), "mg:users").Val()), nil
}

func (s *RedisStore) UpdateUserPassword(username, passwordHash string) error {
	u, ok := s.GetUser(username)
	if !ok {
		return nil
	}
	u.PasswordHash = passwordHash
	payload, err := json.Marshal(u)
	if err != nil {
		return err
	}
	return s.rdb.Set(context.Background(), s.userKey(username), payload, 0).Err()
}

// ── auth: API keys ───────────────────────────────────────────────────────
//
// Index layout: hash(record) → record JSON, id → key_hash, set(mg:apikeys)
// of ids. The id index keeps list/revoke/last-used O(1) per key instead of
// scanning the hash namespace.

func (s *RedisStore) apiKeyHashKey(keyHash string) string { return "mg:apikey:hash:" + keyHash }

func (s *RedisStore) apiKeyIDKey(id string) string { return "mg:apikey:id:" + id }

func (s *RedisStore) CreateAPIKey(rec *model.APIKeyRecord) error {
	payload, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	ctx := context.Background()
	pipe := s.rdb.Pipeline()
	pipe.Set(ctx, s.apiKeyHashKey(rec.KeyHash), payload, 0)
	pipe.Set(ctx, s.apiKeyIDKey(rec.ID), rec.KeyHash, 0)
	pipe.SAdd(ctx, "mg:apikeys", rec.ID)
	_, err = pipe.Exec(ctx)
	return err
}

func (s *RedisStore) GetAPIKeyByHash(keyHash string) (*model.APIKeyRecord, bool) {
	data, err := s.rdb.Get(context.Background(), s.apiKeyHashKey(keyHash)).Bytes()
	if err != nil {
		return nil, false
	}
	var rec model.APIKeyRecord
	if err := json.Unmarshal(data, &rec); err != nil {
		return nil, false
	}
	return &rec, true
}

func (s *RedisStore) ListAPIKeys() ([]model.APIKeyRecord, error) {
	ctx := context.Background()
	ids, err := s.rdb.SMembers(ctx, "mg:apikeys").Result()
	if err != nil {
		return nil, err
	}
	out := make([]model.APIKeyRecord, 0, len(ids))
	for _, id := range ids {
		rec, ok := s.apiKeyByID(id)
		if !ok {
			continue
		}
		out = append(out, *rec)
	}
	return out, nil
}

func (s *RedisStore) SetAPIKeyLastUsed(id string, at time.Time) error {
	rec, ok := s.apiKeyByID(id)
	if !ok {
		return nil
	}
	rec.LastUsedAt = &at
	return s.putAPIKey(rec)
}

func (s *RedisStore) RevokeAPIKey(id string) error {
	rec, ok := s.apiKeyByID(id)
	if !ok {
		return nil
	}
	rec.Revoked = true
	return s.putAPIKey(rec)
}

func (s *RedisStore) putAPIKey(rec *model.APIKeyRecord) error {
	payload, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	return s.rdb.Set(context.Background(), s.apiKeyHashKey(rec.KeyHash), payload, 0).Err()
}

// apiKeyByID resolves an API key id to its record via the id→hash index.
func (s *RedisStore) apiKeyByID(id string) (*model.APIKeyRecord, bool) {
	hash, err := s.rdb.Get(context.Background(), s.apiKeyIDKey(id)).Bytes()
	if err != nil {
		return nil, false
	}
	return s.GetAPIKeyByHash(string(hash))
}

// ── red-team suppression rules (v1.3.0) ──────────────────────────────────

func (s *RedisStore) suppressionKey(id string) string { return "mg:suppression:" + id }

func (s *RedisStore) CreateSuppressionRule(rec *model.SuppressionRule) error {
	payload, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	ctx := context.Background()
	pipe := s.rdb.Pipeline()
	pipe.Set(ctx, s.suppressionKey(rec.ID), payload, 0)
	pipe.SAdd(ctx, "mg:suppressions", rec.ID)
	_, err = pipe.Exec(ctx)
	return err
}

func (s *RedisStore) ListSuppressionRules() ([]model.SuppressionRule, error) {
	ctx := context.Background()
	ids, err := s.rdb.SMembers(ctx, "mg:suppressions").Result()
	if err != nil {
		return nil, err
	}
	out := make([]model.SuppressionRule, 0, len(ids))
	for _, id := range ids {
		data, err := s.rdb.Get(ctx, s.suppressionKey(id)).Bytes()
		if err != nil {
			continue
		}
		var rec model.SuppressionRule
		if err := json.Unmarshal(data, &rec); err != nil {
			continue
		}
		out = append(out, rec)
	}
	return out, nil
}

func (s *RedisStore) UpdateSuppressionRule(rec *model.SuppressionRule) error {
	payload, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	ctx := context.Background()
	pipe := s.rdb.Pipeline()
	pipe.Set(ctx, s.suppressionKey(rec.ID), payload, 0)
	pipe.SAdd(ctx, "mg:suppressions", rec.ID)
	_, err = pipe.Exec(ctx)
	return err
}

func (s *RedisStore) DeleteSuppressionRule(id string) error {
	ctx := context.Background()
	pipe := s.rdb.Pipeline()
	pipe.Del(ctx, s.suppressionKey(id))
	pipe.SRem(ctx, "mg:suppressions", id)
	_, err := pipe.Exec(ctx)
	return err
}

func (s *RedisStore) RecordIP(actorKey, ip string, at time.Time) {
	s.hot.Record(actorKey, ip, at)
}

func (s *RedisStore) RecentIPs(actorKey string, window time.Duration, now time.Time) []string {
	return s.hot.RecentIPs(actorKey, window, now)
}

func (s *RedisStore) Close() error {
	return s.rdb.Close()
}
