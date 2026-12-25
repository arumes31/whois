package storage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"whois/internal/model"
	"whois/internal/utils"

	"github.com/hexops/gotextdiff"
	"github.com/hexops/gotextdiff/myers"
	"github.com/hexops/gotextdiff/span"
	"github.com/redis/go-redis/v9"
)

type RedisClient interface {
	LRange(ctx context.Context, key string, start, stop int64) *redis.StringSliceCmd
	RPush(ctx context.Context, key string, values ...interface{}) *redis.IntCmd
	LIndex(ctx context.Context, key string, index int64) *redis.StringCmd
	LPush(ctx context.Context, key string, values ...interface{}) *redis.IntCmd
	LTrim(ctx context.Context, key string, start, stop int64) *redis.StatusCmd
	Get(ctx context.Context, key string) *redis.StringCmd
	Set(ctx context.Context, key string, value interface{}, expiration time.Duration) *redis.StatusCmd
	Scan(ctx context.Context, cursor uint64, match string, count int64) *redis.ScanCmd
	Pipeline() redis.Pipeliner
	Ping(ctx context.Context) *redis.StatusCmd
	Del(ctx context.Context, keys ...string) *redis.IntCmd
	Incr(ctx context.Context, key string) *redis.IntCmd
	Expire(ctx context.Context, key string, expiration time.Duration) *redis.BoolCmd
	Eval(ctx context.Context, script string, keys []string, args ...interface{}) *redis.Cmd
	SAdd(ctx context.Context, key string, members ...interface{}) *redis.IntCmd
	SCard(ctx context.Context, key string) *redis.IntCmd
	GetDel(ctx context.Context, key string) *redis.StringCmd
	LLen(ctx context.Context, key string) *redis.IntCmd
	SetNX(ctx context.Context, key string, value interface{}, expiration time.Duration) *redis.BoolCmd
	ZAdd(ctx context.Context, key string, members ...redis.Z) *redis.IntCmd
	ZRem(ctx context.Context, key string, members ...interface{}) *redis.IntCmd
	ZRemRangeByScore(ctx context.Context, key, min, max string) *redis.IntCmd
	ZScore(ctx context.Context, key, member string) *redis.FloatCmd
}

type Storage struct {
	Client               RedisClient
	DNSHistoryMaxTargets int
	DNSHistoryTTL        time.Duration
	// HideInternalAddresses also covers history that was stored before answers
	// of internal resolvers were filtered.
	HideInternalAddresses bool

	historyMigrationMu      sync.Mutex
	historyMigrationCursor  uint64
	historyMigrationPending []string
	historyMigrationDone    bool
	historyCleanupCursor    uint64
}

// maxHistoryDiffLines caps both sides of one history diff together, because the
// diff library needs memory quadratic in the number of changed lines.
const maxHistoryDiffLines = 1000

const (
	dnsHistoryTargetsKey        = "dns_history_targets"
	defaultDNSHistoryMaxTargets = 1000
	defaultDNSHistoryTTL        = 30 * 24 * time.Hour
	dnsHistoryKeyPrefix         = "dns_history:"
	dnsHistoryMigrationBatch    = 100
	dnsHistoryMigrationMaxScans = 4
	// Failed logins per client and the time each count ends. Neither key has a
	// TTL, so Redis never evicts a lockout to store lookups.
	loginFailuresKey      = "login_failures"
	loginFailureExpiryKey = "login_failure_expiry"
	// maxLoginFailureClients bounds both keys to a few MiB.
	maxLoginFailureClients = 20_000
	// configSessionsKey is a sorted set of session digests scored by expiry time.
	// The key itself has no TTL, so Redis never evicts it to store lookups.
	configSessionsKey = "config_sessions"
	// maxCacheValueBytes keeps single results from crowding out the cache.
	maxCacheValueBytes = 256 << 10
	// maxHistoryEntryBytes bounds the history of a monitored target, which Redis
	// cannot evict: the owner of its domain chooses the size of the answers.
	maxHistoryEntryBytes = 64 << 10
)

var (
	errCacheValueTooLarge   = errors.New("value is too large to cache")
	errHistoryEntryTooLarge = errors.New("DNS result is too large for the history")
)

// ErrDNSHistoryCapacity indicates that a new target would exceed retention policy.
var ErrDNSHistoryCapacity = errors.New("dns history target capacity reached")

const addMonitoredItemIfAbsentScript = `
local items = redis.call("LRANGE", KEYS[1], 0, -1)
for _, existing in ipairs(items) do
    if existing == ARGV[1] then
        return 0
    end
end
redis.call("RPUSH", KEYS[1], ARGV[1])
redis.call("PERSIST", KEYS[2])
return 1
`

const writeDNSHistoryScript = `
local targets_key = KEYS[1]
local history_key = KEYS[2]
local target = ARGV[1]
local max_targets = tonumber(ARGV[2])
local history_prefix = ARGV[3]
local ttl_seconds = tonumber(ARGV[4])
local entry = ARGV[5]
local normalized_result = ARGV[6]
local force = ARGV[7] == "1"

if redis.call("SISMEMBER", targets_key, target) == 0 then
    if not force and redis.call("SCARD", targets_key) >= max_targets then
        -- Sweep a bounded random sample instead of the whole set on every capped write.
        local members = redis.call("SRANDMEMBER", targets_key, 200)
        for _, member in ipairs(members) do
            if redis.call("EXISTS", history_prefix .. member) == 0 then
                redis.call("SREM", targets_key, member)
            end
        end
        if redis.call("SCARD", targets_key) >= max_targets then
            return -1
        end
    end
    redis.call("SADD", targets_key, target)
end

local function decode(raw)
    local ok, decoded = pcall(cjson.decode, raw)
    if ok and type(decoded) == "table" then
        return decoded
    end
    return {}
end

-- Redis evicts only keys with a TTL, so the history of a monitored target has none.
-- The list decides, because a target can be removed while its check runs.
local keep = redis.call("LPOS", KEYS[3], target) ~= false

if force then
    -- The first scheduled check adopts the snapshots that were there before it.
    local length = redis.call("LLEN", history_key)
    local adopted = false
    for i = 0, length - 1 do
        if decode(redis.call("LINDEX", history_key, i))["scheduled"] then
            adopted = true
            break
        end
    end
    for i = 0, adopted and -1 or length - 1 do
        local old = decode(redis.call("LINDEX", history_key, i))
        if old["result"] then
            old["scheduled"] = true
            redis.call("LSET", history_key, i, cjson.encode(old))
        end
    end
end

local write_entry = true
local current = redis.call("LINDEX", history_key, 0)
if current then
    local decoded = decode(current)
    if decoded["result"] == normalized_result then
        write_entry = false
        if force and not decoded["scheduled"] then
            decoded["scheduled"] = true
            redis.call("LSET", history_key, 0, cjson.encode(decoded))
        end
    end
end

if write_entry then
    redis.call("LPUSH", history_key, entry)
    local length = redis.call("LLEN", history_key)
    if length > 100 then
        -- Visitors' lookups make room first, so they cannot push out the
        -- snapshots of a monitored target.
        for i = 1, length do
            local oldest = redis.call("LINDEX", history_key, -i)
            if not decode(oldest)["scheduled"] then
                redis.call("LREM", history_key, -1, oldest)
                break
            end
        end
    end
    redis.call("LTRIM", history_key, 0, 99)
end
if keep then
    redis.call("PERSIST", history_key)
else
    redis.call("EXPIRE", history_key, ttl_seconds)
end
if write_entry then
    return 1
end
return 0
`

const countLiveDNSHistoryTargetsScript = `
local scan = redis.call("SSCAN", KEYS[1], ARGV[2], "COUNT", ARGV[3])
local members = scan[2]
for _, member in ipairs(members) do
    if redis.call("EXISTS", ARGV[1] .. member) == 0 then
        redis.call("SREM", KEYS[1], member)
    end
end
return scan[1] .. ":" .. redis.call("SCARD", KEYS[1])
`

func NewStorage(host, port string) *Storage {
	return NewStorageWithPassword(host, port, "")
}

// NewStorageWithPassword connects with Redis AUTH when password is non-empty.
func NewStorageWithPassword(host, port, password string) *Storage {
	rdb := redis.NewClient(&redis.Options{
		Addr:     net.JoinHostPort(host, port),
		Password: password,
		DB:       0,
	})
	return &Storage{
		Client:               rdb,
		DNSHistoryMaxTargets: defaultDNSHistoryMaxTargets,
		DNSHistoryTTL:        defaultDNSHistoryTTL,
	}
}

func (s *Storage) ConfigureDNSHistory(maxTargets int, ttl time.Duration) {
	if maxTargets > 0 {
		s.DNSHistoryMaxTargets = maxTargets
	}
	if ttl > 0 {
		s.DNSHistoryTTL = ttl
	}
}

func configSessionDigest(token string) string {
	digest := sha256.Sum256([]byte(token))
	return hex.EncodeToString(digest[:])
}

// StoreConfigSession registers a bearer token without exposing the token in
// Redis keys. The record expires alongside the signed session token.
func (s *Storage) StoreConfigSession(ctx context.Context, token string, ttl time.Duration) error {
	if token == "" {
		return errors.New("configuration session token is empty")
	}
	if ttl <= 0 {
		return errors.New("configuration session TTL must be positive")
	}
	now := time.Now()
	if err := s.Client.ZRemRangeByScore(ctx, configSessionsKey, "-inf", strconv.FormatInt(now.Unix(), 10)).Err(); err != nil {
		return err
	}
	return s.Client.ZAdd(ctx, configSessionsKey, redis.Z{Score: float64(now.Add(ttl).Unix()), Member: configSessionDigest(token)}).Err()
}

// recordLoginFailureScript drops ended counts, then increments the counter and
// sets its end in one step. The window restarts once, when the threshold is
// first reached, so a lockout lasts a full window that later refused attempts
// cannot extend.
const recordLoginFailureScript = `
local time = redis.call('TIME')
local now = time[1] * 1000 + math.floor(time[2] / 1000)
for _, client in ipairs(redis.call('ZRANGEBYSCORE', KEYS[2], '-inf', now)) do
	redis.call('HDEL', KEYS[1], client)
	redis.call('ZREM', KEYS[2], client)
end
local count = redis.call('HINCRBY', KEYS[1], ARGV[1], 1)
if count == 1 or count == tonumber(ARGV[3]) then
	redis.call('ZADD', KEYS[2], now + ARGV[2], ARGV[1])
	-- Redis cannot evict these keys, so a flood of clients must not fill it.
	if redis.call('ZCARD', KEYS[2]) > tonumber(ARGV[4]) then
		redis.call('HDEL', KEYS[1], redis.call('ZPOPMIN', KEYS[2])[1])
	end
end
return count
`

const clearLoginFailuresScript = `
redis.call('HDEL', KEYS[1], ARGV[1])
return redis.call('ZREM', KEYS[2], ARGV[1])
`

// RecordLoginFailure counts a failed configuration login inside a window that
// starts with the first failure and restarts once maxFailures is reached.
func (s *Storage) RecordLoginFailure(ctx context.Context, clientIP string, window time.Duration, maxFailures int64) (int64, error) {
	return s.Client.Eval(ctx, recordLoginFailureScript, []string{loginFailuresKey, loginFailureExpiryKey}, clientIP, window.Milliseconds(), maxFailures, maxLoginFailureClients).Int64()
}

const incrWithExpiryScript = `
local count = redis.call('INCR', KEYS[1])
if count == 1 or redis.call('PTTL', KEYS[1]) < 0 then
	redis.call('PEXPIRE', KEYS[1], ARGV[1])
end
return count
`

// IncrWithExpiry increments a fixed-window counter and sets its expiry
// atomically, so a failed EXPIRE cannot leave a counter that never resets.
func (s *Storage) IncrWithExpiry(ctx context.Context, key string, window time.Duration) (int64, error) {
	return s.Client.Eval(ctx, incrWithExpiryScript, []string{key}, window.Milliseconds()).Int64()
}

// ClearLoginFailures resets the failure counter after a successful login.
func (s *Storage) ClearLoginFailures(ctx context.Context, clientIP string) error {
	return s.Client.Eval(ctx, clearLoginFailuresScript, []string{loginFailuresKey, loginFailureExpiryKey}, clientIP).Err()
}

// ConfigSessionActive reports whether a signed token is still registered.
func (s *Storage) ConfigSessionActive(ctx context.Context, token string) (bool, error) {
	if token == "" {
		return false, nil
	}
	expiry, err := s.Client.ZScore(ctx, configSessionsKey, configSessionDigest(token)).Result()
	if err != nil {
		if errors.Is(err, redis.Nil) {
			return false, nil
		}
		return false, err
	}
	return time.Now().Unix() < int64(expiry), nil
}

// DeleteConfigSession revokes a bearer token immediately.
func (s *Storage) DeleteConfigSession(ctx context.Context, token string) error {
	if token == "" {
		return nil
	}
	return s.Client.ZRem(ctx, configSessionsKey, configSessionDigest(token)).Err()
}

func (s *Storage) GetMonitoredItems(ctx context.Context) ([]string, error) {
	res, err := s.Client.LRange(ctx, "monitored_items", 0, -1).Result()
	if err == nil {
		utils.Log.Debug("redis lrange", utils.Field("key", "monitored_items"), utils.Field("count", len(res)))
	}
	return res, err
}

func (s *Storage) AddMonitoredItem(ctx context.Context, item string) error {
	utils.Log.Info("redis rpush", utils.Field("key", "monitored_items"), utils.Field("item", item))
	return s.Client.RPush(ctx, "monitored_items", item).Err()
}

// AddMonitoredItemIfAbsent atomically appends item when it is not already in
// the monitored list. The Redis-side check prevents duplicates across server
// instances handling concurrent requests.
func (s *Storage) AddMonitoredItemIfAbsent(ctx context.Context, item string) (bool, error) {
	result, err := s.Client.Eval(ctx, addMonitoredItemIfAbsentScript, []string{"monitored_items", dnsHistoryKeyPrefix + item}, item).Int()
	if err != nil {
		return false, err
	}
	if result == 1 {
		utils.Log.Info("redis rpush", utils.Field("key", "monitored_items"), utils.Field("item", item))
	}
	return result == 1, nil
}

// removeMonitoredItemScript also gives the history its TTL back, which it did not
// have while the target was monitored.
const removeMonitoredItemScript = `
redis.call("LREM", KEYS[1], 0, ARGV[1])
return redis.call("EXPIRE", KEYS[2], ARGV[2])
`

func (s *Storage) RemoveMonitoredItem(ctx context.Context, item string) error {
	utils.Log.Info("redis lrem", utils.Field("key", "monitored_items"), utils.Field("item", item))
	return s.Client.Eval(ctx, removeMonitoredItemScript, []string{"monitored_items", dnsHistoryKeyPrefix + item}, item, int64(s.dnsHistoryTTL()/time.Second)).Err()
}

func (s *Storage) GetDNSHistory(ctx context.Context, item string) ([]model.HistoryEntry, error) {
	historyKey := dnsHistoryKeyPrefix + item
	val, err := s.Client.LRange(ctx, historyKey, 0, -1).Result()
	if err != nil {
		utils.Log.Error("failed to fetch history from redis", utils.Field("key", historyKey), utils.Field("error", err))
		return nil, err
	}
	utils.Log.Debug("redis lrange", utils.Field("key", historyKey), utils.Field("count", len(val)))
	entries := make([]model.HistoryEntry, 0, len(val))
	for _, v := range val {
		var entry model.HistoryEntry
		if err := json.Unmarshal([]byte(v), &entry); err != nil {
			utils.Log.Warn("failed to unmarshal history entry", utils.Field("key", historyKey), utils.Field("error", err))
			continue
		}
		if s.HideInternalAddresses {
			entry.Result = hideInternalAddressesInJSON(entry.Result)
		}
		entries = append(entries, entry)
	}
	return entries, nil
}

// hideInternalAddressesInJSON filters the decoded strings, because JSON writes
// characters such as "<" as an escape that looks like a part of the address.
func hideInternalAddressesInJSON(result string) string {
	var value interface{}
	if json.Unmarshal([]byte(result), &value) != nil {
		return utils.HideInternalAddresses(result)
	}
	encoded, err := json.Marshal(hideInternalAddressesInValue(value))
	if err != nil {
		return utils.HideInternalAddresses(result)
	}
	return string(encoded)
}

func hideInternalAddressesInValue(value interface{}) interface{} {
	switch v := value.(type) {
	case string:
		return utils.HideInternalAddresses(v)
	case []interface{}:
		for i := range v {
			v[i] = hideInternalAddressesInValue(v[i])
		}
	case map[string]interface{}:
		for key := range v {
			v[key] = hideInternalAddressesInValue(v[key])
		}
	}
	return value
}

func (s *Storage) GetHistoryWithDiffs(ctx context.Context, item string) ([]model.HistoryEntry, []string, error) {
	entries, err := s.GetDNSHistory(ctx, item)
	if err != nil {
		return nil, nil, err
	}

	diffs := make([]string, 0)
	if len(entries) < 2 {
		return entries, diffs, nil
	}

	for i := 0; i < len(entries)-1; i++ {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		currentRaw := entries[i].Result
		previousRaw := entries[i+1].Result

		// Pretty print JSON for better diff
		var currentObj, previousObj interface{}
		// Skip a pair with an invalid entry, like GetDNSHistory skips bad rows.
		if json.Unmarshal([]byte(currentRaw), &currentObj) != nil || json.Unmarshal([]byte(previousRaw), &previousObj) != nil {
			utils.Log.Warn("skipping undecodable DNS history result", utils.Field("item", item), utils.Field("index", i))
			diffs = append(diffs, "Diff unavailable")
			continue
		}

		// Normalize to reduce noise from reordered arrays
		currentObj = normalizeData(currentObj)
		previousObj = normalizeData(previousObj)

		currentPretty, err := json.MarshalIndent(currentObj, "", "  ")
		if err != nil {
			return nil, nil, fmt.Errorf("encode current DNS history result: %w", err)
		}
		previousPretty, err := json.MarshalIndent(previousObj, "", "  ")
		if err != nil {
			return nil, nil, fmt.Errorf("encode previous DNS history result: %w", err)
		}

		newline := []byte("\n")
		switch {
		case bytes.Equal(previousPretty, currentPretty):
			diffs = append(diffs, "No changes")
		case bytes.Count(previousPretty, newline)+bytes.Count(currentPretty, newline)+2 > maxHistoryDiffLines: // neither side ends in a newline
			diffs = append(diffs, "Diff too large to display")
		default:
			edits := myers.ComputeEdits(span.URIFromPath("previous"), string(previousPretty), string(currentPretty))
			diffs = append(diffs, fmt.Sprint(gotextdiff.ToUnified("previous", "current", string(previousPretty), edits)))
		}
	}

	return entries, diffs, nil
}

func (s *Storage) AddDNSHistory(ctx context.Context, item string, result interface{}) error {
	return s.addDNSHistory(ctx, item, result, false)
}

// AddMonitoredDNSHistory stores history for a monitored target. Monitored
// targets bypass the target cap so anonymous lookups cannot starve them.
func (s *Storage) AddMonitoredDNSHistory(ctx context.Context, item string, result interface{}) error {
	return s.addDNSHistory(ctx, item, result, true)
}

// storedHistoryEntry marks the snapshots of the monitoring job. The marker stays
// in Redis: visitors must not learn from it which targets are monitored.
type storedHistoryEntry struct {
	model.HistoryEntry
	Scheduled bool `json:"scheduled,omitempty"`
}

func (s *Storage) addDNSHistory(ctx context.Context, item string, result interface{}, force bool) error {
	// Normalize input data before saving to ensure consistent comparison
	// Marshal and Unmarshal to ensure we have a generic interface{} structure to normalize
	resBytes, err := json.Marshal(result)
	if err != nil {
		return fmt.Errorf("encode DNS history result: %w", err)
	}
	var obj interface{}
	if err := json.Unmarshal(resBytes, &obj); err != nil {
		return fmt.Errorf("normalize DNS history result: %w", err)
	}
	normalizedObj := normalizeData(obj)
	resBytes, err = json.Marshal(normalizedObj)
	if err != nil {
		return fmt.Errorf("encode normalized DNS history result: %w", err)
	}
	resStr := string(resBytes)

	entry := storedHistoryEntry{
		HistoryEntry: model.HistoryEntry{
			Timestamp: time.Now().UTC().Format(time.RFC3339),
			Result:    resStr,
		},
		Scheduled: force,
	}
	entryBytes, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("encode DNS history entry: %w", err)
	}
	if len(entryBytes) > maxHistoryEntryBytes {
		return errHistoryEntryTooLarge
	}

	utils.Log.Info("redis history update", utils.Field("item", item))
	return s.writeDNSHistory(ctx, item, string(entryBytes), resStr, force)
}

func (s *Storage) dnsHistoryTTL() time.Duration {
	if s.DNSHistoryTTL <= 0 {
		return defaultDNSHistoryTTL
	}
	return s.DNSHistoryTTL
}

func (s *Storage) writeDNSHistory(ctx context.Context, item, entry, normalizedResult string, force bool) error {
	maxTargets := s.DNSHistoryMaxTargets
	if maxTargets < 1 {
		maxTargets = defaultDNSHistoryMaxTargets
	}
	result, err := s.Client.Eval(
		ctx,
		writeDNSHistoryScript,
		[]string{dnsHistoryTargetsKey, dnsHistoryKeyPrefix + item, "monitored_items"},
		item,
		maxTargets,
		dnsHistoryKeyPrefix,
		int64(s.dnsHistoryTTL()/time.Second),
		entry,
		normalizedResult,
		force, // go-redis encodes bools as "1"/"0"
	).Int()
	if err != nil {
		return fmt.Errorf("write DNS history: %w", err)
	}
	if result == -1 {
		return ErrDNSHistoryCapacity
	}
	return nil
}

func (s *Storage) GetCache(ctx context.Context, key string) (string, error) {
	res, err := s.Client.Get(ctx, key).Result()
	if err == nil {
		utils.Log.Debug("redis cache hit", utils.Field("key", key))
	} else if err != redis.Nil {
		utils.Log.Warn("redis cache error", utils.Field("key", key), utils.Field("error", err.Error()))
	}
	return res, err
}

// TakeCache reads and deletes a key atomically, so a value is used once.
func (s *Storage) TakeCache(ctx context.Context, key string) (string, error) {
	return s.Client.GetDel(ctx, key).Result()
}

func (s *Storage) SetCache(ctx context.Context, key string, value interface{}, expiration time.Duration) error {
	val, err := json.Marshal(value)
	if err != nil {
		return fmt.Errorf("encode cache value: %w", err)
	}
	if len(val) > maxCacheValueBytes {
		return errCacheValueTooLarge
	}
	utils.Log.Debug("redis cache set", utils.Field("key", key), utils.Field("exp", expiration.String()))
	return s.Client.Set(ctx, key, val, expiration).Err()
}

type SystemStats struct {
	MonitoredCount int   `json:"monitored_count"`
	HistoryCount   int64 `json:"history_count"`
}

func (s *Storage) GetSystemStats(ctx context.Context) (SystemStats, error) {
	monitored, err := s.Client.LLen(ctx, "monitored_items").Result()
	if err != nil {
		return SystemStats{}, fmt.Errorf("read monitored items: %w", err)
	}
	if err := s.migrateDNSHistoryRetention(ctx); err != nil {
		return SystemStats{}, err
	}
	historyCount, err := s.countLiveDNSHistoryTargets(ctx)
	if err != nil {
		return SystemStats{}, fmt.Errorf("count DNS history targets: %w", err)
	}

	utils.Log.Debug("redis stats gathered", utils.Field("monitored", monitored), utils.Field("history", historyCount))
	return SystemStats{
		MonitoredCount: int(monitored),
		HistoryCount:   historyCount,
	}, nil
}

// countLiveDNSHistoryTargets removes at most one bounded SSCAN batch of stale
// members before returning SCARD. Counts can temporarily include unvisited
// expired members, but each stats request advances the cursor and normal writes
// perform a full stale sweep only when capacity would otherwise be exceeded.
func (s *Storage) countLiveDNSHistoryTargets(ctx context.Context) (int64, error) {
	s.historyMigrationMu.Lock()
	defer s.historyMigrationMu.Unlock()

	value, err := s.Client.Eval(
		ctx,
		countLiveDNSHistoryTargetsScript,
		[]string{dnsHistoryTargetsKey},
		dnsHistoryKeyPrefix,
		s.historyCleanupCursor,
		dnsHistoryMigrationBatch,
	).Text()
	if err != nil {
		return 0, err
	}
	cursorText, countText, ok := strings.Cut(value, ":")
	if !ok {
		return 0, fmt.Errorf("unexpected history count response")
	}
	cursor, err := strconv.ParseUint(cursorText, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("decode history cleanup cursor: %w", err)
	}
	count, err := strconv.ParseInt(countText, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("decode history target count: %w", err)
	}
	s.historyCleanupCursor = cursor
	return count, nil
}

// migrateDNSHistoryScript reads the monitored list itself, so a target that is
// added or removed at the same time gets the right retention.
const migrateDNSHistoryScript = `
for i = 3, #KEYS do
    local target = ARGV[i - 1]
    if redis.call("LPOS", KEYS[1], target) then
        redis.call("PERSIST", KEYS[i])
    else
        redis.call("EXPIRE", KEYS[i], ARGV[1])
    end
    redis.call("SADD", KEYS[2], target)
end
return #KEYS - 2
`

// migrateDNSHistoryRetention incrementally discovers legacy history keys,
// registers untracked targets, and adds the configured TTL. Work and memory are
// capped per call so a large pre-policy keyspace cannot stall a stats request.
// Cursor state is committed only after the idempotent Redis pipeline succeeds,
// allowing a failed batch to be retried safely on the next request.
func (s *Storage) migrateDNSHistoryRetention(ctx context.Context) error {
	s.historyMigrationMu.Lock()
	defer s.historyMigrationMu.Unlock()

	if s.historyMigrationDone {
		return nil
	}

	cursor := s.historyMigrationCursor
	pending := append([]string(nil), s.historyMigrationPending...)
	done := false
	scanCalls := 0
	targets := make([]string, 0, dnsHistoryMigrationBatch)

	for len(targets) < dnsHistoryMigrationBatch && !done {
		if len(pending) == 0 {
			if scanCalls >= dnsHistoryMigrationMaxScans {
				break
			}
			keys, nextCursor, err := s.Client.Scan(ctx, cursor, dnsHistoryKeyPrefix+"*", dnsHistoryMigrationBatch).Result()
			if err != nil {
				return fmt.Errorf("scan DNS history targets: %w", err)
			}
			scanCalls++
			cursor = nextCursor
			pending = keys
			if len(pending) == 0 {
				if cursor == 0 {
					done = true
				}
				continue
			}
		}

		remaining := dnsHistoryMigrationBatch - len(targets)
		take := min(remaining, len(pending))
		for _, key := range pending[:take] {
			if !strings.HasPrefix(key, dnsHistoryKeyPrefix) {
				continue
			}
			target := strings.TrimPrefix(key, dnsHistoryKeyPrefix)
			if target != "" {
				targets = append(targets, target)
			}
		}
		pending = pending[take:]
		if len(pending) == 0 && cursor == 0 {
			done = true
		}
	}

	if len(targets) > 0 {
		keys := []string{"monitored_items", dnsHistoryTargetsKey}
		args := []interface{}{int64(s.dnsHistoryTTL() / time.Second)}
		for _, target := range targets {
			keys = append(keys, dnsHistoryKeyPrefix+target)
			args = append(args, target)
		}
		if err := s.Client.Eval(ctx, migrateDNSHistoryScript, keys, args...).Err(); err != nil {
			return fmt.Errorf("migrate DNS history retention: %w", err)
		}
	}

	s.historyMigrationCursor = cursor
	s.historyMigrationPending = append(s.historyMigrationPending[:0], pending...)
	s.historyMigrationDone = done
	return nil
}

// normalizeData recursively sorts and deduplicates slices, and removes empty fields
func normalizeData(i interface{}) interface{} {
	switch v := i.(type) {
	case map[string]interface{}:
		cleaned := make(map[string]interface{})
		for k, val := range v {
			normVal := normalizeData(val)
			// Remove empty/nil values to reduce noise from flaky lookups
			if normVal == nil {
				continue
			}
			if s, ok := normVal.(string); ok && s == "" {
				continue
			}
			if sl, ok := normVal.([]interface{}); ok && len(sl) == 0 {
				continue
			}
			if m, ok := normVal.(map[string]interface{}); ok && len(m) == 0 {
				continue
			}
			cleaned[k] = normVal
		}
		if len(cleaned) == 0 {
			return nil
		}
		return cleaned
	case []interface{}:
		if len(v) == 0 {
			return nil
		}

		// Recurse first
		for idx, val := range v {
			v[idx] = normalizeData(val)
		}

		// Deduplicate
		uniqueMap := make(map[string]interface{})
		var uniqueSlice []interface{}
		for _, val := range v {
			if val == nil {
				continue
			}
			key := fmt.Sprintf("%v", val)
			if _, exists := uniqueMap[key]; !exists {
				uniqueMap[key] = val
				uniqueSlice = append(uniqueSlice, val)
			}
		}

		// Sort
		sort.Slice(uniqueSlice, func(i, j int) bool {
			return fmt.Sprintf("%v", uniqueSlice[i]) < fmt.Sprintf("%v", uniqueSlice[j])
		})

		if len(uniqueSlice) == 0 {
			return nil
		}
		return uniqueSlice
	default:
		return i
	}
}
