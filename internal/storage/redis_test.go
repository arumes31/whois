package storage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
	"whois/internal/model"
	"whois/internal/utils"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

func init() {
	utils.TestInitLogger()
}

func TestSystemStatsPreserveLargeHistoryCount(t *testing.T) {
	// Redis counts are 64-bit even when the application is built for 32-bit hosts.
	var stats SystemStats
	if err := json.Unmarshal([]byte(`{"history_count":2147483648}`), &stats); err != nil {
		t.Fatal(err)
	}
	if int64(stats.HistoryCount) != int64(math.MaxInt32)+1 {
		t.Fatalf("history count truncated: %d", stats.HistoryCount)
	}
}

func setupMiniredis(t *testing.T) *Storage {
	mr, err := miniredis.Run()
	if err != nil {
		t.Fatalf("failed to start miniredis: %v", err)
	}
	t.Cleanup(mr.Close)

	client := redis.NewClient(&redis.Options{
		Addr: mr.Addr(),
	})
	return &Storage{Client: client}
}

type failingSAddClient struct {
	RedisClient
}

func (c *failingSAddClient) SAdd(ctx context.Context, key string, members ...interface{}) *redis.IntCmd {
	cmd := redis.NewIntCmd(ctx)
	cmd.SetErr(context.Canceled)
	return cmd
}

func TestStorage_Basic(t *testing.T) {
	s := setupMiniredis(t)
	ctx := context.Background()

	// Test Monitored Items
	item := "test-domain.com"
	if err := s.AddMonitoredItem(ctx, item); err != nil {
		t.Fatalf("failed to add item: %v", err)
	}

	items, err := s.GetMonitoredItems(ctx)
	if err != nil {
		t.Fatalf("failed to get items: %v", err)
	}
	if len(items) != 1 || items[0] != item {
		t.Errorf("GetMonitoredItems mismatch: got %v, want [%s]", items, item)
	}

	if err := s.RemoveMonitoredItem(ctx, item); err != nil {
		t.Fatalf("failed to remove item: %v", err)
	}
	items, _ = s.GetMonitoredItems(ctx)
	if len(items) != 0 {
		t.Errorf("expected 0 items after removal, got %d", len(items))
	}
}

func TestStorage_AddMonitoredItemIfAbsentIsAtomic(t *testing.T) {
	s := setupMiniredis(t)
	ctx := context.Background()
	const item = "example.com"

	var wg sync.WaitGroup
	results := make(chan bool, 32)
	errors := make(chan error, 32)
	for range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			added, err := s.AddMonitoredItemIfAbsent(ctx, item)
			results <- added
			errors <- err
		}()
	}
	wg.Wait()
	close(results)
	close(errors)

	addedCount := 0
	for added := range results {
		if added {
			addedCount++
		}
	}
	for err := range errors {
		if err != nil {
			t.Fatalf("atomic add failed: %v", err)
		}
	}
	if addedCount != 1 {
		t.Fatalf("successful inserts = %d, want 1", addedCount)
	}
	items, err := s.GetMonitoredItems(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0] != item {
		t.Fatalf("monitored items = %v, want [%s]", items, item)
	}
}

func TestStorage_Cache(t *testing.T) {
	s := setupMiniredis(t)
	ctx := context.Background()

	key := "test-key"
	val := map[string]string{"foo": "bar"}

	err := s.SetCache(ctx, key, val, 1*time.Minute)
	if err != nil {
		t.Fatalf("SetCache failed: %v", err)
	}

	cached, err := s.GetCache(ctx, key)
	if err != nil {
		t.Fatalf("GetCache failed: %v", err)
	}

	var result map[string]string
	if err := json.Unmarshal([]byte(cached), &result); err != nil {
		t.Fatalf("failed to unmarshal cache: %v", err)
	}
	if result["foo"] != "bar" {
		t.Errorf("cache value mismatch: got %v", result)
	}

	// Test cache miss
	_, err = s.GetCache(ctx, "non-existent")
	if err != redis.Nil {
		t.Errorf("expected redis.Nil for cache miss, got %v", err)
	}
}

func TestStorage_SetCacheRejectsUnencodableValueBeforeMutation(t *testing.T) {
	s := setupMiniredis(t)
	ctx := context.Background()

	if err := s.SetCache(ctx, "invalid-cache", math.NaN(), time.Minute); err == nil {
		t.Fatal("SetCache accepted an unencodable value")
	}
	if _, err := s.GetCache(ctx, "invalid-cache"); err != redis.Nil {
		t.Fatalf("cache lookup error = %v, want redis.Nil after rejected value", err)
	}
}

func TestStorage_DNSHistory(t *testing.T) {
	s := setupMiniredis(t)
	ctx := context.Background()
	target := "example.com"

	// 1. First Entry
	res1 := map[string]string{"A": "1.1.1.1"}
	if err := s.AddDNSHistory(ctx, target, res1); err != nil {
		t.Fatalf("AddDNSHistory 1 failed: %v", err)
	}

	// 2. Duplicate Entry (should be skipped)
	if err := s.AddDNSHistory(ctx, target, res1); err != nil {
		t.Fatalf("AddDNSHistory duplicate failed: %v", err)
	}

	history, err := s.GetDNSHistory(ctx, target)
	if err != nil {
		t.Fatalf("GetDNSHistory failed: %v", err)
	}
	if len(history) != 1 {
		t.Errorf("Expected 1 history entry, got %d", len(history))
	}

	// 3. New Entry
	res2 := map[string]string{"A": "2.2.2.2"}
	if err := s.AddDNSHistory(ctx, target, res2); err != nil {
		t.Fatalf("AddDNSHistory 2 failed: %v", err)
	}

	history, _ = s.GetDNSHistory(ctx, target)
	if len(history) != 2 {
		t.Errorf("Expected 2 history entries, got %d", len(history))
	}

	// Test GetHistoryWithDiffs
	entries, diffs, err := s.GetHistoryWithDiffs(ctx, target)
	if err != nil {
		t.Fatalf("GetHistoryWithDiffs failed: %v", err)
	}
	if len(entries) != 2 {
		t.Errorf("Expected 2 entries, got %d", len(entries))
	}
	if len(diffs) != 1 {
		t.Errorf("Expected 1 diff, got %d", len(diffs))
	}

	// Test with single entry diff
	_ = s.Client.Del(ctx, "dns_history:"+target)
	_ = s.AddDNSHistory(ctx, target, res1)
	_, diffs, _ = s.GetHistoryWithDiffs(ctx, target)
	if len(diffs) != 0 {
		t.Error("Expected 0 diffs for single entry")
	}

	// Test 'No changes' diff
	_ = s.AddDNSHistory(ctx, target, res2)
	// We need to manually add another entry with same result to trigger 'No changes' branch
	// because AddDNSHistory normally skips duplicates.
	entry := model.HistoryEntry{Timestamp: "now", Result: "{\"A\":\"2.2.2.2\"}"}
	b, _ := json.Marshal(entry)
	_ = s.Client.LPush(ctx, "dns_history:"+target, string(b))
	_, diffs, _ = s.GetHistoryWithDiffs(ctx, target)
	foundNoChanges := false
	for _, d := range diffs {
		if d == "No changes" {
			foundNoChanges = true
			break
		}
	}
	if !foundNoChanges {
		t.Error("Expected 'No changes' in diffs")
	}
}

func TestStorage_DNSHistoryConcurrentIdenticalWritesAreDeduplicated(t *testing.T) {
	s := setupMiniredis(t)
	ctx := context.Background()
	const writers = 32

	var wg sync.WaitGroup
	errCh := make(chan error, writers)
	for range writers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errCh <- s.AddDNSHistory(ctx, "concurrent.example", map[string][]string{
				"A": {"192.0.2.1"},
			})
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		if err != nil {
			t.Fatalf("concurrent write failed: %v", err)
		}
	}

	history, err := s.GetDNSHistory(ctx, "concurrent.example")
	if err != nil {
		t.Fatal(err)
	}
	if len(history) != 1 {
		t.Fatalf("identical concurrent writes produced %d entries, want 1", len(history))
	}
}

func TestStorage_DNSHistoryRecoversFromScalarOrCorruptHead(t *testing.T) {
	tests := []struct {
		name string
		head string
	}{
		{name: "JSON null", head: "null"},
		{name: "JSON scalar", head: "42"},
		{name: "malformed JSON", head: "not-json"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := setupMiniredis(t)
			ctx := context.Background()
			const target = "corrupt-head.example"
			if err := s.Client.LPush(ctx, dnsHistoryKeyPrefix+target, tt.head).Err(); err != nil {
				t.Fatal(err)
			}

			if err := s.AddDNSHistory(ctx, target, map[string]string{"A": "192.0.2.1"}); err != nil {
				t.Fatalf("write after corrupt head failed: %v", err)
			}
			head, err := s.Client.LIndex(ctx, dnsHistoryKeyPrefix+target, 0).Result()
			if err != nil {
				t.Fatal(err)
			}
			var entry model.HistoryEntry
			if err := json.Unmarshal([]byte(head), &entry); err != nil {
				t.Fatalf("replacement head is not a history entry: %v", err)
			}
			if entry.Result != `{"A":"192.0.2.1"}` {
				t.Fatalf("replacement result = %q", entry.Result)
			}
		})
	}
}

func TestStorage_DNSHistoryPrunesStaleTargetsOnlyAtCapacity(t *testing.T) {
	s := setupMiniredis(t)
	s.ConfigureDNSHistory(3, time.Hour)
	ctx := context.Background()

	if err := s.Client.SAdd(ctx, dnsHistoryTargetsKey, "stale.example").Err(); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"one.example", "two.example"} {
		if err := s.AddDNSHistory(ctx, target, map[string]string{"A": "192.0.2.1"}); err != nil {
			t.Fatal(err)
		}
	}
	tracked, err := s.Client.SCard(ctx, dnsHistoryTargetsKey).Result()
	if err != nil {
		t.Fatal(err)
	}
	if tracked != 3 {
		t.Fatalf("below-capacity insertion unexpectedly pruned the stale member: count=%d", tracked)
	}

	if err := s.AddDNSHistory(ctx, "three.example", map[string]string{"A": "192.0.2.3"}); err != nil {
		t.Fatalf("capacity-edge insertion did not reclaim stale member: %v", err)
	}
	tracked, err = s.Client.SCard(ctx, dnsHistoryTargetsKey).Result()
	if err != nil {
		t.Fatal(err)
	}
	if tracked != 3 {
		t.Fatalf("tracked targets after capacity pruning = %d, want 3", tracked)
	}
	isStale, err := s.Client.(*redis.Client).SIsMember(ctx, dnsHistoryTargetsKey, "stale.example").Result()
	if err != nil {
		t.Fatal(err)
	}
	if isStale {
		t.Fatal("capacity-edge insertion left stale tracking member behind")
	}
}

func TestStorage_DNSHistoryCapacityAndTTL(t *testing.T) {
	mr, err := miniredis.Run()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mr.Close)
	s := &Storage{Client: redis.NewClient(&redis.Options{Addr: mr.Addr()})}
	s.ConfigureDNSHistory(2, time.Hour)
	ctx := context.Background()

	for _, target := range []string{"one.example", "two.example"} {
		if err := s.AddDNSHistory(ctx, target, map[string]string{"A": "203.0.113.1"}); err != nil {
			t.Fatalf("add %s: %v", target, err)
		}
	}
	if err := s.AddDNSHistory(ctx, "three.example", map[string]string{"A": "203.0.113.3"}); !errors.Is(err, ErrDNSHistoryCapacity) {
		t.Fatalf("third target error = %v, want capacity error", err)
	}
	if err := s.AddDNSHistory(ctx, "one.example", map[string]string{"A": "203.0.113.2"}); err != nil {
		t.Fatalf("existing target update at capacity: %v", err)
	}
	stats, err := s.GetSystemStats(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if stats.HistoryCount != 2 {
		t.Fatalf("history count = %d, want 2", stats.HistoryCount)
	}

	mr.FastForward(time.Hour + time.Second)
	stats, err = s.GetSystemStats(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if stats.HistoryCount != 0 {
		t.Fatalf("expired history count = %d, want 0", stats.HistoryCount)
	}
	if err := s.AddDNSHistory(ctx, "three.example", map[string]string{"A": "203.0.113.3"}); err != nil {
		t.Fatalf("add after expiry: %v", err)
	}
}

func TestStorage_GetDNSHistoryReturnsEmptySlice(t *testing.T) {
	s := setupMiniredis(t)
	entries, err := s.GetDNSHistory(context.Background(), "missing.example")
	if err != nil {
		t.Fatal(err)
	}
	if entries == nil || len(entries) != 0 {
		t.Fatalf("entries = %#v, want non-nil empty slice", entries)
	}
}

func TestStorage_AddDNSHistoryRejectsUnencodableValueBeforeMutation(t *testing.T) {
	s := setupMiniredis(t)
	ctx := context.Background()
	const target = "invalid-history.example"

	if err := s.AddDNSHistory(ctx, target, map[string]interface{}{"value": math.NaN()}); err == nil {
		t.Fatal("AddDNSHistory accepted an unencodable value")
	}
	history, err := s.GetDNSHistory(ctx, target)
	if err != nil {
		t.Fatal(err)
	}
	if len(history) != 0 {
		t.Fatalf("history entries = %d, want 0 after rejected value", len(history))
	}
	tracked, err := s.Client.SCard(ctx, dnsHistoryTargetsKey).Result()
	if err != nil {
		t.Fatal(err)
	}
	if tracked != 0 {
		t.Fatalf("tracked targets = %d, want 0 after rejected value", tracked)
	}
}

func TestStorage_DNSHistoryPersistsWhenTrackingFails(t *testing.T) {
	s := setupMiniredis(t)
	s.Client = &failingSAddClient{RedisClient: s.Client}
	ctx := context.Background()

	if err := s.AddDNSHistory(ctx, "example.com", map[string]string{"A": "192.0.2.1"}); err != nil {
		t.Fatalf("AddDNSHistory failed because tracking failed: %v", err)
	}
	history, err := s.GetDNSHistory(ctx, "example.com")
	if err != nil {
		t.Fatalf("GetDNSHistory failed: %v", err)
	}
	if len(history) != 1 {
		t.Fatalf("history entries = %d, want 1", len(history))
	}
}

func TestStorage_DNSHistoryUnchangedEntryRepairsTracking(t *testing.T) {
	s := setupMiniredis(t)
	ctx := context.Background()
	result := map[string]string{"A": "192.0.2.1"}
	if err := s.AddDNSHistory(ctx, "example.com", result); err != nil {
		t.Fatal(err)
	}
	if err := s.Client.Del(ctx, dnsHistoryTargetsKey).Err(); err != nil {
		t.Fatal(err)
	}

	if err := s.AddDNSHistory(ctx, "example.com", result); err != nil {
		t.Fatal(err)
	}
	count, err := s.Client.SCard(ctx, dnsHistoryTargetsKey).Result()
	if err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("tracked targets = %d, want 1", count)
	}
}

func TestStorage_GetDNSHistory_UnmarshalError(t *testing.T) {
	s := setupMiniredis(t)
	ctx := context.Background()
	target := "error.com"

	// Push invalid JSON
	_ = s.Client.RPush(ctx, "dns_history:"+target, "invalid-json").Err()

	entries, err := s.GetDNSHistory(ctx, target)
	if err != nil {
		t.Fatalf("GetDNSHistory failed: %v", err)
	}
	if len(entries) != 0 {
		t.Errorf("Expected 0 entries due to unmarshal error, got %d", len(entries))
	}
}

func TestStorage_Errors(t *testing.T) {
	unavailable := errors.New("test Redis connection unavailable")
	client := redis.NewClient(&redis.Options{
		Addr: "127.0.0.1:0", MaxRetries: -1, DialerRetries: 1,
		// A closed listener releases its port, which another parallel Redis
		// fixture can reuse. Inject failure before any network connection.
		Dialer: func(context.Context, string, string) (net.Conn, error) {
			return nil, unavailable
		},
	})
	t.Cleanup(func() { _ = client.Close() })
	s := &Storage{Client: client}
	ctx := context.Background()

	_, err := s.GetMonitoredItems(ctx)
	if !errors.Is(err, unavailable) {
		t.Errorf("GetMonitoredItems error = %v; want connection failure", err)
	}

	_, err = s.GetDNSHistory(ctx, "test")
	if !errors.Is(err, unavailable) {
		t.Errorf("GetDNSHistory error = %v; want connection failure", err)
	}

	_, err = s.GetCache(ctx, "test")
	if !errors.Is(err, unavailable) {
		t.Errorf("GetCache error = %v; want connection failure", err)
	}

	_, _, err = s.GetHistoryWithDiffs(ctx, "test")
	if !errors.Is(err, unavailable) {
		t.Errorf("GetHistoryWithDiffs error = %v; want connection failure", err)
	}
}

func TestStorage_Stats(t *testing.T) {
	s := setupMiniredis(t)
	ctx := context.Background()

	_ = s.AddMonitoredItem(ctx, "item1")
	_ = s.AddDNSHistory(ctx, "host1", "data")
	_ = s.AddDNSHistory(ctx, "host2", "data")

	stats, err := s.GetSystemStats(ctx)
	if err != nil {
		t.Fatalf("GetSystemStats failed: %v", err)
	}
	if stats.MonitoredCount != 1 {
		t.Errorf("Expected 1 monitored item, got %d", stats.MonitoredCount)
	}
	if stats.HistoryCount != 2 {
		t.Errorf("Expected 2 history keys, got %d", stats.HistoryCount)
	}
}

func TestStorage_StatsBackfillsLegacyHistoryKeys(t *testing.T) {
	s := setupMiniredis(t)
	ctx := context.Background()
	if err := s.Client.LPush(ctx, "dns_history:legacy.example", "legacy").Err(); err != nil {
		t.Fatal(err)
	}

	stats, err := s.GetSystemStats(ctx)
	if err != nil {
		t.Fatalf("GetSystemStats failed: %v", err)
	}
	if stats.HistoryCount != 1 {
		t.Fatalf("HistoryCount = %d, want 1", stats.HistoryCount)
	}
	tracked, err := s.Client.SCard(ctx, dnsHistoryTargetsKey).Result()
	if err != nil {
		t.Fatal(err)
	}
	if tracked != 1 {
		t.Fatalf("backfilled targets = %d, want 1", tracked)
	}
}

func TestStorage_StatsMigratesMixedTrackedAndUntrackedHistory(t *testing.T) {
	mr, err := miniredis.Run()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mr.Close)
	client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	s := &Storage{Client: client}
	s.ConfigureDNSHistory(10, time.Hour)
	ctx := context.Background()

	for _, target := range []string{"tracked.example", "untracked.example"} {
		if err := client.LPush(ctx, dnsHistoryKeyPrefix+target, "legacy").Err(); err != nil {
			t.Fatal(err)
		}
	}
	if err := client.SAdd(ctx, dnsHistoryTargetsKey, "tracked.example").Err(); err != nil {
		t.Fatal(err)
	}

	stats, err := s.GetSystemStats(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if stats.HistoryCount != 2 {
		t.Fatalf("mixed legacy history count = %d, want 2", stats.HistoryCount)
	}
	for _, target := range []string{"tracked.example", "untracked.example"} {
		ttl, err := client.TTL(ctx, dnsHistoryKeyPrefix+target).Result()
		if err != nil {
			t.Fatal(err)
		}
		if ttl <= 0 || ttl > time.Hour {
			t.Fatalf("%s TTL = %s, want (0, 1h]", target, ttl)
		}
		tracked, err := client.SIsMember(ctx, dnsHistoryTargetsKey, target).Result()
		if err != nil {
			t.Fatal(err)
		}
		if !tracked {
			t.Fatalf("%s was not added to the tracking set", target)
		}
	}
}

func TestStorage_StatsLegacyMigrationIsBoundedAndResumable(t *testing.T) {
	mr, err := miniredis.Run()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mr.Close)
	client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	s := &Storage{Client: client}
	s.ConfigureDNSHistory(1000, time.Hour)
	ctx := context.Background()
	const total = dnsHistoryMigrationBatch + 37

	for i := range total {
		target := fmt.Sprintf("legacy-%03d.example", i)
		if err := client.LPush(ctx, dnsHistoryKeyPrefix+target, "legacy").Err(); err != nil {
			t.Fatal(err)
		}
	}

	stats, err := s.GetSystemStats(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if stats.HistoryCount <= 0 || stats.HistoryCount > dnsHistoryMigrationBatch {
		t.Fatalf("first migration processed %d targets, want 1..%d", stats.HistoryCount, dnsHistoryMigrationBatch)
	}

	for attempts := 0; stats.HistoryCount < total && attempts < 10; attempts++ {
		stats, err = s.GetSystemStats(ctx)
		if err != nil {
			t.Fatal(err)
		}
	}
	if stats.HistoryCount != total {
		t.Fatalf("resumed migration count = %d, want %d", stats.HistoryCount, total)
	}
	for i := range total {
		target := fmt.Sprintf("legacy-%03d.example", i)
		ttl, err := client.TTL(ctx, dnsHistoryKeyPrefix+target).Result()
		if err != nil {
			t.Fatal(err)
		}
		if ttl <= 0 {
			t.Fatalf("%s was not migrated to expiring retention", target)
		}
	}
}

func TestStorage_StatsStaleCleanupIsBoundedAndConverges(t *testing.T) {
	s := setupMiniredis(t)
	ctx := context.Background()
	const total = dnsHistoryMigrationBatch + 37
	members := make([]interface{}, 0, total)
	for i := range total {
		members = append(members, fmt.Sprintf("stale-%03d.example", i))
	}
	if err := s.Client.SAdd(ctx, dnsHistoryTargetsKey, members...).Err(); err != nil {
		t.Fatal(err)
	}

	stats, err := s.GetSystemStats(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if stats.HistoryCount < total-dnsHistoryMigrationBatch || stats.HistoryCount >= total {
		t.Fatalf("first bounded cleanup count = %d, want [%d, %d)", stats.HistoryCount, total-dnsHistoryMigrationBatch, total)
	}
	for attempts := 0; stats.HistoryCount > 0 && attempts < 10; attempts++ {
		stats, err = s.GetSystemStats(ctx)
		if err != nil {
			t.Fatal(err)
		}
	}
	if stats.HistoryCount != 0 {
		t.Fatalf("stale cleanup did not converge: count=%d", stats.HistoryCount)
	}
}

func TestStorage_ConfigSessionLifecycle(t *testing.T) {
	mr, err := miniredis.Run()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mr.Close)
	client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	s := &Storage{Client: client}
	ctx := context.Background()
	const token = "bearer-token-that-must-not-appear-in-redis"
	const ttl = 30 * time.Minute

	if err := s.StoreConfigSession(ctx, token, ttl); err != nil {
		t.Fatal(err)
	}
	keys := mr.Keys()
	if len(keys) != 1 {
		t.Fatalf("Redis keys = %#v, want one session key", keys)
	}
	if strings.Contains(keys[0], token) {
		t.Fatalf("Redis key exposes bearer token: %q", keys[0])
	}
	active, err := s.ConfigSessionActive(ctx, token)
	if err != nil {
		t.Fatal(err)
	}
	if !active {
		t.Fatal("stored configuration session is not active")
	}

	if err := s.DeleteConfigSession(ctx, token); err != nil {
		t.Fatal(err)
	}
	active, err = s.ConfigSessionActive(ctx, token)
	if err != nil {
		t.Fatal(err)
	}
	if active {
		t.Fatal("deleted configuration session remains active")
	}

	if err := s.StoreConfigSession(ctx, token, ttl); err != nil {
		t.Fatal(err)
	}
	// Redis evicts only keys with a TTL to make room for cached lookups.
	if got := mr.TTL(configSessionsKey); got != 0 {
		t.Fatalf("sessions have a TTL of %v, so Redis could evict them", got)
	}
	if _, err := mr.ZAdd(configSessionsKey, float64(time.Now().Add(-time.Second).Unix()), configSessionDigest(token)); err != nil {
		t.Fatal(err)
	}
	active, err = s.ConfigSessionActive(ctx, token)
	if err != nil {
		t.Fatal(err)
	}
	if active {
		t.Fatal("expired configuration session remains active")
	}
	if err := s.StoreConfigSession(ctx, "another token", ttl); err != nil {
		t.Fatal(err)
	}
	if members, err := mr.ZMembers(configSessionsKey); err != nil || len(members) != 1 {
		t.Fatalf("stored sessions = %v, %v; want the expired one removed", members, err)
	}
}

func TestNewStorage(t *testing.T) {
	s := NewStorage("localhost", "6379")
	if s.Client == nil {
		t.Error("Storage client should not be nil")
	}
}

func TestNormalizeData(t *testing.T) {
	tests := []struct {
		name     string
		input    interface{}
		expected interface{}
	}{
		{
			name:     "Primitive string",
			input:    "hello",
			expected: "hello",
		},
		{
			name: "Map with empty/nil fields",
			input: map[string]interface{}{
				"keep":  "value",
				"nil":   nil,
				"empty": "",
				"slice": []interface{}{},
				"map":   map[string]interface{}{},
			},
			expected: map[string]interface{}{
				"keep": "value",
			},
		},
		{
			name:     "Empty map becomes nil",
			input:    map[string]interface{}{"empty": ""},
			expected: nil,
		},
		{
			name: "Slice with duplicates and nil",
			input: []interface{}{
				"b", "a", "b", nil, "c", "a",
			},
			expected: []interface{}{
				"a", "b", "c",
			},
		},
		{
			name:     "Empty slice becomes nil",
			input:    []interface{}{nil},
			expected: nil,
		},
		{
			name: "Nested normalization",
			input: map[string]interface{}{
				"nested": []interface{}{
					map[string]interface{}{"z": 1, "y": 2},
					map[string]interface{}{"y": 2, "z": 1},
				},
			},
			expected: map[string]interface{}{
				"nested": []interface{}{
					map[string]interface{}{"y": 2, "z": 1},
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := normalizeData(tt.input)
			gotJSON, _ := json.Marshal(got)
			wantJSON, _ := json.Marshal(tt.expected)
			if string(gotJSON) != string(wantJSON) {
				t.Errorf("normalizeData() = %s, want %s", string(gotJSON), string(wantJSON))
			}
		})
	}
}

func TestRecordLoginFailureWindow(t *testing.T) {
	mr := miniredis.RunT(t)
	s := &Storage{Client: redis.NewClient(&redis.Options{Addr: mr.Addr()})}
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	fail := func(after time.Duration, want int64) {
		t.Helper()
		mr.SetTime(start.Add(after))
		if count, err := s.RecordLoginFailure(context.Background(), "203.0.113.9", time.Minute, 3); err != nil || count != want {
			t.Fatalf("failure after %v: count %d, err %v, want %d", after, count, err, want)
		}
	}

	// The third failure reaches the threshold and restarts the full window, the
	// refused attempt after it does not.
	fail(0, 1)
	fail(25*time.Second, 2)
	fail(50*time.Second, 3)
	fail(105*time.Second, 4)
	// Redis evicts only keys with a TTL to make room for cached lookups.
	for _, key := range []string{loginFailuresKey, loginFailureExpiryKey} {
		if ttl := mr.TTL(key); ttl != 0 {
			t.Fatalf("%s has a TTL of %v, so Redis could evict lockouts", key, ttl)
		}
	}
	fail(110*time.Second, 1)
}

func TestRecordLoginFailureClientLimit(t *testing.T) {
	s := setupMiniredis(t)
	ctx := context.Background()
	expiry := make([]redis.Z, maxLoginFailureClients)
	for i := range expiry {
		expiry[i] = redis.Z{Score: float64(time.Now().Add(time.Hour).UnixMilli() + int64(i)), Member: fmt.Sprintf("client-%d", i)}
	}
	if err := s.Client.ZAdd(ctx, loginFailureExpiryKey, expiry...).Err(); err != nil {
		t.Fatal(err)
	}
	client := s.Client.(*redis.Client)
	if err := client.HSet(ctx, loginFailuresKey, "client-0", 1).Err(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RecordLoginFailure(ctx, "203.0.113.9", 2*time.Hour, 3); err != nil {
		t.Fatal(err)
	}
	if n := client.ZCard(ctx, loginFailureExpiryKey).Val(); n != maxLoginFailureClients {
		t.Fatalf("%d clients tracked, want %d", n, maxLoginFailureClients)
	}
	if err := client.ZScore(ctx, loginFailureExpiryKey, "client-0").Err(); !errors.Is(err, redis.Nil) {
		t.Fatalf("the count that ends first was not dropped: %v", err)
	}
	if fields := client.HKeys(ctx, loginFailuresKey).Val(); len(fields) != 1 || fields[0] != "203.0.113.9" {
		t.Fatalf("counts left after dropping one: %v", fields)
	}
}

// Redis evicts only keys with a TTL, so a monitored target's history has none.
func TestStorage_MonitoredHistoryIsKept(t *testing.T) {
	s := setupMiniredis(t)
	client := s.Client.(*redis.Client)
	ctx := context.Background()
	const target = "monitored.example"
	key := dnsHistoryKeyPrefix + target
	write := func(add func(context.Context, string, interface{}) error, i int) {
		t.Helper()
		if err := add(ctx, target, map[string]string{"TXT": fmt.Sprint(i)}); err != nil {
			t.Fatal(err)
		}
	}
	// Entries from before the update carry no marker.
	for i := range 3 {
		write(s.AddDNSHistory, i)
	}
	if _, err := s.AddMonitoredItemIfAbsent(ctx, target); err != nil {
		t.Fatal(err)
	}
	if ttl := client.TTL(ctx, key).Val(); ttl != -1 {
		t.Fatalf("history of a new monitored target has a TTL of %v", ttl)
	}
	write(s.AddMonitoredDNSHistory, 3)
	for i := range 150 {
		write(s.AddDNSHistory, 1000+i)
	}
	raw, err := client.LRange(ctx, key, 0, -1).Result()
	if err != nil {
		t.Fatal(err)
	}
	if kept := strings.Count(strings.Join(raw, "\n"), `"scheduled":true`); len(raw) != 100 || kept != 4 {
		t.Fatalf("%d entries with %d kept snapshots, want 100 with 4", len(raw), kept)
	}

	if ttl := client.TTL(ctx, key).Val(); ttl != -1 {
		t.Fatalf("writes gave the monitored history a TTL of %v", ttl)
	}
	// Histories from before the update still have one.
	if err := client.Expire(ctx, key, time.Hour).Err(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetSystemStats(ctx); err != nil {
		t.Fatal(err)
	}
	if ttl := client.TTL(ctx, key).Val(); ttl != -1 {
		t.Fatalf("the migration left the monitored history a TTL of %v", ttl)
	}
	if err := s.RemoveMonitoredItem(ctx, target); err != nil {
		t.Fatal(err)
	}
	if ttl := client.TTL(ctx, key).Val(); ttl <= 0 {
		t.Fatalf("history of a removed target never expires: TTL %v", ttl)
	}
	// A check that was running during the removal must not change that.
	write(s.AddMonitoredDNSHistory, 4)
	if ttl := client.TTL(ctx, key).Val(); ttl <= 0 {
		t.Fatalf("a late check made the history permanent: TTL %v", ttl)
	}
}

func TestStorage_HistoryEntrySizeLimit(t *testing.T) {
	s := setupMiniredis(t)
	err := s.AddDNSHistory(context.Background(), "large.example", map[string]string{"TXT": strings.Repeat("x", maxHistoryEntryBytes)})
	if !errors.Is(err, errHistoryEntryTooLarge) {
		t.Fatalf("large entry error = %v", err)
	}
}

// removeDuringMigrationClient removes a target after its history was found.
type removeDuringMigrationClient struct {
	RedisClient
	remove func()
}

func (c *removeDuringMigrationClient) runRemove() {
	if c.remove != nil {
		remove := c.remove
		c.remove = nil
		remove()
	}
}

func (c *removeDuringMigrationClient) Pipeline() redis.Pipeliner {
	c.runRemove()
	return c.RedisClient.Pipeline()
}

func (c *removeDuringMigrationClient) Eval(ctx context.Context, script string, keys []string, args ...interface{}) *redis.Cmd {
	c.runRemove()
	return c.RedisClient.Eval(ctx, script, keys, args...)
}

func TestStorage_RemovalDuringMigrationRestoresTTL(t *testing.T) {
	s := setupMiniredis(t)
	ctx := context.Background()
	if err := s.AddMonitoredItem(ctx, "example.com"); err != nil {
		t.Fatal(err)
	}
	if err := s.AddMonitoredDNSHistory(ctx, "example.com", map[string][]string{"A": {"192.0.2.1"}}); err != nil {
		t.Fatal(err)
	}
	inner := s.Client
	s.Client = &removeDuringMigrationClient{RedisClient: inner, remove: func() {
		other := &Storage{Client: inner}
		if err := other.RemoveMonitoredItem(ctx, "example.com"); err != nil {
			t.Error(err)
		}
	}}
	if err := s.migrateDNSHistoryRetention(ctx); err != nil {
		t.Fatal(err)
	}
	ttl, err := inner.(*redis.Client).TTL(ctx, dnsHistoryKeyPrefix+"example.com").Result()
	if err != nil || ttl <= 0 {
		t.Errorf("history of the removed target has TTL %v, err %v", ttl, err)
	}
}

func TestStorage_OldHistoryHidesInternalAddresses(t *testing.T) {
	s := setupMiniredis(t)
	ctx := context.Background()
	if err := s.AddDNSHistory(ctx, "intranet.example", map[string][]string{"A": {"10.0.0.5"}, "TXT": {"old <fd00::1>", "a&10.0.0.5"}}); err != nil {
		t.Fatal(err)
	}
	for _, hide := range []bool{false, true} {
		s.HideInternalAddresses = hide
		entries, err := s.GetDNSHistory(ctx, "intranet.example")
		if err != nil || len(entries) != 1 {
			t.Fatalf("history = %v, err %v", entries, err)
		}
		for _, address := range []string{"10.0.0.5", "fd00::1"} {
			if shown := strings.Contains(entries[0].Result, address); shown == hide {
				t.Errorf("with HideInternalAddresses %v the entry is %s", hide, entries[0].Result)
			}
		}
	}
}

func TestStorage_MonitoredDNSHistoryBypassesCapacity(t *testing.T) {
	s := setupMiniredis(t)
	s.ConfigureDNSHistory(1, time.Hour)
	ctx := context.Background()
	if err := s.AddDNSHistory(ctx, "anon.example", map[string]string{"A": "203.0.113.1"}); err != nil {
		t.Fatal(err)
	}
	if err := s.AddDNSHistory(ctx, "other.example", map[string]string{"A": "203.0.113.2"}); !errors.Is(err, ErrDNSHistoryCapacity) {
		t.Fatalf("anonymous write at capacity error = %v, want capacity error", err)
	}
	if err := s.AddMonitoredDNSHistory(ctx, "monitored.example", map[string]string{"A": "203.0.113.3"}); err != nil {
		t.Fatalf("monitored write at capacity: %v", err)
	}
	if h, err := s.GetDNSHistory(ctx, "monitored.example"); err != nil || len(h) != 1 {
		t.Fatalf("monitored history = %d entries, err %v", len(h), err)
	}
}

func TestStorage_HistoryDiffsSkipInvalidEntry(t *testing.T) {
	s := setupMiniredis(t)
	ctx := context.Background()
	key := dnsHistoryKeyPrefix + "bad.example"
	for _, result := range []string{`{"A":["192.0.2.1"]}`, `not json`, `{"A":["192.0.2.2"]}`} {
		entry, _ := json.Marshal(model.HistoryEntry{Timestamp: "t", Result: result})
		if err := s.Client.LPush(ctx, key, entry).Err(); err != nil {
			t.Fatal(err)
		}
	}
	entries, diffs, err := s.GetHistoryWithDiffs(ctx, "bad.example")
	if err != nil {
		t.Fatalf("one invalid entry failed the whole history: %v", err)
	}
	if len(entries) != 3 || len(diffs) != 2 {
		t.Fatalf("got %d entries and %d diffs, want 3 and 2", len(entries), len(diffs))
	}
}

func TestStorage_IncrWithExpirySetsTTL(t *testing.T) {
	s := setupMiniredis(t)
	ctx := context.Background()
	for want := int64(1); want <= 2; want++ {
		got, err := s.IncrWithExpiry(ctx, "metrics_throttle:x", time.Minute)
		if err != nil || got != want {
			t.Fatalf("IncrWithExpiry = %d, %v; want %d", got, err, want)
		}
	}
	if ttl := s.Client.(*redis.Client).TTL(ctx, "metrics_throttle:x").Val(); ttl <= 0 || ttl > time.Minute {
		t.Fatalf("ttl = %v, want (0, 1m]", ttl)
	}
}

func pushHistoryResults(t *testing.T, s *Storage, item string, results ...string) {
	t.Helper()
	for _, result := range results {
		entry, err := json.Marshal(model.HistoryEntry{Timestamp: "t", Result: result})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Client.LPush(context.Background(), dnsHistoryKeyPrefix+item, entry).Err(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestStorage_HistoryDiffIsLimitedBySize(t *testing.T) {
	s := setupMiniredis(t)
	records := func(network, count int) string {
		values := make([]string, count)
		for i := range values {
			values[i] = fmt.Sprintf("10.%d.%d.%d", network, i/256, i%256)
		}
		result, err := json.Marshal(map[string][]string{"A": values})
		if err != nil {
			t.Fatal(err)
		}
		return string(result)
	}
	for _, tt := range []struct{ name, previous, current, want string }{
		{"large change", records(1, 600), records(2, 600), "Diff too large to display"},
		// A snapshot of n records is n+4 lines long.
		{"1000 lines", records(1, 496), records(2, 496), `+    "10.2.0.0"`},
		{"1002 lines", records(1, 497), records(2, 497), "Diff too large to display"},
		{"large but unchanged", records(1, 600), records(1, 600), "No changes"},
		{"normal change", records(1, 20), records(2, 20), `+    "10.2.0.0"`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			pushHistoryResults(t, s, tt.name, tt.previous, tt.current)
			_, diffs, err := s.GetHistoryWithDiffs(context.Background(), tt.name)
			if err != nil {
				t.Fatal(err)
			}
			if len(diffs) != 1 || !strings.Contains(diffs[0], tt.want) {
				t.Fatalf("got %d diffs %.200q, want one containing %q", len(diffs), diffs, tt.want)
			}
		})
	}
}

type cancelAfterLRange struct {
	RedisClient
	cancel context.CancelFunc
}

func (c cancelAfterLRange) LRange(ctx context.Context, key string, start, stop int64) *redis.StringSliceCmd {
	defer c.cancel()
	return c.RedisClient.LRange(ctx, key, start, stop)
}

func TestStorage_HistoryDiffsStopWhenCanceled(t *testing.T) {
	s := setupMiniredis(t)
	pushHistoryResults(t, s, "canceled.example", `{"A":["192.0.2.1"]}`, `{"A":["192.0.2.2"]}`)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s.Client = cancelAfterLRange{s.Client, cancel}
	if _, _, err := s.GetHistoryWithDiffs(ctx, "canceled.example"); !errors.Is(err, context.Canceled) {
		t.Fatalf("error after the client went away = %v, want context.Canceled", err)
	}
}

func TestStorage_SetCacheRefusesLargeValues(t *testing.T) {
	s := setupMiniredis(t)
	ctx := context.Background()
	if err := s.SetCache(ctx, "large", strings.Repeat("a", maxCacheValueBytes), time.Minute); !errors.Is(err, errCacheValueTooLarge) {
		t.Fatalf("SetCache error = %v, want a refusal", err)
	}
	if err := s.SetCache(ctx, "fits", strings.Repeat("a", maxCacheValueBytes-2), time.Minute); err != nil {
		t.Fatal(err)
	}
}

func TestStorage_VisitorsCannotPushOutMonitoredHistory(t *testing.T) {
	s := setupMiniredis(t)
	ctx := context.Background()
	const item = "monitored.example"
	record := func(value string) map[string]string { return map[string]string{"A": value} }
	scheduled := func() (results []string) {
		t.Helper()
		entries, err := s.GetDNSHistory(ctx, item)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) > 100 {
			t.Fatalf("history has %d entries, want at most 100", len(entries))
		}
		stored, err := s.Client.LRange(ctx, dnsHistoryKeyPrefix+item, 0, -1).Result()
		if err != nil {
			t.Fatal(err)
		}
		for _, raw := range stored {
			var entry storedHistoryEntry
			if err := json.Unmarshal([]byte(raw), &entry); err != nil {
				t.Fatal(err)
			}
			if entry.Scheduled {
				results = append(results, entry.Result)
			}
		}
		return results
	}

	if err := s.AddMonitoredDNSHistory(ctx, item, record("first")); err != nil {
		t.Fatal(err)
	}
	// The job sees what a visitor saw just before: the entry becomes its own.
	if err := s.AddDNSHistory(ctx, item, record("https://second/")); err != nil {
		t.Fatal(err)
	}
	if err := s.AddMonitoredDNSHistory(ctx, item, record("https://second/")); err != nil {
		t.Fatal(err)
	}
	for i := range 150 {
		if err := s.AddDNSHistory(ctx, item, record(fmt.Sprintf("visitor-%d", i))); err != nil {
			t.Fatal(err)
		}
	}
	if got := scheduled(); len(got) != 2 || got[0] != `{"A":"https://second/"}` || got[1] != `{"A":"first"}` {
		t.Fatalf("scheduled snapshots after 150 visitor lookups = %q", got)
	}

	// Without visitor entries left, the oldest snapshot makes room.
	for i := range 100 {
		if err := s.AddMonitoredDNSHistory(ctx, item, record(fmt.Sprintf("job-%d", i))); err != nil {
			t.Fatal(err)
		}
	}
	if got := scheduled(); len(got) != 100 || got[0] != `{"A":"job-99"}` || got[99] != `{"A":"job-0"}` {
		t.Fatalf("got %d scheduled snapshots, want job-99 to job-0", len(got))
	}
}
