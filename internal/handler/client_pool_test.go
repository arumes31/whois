package handler

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"whois/internal/config"

	"github.com/labstack/echo/v5"
)

func TestClientPoolLeavesRoomForOtherClients(t *testing.T) {
	pool := newClientPool(4)
	first := withClient(context.Background(), "198.51.100.1")
	second := withClient(context.Background(), "198.51.100.2")
	var releases []func()
	take := func(ctx context.Context) {
		t.Helper()
		release, ok := pool.tryAcquire(ctx)
		if !ok {
			t.Fatal("no slot for a client below its share")
		}
		releases = append(releases, release)
	}

	take(first)
	take(first)
	if _, ok := pool.tryAcquire(first); ok {
		t.Fatal("one client took more than half of the pool")
	}
	waiting, cancel := context.WithTimeout(first, 20*time.Millisecond)
	defer cancel()
	if _, ok := pool.acquire(waiting); ok {
		t.Fatal("a waiting client got more than its share")
	}
	take(second)
	take(second)
	if _, ok := pool.tryAcquire(withClient(context.Background(), "198.51.100.3")); ok {
		t.Fatal("pool handed out more slots than it has")
	}

	acquired := make(chan func(), 1)
	go func() {
		release, _ := pool.acquire(first)
		acquired <- release
	}()
	releases[0]()
	select {
	case release := <-acquired:
		releases[0] = release
	case <-time.After(5 * time.Second):
		t.Fatal("waiting client was not served after a release")
	}
	for _, release := range releases {
		release()
	}
	if len(pool.slots) != 0 || len(pool.clients) != 0 {
		t.Fatalf("after release: %d slots and %d clients left", len(pool.slots), len(pool.clients))
	}
}

func TestClientPoolWithOneSlotStillWorks(t *testing.T) {
	pool := newClientPool(1)
	release, ok := pool.acquire(context.Background())
	if !ok {
		t.Fatal("no slot in a pool of one")
	}
	release()
}

// The form, /scan and the WebSocket must count against the client that called: with that
// client's share in use it waits, although half of the pool is free.
func TestEntryPointsUseTheClientShare(t *testing.T) {
	const target = "192.0.2.0/24" // answered without any network access
	post := func(path, client string, form url.Values) *http.Request {
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		t.Cleanup(cancel)
		request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode())).WithContext(ctx)
		request.Header.Set(echo.HeaderContentType, echo.MIMEApplicationForm)
		request.RemoteAddr = client + ":1234"
		return request
	}
	fillShare := func(pool *clientPool, client string) {
		for range cap(pool.slots) / 2 {
			release, ok := pool.tryAcquire(withClient(context.Background(), client))
			if !ok {
				t.Fatal("share is already in use")
			}
			t.Cleanup(release)
		}
	}
	newHandler := func() *Handler {
		return NewHandler(setupMiniredisStorage(t), &config.Config{MaxTargetConcurrency: 4, MaxServiceConcurrency: 12})
	}

	t.Run("form lookup", func(t *testing.T) {
		h := newHandler()
		fillShare(h.targetSem, "198.51.100.1")
		for client, want := range map[string]bool{"198.51.100.1": false, "198.51.100.2": true} {
			response := httptest.NewRecorder()
			request := post("/", client, url.Values{"ips_and_domains": {target}, "export": {"json"}})
			if err := h.Index(echo.New().NewContext(request, response)); err != nil {
				t.Fatal(err)
			}
			if got := strings.Contains(response.Body.String(), target); got != want {
				t.Errorf("client %s got a result = %v, want %v: %s", client, got, want, response.Body)
			}
		}
	})

	t.Run("port scan", func(t *testing.T) {
		h := newHandler()
		fillShare(h.scanSem, "198.51.100.1")
		request := post("/scan", "198.51.100.1", url.Values{"target": {"1.1.1.1"}, "ports": {"80"}})
		if err := h.Scan(echo.New().NewContext(request, httptest.NewRecorder())); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Scan error = %v, want a wait for the client's own share", err)
		}
	})

	t.Run("websocket", func(t *testing.T) {
		h := newHandler()
		fillShare(h.targetSem, "127.0.0.1")
		ws := dialHandlerWebSocket(t, h)
		if err := ws.WriteJSON(map[string]any{"targets": []string{target}}); err != nil {
			t.Fatal(err)
		}
		if err := ws.SetReadDeadline(time.Now().Add(300 * time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		if _, message, err := ws.ReadMessage(); err == nil {
			t.Fatalf("lookup started beyond the client's share: %s", message)
		}
	})
}
