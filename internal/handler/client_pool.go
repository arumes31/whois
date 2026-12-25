package handler

import (
	"context"
	"sync"

	"whois/internal/utils"

	"github.com/labstack/echo/v5"
)

type clientContextKey struct{}

func withClient(ctx context.Context, client string) context.Context {
	return context.WithValue(ctx, clientContextKey{}, client)
}

// clientKey identifies the client that limits apply to.
func (h *Handler) clientKey(c *echo.Context) string {
	return utils.ClientKey(utils.ExtractIP(c, utils.ProxyConfig{
		TrustProxy:    h.AppConfig.TrustProxy,
		UseCloudflare: h.AppConfig.UseCloudflare,
	}))
}

// clientPool is a slot pool in which one client holds at most half of the
// slots, so slow work of one visitor leaves room for the others. Work without a
// client in its context (MCP) shares one allowance.
type clientPool struct {
	slots   chan struct{}
	mu      sync.Mutex
	clients map[string]*clientShare
}

type clientShare struct {
	slots chan struct{}
	users int // holders and waiters; the last one removes the share
}

func newClientPool(size int) *clientPool {
	return &clientPool{slots: make(chan struct{}, size), clients: make(map[string]*clientShare)}
}

func (p *clientPool) enter(client string) *clientShare {
	p.mu.Lock()
	defer p.mu.Unlock()
	share := p.clients[client]
	if share == nil {
		share = &clientShare{slots: make(chan struct{}, max(1, cap(p.slots)/2))}
		p.clients[client] = share
	}
	share.users++
	return share
}

func (p *clientPool) leave(client string, share *clientShare) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if share.users--; share.users == 0 {
		delete(p.clients, client)
	}
}

// acquire waits for a slot. It takes the client's own allowance first, so
// waiting work never holds a shared slot. On success, call release once.
func (p *clientPool) acquire(ctx context.Context) (release func(), ok bool) {
	client, _ := ctx.Value(clientContextKey{}).(string)
	share := p.enter(client)
	select {
	case share.slots <- struct{}{}:
		select {
		case p.slots <- struct{}{}:
			return p.releaser(client, share), true
		case <-ctx.Done():
			<-share.slots
		}
	case <-ctx.Done():
	}
	p.leave(client, share)
	return nil, false
}

// tryAcquire is acquire without waiting.
func (p *clientPool) tryAcquire(ctx context.Context) (release func(), ok bool) {
	client, _ := ctx.Value(clientContextKey{}).(string)
	share := p.enter(client)
	select {
	case share.slots <- struct{}{}:
		select {
		case p.slots <- struct{}{}:
			return p.releaser(client, share), true
		default:
			<-share.slots
		}
	default:
	}
	p.leave(client, share)
	return nil, false
}

func (p *clientPool) releaser(client string, share *clientShare) func() {
	return func() {
		<-p.slots
		<-share.slots
		p.leave(client, share)
	}
}
