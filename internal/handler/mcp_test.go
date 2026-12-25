package handler

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"whois/internal/config"
)

func TestMCPTokensAndTools(t *testing.T) {
	read, write := strings.Repeat("r", 32), strings.Repeat("w", 32)
	h := NewHandler(setupMiniredisStorage(t), &config.Config{EnableDNS: true})
	if h.MCPHandler("", "") != nil {
		t.Fatal("MCP must be disabled without tokens")
	}
	srv := httptest.NewServer(h.MCPHandler(read, write))
	defer srv.Close()

	call := func(token, body string) (int, string) {
		req, _ := http.NewRequest(http.MethodPost, srv.URL, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	const list = `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`
	for _, token := range []string{"", "wrong", strings.Repeat("x", 32)} {
		if code, _ := call(token, list); code != http.StatusUnauthorized {
			t.Fatalf("token %q: status %d", token, code)
		}
	}
	_, readTools := call(read, list)
	if !strings.Contains(readTools, `"lookup"`) || strings.Contains(readTools, "monitor_add") {
		t.Fatalf("read tools = %s", readTools)
	}
	_, writeTools := call(write, list)
	if !strings.Contains(writeTools, "monitor_add") || !strings.Contains(writeTools, "monitor_remove") {
		t.Fatalf("write tools = %s", writeTools)
	}
	_, denied := call(read, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"monitor_add","arguments":{"target":"example.com"}}}`)
	if strings.Contains(denied, `"added"`) {
		t.Fatalf("read token wrote: %s", denied)
	}
	_, added := call(write, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"monitor_add","arguments":{"target":"example.com"}}}`)
	if !strings.Contains(added, `\"added\":true`) && !strings.Contains(added, `"added":true`) {
		t.Fatalf("monitor_add = %s", added)
	}
	_, removed := call(write, `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"monitor_remove","arguments":{"target":"https://example.com/path"}}}`)
	if items, _ := h.Storage.GetMonitoredItems(context.Background()); len(items) != 0 {
		t.Fatalf("URL removal must match the stored host; monitor_remove = %s, items = %v", removed, items)
	}
	_, _ = call(write, `{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"monitor_add","arguments":{"target":"example.com"}}}`)
	_, listed := call(read, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"list_monitored","arguments":{}}}`)
	if !strings.Contains(listed, "example.com") {
		t.Fatalf("list_monitored = %s", listed)
	}
	items, _ := h.Storage.GetMonitoredItems(context.Background())
	if len(items) != 1 {
		t.Fatalf("URL removal must match the stored host; items = %v", items)
	}
	_, private := call(read, `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"dns_lookup","arguments":{"target":"10.0.0.1","type":"PTR"}}}`)
	if !strings.Contains(private, "disabled by server policy") {
		t.Fatalf("dns_lookup accepted a private address: %s", private)
	}
	// A loopback proxy forwards the public Host header; that must still work.
	req, _ := http.NewRequest(http.MethodPost, srv.URL, strings.NewReader(list))
	req.Host = "whois.example.com"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "bearer "+read) // scheme is case-insensitive
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("proxied Host status = %d", resp.StatusCode)
	}
}
