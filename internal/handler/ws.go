package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"whois/internal/model"
	"whois/internal/service"
	"whois/internal/utils"

	"github.com/gorilla/websocket"
	"github.com/labstack/echo/v5"
)

type WSMessage struct {
	Type       string           `json:"type"`
	RequestID  string           `json:"request_id,omitempty"`
	Target     string           `json:"target"`
	Service    string           `json:"service"`
	Data       interface{}      `json:"data"`
	DNSDetails model.DNSDetails `json:"dns_details,omitempty"`
}

type wsQueryConfig struct {
	Whois      bool   `json:"whois"`
	DNS        bool   `json:"dns"`
	CT         bool   `json:"ct"`
	SSL        bool   `json:"ssl"`
	HTTP       bool   `json:"http"`
	Geo        bool   `json:"geo"`
	Ping       bool   `json:"ping"`
	Trace      bool   `json:"trace"`
	Route      bool   `json:"route"`
	Subdomains bool   `json:"subdomains"`
	Ports      string `json:"ports"`
}

type wsTargetProfile struct {
	model.TargetInfo
	QueryAllowed     bool   `json:"query_allowed"`
	QueryRestriction string `json:"query_restriction,omitempty"`
}

// portSnapshotInterval bounds how often a running port scan resends its open-port map.
const portSnapshotInterval = 250 * time.Millisecond

const (
	maxWSMessageBytes   = 64 << 10
	maxWSTargets        = 25
	maxWSQueuedQueries  = 25
	maxCTResolveTargets = 100
	wsWriteWait         = 10 * time.Second
	maxWSRequestIDBytes = 128
)

func validWSRequestID(requestID string) bool {
	if len(requestID) > maxWSRequestIDBytes {
		return false
	}
	for i := range len(requestID) {
		char := requestID[i]
		if (char >= 'a' && char <= 'z') ||
			(char >= 'A' && char <= 'Z') ||
			(char >= '0' && char <= '9') {
			continue
		}
		switch char {
		case '.', '_', ':', '-':
			continue
		default:
			return false
		}
	}
	return true
}

type wsWriter struct {
	conn *websocket.Conn
	mu   sync.Mutex
}

func (w *wsWriter) write(messageType int, data []byte) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.conn.SetWriteDeadline(time.Now().Add(wsWriteWait)); err != nil {
		return err
	}
	return w.conn.WriteMessage(messageType, data)
}

func (h *Handler) HandleWS(c *echo.Context) error {
	if !websocket.IsWebSocketUpgrade(c.Request()) {
		return echo.NewHTTPError(http.StatusBadRequest, "websocket upgrade required")
	}

	utils.Log.Info("websocket handshake start",
		utils.Field("host", c.Request().Host),
		utils.Field("remote_addr", c.Request().RemoteAddr),
		utils.Field("proto", c.Request().Proto),
		utils.Field("uri", c.Request().RequestURI),
		utils.Field("origin", c.Request().Header.Get("Origin")),
		utils.Field("user_agent", c.Request().UserAgent()),
	)

	clientKey := h.clientKey(c)
	if err := h.reserveWebSocket(clientKey); err != nil {
		return err
	}

	ws, err := h.Upgrader.Upgrade(c.Response(), c.Request(), nil)
	if err != nil {
		h.releaseWebSocket(clientKey, nil)
		return nil
	}
	h.wsConnMu.Lock()
	if h.wsClosing {
		h.wsConnMu.Unlock()
		_ = ws.Close()
		h.releaseWebSocket(clientKey, nil)
		return nil
	}
	h.wsConns[ws] = struct{}{}
	h.wsConnMu.Unlock()
	defer h.releaseWebSocket(clientKey, ws)
	ws.SetReadLimit(maxWSMessageBytes)
	writer := &wsWriter{conn: ws}
	ctx, cancel := context.WithCancel(withClient(c.Request().Context(), clientKey))
	var queryWG sync.WaitGroup
	defer func() {
		cancel()
		queryWG.Wait()
	}()
	querySlots := make(chan struct{}, maxWSQueuedQueries)

	// Heartbeat configuration
	pingPeriod := 30 * time.Second
	readWait := 60 * time.Second
	_ = ws.SetReadDeadline(time.Now().Add(readWait))
	ws.SetPongHandler(func(string) error {
		_ = ws.SetReadDeadline(time.Now().Add(readWait))
		return nil
	})

	// Background ping goroutine
	stopPing := make(chan struct{})
	go func() {
		ticker := time.NewTicker(pingPeriod)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				if err := writer.write(websocket.PingMessage, nil); err != nil {
					return
				}
			case <-stopPing:
				return
			}
		}
	}()
	defer close(stopPing)

	for {
		_, msg, err := ws.ReadMessage()
		if err != nil {
			if websocket.IsUnexpectedCloseError(
				err,
				websocket.CloseNormalClosure,
				websocket.CloseGoingAway,
				websocket.CloseAbnormalClosure,
			) {
				utils.Log.Warn("websocket read error", utils.Field("error", err.Error()))
			}
			break
		}

		var input struct {
			Type      string        `json:"type"`
			RequestID string        `json:"request_id"`
			Targets   []string      `json:"targets"`
			Config    wsQueryConfig `json:"config"`
		}

		if err := json.Unmarshal(msg, &input); err != nil {
			payload, _ := json.Marshal(WSMessage{Type: "error", Service: "system", Data: "invalid websocket message"})
			_ = writer.write(websocket.TextMessage, payload)
			continue
		}

		if input.Type == "heartbeat" {
			_ = ws.SetReadDeadline(time.Now().Add(readWait))
			continue
		}
		if !validWSRequestID(input.RequestID) {
			payload, _ := json.Marshal(WSMessage{Type: "error", Service: "system", Data: "invalid request_id"})
			_ = writer.write(websocket.TextMessage, payload)
			continue
		}

		// Recheck per request so a logout revokes scans on already-open sockets.
		if h.AppConfig.ScansRequireLogin && (input.Config.Ping || input.Config.Route || input.Config.Ports != "") {
			active, sessionErr := h.configSessionActive(c)
			if sessionErr != nil {
				utils.Log.Warn("failed to verify config session for websocket", utils.Field("error", sessionErr.Error()))
				active = false
			}
			if !active {
				input.Config.Ping, input.Config.Route, input.Config.Ports = false, false, ""
				payload, _ := json.Marshal(WSMessage{Type: "error", RequestID: input.RequestID, Service: "system", Data: "ping, traceroute, and port scans require administrator login"})
				_ = writer.write(websocket.TextMessage, payload)
			}
		}

		if len(input.Targets) > maxWSTargets {
			payload, _ := json.Marshal(WSMessage{Type: "error", RequestID: input.RequestID, Service: "system", Data: "too many targets; maximum is " + strconv.Itoa(maxWSTargets)})
			_ = writer.write(websocket.TextMessage, payload)
			continue
		}
		seenTargets := make(map[string]struct{}, len(input.Targets))
		for _, target := range input.Targets {
			target = strings.TrimSpace(target)
			if target == "" {
				continue
			}
			targetInfo := utils.NormalizeTarget(target)
			identity := targetInfo.Scheme + "|" + targetInfo.Normalized
			if !targetInfo.Valid {
				identity = target
			}
			if _, exists := seenTargets[identity]; exists {
				continue
			}
			seenTargets[identity] = struct{}{}
			select {
			case querySlots <- struct{}{}:
			case <-ctx.Done():
				return nil
			default:
				payload, _ := json.Marshal(WSMessage{Type: "error", RequestID: input.RequestID, Target: target, Service: "system", Data: "too many queued targets; maximum is " + strconv.Itoa(maxWSQueuedQueries)})
				_ = writer.write(websocket.TextMessage, payload)
				continue
			}
			queryWG.Add(1)
			go func(target string, queryConfig wsQueryConfig, requestID string) {
				defer queryWG.Done()
				defer func() { <-querySlots }()
				release, ok := h.targetSem.acquire(ctx)
				if !ok {
					return
				}
				defer release()
				h.streamQuery(ctx, writer, target, queryConfig, requestID)
			}(target, input.Config, input.RequestID)
		}
	}
	return nil
}

func (h *Handler) reserveWebSocket(clientIP string) error {
	h.wsConnMu.Lock()
	defer h.wsConnMu.Unlock()

	if h.wsClosing {
		return echo.NewHTTPError(http.StatusServiceUnavailable, "server is shutting down")
	}
	if h.wsActive >= h.maxWSConns {
		return echo.NewHTTPError(http.StatusTooManyRequests, "websocket connection limit reached")
	}
	if h.wsByIP[clientIP] >= h.maxWSPerIP {
		return echo.NewHTTPError(http.StatusTooManyRequests, "websocket connection limit reached for client")
	}

	h.wsActive++
	h.wsByIP[clientIP]++
	h.wsWG.Add(1)
	return nil
}

func (h *Handler) releaseWebSocket(clientIP string, connection *websocket.Conn) {
	if connection != nil {
		_ = connection.Close()
	}

	h.wsConnMu.Lock()
	if connection != nil {
		delete(h.wsConns, connection)
	}
	if h.wsActive > 0 {
		h.wsActive--
	}
	if h.wsByIP[clientIP] <= 1 {
		delete(h.wsByIP, clientIP)
	} else {
		h.wsByIP[clientIP]--
	}
	h.wsConnMu.Unlock()
	h.wsWG.Done()
}

func (h *Handler) streamQuery(ctx context.Context, writer *wsWriter, target string, cfg wsQueryConfig, requestID string) {
	cardTarget := target
	targetInfo := utils.EnrichTarget(ctx, target)
	endpointTarget := targetInfo.Normalized
	httpTarget := cardTarget
	if targetInfo.Networkable {
		target = targetInfo.Host
	}
	var wg sync.WaitGroup
	isIP := targetInfo.Kind == model.TargetKindIPv4 || targetInfo.Kind == model.TargetKindIPv6

	// Helper to send message
	send := func(serviceName string, data interface{}, details ...model.DNSDetails) {
		msg := WSMessage{
			Type:      "result",
			RequestID: requestID,
			Target:    cardTarget,
			Service:   serviceName,
			Data:      data,
		}
		if len(details) > 0 {
			msg.DNSDetails = details[0]
		}
		b, _ := json.Marshal(msg)
		_ = writer.write(websocket.TextMessage, b)
	}

	sendLog := func(message string) {
		msg := WSMessage{
			Type:      "log",
			RequestID: requestID,
			Target:    cardTarget,
			Service:   "system",
			Data:      message,
		}
		b, _ := json.Marshal(msg)
		_ = writer.write(websocket.TextMessage, b)
	}

	profile := wsTargetProfile{
		TargetInfo:   targetInfo,
		QueryAllowed: targetInfo.Valid && targetInfo.Networkable && utils.IsValidTarget(target),
	}
	if targetInfo.Valid && targetInfo.Networkable && !profile.QueryAllowed {
		profile.QueryRestriction = "Network queries are disabled by server policy for this target."
		if len(targetInfo.IPs) > 0 {
			profile.QueryRestriction = "Network queries are disabled by server policy for " +
				targetInfo.IPs[0].Scope + " addresses."
		}
	}
	send("target", profile)
	if !profile.QueryAllowed {
		reason := targetInfo.Error
		if profile.QueryRestriction != "" {
			reason = profile.QueryRestriction
		}
		if reason == "" {
			reason = "this target type is profile-only in provider-free mode"
		}
		switch {
		case targetInfo.Valid && targetInfo.Kind == model.TargetKindCIDR:
			sendLog("Subnet calculation complete. Single-host diagnostics do not apply to CIDR ranges.")
		default:
			sendLog("Target cannot be queried: " + reason)
		}
		msg := WSMessage{Type: "all_done", RequestID: requestID, Target: cardTarget}
		b, _ := json.Marshal(msg)
		_ = writer.write(websocket.TextMessage, b)
		return
	}
	sendLog("Initializing diagnostic chain for " + target)

	// Shared subdomain state
	subResults := make(map[string]interface{})
	var subMu sync.Mutex
	processedSubs := make(map[string]bool)
	var subProcessedMu sync.Mutex
	subSem := make(chan struct{}, 20)

	processSub := func(fqdn string, records map[string][]string) {
		subProcessedMu.Lock()
		if processedSubs[fqdn] {
			subProcessedMu.Unlock()
			return
		}
		processedSubs[fqdn] = true
		subProcessedMu.Unlock()

		if records == nil {
			select {
			case <-ctx.Done():
				return
			case subSem <- struct{}{}:
				defer func() { <-subSem }()
			}
			sendLog("Resolving DNS for discovered subdomain: " + fqdn)
			records = h.DNS.Resolve(ctx, fqdn)
		}

		if len(records) > 0 {
			subMu.Lock()
			subResults[fqdn] = records
			msgData := make(map[string]interface{})
			for k, v := range subResults {
				msgData[k] = v
			}
			subMu.Unlock()
			send("subdomains", msgData)
			sendLog("Confirmed subdomain: " + fqdn + " (" + strconv.Itoa(len(records)) + " records)")
		}
	}

	// Helper to send completion status
	sendDone := func(serviceName string) {
		msg := WSMessage{
			Type:      "done",
			RequestID: requestID,
			Target:    cardTarget,
			Service:   serviceName,
		}
		b, _ := json.Marshal(msg)
		_ = writer.write(websocket.TextMessage, b)
	}
	if isIP {
		for _, module := range []struct {
			enabled bool
			name    string
			reason  string
		}{
			{
				enabled: cfg.Subdomains, name: "subdomains",
				reason: "Subdomain discovery requires a domain name; it does not apply to IP addresses.",
			},
			{
				enabled: cfg.Trace, name: "trace",
				reason: "DNS trace requires a domain name; use DNS for IP reverse (PTR) records.",
			},
			{
				enabled: cfg.CT, name: "ct",
				reason: "Certificate Transparency search requires a domain name; it does not apply to IP addresses.",
			},
		} {
			if module.enabled {
				send(module.name, map[string]string{"status": "skipped", "reason": module.reason})
				sendDone(module.name)
			}
		}
	}
	if !isIP && !h.AppConfig.EnableDNS {
		for name, requested := range map[string]bool{"subdomains": cfg.Subdomains, "trace": cfg.Trace} {
			if requested {
				send(name, map[string]string{"status": "skipped", "reason": "DNS lookups are disabled on this server."})
				sendDone(name)
			}
		}
	}
	if cfg.Subdomains && !isIP && h.AppConfig.EnableDNS {
		wg.Add(1)
		go func() {
			defer wg.Done()
			release, ok := h.serviceSem.acquire(ctx)
			if !ok {
				return
			}
			defer release()
			sendLog("Discovering subdomains for " + target)

			err := h.DNS.DiscoverSubdomainsStream(ctx, target, nil, func(fqdn string, res map[string][]string) {
				processSub(fqdn, res)
			})
			if err != nil {
				send("subdomains", map[string]string{"error": err.Error()})
			} else {
				subMu.Lock()
				finalResults := make(map[string]interface{}, len(subResults))
				for name, records := range subResults {
					finalResults[name] = records
				}
				subMu.Unlock()
				send("subdomains", finalResults)
			}

			sendLog("Subdomain discovery completed for " + target)
			sendDone("subdomains")
		}()
	}

	if cfg.Route {
		wg.Add(1)
		go func() {
			defer wg.Done()
			release, ok := h.serviceSem.acquire(ctx)
			if !ok {
				return
			}
			defer release()
			sendLog("Starting traceroute to " + target)
			var lines []string
			err := service.Traceroute(ctx, target, func(line string) {
				lines = append(lines, line)
				send("route", lines)
			})
			if err != nil {
				send("route", map[string]interface{}{"error": utils.PublicError(err), "lines": lines})
			} else {
				send("route", lines)
			}
			sendLog("Traceroute completed for " + target)
			sendDone("route")
		}()
	}

	if cfg.Trace && !isIP && h.AppConfig.EnableDNS {
		wg.Add(1)
		go func() {
			defer wg.Done()
			release, ok := h.serviceSem.acquire(ctx)
			if !ok {
				return
			}
			defer release()
			sendLog("Starting recursive DNS trace for " + target)
			res, err := h.DNS.Trace(ctx, target)
			if err != nil {
				send("trace", map[string]interface{}{"error": utils.PublicError(err), "lines": res})
			} else {
				send("trace", res)
			}
			sendLog("DNS trace completed for " + target)
			sendDone("trace")
		}()
	}

	if cfg.Ping {
		wg.Add(1)
		go func() {
			defer wg.Done()
			release, ok := h.serviceSem.acquire(ctx)
			if !ok {
				return
			}
			defer release()
			sendLog("Initiating ICMP ping to " + target)
			var lines []string
			err := service.Ping(ctx, target, 4, func(line string) {
				lines = append(lines, line)
				send("ping", lines)
			})
			if err != nil {
				send("ping", map[string]interface{}{"error": utils.PublicError(err), "lines": lines})
			} else {
				send("ping", lines)
			}
			sendLog("Ping sequence finished for " + target)
			sendDone("ping")
		}()
	}

	if cfg.Whois && h.AppConfig.EnableWhois {
		wg.Add(1)
		go func() {
			defer wg.Done()
			release, ok := h.serviceSem.acquire(ctx)
			if !ok {
				return
			}
			defer release()
			sendLog("Querying WHOIS records for " + target)
			send("whois", service.Whois(ctx, target))
			sendLog("WHOIS data retrieved for " + target)
			sendDone("whois")
		}()
	}

	if cfg.DNS && h.AppConfig.EnableDNS {
		wg.Add(1)
		go func() {
			defer wg.Done()
			release, ok := h.serviceSem.acquire(ctx)
			if !ok {
				return
			}
			defer release()
			sendLog("Resolving DNS records for " + target)

			dnsData := make(map[string]interface{})
			dnsDetails := make(model.DNSDetails)
			var dmu sync.Mutex

			err := h.DNS.LookupStreamDetailed(ctx, target, isIP, func(name string, detail model.DNSQueryDetail) {
				dmu.Lock()
				dnsDetails[name] = detail
				for recordType, records := range service.DNSRecordResults(name, detail) {
					dnsData[recordType] = records
				}
				// Create a copy for sending to avoid race condition during Marshal
				msgData := make(map[string]interface{})
				for k, v := range dnsData {
					msgData[k] = v
				}
				msgDetails := make(model.DNSDetails, len(dnsDetails))
				for recordType, evidence := range dnsDetails {
					msgDetails[recordType] = evidence
				}
				dmu.Unlock()
				send("dns", msgData, msgDetails)

				if detail.Error != "" {
					sendLog(name + " DNS query failed: " + detail.Error)
				} else if len(detail.Records) > 0 {
					sendLog("Found " + name + " record: " + detail.Records[0].Value)
				}
			})

			if err != nil {
				dnsData["error"] = err.Error()
				send("dns", dnsData, dnsDetails)
				sendLog("DNS Error: " + err.Error())
			} else {
				dmu.Lock()
				historyData := make(map[string]interface{}, len(dnsData))
				for recordType, data := range dnsData {
					historyData[recordType] = data
				}
				dmu.Unlock()
				send("dns", historyData, dnsDetails)
				if service.DNSProfileComplete(dnsDetails, isIP) {
					h.recordDNSHistory(ctx, target, historyData, sendLog)
				} else {
					sendLog("DNS history was not saved because some queries failed")
				}
			}
			if !isIP {
				send("dnssec", service.CheckDNSSEC(dnsDetails))
				send("blocklists", service.CheckBlocklists(ctx, target))
			}
			sendLog("DNS resolution finished for " + target)
			sendDone("dns")
		}()
	}

	if cfg.CT && !isIP && h.AppConfig.EnableCT {
		wg.Add(1)
		go func() {
			defer wg.Done()
			release, ok := h.serviceSem.acquire(ctx)
			if !ok {
				return
			}
			defer release()
			sendLog("Searching Certificate Transparency logs for " + target)
			c, err := service.FetchCTSubdomains(ctx, target)
			if err == nil {
				send("ct", c)
				// Also add to subdomain discovery
				resolvedCount := 0
				for sub := range c {
					if !h.AppConfig.EnableDNS {
						break // the names stay visible in the CT result
					}
					if resolvedCount >= maxCTResolveTargets {
						sendLog("CT enrichment limited to " + strconv.Itoa(maxCTResolveTargets) + " subdomains; the complete CT list remains available above")
						break
					}
					processSub(sub, nil)
					resolvedCount++
				}
			} else {
				send("ct", map[string]string{"error": err.Error()})
				sendLog("CT Error: " + err.Error())
			}
			sendLog("CT log search finished for " + target)
			sendDone("ct")
		}()
	}

	if cfg.SSL && h.AppConfig.EnableSSL {
		wg.Add(1)
		go func() {
			defer wg.Done()
			release, ok := h.serviceSem.acquire(ctx)
			if !ok {
				return
			}
			defer release()
			sendLog("Analyzing SSL/TLS configuration for " + endpointTarget)
			res := service.GetSSLInfo(ctx, endpointTarget)
			send("ssl", res)
			if res.Protocol != "" {
				sendLog("SSL/TLS verified: " + res.Protocol + " (" + strconv.Itoa(res.DaysLeft) + " days left)")
			}
			sendLog("SSL/TLS analysis complete for " + target)
			sendDone("ssl")
		}()
	}

	if cfg.HTTP && h.AppConfig.EnableHTTP {
		wg.Add(1)
		go func() {
			defer wg.Done()
			release, ok := h.serviceSem.acquire(ctx)
			if !ok {
				return
			}
			defer release()
			sendLog("Inspecting HTTP response from " + httpTarget)
			res := service.GetHTTPInfo(ctx, httpTarget)
			send("http", res)
			if res.Status != "" {
				sendLog("HTTP status: " + res.Status + " (" + strconv.FormatInt(res.ResponseTime, 10) + "ms)")
			}
			sendLog("HTTP inspection finished for " + target)
			sendDone("http")
		}()
	}

	if cfg.Geo && h.AppConfig.EnableGeo {
		wg.Add(1)
		go func() {
			defer wg.Done()
			release, ok := h.serviceSem.acquire(ctx)
			if !ok {
				return
			}
			defer release()
			sendLog("Looking up local GeoIP location data for " + target)
			g, err := service.GetGeoInfo(ctx, target)
			if err != nil {
				message := utils.PublicError(err)
				send("geo", map[string]string{"error": message})
				sendLog("Geolocation lookup failed: " + message)
			} else {
				send("geo", g)
				sendLog("Geolocation data updated for " + target)
			}
			sendDone("geo")
		}()
	}

	if cfg.Ports != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			portList, parseErr := service.ParsePortSpec(cfg.Ports, h.scanOptions.MaxPorts)
			if parseErr != nil {
				send("portscan", map[string]string{"error": parseErr.Error()})
				sendLog("Port scan rejected: " + parseErr.Error())
				sendDone("portscan")
				return
			}
			release, ok := h.serviceSem.acquire(ctx)
			if !ok {
				return
			}
			defer release()
			// Share the /scan pool so WebSocket scans cannot multiply the per-scan
			// worker pool. Try it only after the service slot, and refuse instead of
			// waiting, so no scan slot is ever held by a queued request.
			scanDone, ok := h.scanSem.tryAcquire(ctx)
			if !ok {
				send("portscan", map[string]string{"error": "Too many port scans running; try again shortly"})
				sendLog("Port scan refused: scan pool busy")
				sendDone("portscan")
				return
			}
			releaseScan := sync.OnceFunc(scanDone)
			defer releaseScan()
			sendLog("Starting port scan on " + target)

			results := make(map[int]string)
			var pmu sync.Mutex
			var lastSnapshot time.Time
			scanResult := service.ScanPortsStreamWithOptions(ctx, target, portList, h.scanOptions, func(port int, banner string, err error) {
				if err == nil {
					pmu.Lock()
					results[port] = banner
					// The client redraws from the full map, so send a copy at most every
					// portSnapshotInterval; the final result below carries every port.
					var msgData map[int]string
					if time.Since(lastSnapshot) >= portSnapshotInterval {
						lastSnapshot = time.Now()
						msgData = make(map[int]string, len(results))
						for k, v := range results {
							msgData[k] = v
						}
					}
					pmu.Unlock()
					if msgData != nil {
						send("portscan", service.ScanResult{Open: msgData})
					}
					sendLog("Port " + strconv.Itoa(port) + " is OPEN")
				}
			})
			releaseScan() // free scan capacity before final writes that a slow client can block
			send("portscan", scanResult)
			sendLog("Port scan completed for " + target)
			sendDone("portscan")
		}()
	}

	wg.Wait()
	sendLog("All tasks completed for " + target)

	msg := WSMessage{Type: "all_done", RequestID: requestID, Target: cardTarget}
	b, _ := json.Marshal(msg)
	_ = writer.write(websocket.TextMessage, b)
}
