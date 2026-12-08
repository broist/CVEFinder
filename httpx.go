package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	// Beágyazott Mozilla gyökértanúsítványok – csak akkor használja a Go, ha a rendszeren
	// nincs CA készlet (pl. minimal konténer / szerver ca-certificates nélkül).
	_ "golang.org/x/crypto/x509roots/fallback"
)

var httpClient = &http.Client{Timeout: 120 * time.Second}

var errNotFound = errors.New("nem található")

// doJSON HTTP kérés JSON válasszal, újrapróbálkozással (429/403/5xx, hálózati hiba).
func doJSON(ctx context.Context, method, u string, body any, hdr map[string]string, out any) error {
	var payload []byte
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		payload = b
	}
	var lastErr error
	wait := time.Duration(0)
	for attempt := 0; attempt < 5; attempt++ {
		if attempt > 0 {
			if wait == 0 {
				wait = time.Duration(2<<attempt) * time.Second
			}
			select {
			case <-time.After(wait):
			case <-ctx.Done():
				return ctx.Err()
			}
			wait = 0
		}
		var rd io.Reader
		if payload != nil {
			rd = bytes.NewReader(payload)
		}
		req, err := http.NewRequestWithContext(ctx, method, u, rd)
		if err != nil {
			return err
		}
		req.Header.Set("User-Agent", "CVEfinder-agent/"+version)
		req.Header.Set("Accept", "application/json")
		if payload != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		resp, err := httpClient.Do(req)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			lastErr = err
			continue
		}
		if resp.StatusCode/100 == 2 {
			if out == nil {
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				return nil
			}
			err = json.NewDecoder(resp.Body).Decode(out)
			resp.Body.Close()
			return err
		}
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 300))
		resp.Body.Close()
		lastErr = fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(msg)))
		switch {
		case resp.StatusCode == 404:
			return errNotFound
		case resp.StatusCode == 429 || resp.StatusCode == 403 || resp.StatusCode >= 500:
			if s, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && s > 0 {
				wait = time.Duration(min(s, 120)) * time.Second
			}
			continue
		default:
			return lastErr
		}
	}
	return lastErr
}
