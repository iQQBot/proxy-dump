package main

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"testing"
	"time"
)

// TestCustomHTTPClient tests HTTP client with custom dialer
func TestCustomHTTPClient(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Create custom dialer that always resolves to 127.0.0.1
	customDialer := &net.Dialer{
		Timeout:   30 * time.Second,
		KeepAlive: 30 * time.Second,
	}

	// Custom dial function that forces resolution to 127.0.0.1
	dialFunc := func(ctx context.Context, network, addr string) (net.Conn, error) {
		fixedAddr := net.JoinHostPort("127.0.0.1", "8080")
		t.Logf("Dialing %s (original: %s)", fixedAddr, addr)
		
		return customDialer.DialContext(ctx, network, fixedAddr)
	}

	// Create custom transport with no proxy and custom dialer
	transport := &http.Transport{
		DialContext: dialFunc,
		// Disable proxy
		Proxy: nil,
		// TLS configuration - Force TLS 1.2
		TLSClientConfig: &tls.Config{
			MinVersion:         tls.VersionTLS12, // Force TLS 1.2
			MaxVersion:         tls.VersionTLS12, // Force TLS 1.2
			InsecureSkipVerify: true,             // Skip certificate verification for testing
		},
		// Connection settings
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}

	// Create custom HTTP client
	client := &http.Client{
		Transport: transport,
		Timeout:   30 * time.Second,
	}

	// Create request
	req, err := http.NewRequestWithContext(ctx, "GET", "https://update.code.visualstudio.com/", nil)
	if err != nil {
		t.Fatalf("Failed to create request: %v", err)
	}

	// Add headers
	req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36")

	// Execute request
	t.Logf("Sending request to %s", req.URL.String())
	resp, err := client.Do(req)
	if err != nil {
		t.Logf("Request failed (expected if proxy-dump is not running): %v", err)
		return
	}
	defer resp.Body.Close()

	t.Logf("Response status: %s", resp.Status)
	t.Logf("Response headers: %v", resp.Header)
}

// TestCustomHTTPClientWithPort tests HTTP client connecting to specific port
func TestCustomHTTPClientWithPort(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Custom port for proxy-dump (default 443)
	proxyPort := "443"

	// Create custom dialer
	customDialer := &net.Dialer{
		Timeout:   30 * time.Second,
		KeepAlive: 30 * time.Second,
	}

	// Custom dial function that forces resolution to 127.0.0.1:proxyPort
	dialFunc := func(ctx context.Context, network, addr string) (net.Conn, error) {
		// Always connect to 127.0.0.1:proxyPort regardless of the original address
		fixedAddr := net.JoinHostPort("127.0.0.1", proxyPort)
		t.Logf("Dialing %s (original: %s)", fixedAddr, addr)
		
		return customDialer.DialContext(ctx, network, fixedAddr)
	}

	// Create custom transport
	transport := &http.Transport{
		DialContext: dialFunc,
		Proxy:       nil, // No proxy
		TLSClientConfig: &tls.Config{
			MinVersion:         tls.VersionTLS12,                // Force TLS 1.2
			MaxVersion:         tls.VersionTLS12,                // Force TLS 1.2
			InsecureSkipVerify: true,
			ServerName:         "update.code.visualstudio.com", // SNI for TLS
		},
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}

	// Create custom HTTP client
	client := &http.Client{
		Transport: transport,
		Timeout:   30 * time.Second,
	}

	// Create request
	req, err := http.NewRequestWithContext(ctx, "GET", "https://update.code.visualstudio.com/api/update/linux-x64/stable/latest", nil)
	if err != nil {
		t.Fatalf("Failed to create request: %v", err)
	}

	req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36")

	// Execute request
	t.Logf("Sending request to %s", req.URL.String())
	resp, err := client.Do(req)
	if err != nil {
		t.Logf("Request failed (expected if proxy-dump is not running): %v", err)
		return
	}
	defer resp.Body.Close()

	t.Logf("Response status: %s", resp.Status)
	t.Logf("Content-Type: %s", resp.Header.Get("Content-Type"))
}
