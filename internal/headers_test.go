package internal

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRemoteXRealIPFallbackOnly(t *testing.T) {
	for _, tt := range []struct {
		name             string
		existingRealIP   string
		remoteAddr       string
		useRemoteAddress bool
		bindNetwork      string
		wantRealIP       string
	}{
		{
			name:             "sets X-Real-Ip from RemoteAddr when header is empty",
			existingRealIP:   "",
			remoteAddr:       "203.0.113.1:12345",
			useRemoteAddress: true,
			bindNetwork:      "tcp",
			wantRealIP:       "203.0.113.1",
		},
		{
			name:             "does not overwrite existing X-Real-Ip from XFF",
			existingRealIP:   "198.51.100.1",
			remoteAddr:       "10.0.0.5:12345",
			useRemoteAddress: true,
			bindNetwork:      "tcp",
			wantRealIP:       "198.51.100.1",
		},
		{
			name:             "skipped when useRemoteAddress is false",
			existingRealIP:   "",
			remoteAddr:       "203.0.113.1:12345",
			useRemoteAddress: false,
			bindNetwork:      "tcp",
			wantRealIP:       "",
		},
		{
			name:             "unix socket fallback sets 127.0.0.1 when header is empty",
			existingRealIP:   "",
			remoteAddr:       "@",
			useRemoteAddress: true,
			bindNetwork:      "unix",
			wantRealIP:       "127.0.0.1",
		},
		{
			name:             "unix socket does not overwrite existing X-Real-Ip",
			existingRealIP:   "198.51.100.1",
			remoteAddr:       "@",
			useRemoteAddress: true,
			bindNetwork:      "unix",
			wantRealIP:       "198.51.100.1",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var gotRealIP string

			inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotRealIP = r.Header.Get("X-Real-Ip")
				w.WriteHeader(http.StatusOK)
			})

			r := httptest.NewRequest(http.MethodGet, "/", nil)
			r.RemoteAddr = tt.remoteAddr
			if tt.existingRealIP != "" {
				r.Header.Set("X-Real-Ip", tt.existingRealIP)
			}

			w := httptest.NewRecorder()
			RemoteXRealIP(tt.useRemoteAddress, tt.bindNetwork, inner).ServeHTTP(w, r)

			if gotRealIP != tt.wantRealIP {
				t.Errorf("X-Real-Ip = %q, want %q", gotRealIP, tt.wantRealIP)
			}
		})
	}
}

func TestRemoteXRealIPSetsContext(t *testing.T) {
	var gotIP string
	var gotOK bool

	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		addr, ok := RealIP(r)
		gotIP = addr.String()
		gotOK = ok
		w.WriteHeader(http.StatusOK)
	})

	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.RemoteAddr = "203.0.113.50:9999"

	w := httptest.NewRecorder()
	RemoteXRealIP(true, "tcp", inner).ServeHTTP(w, r)

	if !gotOK {
		t.Fatal("expected RealIP context value to be set")
	}
	if gotIP != "203.0.113.50" {
		t.Errorf("RealIP context = %q, want %q", gotIP, "203.0.113.50")
	}
}

func TestCustomRealIPHeaderSetsContext(t *testing.T) {
	for _, tt := range []struct {
		name         string
		headerName   string
		headerValue  string
		wantRealIP   string
		wantContext  bool
		wantCtxAddr string
	}{
		{
			name:         "copies custom header to X-Real-IP and sets context",
			headerName:   "X-Envoy-External-Address",
			headerValue:  "198.51.100.50",
			wantRealIP:   "198.51.100.50",
			wantContext:  true,
			wantCtxAddr: "198.51.100.50",
		},
		{
			name:        "empty custom header name is a no-op",
			headerName:  "",
			headerValue: "198.51.100.50",
			wantRealIP:  "",
			wantContext: false,
		},
		{
			name:        "invalid IP still sets header but not context",
			headerName:  "X-Custom",
			headerValue: "not-an-ip",
			wantRealIP:  "not-an-ip",
			wantContext: false,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var gotRealIP string
			var gotOK bool
			var gotCtxAddr string

			inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotRealIP = r.Header.Get("X-Real-IP")
				addr, ok := RealIP(r)
				gotOK = ok
				if ok {
					gotCtxAddr = addr.String()
				}
				w.WriteHeader(http.StatusOK)
			})

			r := httptest.NewRequest(http.MethodGet, "/", nil)
			if tt.headerName != "" && tt.headerValue != "" {
				r.Header.Set(tt.headerName, tt.headerValue)
			}

			w := httptest.NewRecorder()
			CustomRealIPHeader(tt.headerName, inner).ServeHTTP(w, r)

			if gotRealIP != tt.wantRealIP {
				t.Errorf("X-Real-IP = %q, want %q", gotRealIP, tt.wantRealIP)
			}
			if gotOK != tt.wantContext {
				t.Errorf("RealIP context set = %v, want %v", gotOK, tt.wantContext)
			}
			if tt.wantContext && gotCtxAddr != tt.wantCtxAddr {
				t.Errorf("RealIP context addr = %q, want %q", gotCtxAddr, tt.wantCtxAddr)
			}
		})
	}
}

// TestCiliumGatewayMiddlewareChain simulates the full middleware chain
// for traffic arriving through Cilium Gateway API (Envoy), which sets
// X-Forwarded-For but not X-Real-Ip.
func TestCiliumGatewayMiddlewareChain(t *testing.T) {
	for _, tt := range []struct {
		name       string
		xff        string
		remoteAddr string
		wantRealIP string
	}{
		{
			name:       "external client behind Cilium Gateway",
			xff:        "102.129.252.134",
			remoteAddr: "10.0.0.5:8080",
			wantRealIP: "102.129.252.134",
		},
		{
			name:       "no XFF falls back to RemoteAddr",
			xff:        "",
			remoteAddr: "203.0.113.1:8080",
			wantRealIP: "203.0.113.1",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var gotRealIP string

			inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotRealIP = r.Header.Get("X-Real-Ip")
				w.WriteHeader(http.StatusOK)
			})

			// Build the middleware chain exactly as main.go does:
			// inner -> CustomRealIPHeader -> RemoteXRealIP -> XForwardedForToXRealIP -> XForwardedForUpdate -> JA4H
			var h http.Handler
			h = inner
			h = CustomRealIPHeader("", h)              // no custom header
			h = RemoteXRealIP(true, "tcp", h)          // use-remote-address=true
			h = XForwardedForToXRealIP(h)              // always active
			h = XForwardedForUpdate(true, h)           // xff-strip-private=true

			r := httptest.NewRequest(http.MethodGet, "/", nil)
			r.RemoteAddr = tt.remoteAddr
			if tt.xff != "" {
				r.Header.Set("X-Forwarded-For", tt.xff)
			}

			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)

			if gotRealIP != tt.wantRealIP {
				t.Errorf("X-Real-Ip = %q, want %q", gotRealIP, tt.wantRealIP)
			}
		})
	}
}
