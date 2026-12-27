package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestWithoutForwardedPrefix(t *testing.T) {
	for _, prefix := range []string{"", "/gateway"} {
		t.Run(prefix, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/health?probe=1", nil)
			req.Header.Set("X-Forwarded-Proto", "https")
			if prefix != "" {
				req.Header.Set("X-Forwarded-Prefix", prefix)
			}
			called := false
			next := http.HandlerFunc(func(w http.ResponseWriter, got *http.Request) {
				called = true
				if _, present := got.Header["X-Forwarded-Prefix"]; present {
					t.Error("unsupported forwarded prefix reached the handler")
				}
				if got.Method != req.Method || got.URL.String() != req.URL.String() || got.Header.Get("X-Forwarded-Proto") != "https" {
					t.Error("unrelated request fields were changed")
				}
				w.WriteHeader(http.StatusNoContent)
			})
			w := httptest.NewRecorder()
			withoutForwardedPrefix(next).ServeHTTP(w, req)
			if !called || w.Code != http.StatusNoContent {
				t.Fatal("request did not reach the handler normally")
			}
			if req.Header.Get("X-Forwarded-Prefix") != prefix {
				t.Error("original request headers were mutated")
			}
		})
	}
}
