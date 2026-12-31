package aiverify

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestAIVerifyCallsEndpoint(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			t.Errorf("wrong path: %s", r.URL.Path)
		}
		if r.Method != "POST" {
			t.Errorf("wrong method: %s", r.Method)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		w.Write([]byte(`{"choices":[{"message":{"content":"PASS: clean diff"}}]}`))
	}))
	defer server.Close()

	passed, reason, err := VerifyDiffWithAI("test diff", server.URL, 5*time.Second)
	if err != nil {
		t.Fatalf("verify error: %v", err)
	}
	if !passed {
		t.Errorf("expected pass: %s", reason)
	}
	if !strings.Contains(reason, "PASS") {
		t.Errorf("expected PASS in reason: %s", reason)
	}
}

func TestAIVerifyHandlesFailure(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		w.Write([]byte(`{"choices":[{"message":{"content":"FAIL: detected SQL injection"}}]}`))
	}))
	defer server.Close()

	passed, reason, err := VerifyDiffWithAI("test diff", server.URL, 5*time.Second)
	if err != nil {
		t.Fatalf("verify error: %v", err)
	}
	if passed {
		t.Errorf("expected fail: %s", reason)
	}
	if !strings.Contains(reason, "FAIL") {
		t.Errorf("expected FAIL in reason: %s", reason)
	}
}

func TestAIVerifyHandlesNetworkError(t *testing.T) {
	// Use invalid URL to trigger network error
	passed, _, err := VerifyDiffWithAI("test diff", "http://invalid-host-that-does-not-exist:9999", 5*time.Second)
	if err == nil {
		t.Errorf("expected error for invalid host")
	}
	if passed {
		t.Errorf("expected fail on network error")
	}
}