package aiverify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"
)

var (
	ErrAIServiceUnavailable = errors.New("AI verification service unavailable")
	ErrInvalidResponse      = errors.New("invalid AI response format")
)

type aiRequest struct {
	Model    string        `json:"model"`
	Messages []aiMessage   `json:"messages"`
	Timeout  int           `json:"-"`
}

type aiMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type aiResponse struct {
	Choices []struct {
		Message aiMessage `json:"message"`
	} `json:"choices"`
}

func VerifyDiffWithAI(diff, baseURL string, timeout time.Duration) (bool, string, error) {
	prompt := `You are a security code reviewer. Analyze this git diff for security issues.
Respond with exactly one line: "PASS: <reason>" or "FAIL: <reason>".
Only flag critical security vulnerabilities (secrets, injection, path traversal, crypto misuse).

Diff:
` + diff

	reqBody := aiRequest{
		Model: "auto",
		Messages: []aiMessage{
			{Role: "system", Content: "You are a security code reviewer. Output exactly one line: PASS: <reason> or FAIL: <reason>."},
			{Role: "user", Content: prompt},
		},
	}

	jsonBody, err := json.Marshal(reqBody)
	if err != nil {
		return false, "", err
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, "POST", baseURL+"/v1/chat/completions", bytes.NewReader(jsonBody))
	if err != nil {
		return false, "", ErrAIServiceUnavailable
	}
	req.Header.Set("Content-Type", "application/json")

	client := &http.Client{
		Timeout: timeout,
	}

	resp, err := client.Do(req)
	if err != nil {
		// Check if it's a timeout
		if errors.Is(err, context.DeadlineExceeded) {
			return false, "", ErrAIServiceUnavailable
		}
		return false, "", ErrAIServiceUnavailable
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return false, "", ErrAIServiceUnavailable
	}

	var aiResp aiResponse
	if err := json.NewDecoder(resp.Body).Decode(&aiResp); err != nil {
		return false, "", ErrInvalidResponse
	}

	if len(aiResp.Choices) == 0 {
		return false, "", ErrInvalidResponse
	}

	content := strings.TrimSpace(aiResp.Choices[0].Message.Content)
	if strings.HasPrefix(content, "PASS:") {
		return true, content, nil
	}
	if strings.HasPrefix(content, "FAIL:") {
		return false, content, nil
	}

	// Default to fail if response format is unexpected
	return false, "UNEXPECTED: " + content, nil
}