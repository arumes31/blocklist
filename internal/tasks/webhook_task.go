package tasks

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"blocklist/internal/models"
	"blocklist/internal/security"
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"strconv"

	"github.com/hibiken/asynq"
	zlog "github.com/rs/zerolog/log"
)

const (
	TypeWebhookDelivery = "webhook:deliver"
)

// WebhookRepository defines the database operations needed for webhook tasks.
type WebhookRepository interface {
	GetWebhookByID(id int) (*models.OutboundWebhook, error)
	LogWebhookDelivery(logEntry models.WebhookLog) error
}

type WebhookPayload struct {
	WebhookID int    `json:"webhook_id"`
	Event     string `json:"event"`
	Data      []byte `json:"data"`
}

// NewWebhookDeliveryTask creates a task for webhook delivery.
func NewWebhookDeliveryTask(webhookID int, event string, data []byte) (*asynq.Task, error) {
	payload, err := json.Marshal(WebhookPayload{
		WebhookID: webhookID,
		Event:     event,
		Data:      data,
	})
	if err != nil {
		return nil, err
	}
	// Max retry is default (25), we can tune this
	return asynq.NewTask(TypeWebhookDelivery, payload, asynq.MaxRetry(5), asynq.Timeout(20*time.Second)), nil
}

// WebhookTaskHandler handles webhook delivery tasks.
type WebhookTaskHandler struct {
	repo   WebhookRepository
	client *http.Client
	// disabled mirrors ENABLE_OUTBOUND_WEBHOOKS=false: queued deliveries are
	// dropped instead of sent, including retries.
	disabled bool
}

// WithOutboundEnabled applies the ENABLE_OUTBOUND_WEBHOOKS master switch to
// delivery. When it is off, pending and retried deliveries are discarded.
func (h *WebhookTaskHandler) WithOutboundEnabled(enabled bool) *WebhookTaskHandler {
	h.disabled = !enabled
	return h
}

func NewWebhookTaskHandler(repo WebhookRepository) *WebhookTaskHandler {
	return NewWebhookTaskHandlerWithClient(repo, nil)
}

func NewWebhookTaskHandlerWithClient(repo WebhookRepository, client *http.Client) *WebhookTaskHandler {
	if client == nil {
		dialer := &net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 10 * time.Second,
			Control:   security.SafeSocketControl,
		}
		transport := &http.Transport{
			DialContext: dialer.DialContext,
		}
		client = &http.Client{
			Timeout:   10 * time.Second,
			Transport: transport,
			// Do not follow redirects: a 307/308 would re-send the signed body
			// to a host the operator never configured.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	return &WebhookTaskHandler{
		repo:   repo,
		client: client,
	}
}

func (h *WebhookTaskHandler) ProcessTask(ctx context.Context, t *asynq.Task) error {
	var p WebhookPayload
	if err := json.Unmarshal(t.Payload(), &p); err != nil {
		return fmt.Errorf("json.Unmarshal failed: %v: %w", err, asynq.SkipRetry)
	}
	if h.disabled {
		// Outbound notifications were turned off after this task was queued.
		// Discard it rather than retrying, so nothing is sent later either.
		zlog.Warn().Int("webhook_id", p.WebhookID).Str("event", p.Event).
			Msg("Outbound webhooks are disabled (ENABLE_OUTBOUND_WEBHOOKS); discarding queued webhook delivery")
		return nil
	}

	// Fetch webhook details fresh to ensure it's still active/valid and to avoid
	// the overhead of fetching all active webhooks.
	webhook, err := h.repo.GetWebhookByID(p.WebhookID)
	if err != nil {
		// A "not found" result means the webhook was deleted or deactivated while
		// queued; that is permanent, so do not retry. Any other error (e.g. a
		// transient DB failure) should be surfaced so Asynq retries.
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return fmt.Errorf("fetch webhook %d: %w", p.WebhookID, err)
	}

	if err := security.IsSafeURL(webhook.URL); err != nil {
		return fmt.Errorf("unsafe webhook URL for webhook %d: %w", webhook.ID, asynq.SkipRetry)
	}

	req, err := http.NewRequest("POST", webhook.URL, bytes.NewBuffer(p.Data))
	if err != nil {
		return fmt.Errorf("failed to create request for webhook %d", webhook.ID)
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Blocklist-Event", p.Event)

	// Attempt tracking is handled by Asynq automatically via Retried field if we wanted to access it,
	// but for our custom headers:
	retryCount, _ := asynq.GetRetryCount(ctx)
	req.Header.Set("X-Blocklist-Attempt", fmt.Sprintf("%d", retryCount+1))

	if webhook.Secret != "" {
		mac := hmac.New(sha256.New, []byte(webhook.Secret))
		mac.Write(p.Data)
		signature := hex.EncodeToString(mac.Sum(nil))
		req.Header.Set("X-Blocklist-Signature", signature)

		// The v2 signature also covers a timestamp so receivers can reject
		// replayed deliveries: HMAC(secret, "<timestamp>.<body>"). The body-only
		// signature above stays for existing receivers.
		timestamp := strconv.FormatInt(time.Now().Unix(), 10)
		macV2 := hmac.New(sha256.New, []byte(webhook.Secret))
		macV2.Write([]byte(timestamp + "."))
		macV2.Write(p.Data)
		req.Header.Set("X-Blocklist-Timestamp", timestamp)
		req.Header.Set("X-Blocklist-Signature-V2", hex.EncodeToString(macV2.Sum(nil)))
	}

	resp, err := h.client.Do(req)

	logEntry := models.WebhookLog{
		WebhookID: webhook.ID,
		Event:     p.Event,
		Payload:   string(p.Data),
		Attempt:   retryCount + 1,
	}

	if err != nil {
		// net/http errors can contain the complete destination URL, even the query.
		logEntry.Error = "request failed"
		_ = h.repo.LogWebhookDelivery(logEntry)
		return fmt.Errorf("request failed for webhook %d", webhook.ID)
	}

	logEntry.StatusCode = resp.StatusCode
	// A receiver can echo URL credentials or other sensitive values. Drain
	// at most 1 MiB for connection reuse without retaining the response body.
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024*1024))
	_ = resp.Body.Close()

	_ = h.repo.LogWebhookDelivery(logEntry)

	// Only 2xx is a delivery. Redirects are not followed, so a 3xx means the
	// event never reached a receiver and must be retried, not recorded as sent.
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("webhook returned status %d", resp.StatusCode)
	}

	return nil
}
