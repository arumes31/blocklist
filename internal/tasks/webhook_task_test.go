package tasks

import (
	"blocklist/internal/models"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hibiken/asynq"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

type mockWebhookRepository struct {
	mock.Mock
}

func (m *mockWebhookRepository) GetWebhookByID(id int) (*models.OutboundWebhook, error) {
	args := m.Called(id)
	if args.Get(0) == nil {
		return nil, args.Error(1)
	}
	return args.Get(0).(*models.OutboundWebhook), args.Error(1)
}

func (m *mockWebhookRepository) LogWebhookDelivery(logEntry models.WebhookLog) error {
	args := m.Called(logEntry)
	return args.Error(0)
}

func TestNewWebhookDeliveryTask(t *testing.T) {
	data := []byte(`{"ip":"1.2.3.4","action":"block"}`)
	task, err := NewWebhookDeliveryTask(123, "ip.blocked", data)

	require.NoError(t, err)
	require.NotNil(t, task)

	assert.Equal(t, TypeWebhookDelivery, task.Type())

	// Verify payload
	var payload WebhookPayload
	err = json.Unmarshal(task.Payload(), &payload)
	require.NoError(t, err)

	assert.Equal(t, 123, payload.WebhookID)
	assert.Equal(t, "ip.blocked", payload.Event)
	assert.Equal(t, data, payload.Data)
}

func TestWebhookTaskHandler_ProcessTask_InvalidPayload(t *testing.T) {
	repo := new(mockWebhookRepository)
	handler := NewWebhookTaskHandlerWithClient(repo, &http.Client{})

	task := asynq.NewTask(TypeWebhookDelivery, []byte("invalid json"))
	err := handler.ProcessTask(context.Background(), task)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "json.Unmarshal failed")
}

func TestWebhookTaskHandler_ProcessTask_Success(t *testing.T) {
	repo := new(mockWebhookRepository)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "POST", r.Method)
		assert.Equal(t, "ip.blocked", r.Header.Get("X-Blocklist-Event"))
		assert.Equal(t, "application/json", r.Header.Get("Content-Type"))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer server.Close()

	handler := NewWebhookTaskHandlerWithClient(repo, newTestClient(server))

	webhooks := []models.OutboundWebhook{
		{
			ID:     123,
			URL:    "http://example.com/webhook",
			Active: true,
		},
	}

	repo.On("GetWebhookByID", 123).Return(&webhooks[0], nil)
	repo.On("LogWebhookDelivery", mock.Anything).Return(nil)

	data := []byte(`{"ip":"1.2.3.4"}`)
	task, err := NewWebhookDeliveryTask(123, "ip.blocked", data)
	require.NoError(t, err)

	err = handler.ProcessTask(context.Background(), task)
	assert.NoError(t, err)

	repo.AssertExpectations(t)
}

func TestWebhookTaskHandler_ProcessTask_DeletedWebhook(t *testing.T) {
	repo := new(mockWebhookRepository)
	handler := NewWebhookTaskHandlerWithClient(repo, &http.Client{})

	// A not-found result (sql.ErrNoRows) means the webhook was deleted/deactivated
	// while queued; that is permanent and must not be retried.
	repo.On("GetWebhookByID", 123).Return(nil, sql.ErrNoRows)

	data := []byte(`{"ip":"1.2.3.4"}`)
	task, err := NewWebhookDeliveryTask(123, "ip.blocked", data)
	require.NoError(t, err)

	err = handler.ProcessTask(context.Background(), task)
	assert.NoError(t, err) // Should return nil when webhook not found

	repo.AssertExpectations(t)
}

func TestWebhookTaskHandler_ProcessTask_HTTPError(t *testing.T) {
	repo := new(mockWebhookRepository)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()

	handler := NewWebhookTaskHandlerWithClient(repo, newTestClient(server))

	webhooks := []models.OutboundWebhook{
		{
			ID:     123,
			URL:    "http://example.com/webhook",
			Active: true,
		},
	}

	repo.On("GetWebhookByID", 123).Return(&webhooks[0], nil)
	repo.On("LogWebhookDelivery", mock.Anything).Return(nil)

	data := []byte(`{"ip":"1.2.3.4"}`)
	task, err := NewWebhookDeliveryTask(123, "ip.blocked", data)
	require.NoError(t, err)

	err = handler.ProcessTask(context.Background(), task)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "webhook returned status 500")

	repo.AssertExpectations(t)
}

func TestWebhookTaskHandler_ProcessTask_WithSecret(t *testing.T) {
	repo := new(mockWebhookRepository)
	secret := "test-secret"
	data := []byte(`{"ip":"1.2.3.4"}`)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(data)
	expectedSignature := hex.EncodeToString(mac.Sum(nil))

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, expectedSignature, r.Header.Get("X-Blocklist-Signature"))
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	handler := NewWebhookTaskHandlerWithClient(repo, newTestClient(server))

	webhooks := []models.OutboundWebhook{
		{
			ID:     123,
			URL:    "http://example.com/webhook",
			Secret: secret,
			Active: true,
		},
	}

	repo.On("GetWebhookByID", 123).Return(&webhooks[0], nil)
	repo.On("LogWebhookDelivery", mock.Anything).Return(nil)

	task, err := NewWebhookDeliveryTask(123, "ip.blocked", data)
	require.NoError(t, err)

	err = handler.ProcessTask(context.Background(), task)
	assert.NoError(t, err)

	repo.AssertExpectations(t)
}

func TestWebhookHMACSignature(t *testing.T) {
	secret := "my-secret-key"
	data := []byte(`{"test":"data"}`)

	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(data)
	signature := hex.EncodeToString(mac.Sum(nil))

	// Verify signature is deterministic
	mac2 := hmac.New(sha256.New, []byte(secret))
	mac2.Write(data)
	signature2 := hex.EncodeToString(mac2.Sum(nil))

	assert.Equal(t, signature, signature2)
	assert.NotEmpty(t, signature)
	assert.Equal(t, 64, len(signature)) // SHA256 hex is 64 chars
}

func TestWebhookTaskHandler_NewHandler(t *testing.T) {
	// Test that we can create a handler without panicking
	handler := NewWebhookTaskHandler(nil)
	assert.NotNil(t, handler)
	assert.NotNil(t, handler.client)
}

func TestWebhookTaskHandler_ProcessTask_SSRFBlocked(t *testing.T) {
	repo := new(mockWebhookRepository)
	handler := NewWebhookTaskHandlerWithClient(repo, &http.Client{})

	webhooks := []models.OutboundWebhook{
		{
			ID:     123,
			URL:    "http://127.0.0.1/sensitive",
			Active: true,
		},
	}

	repo.On("GetWebhookByID", 123).Return(&webhooks[0], nil)
	repo.On("LogWebhookDelivery", mock.Anything).Return(nil).Maybe()

	data := []byte(`{"ip":"1.2.3.4"}`)
	task, err := NewWebhookDeliveryTask(123, "ip.blocked", data)
	require.NoError(t, err)

	err = handler.ProcessTask(context.Background(), task)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unsafe webhook URL")
	assert.ErrorIs(t, err, asynq.SkipRetry)
}

// Turning ENABLE_OUTBOUND_WEBHOOKS off must also stop deliveries that were
// queued before the change; they are discarded, not sent or retried.
func TestWebhookTaskHandler_ProcessTask_OutboundDisabled(t *testing.T) {
	var hits int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits++
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	repo := new(mockWebhookRepository)
	handler := NewWebhookTaskHandlerWithClient(repo, newTestClient(server)).WithOutboundEnabled(false)
	task, err := NewWebhookDeliveryTask(7, "excluded_block_attempt", []byte(`{"ip":"192.0.2.1"}`))
	require.NoError(t, err)

	require.NoError(t, handler.ProcessTask(context.Background(), task))
	assert.Zero(t, hits)
	repo.AssertNotCalled(t, "GetWebhookByID", mock.Anything)
}

type fixtureWebhookTransport func(*http.Request) (*http.Response, error)

func (f fixtureWebhookTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestWebhookTaskHandler_DoesNotStoreDestinationSecrets(t *testing.T) {
	const sentinel = "fixture-only-query-secret"
	const destination = "https://93.184.216.34/webhook?key=" + sentinel
	for _, tc := range []struct {
		name      string
		transport fixtureWebhookTransport
		wantError string
	}{
		{
			name: "transport error",
			transport: func(r *http.Request) (*http.Response, error) {
				return nil, errors.New("fixture transport refused " + r.URL.String())
			},
			wantError: "request failed for webhook 123",
		},
		{
			name: "receiver error body",
			transport: func(r *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: 500, Body: io.NopCloser(strings.NewReader(r.URL.String()))}, nil
			},
			wantError: "webhook returned status 500",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := new(mockWebhookRepository)
			repo.On("GetWebhookByID", 123).Return(&models.OutboundWebhook{
				ID: 123, URL: destination, Active: true,
			}, nil)
			repo.On("LogWebhookDelivery", mock.MatchedBy(func(entry models.WebhookLog) bool {
				return entry.WebhookID == 123 && entry.ResponseBody == "" && !strings.Contains(entry.Error, sentinel)
			})).Return(nil).Once()
			handler := NewWebhookTaskHandlerWithClient(repo, &http.Client{Transport: tc.transport})
			task, err := NewWebhookDeliveryTask(123, "ip.blocked", []byte(`{}`))
			require.NoError(t, err)
			err = handler.ProcessTask(context.Background(), task)
			require.EqualError(t, err, tc.wantError)
			repo.AssertExpectations(t)
		})
	}
}
