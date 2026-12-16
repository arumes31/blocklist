package api

import (
	"blocklist/internal/models"
	"blocklist/internal/repository"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func TestAPIHandler_BlockIP(t *testing.T) {
	h, _, _, _, ipService := setupTest()

	// 1. Success Case
	entry := &models.IPEntry{} // Valid entry for test
	ipService.On("BlockIP", mock.Anything, "1.2.3.4", "spam", "admin", "127.0.0.1", true, time.Duration(0)).Return(entry, nil)

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	reqBody := `{"ip": "1.2.3.4", "reason": "spam", "persist": true}`
	c.Request, _ = http.NewRequest("POST", "/api/block", bytes.NewBufferString(reqBody))
	c.Request.RemoteAddr = "127.0.0.1:1234"
	c.Set("username", "admin")

	h.BlockIP(c)

	assert.Equal(t, http.StatusOK, w.Code)
	ipService.AssertExpectations(t)

	// 2. Invalid IP
	w2 := httptest.NewRecorder()
	c2, _ := gin.CreateTestContext(w2)
	reqBody2 := `{"ip": "invalid-ip"}`
	c2.Request, _ = http.NewRequest("POST", "/api/block", bytes.NewBufferString(reqBody2))
	c2.Set("username", "admin")

	h.BlockIP(c2)
	assert.Equal(t, http.StatusBadRequest, w2.Code)

	// 3. Service Error
	ipService.On("BlockIP", mock.Anything, "5.6.7.8", "", "admin", "127.0.0.1", false, time.Duration(0)).Return(nil, errors.New("db error"))

	w3 := httptest.NewRecorder()
	c3, _ := gin.CreateTestContext(w3)
	reqBody3 := `{"ip": "5.6.7.8"}`
	c3.Request, _ = http.NewRequest("POST", "/api/block", bytes.NewBufferString(reqBody3))
	c3.Request.RemoteAddr = "127.0.0.1:1234"
	c3.Set("username", "admin")

	h.BlockIP(c3)
	assert.Equal(t, http.StatusInternalServerError, w3.Code)
}

func TestAPIHandler_UnblockIP(t *testing.T) {
	h, _, _, _, ipService := setupTest()

	// 1. Success
	ipService.On("UnblockIP", mock.Anything, "1.2.3.4", "admin").Return(nil)

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	reqBody := `{"ip": "1.2.3.4"}`
	c.Request, _ = http.NewRequest("POST", "/api/unblock", bytes.NewBufferString(reqBody))
	c.Set("username", "admin")

	h.UnblockIP(c)

	assert.Equal(t, http.StatusOK, w.Code)
	ipService.AssertExpectations(t)

	// 2. Service Error
	ipService.On("UnblockIP", mock.Anything, "5.6.7.8", "admin").Return(errors.New("fail"))

	w2 := httptest.NewRecorder()
	c2, _ := gin.CreateTestContext(w2)
	reqBody2 := `{"ip": "5.6.7.8"}`
	c2.Request, _ = http.NewRequest("POST", "/api/unblock", bytes.NewBufferString(reqBody2))
	c2.Set("username", "admin")

	h.UnblockIP(c2)
	assert.Equal(t, http.StatusInternalServerError, w2.Code)
}

func TestAPIHandler_BulkBlock(t *testing.T) {
	h, _, _, _, ipService := setupTest()

	ipService.On("BulkBlock", mock.Anything, []string{"1.1.1.1", "2.2.2.2"}, "botnet", "admin", "127.0.0.1", true, 0).
		Return(map[string]models.IPEntry{"1.1.1.1": {}}, nil)

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	reqBody := `{"ips": ["1.1.1.1", "2.2.2.2"], "reason": "botnet", "persist": true}`
	c.Request, _ = http.NewRequest("POST", "/api/bulk-block", bytes.NewBufferString(reqBody))
	c.Request.RemoteAddr = "127.0.0.1:1234"
	c.Set("username", "admin")

	h.BulkBlock(c)

	assert.Equal(t, http.StatusOK, w.Code)
	// Only applied blocks are counted; the skipped address is reported apart.
	assert.JSONEq(t, `{"status":"success","count":1,"skipped":1}`, w.Body.String())
	ipService.AssertExpectations(t)
}

func TestAPIHandler_BulkUnblock(t *testing.T) {
	h, _, _, _, ipService := setupTest()

	ipService.On("BulkUnblock", mock.Anything, []string{"1.1.1.1"}, "admin").Return(nil)

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	reqBody := `{"ips": ["1.1.1.1"]}`
	c.Request, _ = http.NewRequest("POST", "/api/bulk-unblock", bytes.NewBufferString(reqBody))
	c.Set("username", "admin")

	h.BulkUnblock(c)

	assert.Equal(t, http.StatusOK, w.Code)
	ipService.AssertExpectations(t)
}

func TestAPIHandler_GetIPDetails(t *testing.T) {
	h, _, _, _, ipService := setupTest()

	expected := map[string]interface{}{"ip": "1.2.3.4", "history": []interface{}{}}
	ipService.On("GetIPDetails", mock.Anything, "1.2.3.4").Return(expected, nil)

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Params = gin.Params{{Key: "ip", Value: "1.2.3.4"}}
	c.Request, _ = http.NewRequest("GET", "/api/ip/1.2.3.4", nil)

	h.GetIPDetails(c)

	assert.Equal(t, http.StatusOK, w.Code)
	var resp map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	assert.Equal(t, "1.2.3.4", resp["ip"])
}

func TestAPIHandler_ExportIPs(t *testing.T) {
	h, _, _, _, ipService := setupTest()

	// Mock data return
	ipService.On("ExportIPs", mock.Anything, "", "", "", "", "").Return([]map[string]interface{}{}, nil)

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request, _ = http.NewRequest("GET", "/api/export?format=csv", nil)

	h.ExportIPs(c)

	assert.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, "text/csv", w.Header().Get("Content-Type"))
}

func TestAPIHandler_IPsPaginated_NegativeLimit(t *testing.T) {
	h, _, _, _, _ := setupTest()

	// 1. Negative limit
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request, _ = http.NewRequest("GET", "/api/ips?limit=-5", nil)

	h.IPsPaginated(c)

	assert.Equal(t, http.StatusBadRequest, w.Code)

	// 2. Zero limit
	w2 := httptest.NewRecorder()
	c2, _ := gin.CreateTestContext(w2)
	c2.Request, _ = http.NewRequest("GET", "/api/ips?limit=0", nil)

	h.IPsPaginated(c2)

	assert.Equal(t, http.StatusBadRequest, w2.Code)
}

func TestAPIHandler_RawIPs(t *testing.T) {
	h, rRepo, _, _, _ := setupTest()

	// 1. Success case
	ips := []string{"1.1.1.1", "2.2.2.2"}
	rRepo.On("GetBlockedIPKeys").Return(ips, nil).Once()

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request, _ = http.NewRequest("GET", "/api/v1/ips-raw", nil)

	h.RawIPs(c)

	assert.Equal(t, http.StatusOK, w.Code)
	body := w.Body.String()
	assert.Contains(t, body, "1.1.1.1")
	assert.Contains(t, body, "2.2.2.2")
	// Verify it contains a newline if there are multiple IPs
	assert.Contains(t, body, "\n")

	// 2. Error case (expire the cached snapshot so the repository is queried)
	h.rawFeedAt = time.Time{}
	rRepo.On("GetBlockedIPKeys").Return([]string(nil), errors.New("redis error")).Once()

	w2 := httptest.NewRecorder()
	c2, _ := gin.CreateTestContext(w2)
	c2.Request, _ = http.NewRequest("GET", "/api/v1/ips-raw", nil)

	h.RawIPs(c2)

	assert.Equal(t, http.StatusInternalServerError, w2.Code)
	assert.Equal(t, "Error fetching IPs", w2.Body.String())
	rRepo.AssertExpectations(t)
}

func TestAPIHandler_RawIPsWireFormat(t *testing.T) {
	for _, tc := range []struct {
		name string
		ips  []string
		body string
	}{
		{name: "empty"},
		{name: "single", ips: []string{"192.0.2.1"}, body: "192.0.2.1"},
		{name: "mixed_families", ips: []string{"192.0.2.1", "2001:db8::1"}, body: "192.0.2.1\n2001:db8::1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, repo, _, _, _ := setupTest()
			repo.On("GetBlockedIPKeys").Return(tc.ips, nil).Once()
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request = httptest.NewRequest(http.MethodGet, "/api/v1/raw", nil)
			h.RawIPs(c)
			require.Equal(t, http.StatusOK, w.Code)
			require.Equal(t, "text/plain; charset=utf-8", w.Header().Get("Content-Type"))
			require.Equal(t, tc.body, w.Body.String())
			repo.AssertExpectations(t)
			repo.AssertNotCalled(t, "GetBlockedIPs")
		})
	}
}

func TestAPIHandler_JSONIPs(t *testing.T) {
	h, rRepo, _, _, _ := setupTest()

	// 1. Success case
	ips := map[string]models.IPEntry{
		"1.1.1.1": {Reason: "test"},
	}
	rRepo.On("GetBlockedIPs").Return(ips, nil).Once()

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request, _ = http.NewRequest("GET", "/api/v1/ips", nil)

	h.JSONIPs(c)

	assert.Equal(t, http.StatusOK, w.Code)
	var resp map[string]models.IPEntry
	err := json.Unmarshal(w.Body.Bytes(), &resp)
	assert.NoError(t, err)
	assert.Equal(t, "test", resp["1.1.1.1"].Reason)

	// 2. Error case
	rRepo.On("GetBlockedIPs").Return(map[string]models.IPEntry{}, errors.New("redis error")).Once()

	w2 := httptest.NewRecorder()
	c2, _ := gin.CreateTestContext(w2)
	c2.Request, _ = http.NewRequest("GET", "/api/v1/ips", nil)

	h.JSONIPs(c2)

	assert.Equal(t, http.StatusInternalServerError, w2.Code)
	assert.JSONEq(t, `{"error":"Error fetching IPs"}`, w2.Body.String())
}

func TestAPIHandler_JSONIPsIncludesAllExistingBlocks(t *testing.T) {
	mr := miniredis.RunT(t)
	port, err := strconv.Atoi(mr.Port())
	require.NoError(t, err)
	repo := repository.NewRedisRepository(mr.Host(), port, "", 0)
	t.Cleanup(func() { require.NoError(t, repo.Close()) })
	h := NewAPIHandler(&HandlerOptions{RedisRepo: repo})
	ts := time.Date(2026, 10, 2, 10, 0, 0, 0, time.UTC)
	entry := models.IPEntry{
		Timestamp: ts.Format("2006-01-02 15:04:05 UTC"),
		Reason:    "existing permanent block",
		Geolocation: &models.GeoData{
			Country: "AT", City: "Vienna", Latitude: 48.2082, Longitude: 16.3738,
		},
	}
	const count = 1201
	for i := 0; i < count; i++ {
		require.NoError(t, repo.BlockIP(fmt.Sprintf("2001:db8::%04x", i), entry))
	}
	// Deployed data can contain older hash entries and only a partially
	// populated timestamp index. The full map snapshot must include both.
	require.NoError(t, repo.IndexIPTimestamp("2001:db8::04b0", ts))

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/api/v1/ips_list", nil)
	h.JSONIPs(c)

	require.Equal(t, http.StatusOK, w.Code)
	var got map[string]models.IPEntry
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got))
	require.Len(t, got, count, "the full snapshot must not depend on the timestamp index or a page limit")
	require.Equal(t, entry, got["2001:db8::0000"])
	require.Equal(t, entry, got["2001:db8::04b0"])
}

func TestAPIHandler_isIPInCIDRs(t *testing.T) {
	h, _, _, _, _ := setupTest()

	tests := []struct {
		name     string
		ip       string
		cidrs    string
		expected bool
	}{
		{"Empty CIDRs", "1.2.3.4", "", true},
		{"Invalid IP", "invalid", "1.2.3.0/24", false},
		{"Single CIDR Match", "1.2.3.4", "1.2.3.0/24", true},
		{"Single CIDR No Match", "1.2.4.4", "1.2.3.0/24", false},
		{"Plain IP Match", "1.2.3.4", "1.2.3.4", true},
		{"Plain IP No Match", "1.2.3.4", "1.2.3.5", false},
		{"Multiple Mixed Match CIDR", "1.2.3.4", "10.0.0.0/8, 1.2.3.0/24, 192.168.1.1", true},
		{"Multiple Mixed Match Plain", "192.168.1.1", "10.0.0.0/8, 1.2.3.0/24, 192.168.1.1", true},
		{"Multiple Mixed No Match", "172.16.0.1", "10.0.0.0/8, 1.2.3.0/24, 192.168.1.1", false},
		{"Whitespace Handling", "1.2.3.4", " 1.2.3.0/24 , 10.0.0.1 ", true},
		{"IPv6 CIDR Match", "2001:db8::1", "2001:db8::/32", true},
		{"IPv6 Plain Match", "2001:db8::1", "2001:db8::1", true},
		{"IPv6 No Match", "2001:db8::1", "2001:db9::/32", false},
		{"Malformed CIDR ignored", "1.2.3.4", "invalid-cidr, 1.2.3.4", true},
		{"Empty segment in list", "1.2.3.4", "10.0.0.1, , 1.2.3.4", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := h.isIPInCIDRs(tt.ip, tt.cidrs)
			assert.Equal(t, tt.expected, result)
		})
	}
}
