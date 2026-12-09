package handlers

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/framework/logstore"
	loggingplugin "github.com/maximhq/bifrost/plugins/logging"
	"github.com/stretchr/testify/require"
	"github.com/valyala/fasthttp"
)

const secretPrompt = "the secret prompt"

type staticContentAccess struct{ llm, mcp bool }

func (s staticContentAccess) CanViewLogContent(*fasthttp.RequestCtx) bool    { return s.llm }
func (s staticContentAccess) CanViewMCPLogContent(*fasthttp.RequestCtx) bool { return s.mcp }

// contentLogManager serves one content-bearing log through every read the handlers make.
type contentLogManager struct {
	loggingplugin.LogManager
	searched bool
}

func contentLog() *logstore.Log {
	prompt := secretPrompt
	cost := 0.25
	return &logstore.Log{
		ID:                 "log-1",
		Provider:           "openai",
		Model:              "gpt-4o",
		Status:             "error",
		Cost:               &cost,
		ContentSummary:     secretPrompt,
		RawRequest:         `{"messages":"` + secretPrompt + `"}`,
		RawResponse:        `{"output":"` + secretPrompt + `"}`,
		InputHistoryParsed: []schemas.ChatMessage{{Role: schemas.ChatMessageRoleUser, Content: &schemas.ChatMessageContent{ContentStr: &prompt}}},
		TokenUsageParsed:   &schemas.BifrostLLMUsage{PromptTokens: 12, CompletionTokens: 3, TotalTokens: 15},
		ErrorDetailsParsed: &schemas.BifrostError{
			Error:       &schemas.ErrorField{Message: "rate limited"},
			ExtraFields: schemas.BifrostErrorExtraFields{RawRequest: secretPrompt, RawResponse: secretPrompt},
		},
		RevealRedactionMapping: &schemas.RedactionMapsByPhase{Input: map[string]string{"EMAIL-1": secretPrompt}},
	}
}

func (m *contentLogManager) GetLog(context.Context, string) (*logstore.Log, error) {
	return contentLog(), nil
}

func (m *contentLogManager) Search(context.Context, *logstore.SearchFilters, *logstore.PaginationOptions) (*logstore.SearchResult, error) {
	m.searched = true
	return &logstore.SearchResult{Logs: []logstore.Log{*contentLog()}}, nil
}

func (m *contentLogManager) GetMCPToolLog(context.Context, string) (*logstore.MCPToolLog, error) {
	return &logstore.MCPToolLog{ID: "mcp-1", ToolName: "search", Status: "success", ArgumentsParsed: map[string]any{"q": secretPrompt}, ResultParsed: secretPrompt, MetadataParsed: map[string]any{"input_responses": secretPrompt, "retry_later": true}}, nil
}

func newContentHandler(t *testing.T, access LogContentAccessChecker) (*LoggingHandler, *contentLogManager) {
	SetLogger(&mockLogger{})
	manager := &contentLogManager{}
	h := &LoggingHandler{logManager: manager, redactedKeysResolver: noRedactedKeys{}, config: loggingTestConfig(t)}
	if access != nil {
		h.SetLogContentAccessChecker(access)
	}
	return h, manager
}

// TestLogContentWithheldOnDetail checks a caller without content access gets metrics and the error
// message but no messages, raw JSON, preview or reveal mapping.
func TestLogContentWithheldOnDetail(t *testing.T) {
	h, _ := newContentHandler(t, staticContentAccess{})
	ctx := &fasthttp.RequestCtx{}
	ctx.SetUserValue("id", "log-1")

	h.getLogByID(ctx)

	require.Equal(t, fasthttp.StatusOK, ctx.Response.StatusCode())
	body := string(ctx.Response.Body())
	require.NotContains(t, body, secretPrompt)
	var got map[string]any
	require.NoError(t, json.Unmarshal(ctx.Response.Body(), &got))
	require.Equal(t, true, got["content_withheld"])
	require.Equal(t, 0.25, got["cost"])
	require.NotNil(t, got["token_usage"])
	require.Contains(t, body, "rate limited")
}

// TestLogContentServedWithAccess checks the checker leaves content alone for permitted callers and without a checker.
func TestLogContentServedWithAccess(t *testing.T) {
	for name, access := range map[string]LogContentAccessChecker{"permitted": staticContentAccess{llm: true}, "no checker": nil} {
		t.Run(name, func(t *testing.T) {
			h, _ := newContentHandler(t, access)
			ctx := &fasthttp.RequestCtx{}
			ctx.SetUserValue("id", "log-1")

			h.getLogByID(ctx)

			require.Contains(t, string(ctx.Response.Body()), secretPrompt)
			require.NotContains(t, string(ctx.Response.Body()), "content_withheld")
		})
	}
}

// TestLogContentWithheldOnList checks list rows are stripped the same way as the detail.
func TestLogContentWithheldOnList(t *testing.T) {
	h, _ := newContentHandler(t, staticContentAccess{})
	ctx := &fasthttp.RequestCtx{}
	ctx.Request.SetRequestURI("/api/logs")

	h.withContentSearchGate(h.getLogs)(ctx)

	require.Equal(t, fasthttp.StatusOK, ctx.Response.StatusCode())
	require.NotContains(t, string(ctx.Response.Body()), secretPrompt)
	require.Contains(t, string(ctx.Response.Body()), `"content_withheld":true`)
}

// TestContentSearchRejectedWithoutAccess checks content_search is refused before the store is queried,
// since matching rows by text would reveal it.
func TestContentSearchRejectedWithoutAccess(t *testing.T) {
	h, manager := newContentHandler(t, staticContentAccess{})
	ctx := &fasthttp.RequestCtx{}
	ctx.Request.SetRequestURI("/api/logs?content_search=secret")

	h.withContentSearchGate(h.getLogs)(ctx)

	require.Equal(t, fasthttp.StatusForbidden, ctx.Response.StatusCode())
	require.False(t, manager.searched)
}

// TestSemanticSearchRequiresContentAccess checks the by-meaning search route is closed to metrics-only callers.
func TestSemanticSearchRequiresContentAccess(t *testing.T) {
	h, _ := newContentHandler(t, staticContentAccess{})
	reached := false
	ctx := &fasthttp.RequestCtx{}

	h.requireContentAccess(func(*fasthttp.RequestCtx) { reached = true })(ctx)

	require.Equal(t, fasthttp.StatusForbidden, ctx.Response.StatusCode())
	require.False(t, reached)
}

// TestMCPLogContentFollowsItsOwnPermission checks MCP arguments and results follow the MCP check, not the LLM one.
func TestMCPLogContentFollowsItsOwnPermission(t *testing.T) {
	for _, tt := range []struct {
		name     string
		access   staticContentAccess
		withheld bool
	}{
		{name: "mcp denied", access: staticContentAccess{llm: true}, withheld: true},
		{name: "mcp allowed", access: staticContentAccess{mcp: true}, withheld: false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h, _ := newContentHandler(t, tt.access)
			ctx := &fasthttp.RequestCtx{}
			ctx.SetUserValue("id", "mcp-1")

			h.getMCPLogByID(ctx)

			require.Equal(t, fasthttp.StatusOK, ctx.Response.StatusCode())
			body := string(ctx.Response.Body())
			require.Equal(t, !tt.withheld, strings.Contains(body, secretPrompt), body)
			require.Equal(t, tt.withheld, strings.Contains(body, `"content_withheld":true`), body)
		})
	}
}
