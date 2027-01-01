package cf

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	cf "github.com/cloudflare/cloudflare-go"
	log "github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"

	"github.com/crowdsecurity/crowdsec-cloudflare-worker-bouncer/pkg/cfg"
)

// fakeRouteAPI is a Cloudflare API that accepts everything and records the
// route creation requests by zone ID. The real cloudflare-go client talks to it,
// so the tests cover what is actually sent.
type fakeRouteAPI struct {
	mu          sync.Mutex
	routeBodies map[string]map[string]any
	routeStatus int
	routeResp   string
}

func (f *fakeRouteAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	zoneID, isRoute := strings.CutSuffix(strings.TrimPrefix(r.URL.Path, "/zones/"), "/workers/routes")
	if r.Method != http.MethodPost || !isRoute {
		_, _ = w.Write([]byte(`{"success":true,"result":{"id":"some-id"}}`))
		return
	}

	var body map[string]any
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	f.mu.Lock()
	f.routeBodies[zoneID] = body
	f.mu.Unlock()

	w.WriteHeader(f.routeStatus)
	_, _ = w.Write([]byte(f.routeResp))
}

func newRouteTestManager(t *testing.T, status int, resp string) (*CloudflareAccountManager, *fakeRouteAPI, *logtest.Hook) {
	t.Helper()

	fake := &fakeRouteAPI{routeBodies: make(map[string]map[string]any), routeStatus: status, routeResp: resp}
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)

	api, err := cf.NewWithAPIToken("test-token", cf.BaseURL(srv.URL))
	if err != nil {
		t.Fatalf("unable to create the API client: %v", err)
	}

	logger, hook := logtest.NewNullLogger()

	m := newTestManager()
	m.api = api
	m.logger = log.NewEntry(logger)

	return m, fake, hook
}

func warnings(hook *logtest.Hook) []string {
	var ret []string
	for _, entry := range hook.AllEntries() {
		if entry.Level == log.WarnLevel {
			ret = append(ret, entry.Message)
		}
	}
	return ret
}

func TestDeployInfra_FailOpenIsPerZone(t *testing.T) {
	m, fake, hook := newRouteTestManager(t, http.StatusOK, `{"success":true,"result":{"id":"route-id","request_limit_fail_open":true}}`)
	m.Worker.ScriptName = "test-script"
	m.AccountCfg.ZoneConfigs = []*cfg.ZoneConfig{
		{ID: "zone-open", Domain: "open.example", RoutesToProtect: []string{"*open.example/*"}, FailOpen: true},
		{ID: "zone-default", Domain: "default.example", RoutesToProtect: []string{"*default.example/*"}},
	}

	if err := m.DeployInfra(); err != nil {
		t.Fatalf("DeployInfra failed: %v", err)
	}

	if len(fake.routeBodies) != 2 {
		t.Fatalf("created routes in %d zones, want 2", len(fake.routeBodies))
	}
	open := fake.routeBodies["zone-open"]
	if failOpen, ok := open["request_limit_fail_open"].(bool); !ok || !failOpen {
		t.Errorf("request_limit_fail_open = %v, want true", open["request_limit_fail_open"])
	}
	if open["pattern"] != "*open.example/*" || open["script"] != "some-id" {
		t.Errorf("unexpected pattern or script: %v", open)
	}

	// The undocumented parameter must not be sent unless the user asked for it.
	if v, ok := fake.routeBodies["zone-default"]["request_limit_fail_open"]; ok {
		t.Errorf("request_limit_fail_open = %v, want it to be absent", v)
	}
	if got := warnings(hook); len(got) != 0 {
		t.Errorf("unexpected warnings: %v", got)
	}
}

func TestCreateWorkerRoute_FailOpenNotConfirmed(t *testing.T) {
	tests := []struct {
		name   string
		result string
		want   string
	}{
		{"refused", `{"id":"route-id","request_limit_fail_open":false}`, "did not apply fail_open"},
		{"missing from response", `{"id":"route-id"}`, "did not apply fail_open"},
		{"unexpected type", `{"id":"route-id","request_limit_fail_open":"yes"}`, "Could not verify"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m, _, hook := newRouteTestManager(t, http.StatusOK, `{"success":true,"result":`+tc.result+`}`)

			// The route is created, so the deployment must go on.
			if err := m.createWorkerRoute(&cfg.ZoneConfig{ID: "zone", FailOpen: true}, "example.com/*", "script"); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			got := warnings(hook)
			if len(got) != 1 || !strings.Contains(got[0], tc.want) {
				t.Errorf("warnings = %v, want one containing %q", got, tc.want)
			}
		})
	}
}

func TestCreateWorkerRoute_FailOpenAPIError(t *testing.T) {
	m, _, _ := newRouteTestManager(t, http.StatusBadRequest, `{"success":false,"errors":[{"code":10026,"message":"unknown field"}]}`)

	err := m.createWorkerRoute(&cfg.ZoneConfig{ID: "zone", FailOpen: true}, "example.com/*", "script")
	if err == nil {
		t.Fatal("expected an error")
	}
	for _, want := range []string{"example.com/*", "fail_open", "unknown field"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q should contain %q", err, want)
		}
	}
}
