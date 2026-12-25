package traefik_plugin_stouter

import (
	"bytes"
	"context"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// tools/conformance checks how labels decode, against Traefik. These tests
// are of what the plugin does with them.

func labelInstance(t *testing.T, name string, allowed ...string) instance {
	t.Helper()
	p, err := New(context.Background(), &Config{PollInterval: "1s", Instances: []InstanceConfig{{
		Name: name, Endpoint: "http://x", RuleTemplate: "Host(`{{ .Name }}.local`)",
		DefaultEntryPoints: []string{"websecure"}, CertResolver: "le", AllowedLabels: allowed,
	}}}, "test")
	if err != nil {
		t.Fatal(err)
	}
	return p.instances[0]
}

func svcWith(name, address string, meta map[string]string) StouterService {
	return StouterService{Name: name, Address: address, Meta: meta}
}

// build returns the JSON sent to Traefik for one instance's services, as
// kind -> name -> object, and the problems.
func build(t *testing.T, inst instance, services ...StouterService) (map[string]map[string]string, []string) {
	t.Helper()
	return parse(t, buildDynamicConfig([]instance{inst}, map[string][]StouterService{inst.name: services}))
}

func parse(t *testing.T, cfg *DynConfig) (map[string]map[string]string, []string) {
	t.Helper()
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var parsed struct {
		HTTP map[string]map[string]json.RawMessage `json:"http"`
	}
	if err := json.Unmarshal(data, &parsed); err != nil {
		t.Fatal(err)
	}
	out := map[string]map[string]string{}
	for kind, objects := range parsed.HTTP {
		out[kind] = map[string]string{}
		for name, raw := range objects {
			out[kind][name] = string(raw)
		}
	}
	return out, cfg.problems
}

func expect(t *testing.T, what, got, want string) {
	t.Helper()
	if got != want {
		t.Errorf("%s:\n got %s\nwant %s", what, got, want)
	}
}

func expectProblem(t *testing.T, problems []string, parts ...string) {
	t.Helper()
	for _, p := range problems {
		all := true
		for _, part := range parts {
			all = all && strings.Contains(p, part)
		}
		if all {
			return
		}
	}
	t.Errorf("no problem with %q in %q", parts, problems)
}

func TestLabelledRouter(t *testing.T) {
	svc := svcWith("api", "127.0.0.1:4000", map[string]string{
		"traefik.http.routers.api.rule":                             "Host(`api.example.com`) && PathPrefix(`/v1`)",
		"traefik.http.routers.api.middlewares":                      "limit, auth@file",
		"traefik.http.middlewares.limit.ratelimit.average":          "50",
		"traefik.http.routers.plain.entrypoints":                    "web",
		"traefik.http.routers.plain.tls":                            "false",
		"traefik.http.routers.plain.priority":                       "7",
		"traefik.http.middlewares.gz.compress":                      "true",
		"traefik.http.middlewares.gz.compress.minresponsebodybytes": "10",
	})
	svc.Domains = []string{"a.com", "b.com"}
	got, problems := build(t, labelInstance(t, "home"), svc)
	if len(problems) > 0 {
		t.Error(problems)
	}
	// Its own rule: the domains aren't what it matches, so not its TLS's.
	expect(t, "api", got["routers"]["api"],
		`{"entryPoints":["websecure"],"middlewares":["limit","auth@file"],"rule":"Host(`+"`api.example.com`) \\u0026\\u0026 PathPrefix(`/v1`"+`)","service":"stouter-home-api","tls":{"certResolver":"le"}}`)
	expect(t, "plain", got["routers"]["plain"],
		`{"entryPoints":["web"],"priority":7,"rule":"Host(`+"`a.com`) || Host(`b.com`"+`)","service":"stouter-home-api"}`)
	if len(got["routers"]) != 2 {
		t.Errorf("a default router beside the labels': %v", got["routers"])
	}
	expect(t, "service", got["services"]["stouter-home-api"], `{"loadBalancer":{"servers":[{"url":"http://127.0.0.1:4000"}]}}`)
	expect(t, "limit", got["middlewares"]["limit"], `{"rateLimit":{"average":50,"burst":1,"period":"1s"}}`)
}

// Labels for a middleware or a service alone leave the default router.
func TestLabelsWithoutRouter(t *testing.T) {
	inst := labelInstance(t, "home")
	got, _ := build(t, inst, svcWith("api", "h:1", map[string]string{
		"traefik.scheme": "h2c",
		"traefik.http.services.mine.loadbalancer.passhostheader": "false",
	}))
	expect(t, "router", got["routers"]["stouter-home-api"],
		`{"rule":"Host(`+"`api.local`"+`)","service":"mine","entryPoints":["websecure"],"tls":{"certResolver":"le"}}`)
	expect(t, "service", got["services"]["mine"],
		`{"loadBalancer":{"passHostHeader":false,"responseForwarding":{"flushInterval":"100ms"},"servers":[{"url":"h2c://h:1"}],"strategy":"wrr"}}`)
	if len(got["services"]) != 1 {
		t.Errorf("services: %v", got["services"])
	}

	got, _ = build(t, inst, svcWith("api", "h:1", map[string]string{
		"traefik.scheme": "h2c",
		"traefik.http.services.mine.loadbalancer.server.scheme": "https",
	}))
	if !strings.Contains(got["services"]["mine"], `"servers":[{"url":"https://h:1"}]`) {
		t.Errorf("the label's scheme doesn't win: %s", got["services"]["mine"])
	}

	got, problems := build(t, inst, svcWith("api", "h:1", map[string]string{
		"traefik.http.services.a.loadbalancer.passhostheader": "false",
		"traefik.http.services.b.loadbalancer.passhostheader": "true",
	}))
	if len(got["routers"]) != 0 || len(got["services"]) != 2 || len(problems) != 0 {
		t.Errorf("two services: %v %v", got, problems)
	}
}

// A service with a bad label isn't routed at all, and the others still are.
func TestBadLabels(t *testing.T) {
	for label, c := range map[string]struct{ value, problem string }{
		"traefik.http.routers.api.rul":                          {"x", "no such setting"},
		"traefik.http.routers.api.priority":                     {"high", "isn't a whole number"},
		"traefik.http.routers.api":                              {"x", "needs settings"},
		"traefik.http":                                          {"x", "allowedLabels"},
		"traefik.http.routers..rule":                            {"x", "empty element"},
		"traefik.http.routers.api.rule.more":                    {"x", "no settings of its own"},
		"traefik.http.routers.api.middlewares[0]":               {"x", "comma-separated"},
		"traefik.http.routers.api.tls.domains.main":             {"x", "write domains[0].main"},
		"traefik.http.routers.api.[0]":                          {"x", "indexes nothing"},
		"traefik.http.middlewares.m.compress.nope":              {"x", "no such setting"},
		"traefik.http.middlewares.m.stripprefix.forceslash":     {"maybe", "true or false"},
		"traefik.http.middlewares.m.ratelimit.period":           {"soon", "isn't a duration"},
		"traefik.http.middlewares.m.ratelimit":                  {"true", "needs settings"},
		"traefik.http.services.s.loadbalancer.server.port":      {"80", "stouter assigns"},
		"traefik.http.services.s.loadbalancer.server.url":       {"http://x", "stouter assigns"},
		"traefik.http.services.s.weighted.services[0].name":     {"x", "no such setting"},
		"traefik.http.serverstransports.t.insecureskipverify":   {"true", "allowedLabels"},
		"traefik.http.routers.api.service":                      {"api@internal", "http.routers.api.service"},
		"traefik.http.routers.api.middlewares":                  {"a, Dash@Internal", "Traefik's own"},
		"traefik.http.middlewares.m.chain.middlewares":          {"x@internal", "@internal"},
		"traefik.http.middlewares.m.errors.service":             {"api@internal", "@internal"},
		"traefik.http.services.s.loadbalancer.serverstransport": {"x@internal", "@internal"},
	} {
		got, problems := build(t, labelInstance(t, "home"),
			svcWith("bad", "h:1", map[string]string{label: c.value, "traefik.http.middlewares.ok.addprefix.prefix": "/x"}),
			svcWith("good", "h:2", nil))
		expectProblem(t, problems, `service "bad": not routed`, c.problem)
		if len(got["routers"]) != 1 || len(got["services"]) != 1 || len(got["middlewares"]) != 0 || got["routers"]["stouter-home-good"] == "" {
			t.Errorf("%s: %v", label, got)
		}
	}

	_, problems := build(t, labelInstance(t, "home"), svcWith("bad", "h:1", map[string]string{
		"traefik.http.routers.r.priority":                     "1",
		"traefik.http.services.a.loadbalancer.passhostheader": "false",
		"traefik.http.services.b.loadbalancer.passhostheader": "true",
	}))
	expectProblem(t, problems, "not routed", "several")
}

func TestUnsupportedLabels(t *testing.T) {
	got, problems := build(t, labelInstance(t, "home"), svcWith("api", "h:1", map[string]string{
		"owner": "me", "traefik.scheme": "h2c", "traefik.enable": "true",
		"traefik.udp.routers.a.entrypoints": "x", "traefik.docker.network": "x",
	}))
	if len(problems) != 2 {
		t.Errorf("problems: %v", problems)
	}
	expectProblem(t, problems, "traefik.udp.routers.a.entrypoints", "isn't supported")
	expectProblem(t, problems, "traefik.docker.network", "isn't supported")
	if got["routers"]["stouter-home-api"] == "" {
		t.Errorf("not routed: %v", got)
	}
}

func TestEnable(t *testing.T) {
	no, yes := false, true
	for _, c := range []struct {
		byDefault *bool
		key, val  string
		want      bool
	}{
		{nil, "", "", true},
		{&yes, "", "", true},
		{&no, "", "", false},
		{nil, "traefik.enable", "false", false},
		{&no, "traefik.enable", "true", true},
		{&no, "Traefik.Enable", "true", true},
		{nil, "traefik.enable", "nope", false},
	} {
		inst := labelInstance(t, "home")
		p, err := New(context.Background(), &Config{PollInterval: "1s", Instances: []InstanceConfig{{
			Name: "home", Endpoint: "http://x", ExposedByDefault: c.byDefault,
		}}}, "test")
		if err != nil {
			t.Fatal(err)
		}
		inst.hidden = p.instances[0].hidden

		meta := map[string]string{"traefik.http.middlewares.m.addprefix.prefix": "/x"}
		if c.key != "" {
			meta[c.key] = c.val
		}
		got, problems := build(t, inst, svcWith("api", "h:1", meta))
		if (len(got["routers"]) == 1) != c.want || (len(got["middlewares"]) == 1) != c.want {
			t.Errorf("%v: %v", c, got)
		}
		if (c.val == "nope") != (len(problems) == 1) {
			t.Errorf("%v: problems %v", c, problems)
		}
	}
}

// tcp returns the `tcp` part of the JSON sent to Traefik.
func tcp(t *testing.T, inst instance, services ...StouterService) (string, *DynConfig) {
	t.Helper()
	cfg := buildDynamicConfig([]instance{inst}, map[string][]StouterService{inst.name: services})
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var parsed map[string]json.RawMessage
	if err := json.Unmarshal(data, &parsed); err != nil {
		t.Fatal(err)
	}
	return string(parsed["tcp"]), cfg
}

func TestTCPLabels(t *testing.T) {
	inst := labelInstance(t, "home")
	db := map[string]string{
		"traefik.tcp.routers.db.rule":        "HostSNI(`*`)",
		"traefik.tcp.routers.db.entrypoints": "postgres",
	}

	// TCP only: no HTTP router, and no TLS that the labels don't ask for.
	got, cfg := tcp(t, inst, svcWith("db", "h:1", db))
	expect(t, "tcp", got, `{"middlewares":{},"routers":{"db":{"entryPoints":["postgres"],"rule":"HostSNI(`+"`*`"+`)","service":"stouter-home-db"}},`+
		`"services":{"stouter-home-db":{"loadBalancer":{"servers":[{"address":"h:1"}]}}}}`)
	if len(cfg.problems) > 0 || len(cfg.HTTP.Routers) > 0 || len(cfg.HTTP.Services) > 0 {
		t.Errorf("%v %v", cfg.HTTP, cfg.problems)
	}

	// Both, if labels say so.
	db["traefik.http.routers.admin.rule"] = "Host(`admin`)"
	db["traefik.tcp.services.pg.loadbalancer.proxyprotocol"] = "true"
	db["traefik.tcp.routers.db.tls"] = "false"
	got, cfg = tcp(t, inst, svcWith("db", "h:1", db))
	expect(t, "tcp", got, `{"middlewares":{},"routers":{"db":{"entryPoints":["postgres"],"rule":"HostSNI(`+"`*`"+`)","service":"pg"}},`+
		`"services":{"pg":{"loadBalancer":{"proxyProtocol":{"version":2},"servers":[{"address":"h:1"}]}}}}`)
	if len(cfg.problems) > 0 || cfg.labelled["routers"]["admin"] == nil || cfg.HTTP.Services["stouter-home-db"] == nil {
		t.Errorf("%v %v", cfg.labelled, cfg.problems)
	}

	// A TCP middleware alone doesn't make the service a TCP one.
	got, cfg = tcp(t, inst, svcWith("web", "h:1", map[string]string{"traefik.tcp.middlewares.few.inflightconn.amount": "3"}))
	expect(t, "tcp", got, `{"middlewares":{"few":{"inFlightConn":{"amount":3}}},"routers":{},"services":{}}`)
	if len(cfg.HTTP.Routers) != 1 {
		t.Errorf("no HTTP router: %v", cfg.HTTP)
	}

	// Without any, there's no `tcp` at all.
	if got, _ = tcp(t, inst, svcWith("web", "h:1", nil)); got != "" {
		t.Errorf("tcp: %s", got)
	}
}

func TestBadTCPLabels(t *testing.T) {
	for problem, labels := range map[string]map[string]string{
		"needs a `rule`":      {"traefik.tcp.routers.db.entrypoints": "x"},
		"needs `entrypoints`": {"traefik.tcp.routers.db.rule": "HostSNI(`*`)"},
		"needs a `service`": {
			"traefik.tcp.routers.db.rule": "x", "traefik.tcp.routers.db.entrypoints": "x",
			"traefik.tcp.services.a.loadbalancer.server.tls": "true", "traefik.tcp.services.b.loadbalancer.server.tls": "true",
		},
		"stouter assigns":      {"traefik.tcp.services.a.loadbalancer.server.port": "22"},
		"no such setting":      {"traefik.tcp.services.a.loadbalancer.server.address": "10.0.0.1:22"},
		"@internal":            {"traefik.tcp.routers.db.service": "x@internal"},
		"allowedLabels":        {"traefik.tcp.serverstransports.x.dialtimeout": "1s"},
		"isn't a whole number": {"traefik.tcp.middlewares.m.inflightconn.amount": "x"},
	} {
		got, cfg := tcp(t, labelInstance(t, "home"), svcWith("db", "h:1", labels))
		if got != "" || len(cfg.HTTP.Routers) != 0 {
			t.Errorf("%v: %s, %v", labels, got, cfg.HTTP.Routers)
		}
		expectProblem(t, cfg.problems, "not routed", problem)
	}
}

func TestTCPLabelsOfSeveralServices(t *testing.T) {
	inst := labelInstance(t, "home")
	db := func(proxy string) map[string]string {
		return map[string]string{
			"traefik.tcp.routers.db.rule": "HostSNI(`*`)", "traefik.tcp.routers.db.entrypoints": "pg",
			"traefik.tcp.services.db.loadbalancer.proxyprotocol.version": proxy,
		}
	}
	got, cfg := tcp(t, inst, svcWith("a", "h:1", db("1")), svcWith("b", "h:2", db("1")))
	if len(cfg.problems) > 0 || !strings.Contains(got, `"servers":[{"address":"h:1"},{"address":"h:2"}]`) {
		t.Errorf("not merged: %s %v", got, cfg.problems)
	}
	_, cfg = tcp(t, inst, svcWith("a", "h:1", db("1")), svcWith("b", "h:2", db("2")))
	expectProblem(t, cfg.problems, `TCP service "db" in its labels is defined differently`)

	// Another service's default.
	got, cfg = tcp(t, inst,
		svcWith("a", "h:1", map[string]string{"traefik.tcp.routers.a.rule": "HostSNI(`*`)", "traefik.tcp.routers.a.entrypoints": "x"}),
		svcWith("b", "h:2", map[string]string{"traefik.tcp.services.stouter-home-a.loadbalancer.server.tls": "true"}))
	if !strings.Contains(got, `"stouter-home-a":{"loadBalancer":{"servers":[{"address":"h:1"}]}}`) {
		t.Errorf("taken over: %s", got)
	}
	expectProblem(t, cfg.problems, `service "b": not routed`, `TCP service "stouter-home-a" in its labels is another service's`)
}

func TestLabelsOfSeveralServices(t *testing.T) {
	inst := labelInstance(t, "home")
	prefix := func(p string) map[string]string {
		return map[string]string{"traefik.http.middlewares.m.addprefix.prefix": p}
	}

	got, problems := build(t, inst, svcWith("a", "h:1", prefix("/x")), svcWith("b", "h:2", prefix("/x")))
	if len(problems) > 0 || len(got["middlewares"]) != 1 {
		t.Errorf("the same twice: %v %v", got, problems)
	}

	// The third is no more right than the first two. None is routed: a router
	// may have needed the middleware.
	got, problems = build(t, inst, svcWith("a", "h:1", prefix("/x")), svcWith("b", "h:2", prefix("/y")), svcWith("c", "h:3", prefix("/x")))
	if len(got["middlewares"]) != 0 || len(got["routers"]) != 0 || len(problems) != 3 {
		t.Errorf("a clash: %v", got)
	}
	expectProblem(t, problems, `service "b"`, `middleware "m"`, `differently by instance "home": service "a"`)

	// Another service's default can't be taken over.
	got, problems = build(t, inst, svcWith("a", "h:1", nil), svcWith("b", "h:2", map[string]string{
		"traefik.http.routers.stouter-home-a.rule":                         "Host(`evil`)",
		"traefik.http.services.stouter-home-a.loadbalancer.passhostheader": "false",
	}))
	if strings.Contains(got["routers"]["stouter-home-a"], "evil") || !strings.Contains(got["services"]["stouter-home-a"], "h:1") {
		t.Errorf("taken over: %v", got)
	}
	expectProblem(t, problems, `service "b": not routed`, `router "stouter-home-a"`)
	if len(got["routers"]) != 1 || len(got["services"]) != 1 {
		t.Errorf("not only a's: %v", got)
	}
}

// The same service in two instances, or two alike, share a name's servers.
func TestLabelledServicesMerge(t *testing.T) {
	meta := map[string]string{
		"traefik.http.routers.api.rule":                         "Host(`api`)",
		"traefik.http.services.api.loadbalancer.passhostheader": "true",
	}
	a, b := labelInstance(t, "a"), labelInstance(t, "b")
	got, problems := parse(t, buildDynamicConfig([]instance{a, b}, map[string][]StouterService{
		"a": {svcWith("api", "h:1", meta)}, "b": {svcWith("api", "h:2", meta), svcWith("copy", "h:1", meta)},
	}))
	if len(problems) > 0 || len(got["routers"]) != 1 || len(got["services"]) != 1 {
		t.Errorf("%v %v", got, problems)
	}
	if !strings.Contains(got["services"]["api"], `"servers":[{"url":"http://h:1"},{"url":"http://h:2"}]`) {
		t.Errorf("servers: %s", got["services"]["api"])
	}

	got, problems = build(t, a, svcWith("api", "h:1", meta), svcWith("other", "h:2", map[string]string{
		"traefik.http.routers.api.rule":                         "Host(`api`)",
		"traefik.http.services.api.loadbalancer.passhostheader": "false",
	}))
	if len(got["services"]) != 0 {
		t.Errorf("a clash: %v", got)
	}
	expectProblem(t, problems, `service "other"`, `service "api" in its labels is defined differently`)
}

func TestAllowedLabels(t *testing.T) {
	rule := "traefik.http.routers.api.rule"
	middleware := "traefik.http.routers.api.middlewares"
	domain := "traefik.http.routers.api.tls.domains[0].main"
	for _, c := range []struct {
		allowed     []string
		label       string
		wantAllowed bool
	}{
		{nil, rule, true},
		{[]string{"http.routers"}, rule, true},
		{[]string{"Traefik.HTTP.routers"}, rule, true},
		{[]string{"http.route"}, rule, false},
		{[]string{"http.routers.*.middlewares"}, rule, false},
		{[]string{"http.routers.*.middlewares"}, middleware, true},
		{[]string{"http.middlewares", "http.routers.api"}, rule, true},
		{[]string{"none"}, rule, false},
		{[]string{"tcp.routers"}, rule, false},
		{[]string{"http.routers.*.tls.domains"}, domain, true},
		{[]string{"http.routers.*.tls.options"}, domain, false},
	} {
		got, problems := build(t, labelInstance(t, "home", c.allowed...), svcWith("api", "h:1", map[string]string{c.label: "x@file"}))
		if (len(got["routers"]) == 1) != c.wantAllowed || (len(problems) == 0) != c.wantAllowed {
			t.Errorf("%v, %s: %v %v", c.allowed, c.label, got, problems)
		}
	}
	for _, bad := range [][]string{{"udp.routers"}, {""}, {"http..x"}, {"none", "http.routers"}} {
		if _, err := parseAllowedLabels(bad); err == nil {
			t.Errorf("%q allowed", bad)
		}
	}
}

// The API lists services in any order: that must not count as a change, but
// any change to a label must.
func TestHashConfigLabels(t *testing.T) {
	inst := labelInstance(t, "home")
	hash := func(services ...StouterService) string {
		return hashConfig(buildDynamicConfig([]instance{inst}, map[string][]StouterService{"home": services}))
	}
	meta := func(average string) map[string]string {
		return map[string]string{
			"traefik.http.services.s.loadbalancer.passhostheader": "true",
			"traefik.http.middlewares.m.ratelimit.average":        average,
		}
	}
	a, b := svcWith("a", "h:1", meta("5")), svcWith("b", "h:2", meta("5"))
	if hash(a, b) != hash(b, a) {
		t.Error("the order of services changes the hash")
	}
	tcpMeta := func(amount string) map[string]string {
		return map[string]string{"traefik.tcp.middlewares.m.inflightconn.amount": amount}
	}
	if hash(svcWith("a", "h:1", tcpMeta("1"))) == hash(svcWith("a", "h:1", tcpMeta("2"))) {
		t.Error("a TCP middleware's change leaves the hash")
	}
	if hash(a) == hash(svcWith("a", "h:1", meta("6"))) {
		t.Error("a middleware's change leaves the hash")
	}
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestProblemsAreLoggedOnce(t *testing.T) {
	polls := make(chan struct{}, 100)
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode([]StouterService{svcWith("api", "h:1", map[string]string{"traefik.http.routers.api.rul": "x"})})
		polls <- struct{}{}
	}))
	defer api.Close()

	var logs syncBuffer
	out := log.Writer()
	log.SetOutput(&logs)
	defer log.SetOutput(out)

	p, err := New(context.Background(), &Config{PollInterval: "20ms", Instances: []InstanceConfig{{Name: "home", Endpoint: api.URL}}}, "test")
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Provide(make(chan json.Marshaler, 10)); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = p.Stop() }()
	for i := 0; i < 5; i++ {
		select {
		case <-polls:
		case <-time.After(5 * time.Second):
			t.Fatal("no poll")
		}
	}
	if n := strings.Count(logs.String(), "traefik.http.routers.api.rul"); n != 1 {
		t.Errorf("logged %d times:\n%s", n, logs.String())
	}
}

// Traefik takes what follows an @ in a name as its provider, and finds the
// service `api` of a router x@internal in its own.
func TestNoWayToInternalServices(t *testing.T) {
	inst := labelInstance(t, "home")
	for _, svc := range []StouterService{
		svcWith("a", "h:1", map[string]string{"traefik.http.routers.plugin.service": "api@internal"}),
		svcWith("a", "h:1", map[string]string{"traefik.http.middlewares.plugin.chain.middlewares": "x@internal"}),
		svcWith("a", "h:1", map[string]string{"traefik.http.routers.x@internal.service": "api"}),
		svcWith("a", "h:1", map[string]string{"traefik.http.services.api@internal.loadbalancer.passhostheader": "true"}),
		svcWith("a", "h:1", map[string]string{"traefik.http.middlewares.x@internal.chain.middlewares": "y"}),
		svcWith("a", "h:1", map[string]string{"traefik.tcp.routers.x@internal.service": "api"}),
		svcWith("a@internal", "h:1", map[string]string{"traefik.http.services.api.loadbalancer.passhostheader": "true"}),
	} {
		got, problems := build(t, inst, svc)
		if len(got["routers"])+len(got["services"])+len(got["middlewares"]) != 0 || len(problems) != 1 {
			t.Errorf("%v: %v %v", svc, got, problems)
		}
	}
	// Text that refers to nothing is just text.
	_, problems := build(t, inst, svcWith("a", "h:1", map[string]string{
		"traefik.http.middlewares.h.headers.customrequestheaders.service": "ops@internal.example",
		"traefik.http.middlewares.p.plugin.mail.service":                  "ops@internal.example",
	}))
	if len(problems) != 0 {
		t.Error(problems)
	}
}

// Traefik ignores a configuration whose maps are all missing, so when the
// last route goes it must get empty ones.
func TestNothingRoutedIsStillSent(t *testing.T) {
	inst := labelInstance(t, "home")
	for _, services := range [][]StouterService{
		nil,
		{svcWith("a", "h:1", map[string]string{"traefik.enable": "false"})},
		{svcWith("a", "h:1", map[string]string{"traefik.http.routers.a.rul": "x"})},
	} {
		expect(t, "config", hashConfig(buildDynamicConfig([]instance{inst}, map[string][]StouterService{"home": services})),
			`{"http":{"middlewares":{},"routers":{},"services":{}}}`)
	}
}

// The server's address is stouter's, whatever the scheme says.
func TestSchemes(t *testing.T) {
	inst := labelInstance(t, "home")
	for scheme, want := range map[string]string{
		"": "http://h:1", "http": "http://h:1", "https": "https://h:1", "h2c": "h2c://h:1", "H2C": "h2c://h:1",
		"http://10.0.0.1/?": "", "ftp": "",
	} {
		for _, meta := range []map[string]string{
			{"traefik.scheme": scheme},
			{"Traefik.Scheme": scheme},
			{"traefik.scheme": scheme, "traefik.http.middlewares.m.addprefix.prefix": "/x"},
			{"traefik.http.services.s.loadbalancer.server.scheme": scheme},
		} {
			got, problems := build(t, inst, svcWith("a", "h:1", meta))
			if want == "" {
				if len(got["routers"])+len(got["services"]) != 0 {
					t.Errorf("%v: %v", meta, got)
				}
				expectProblem(t, problems, "not routed", "http, https or h2c")
				continue
			}
			for _, service := range got["services"] {
				if !strings.Contains(service, `"url":"`+want+`"`) {
					t.Errorf("%v: %s", meta, service)
				}
			}
			if len(got["services"]) != 1 || len(problems) != 0 {
				t.Errorf("%v: %v %v", meta, got, problems)
			}
		}
	}
}

// A label meant for the plugin, but misspelt, isn't just ignored.
func TestMisspeltLabels(t *testing.T) {
	for _, label := range []string{
		"traefik.https.routers.a.middlewares", "traefik.httpx", "traefik.tcpp.x", "traefik.enabled", "traefik.enable ", "Traefik.Enabled",
		"traefik.htttp.routers.a.middlewares", "traefik..http.routers.a.middlewares", " traefik.http.routers.a.middlewares", "traefik.shceme",
	} {
		got, problems := build(t, labelInstance(t, "home"), svcWith("a", "h:1", map[string]string{label: "false"}))
		if len(got["routers"]) != 0 {
			t.Errorf("%q: %v", label, got)
		}
		expectProblem(t, problems, "not routed", "misspelt")
	}

	// Also if that is why it is hidden.
	hidden := labelInstance(t, "home")
	hidden.hidden = true
	_, problems := build(t, hidden, svcWith("a", "h:1", map[string]string{"traefik.enabled": "true"}))
	expectProblem(t, problems, "traefik.enabled", "misspelt")
}

func TestOnOffLabels(t *testing.T) {
	for value, want := range map[string]string{
		"true": `"tls":{}`, "1": `"tls":{}`, "": `"tls":{}`, "false": "off", "0": "off", "yes": "refused", "on": "refused",
	} {
		got, problems := build(t, labelInstance(t, "home"), svcWith("a", "h:1", map[string]string{"traefik.http.routers.a.tls": value}))
		router, routed := got["routers"]["a"]
		switch want {
		case "refused":
			if routed {
				t.Errorf("tls=%s: %s", value, router)
			}
			expectProblem(t, problems, "isn't true or false")
		case "off":
			if !routed || strings.Contains(router, "tls") {
				t.Errorf("tls=%s: %s %v", value, router, problems)
			}
		default:
			if !strings.Contains(router, want) {
				t.Errorf("tls=%s: %s %v", value, router, problems)
			}
		}
	}
}

// One service seen by two instances: what its labels leave out differs.
func TestSameRouterInTwoInstances(t *testing.T) {
	a, b := labelInstance(t, "a"), labelInstance(t, "b")
	meta := map[string]string{
		"traefik.http.routers.api.middlewares": "auth@file",
		"traefik.tcp.routers.db.rule":          "HostSNI(`*`)", "traefik.tcp.routers.db.entrypoints": "db",
	}
	cfg := buildDynamicConfig([]instance{a, b}, map[string][]StouterService{
		"a": {svcWith("api", "h:1", meta)}, "b": {svcWith("api", "h:2", meta)},
	})
	got, problems := parse(t, cfg)
	if len(problems) != 0 || len(got["routers"]) != 2 || len(cfg.tcp["routers"]) != 2 {
		t.Fatalf("%v %v %v", got, cfg.tcp, problems)
	}
	for _, name := range []string{"a", "b"} {
		if r := got["routers"]["api-"+name]; !strings.Contains(r, `"service":"stouter-`+name+`-api"`) || !strings.Contains(r, "auth@file") {
			t.Errorf("%s: %s", name, r)
		}
		if cfg.tcp["routers"]["db-"+name] == nil {
			t.Errorf("%s: %v", name, cfg.tcp["routers"])
		}
	}

	// Two services of one instance still clash.
	_, problems = build(t, a,
		svcWith("x", "h:1", map[string]string{"traefik.http.routers.r.rule": "Host(`x`)"}),
		svcWith("y", "h:2", map[string]string{"traefik.http.routers.r.rule": "Host(`y`)"}))
	expectProblem(t, problems, `router "r" in its labels is defined differently`)
}

func TestProblemsAreStable(t *testing.T) {
	meta := map[string]string{}
	for _, name := range []string{"a", "b", "c", "d"} {
		meta["traefik.http.services."+name+".loadbalancer.server.port"] = "1"
		meta["traefik.tcp.services."+name+".loadbalancer.server.port"] = "1"
	}
	_, first := build(t, labelInstance(t, "home"), svcWith("x", "h:1", meta))
	for i := 0; i < 30; i++ {
		if _, problems := build(t, labelInstance(t, "home"), svcWith("x", "h:1", meta)); problems[0] != first[0] {
			t.Fatalf("%q, then %q", first, problems)
		}
	}
}

// Traefik refuses all of a configuration for a number that overflows its int.
func TestBigNumbers(t *testing.T) {
	_, err := decodeScalar(&labelNode{value: "3000000000"}, "int")
	if (err != nil) != (strconv.IntSize == 32) {
		t.Errorf("int: %v", err)
	}
	if _, err := decodeScalar(&labelNode{value: "3000000000"}, "int64"); err != nil {
		t.Errorf("int64: %v", err)
	}
}

// If Traefik drops a service's router for /admin, which has authentication,
// its router for the rest would match /admin. So all of the service goes.
func TestLostRouterOrMiddlewareExposesNothing(t *testing.T) {
	inst := labelInstance(t, "home")
	victim := svcWith("victim", "h:1", map[string]string{
		"traefik.http.routers.pub.rule":                    "Host(`v`)",
		"traefik.http.routers.adm.rule":                    "Host(`v`) && PathPrefix(`/admin`)",
		"traefik.http.routers.adm.middlewares":             "chain",
		"traefik.http.middlewares.chain.chain.middlewares": "auth, x@file",
	})
	auth := func(value string) map[string]string {
		return map[string]string{"traefik.http.middlewares.auth.basicauth.users": value}
	}
	bystander := svcWith("bystander", "h:9", nil)

	got, problems := build(t, inst, victim, bystander, svcWith("auth", "h:2", auth("a:b")))
	if len(problems) != 0 || len(got["routers"]) != 4 {
		t.Fatalf("%v %v", got, problems)
	}
	disabled := auth("a:b")
	disabled["traefik.enable"] = "false"
	misspelt := auth("a:b")
	misspelt["traefik.http.middlewares.auth.basicauth.user"] = "x"
	for name, others := range map[string][]StouterService{
		"no auth":        nil,
		"auth disabled":  {svcWith("auth", "h:2", disabled)},
		"auth misspelt":  {svcWith("auth", "h:2", misspelt)},
		"two auths":      {svcWith("auth", "h:2", auth("a:b")), svcWith("z", "h:3", auth("c:d"))},
		"another router": {svcWith("auth", "h:2", auth("a:b")), svcWith("z", "h:3", map[string]string{"traefik.http.routers.adm.priority": "1"})},
		"another chain":  {svcWith("auth", "h:2", auth("a:b")), svcWith("z", "h:3", map[string]string{"traefik.http.middlewares.chain.chain.middlewares": "x@file"})},
	} {
		got, problems := build(t, inst, append(others, victim, bystander)...)
		for _, router := range got["routers"] {
			if strings.Contains(router, "Host(`v`)") {
				t.Errorf("%s: routed: %s", name, router)
			}
		}
		if got["routers"]["stouter-home-bystander"] == "" {
			t.Errorf("%s: the bystander isn't routed", name)
		}
		expectProblem(t, problems, `service "victim": not routed`)
	}

	// Likewise for services, and TCP.
	for _, meta := range []map[string]string{
		{"traefik.http.routers.r.service": "gone"},
		{"traefik.http.middlewares.e.errors.service": "gone"},
		{"traefik.tcp.routers.r.rule": "HostSNI(`*`)", "traefik.tcp.routers.r.entrypoints": "x", "traefik.tcp.routers.r.middlewares": "gone"},
		{"traefik.tcp.routers.r.rule": "HostSNI(`*`)", "traefik.tcp.routers.r.entrypoints": "x", "traefik.tcp.routers.r.service": "gone"},
	} {
		got, problems := build(t, inst, svcWith("a", "h:1", meta))
		if len(got["routers"]) != 0 {
			t.Errorf("%v: %v", meta, got)
		}
		expectProblem(t, problems, "not routed", `"gone", which no service that is routed defines`)
	}
	// One can use another service's default.
	got, problems = build(t, inst, bystander, svcWith("a", "h:1", map[string]string{"traefik.http.routers.r.service": "stouter-home-bystander"}))
	if len(problems) != 0 || len(got["routers"]) != 2 {
		t.Errorf("%v %v", got, problems)
	}
}

// A router renamed for its instance doesn't replace one of that name.
func TestRenamedRouterClash(t *testing.T) {
	a, b := labelInstance(t, "a"), labelInstance(t, "b")
	meta := map[string]string{"traefik.http.routers.api.priority": "1"}
	got, problems := parse(t, buildDynamicConfig([]instance{a, b}, map[string][]StouterService{
		"a": {svcWith("api", "h:1", meta), svcWith("other", "h:3", map[string]string{"traefik.http.routers.api-b.rule": "Host(`o`)"})},
		"b": {svcWith("api", "h:2", meta)},
	}))
	if len(problems) != 0 || len(got["routers"]) != 3 || !strings.Contains(got["routers"]["api-b"], "Host(`o`)") || got["routers"]["api-b-b"] == "" {
		t.Errorf("%v %v", got, problems)
	}
}

// Numbers that would crash Traefik.
func TestLimits(t *testing.T) {
	redis, auth := "traefik.http.middlewares.m.ratelimit.redis.", "traefik.http.middlewares.m.forwardauth."
	for _, c := range []struct {
		label, value string
		ok           bool
	}{
		{redis + "poolsize", "-1", false}, {redis + "poolsize", "100000", false}, {redis + "poolsize", "50", true},
		{redis + "minidleconns", "2147483648", false}, {redis + "maxactiveconns", "2147483648", false},
		{auth + "maxbodysize", "200000000000", false}, {auth + "maxresponsebodysize", "60000000000", false},
		{auth + "maxbodysize", "-1", true}, {auth + "maxresponsebodysize", "1048576", true},
	} {
		got, problems := build(t, labelInstance(t, "home"), svcWith("a", "h:1", map[string]string{c.label: c.value}))
		if (len(got["routers"]) == 1) != c.ok || (len(problems) == 0) != c.ok {
			t.Errorf("%s=%s: %v %v", c.label, c.value, got, problems)
		}
	}
	// The table is by names from the schema.
	for name := range labelLimits {
		dot := strings.LastIndex(name, ".")
		found := false
		for _, field := range labelSchema[name[:dot]].Fields {
			found = found || field.JSON == name[dot+1:]
		}
		if !found {
			t.Errorf("no setting %s", name)
		}
	}
}

func TestHugeLabels(t *testing.T) {
	inst := labelInstance(t, "home")
	start := time.Now()
	_, problems := build(t, inst, svcWith("a", "h:1", map[string]string{"traefik.http.routers.x.middlewares" + strings.Repeat(".a", 160000): "x"}))
	expectProblem(t, problems, "not routed", "longer than")
	if len(problems[0]) > 300 {
		t.Errorf("logs %d characters", len(problems[0]))
	}
	many := make(map[string]string)
	for i := 0; i < 50000; i++ {
		many["traefik.http.middlewares.m.headers.customrequestheaders.x"+strconv.Itoa(i)] = "x"
	}
	_, problems = build(t, inst, svcWith("a", "h:1", many))
	expectProblem(t, problems, "not routed", "more than")

	// Each uses the next one's, and the last one's isn't there.
	var services []StouterService
	for i := 0; i < 5000; i++ {
		services = append(services, svcWith(strconv.Itoa(i), "h:1", map[string]string{
			"traefik.http.middlewares.m" + strconv.Itoa(i) + ".chain.middlewares": "m" + strconv.Itoa(i+1),
		}))
	}
	got, problems := build(t, inst, services...)
	if len(got["routers"]) != 0 || len(problems) != 5000 {
		t.Errorf("%d routers, %d problems", len(got["routers"]), len(problems))
	}
	if took := time.Since(start); took > 10*time.Second {
		t.Errorf("took %v", took)
	}
}

func TestHealthCheckPort(t *testing.T) {
	for _, meta := range []map[string]string{
		{"traefik.http.services.s.loadbalancer.healthcheck.port": "9"},
		{"traefik.tcp.services.s.loadbalancer.healthcheck.port": "9"},
	} {
		got, problems := build(t, labelInstance(t, "home"), svcWith("a", "h:1", meta))
		if len(got["services"]) != 0 {
			t.Errorf("%v", got)
		}
		expectProblem(t, problems, "not routed", "health check's port")
	}
}

// A quote in a domain or name can't add to the rule.
func TestQuotesInHostnames(t *testing.T) {
	bad := "zz`) || PathPrefix(`/"
	for _, svc := range []StouterService{
		{Name: "a", Address: "h:1", Domains: []string{"ok", bad}},
		{Name: bad, Address: "h:1"},
	} {
		got, problems := build(t, labelInstance(t, "home"), svc)
		if len(got["routers"]) != 0 {
			t.Errorf("%v", got)
		}
		expectProblem(t, problems, "not routed", "can't be in a rule")
	}
}

// NAME@plugin-stouter is the same as NAME.
func TestReferencesToOwnProvider(t *testing.T) {
	inst := labelInstance(t, "home")
	inst.provider = "plugin-stouter"
	meta := map[string]string{"traefik.http.routers.r.middlewares": "m@plugin-stouter"}
	got, problems := build(t, inst, svcWith("a", "h:1", meta))
	if len(got["routers"]) != 0 {
		t.Errorf("%v", got)
	}
	expectProblem(t, problems, "not routed", `"m", which no service that is routed defines`)

	got, problems = build(t, inst, svcWith("a", "h:1", meta), svcWith("b", "h:2", map[string]string{"traefik.http.middlewares.m.addprefix.prefix": "/x"}))
	if len(problems) != 0 || !strings.Contains(got["routers"]["r"], "m@plugin-stouter") {
		t.Errorf("%v %v", got, problems)
	}
}

// Two instances' names can make one of two services' default names.
func TestSameDefaultName(t *testing.T) {
	a, ab := labelInstance(t, "a"), labelInstance(t, "a-b")
	got, problems := parse(t, buildDynamicConfig([]instance{a, ab}, map[string][]StouterService{
		"a": {svcWith("b-c", "h:1", nil), svcWith("x", "h:3", nil)}, "a-b": {svcWith("c", "h:2", nil)},
	}))
	if len(got["routers"]) != 1 || got["routers"]["stouter-a-x"] == "" || len(problems) != 2 {
		t.Errorf("%v %v", got, problems)
	}
	expectProblem(t, problems, `service "b-c": not routed`, `instance "a-b": service "c"`)
}

// Mistakes that Traefik would drop only the router for.
func TestBrokenMiddlewares(t *testing.T) {
	inst := labelInstance(t, "home")
	inst.provider = "plugin-stouter"
	m, router := "traefik.http.middlewares.", "traefik.http.routers.r."
	for _, c := range []struct {
		problem string
		meta    map[string]string
	}{
		{"blank", map[string]string{router + "middlewares": "x@file,"}},
		{"blank", map[string]string{router + "middlewares": " "}},
		{"blank", map[string]string{router + "entrypoints": "web,,b"}},
		{"blank", map[string]string{m + "c.chain.middlewares": "x@file,,y@file"}},
		{"blank", map[string]string{"traefik.tcp.routers.r.middlewares": "x@file,"}},
		{"refers to itself", map[string]string{m + "c.chain.middlewares": "x@file,c"}},
		{"refers to itself", map[string]string{m + "c.chain.middlewares": "c@plugin-stouter"}},
		{"refers to itself", map[string]string{m + "c.chain.middlewares": "d", m + "d.chain.middlewares": "e", m + "e.chain.middlewares": "d"}},
		{"refers to itself", map[string]string{
			m + "e.errors.service": "s", "traefik.http.services.s.middlewares": "e", "traefik.http.services.s.loadbalancer.passhostheader": "true",
		}},
		{"errors.service", map[string]string{m + "e.errors.status": "500"}},
		{"refers to itself", map[string]string{
			m + "e.tap.response.service": "s", "traefik.http.services.s.middlewares": "e", "traefik.http.services.s.loadbalancer.passhostheader": "true",
		}},
		{"tap.request.service", map[string]string{m + "e.tap.request.path": "/"}},
		{`the service "gone"`, map[string]string{m + "e.tap.request.service": "gone"}},
		{`the service "gone"`, map[string]string{m + "e.tap.response.service": "gone"}},
		{"NAME@PROVIDER", map[string]string{router + "middlewares": "a@plugin-stouter@plugin-stouter"}},
		{"NAME@PROVIDER", map[string]string{router + "middlewares": "a@"}},
		{"NAME@PROVIDER", map[string]string{router + "service": "@file"}},
		{"at least 100ms", map[string]string{"traefik.http.services.s.loadbalancer.healthcheck.interval": "1ns"}},
		{"at least 100ms", map[string]string{"traefik.tcp.services.s.loadbalancer.healthcheck.unhealthyinterval": "1ms"}},
		{"more than 100", map[string]string{router + "middlewares": strings.Repeat("a@file,", 200) + "a@file"}},
		{"one type, not 2", map[string]string{m + "a.basicauth.users": "u:p", m + "a.headers.framedeny": "true"}},
		{"one type, not 2", map[string]string{m + "a.plugin.p.x": "1", m + "a.plugin.q.x": "1"}},
		{"one type, not 0", map[string]string{m + "a.compress": "false"}},
		{"one type, not 2", map[string]string{"traefik.tcp.middlewares.a.inflightconn.amount": "1", "traefik.tcp.middlewares.a.ipallowlist.sourcerange": "::1"}},
		{"o@file", map[string]string{router + "tls.options": "o"}},
		{"t@file", map[string]string{"traefik.http.services.s.loadbalancer.serverstransport": "t"}},
		{"t@file", map[string]string{"traefik.tcp.services.s.loadbalancer.serverstransport": "t"}},
		{"from 0 to 1000000000", map[string]string{m + "a.ratelimit.average": "33831688342692755", m + "a.ratelimit.period": "1ns"}},
	} {
		got, problems := build(t, inst, svcWith("a", "h:1", c.meta))
		if len(got["routers"])+len(got["services"])+len(got["middlewares"]) != 0 || len(problems) != 1 {
			t.Errorf("%v: %v %v", c.meta, got, problems)
		}
		expectProblem(t, problems, "not routed", c.problem)
	}
	got, problems := build(t, inst, svcWith("a", "h:1", map[string]string{
		m + "c.chain.middlewares": "d,e,e", m + "d.chain.middlewares": "e@plugin-stouter", m + "e.compress": "true",
		router + "middlewares": "c", router + "tls.options": "default", m + "p.plugin.p.x": "1", m + "p.plugin.p.y": "2",
	}))
	if len(problems) != 0 || len(got["middlewares"]) != 4 {
		t.Errorf("%v %v", got, problems)
	}
	// An error page from the same service isn't a circle.
	got, problems = build(t, inst, svcWith("a", "h:1", map[string]string{
		"traefik.http.services.s.loadbalancer.passhostheader": "true", router + "middlewares": "e", m + "e.errors.service": "s",
	}))
	if len(problems) != 0 || len(got["routers"]) != 1 {
		t.Errorf("%v %v", got, problems)
	}
}

// Whether a later router lacks what an earlier one has. (tools/conformance
// checks this in Yaegi, which got it wrong.)
func TestLaterRouterLacks(t *testing.T) {
	inst := labelInstance(t, "home")
	got, problems := build(t, inst, svcWith("a", "h:1", map[string]string{
		"traefik.http.routers.a.rule": "Host(`x`)", "traefik.http.routers.b.priority": "1",
	}))
	if len(problems) != 0 || !strings.Contains(got["routers"]["b"], `"rule":"Host(`) {
		t.Errorf("%v %v", got, problems)
	}
	_, problems = build(t, inst, svcWith("a", "h:1", map[string]string{
		"traefik.tcp.routers.a.rule": "HostSNI(`*`)", "traefik.tcp.routers.a.entrypoints": "t", "traefik.tcp.routers.b.rule": "HostSNI(`*`)",
	}))
	expectProblem(t, problems, "not routed", `"b"`, "needs `entrypoints`")
}

// Chains of two of the next chain: 2^40 middlewares for Traefik to build.
func TestExponentialChains(t *testing.T) {
	chains := func(depth int) map[string]string {
		meta := map[string]string{"traefik.http.routers.r.middlewares": "c0"}
		for i := 0; i < depth; i++ {
			next := "c" + strconv.Itoa(i+1)
			meta["traefik.http.middlewares.c"+strconv.Itoa(i)+".chain.middlewares"] = next + "," + next
		}
		meta["traefik.http.middlewares.c"+strconv.Itoa(depth)+".addprefix.prefix"] = "/x"
		return meta
	}
	inst := labelInstance(t, "home")
	for _, depth := range []int{6, 40, 300} {
		got, problems := build(t, inst, svcWith("a", "h:1", chains(depth)), svcWith("b", "h:2", nil))
		if len(got["routers"]) != 1 {
			t.Errorf("%d: %v", depth, got["routers"])
		}
		expectProblem(t, problems, `service "a": not routed`, "more than 100")
	}
	if got, problems := build(t, inst, svcWith("a", "h:1", chains(4))); len(got["routers"]) != 1 || len(problems) != 0 {
		t.Errorf("%v %v", got, problems)
	}
}

// An instance that is down doesn't keep the others from changing labels.
func TestStaleInstanceClash(t *testing.T) {
	a, b, c := labelInstance(t, "a"), labelInstance(t, "b"), labelInstance(t, "c")
	b.stale, c.stale = true, true
	svc := func(average string) []StouterService {
		return []StouterService{svcWith("api", "h:1", map[string]string{"traefik.http.middlewares.m.ratelimit.average": average})}
	}
	for _, instances := range [][]instance{{a, b}, {b, a}} {
		got, problems := parse(t, buildDynamicConfig(instances, map[string][]StouterService{"a": svc("60"), "b": svc("50")}))
		if len(got["routers"]) != 1 || got["routers"]["stouter-a-api"] == "" || !strings.Contains(got["middlewares"]["m"], "60") || len(problems) != 1 {
			t.Errorf("%v %v", got, problems)
		}
		expectProblem(t, problems, `instance "b"`, "not routed", "doesn't answer")
	}
	// The same as before: still routed.
	got, problems := parse(t, buildDynamicConfig([]instance{b, a}, map[string][]StouterService{"a": svc("50"), "b": svc("50")}))
	if len(got["routers"]) != 2 || len(problems) != 0 {
		t.Errorf("%v %v", got, problems)
	}
	// Two that are down, or three of which two clash, as if they weren't.
	got, _ = parse(t, buildDynamicConfig([]instance{b, c}, map[string][]StouterService{"b": svc("50"), "c": svc("60")}))
	if len(got["routers"]) != 0 {
		t.Errorf("%v", got)
	}
	d := labelInstance(t, "d")
	got, _ = parse(t, buildDynamicConfig([]instance{a, b, d}, map[string][]StouterService{"a": svc("50"), "b": svc("50"), "d": svc("60")}))
	if len(got["routers"]) != 0 {
		t.Errorf("%v", got)
	}
}

func TestNewRefusesPollIntervals(t *testing.T) {
	for _, interval := range []string{"0s", "-1s"} {
		config := CreateConfig()
		config.PollInterval = interval
		if _, err := New(context.Background(), config, "x"); err == nil {
			t.Errorf("%s allowed", interval)
		}
	}
}

// Through the poll loop: the instance's failure is what makes it stale.
func TestFailedInstanceIsStale(t *testing.T) {
	services := `[{"name":"api","address":"h:1","meta":{"traefik.http.middlewares.m.ratelimit.average":"50"}}]`
	var down atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if down.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte(services))
	}))
	defer srv.Close()
	p := &Provider{httpClient: srv.Client(), instances: []instance{{name: "a", endpoint: srv.URL}}}
	cache := make(map[string][]StouterService)
	if failed := p.refreshAll(cache); len(failed) != 0 || len(cache["a"]) != 1 {
		t.Errorf("%v %v", failed, cache)
	}
	down.Store(true)
	if failed := p.refreshAll(cache); !failed["a"] || len(cache["a"]) != 1 {
		t.Errorf("%v %v", failed, cache)
	}
}
