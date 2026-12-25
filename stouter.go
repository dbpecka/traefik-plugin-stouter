// Package traefik_plugin_stouter is a Traefik provider plugin that polls the
// stouter subscribe REST API and dynamically creates routers and services for
// each tunneled service.
package traefik_plugin_stouter

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"sort"
	"strings"
	"sync"
	"text/template"
	"time"
)

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

// Config holds the plugin configuration supplied by the Traefik static config.
//
// One Traefik provider plugin can fan out to multiple stouter endpoints by
// listing them under Instances. Each instance polls independently and
// contributes routers/services into the merged dynamic configuration.
type Config struct {
	PollInterval string           `json:"pollInterval,omitempty"`
	Instances    []InstanceConfig `json:"instances,omitempty"`
}

// InstanceConfig describes a single stouter endpoint to poll.
type InstanceConfig struct {
	Name               string   `json:"name,omitempty"`
	Endpoint           string   `json:"endpoint,omitempty"`
	RuleTemplate       string   `json:"ruleTemplate,omitempty"`
	DefaultEntryPoints []string `json:"defaultEntryPoints,omitempty"`
	CertResolver       string   `json:"certResolver,omitempty"`
	// AllowedLabels are the Traefik labels (`http.routers`, ...) that services
	// may carry in their meta.
	AllowedLabels []string `json:"allowedLabels,omitempty"`
	// ExposedByDefault is whether to route services without the label
	// traefik.enable. True if unset, for which it's a pointer.
	ExposedByDefault *bool `json:"exposedByDefault,omitempty"`
}

// CreateConfig returns a Config populated with sensible defaults.
func CreateConfig() *Config {
	return &Config{
		PollInterval: "5s",
		Instances: []InstanceConfig{
			{
				Name:               "default",
				Endpoint:           "http://127.0.0.1:5381",
				RuleTemplate:       "Host(`{{ .Name }}.stouter.local`)",
				DefaultEntryPoints: []string{"web"},
				CertResolver:       "acme",
			},
		},
	}
}

// ---------------------------------------------------------------------------
// Stouter API types
// ---------------------------------------------------------------------------

// StouterService represents a single service returned by the stouter API.
type StouterService struct {
	Name    string            `json:"name"`
	Port    int               `json:"port"`
	Address string            `json:"address"`
	Domains []string          `json:"domains"`
	Meta    map[string]string `json:"meta"`
}

// metaSchemeKey is the meta key consulted to override the URL scheme used
// when proxying to a service (e.g. "h2c" for gRPC backends). It is short for
// the label traefik.http.services.NAME.loadbalancer.server.scheme.
const metaSchemeKey = "traefik.scheme"

// ---------------------------------------------------------------------------
// Traefik dynamic configuration types
// ---------------------------------------------------------------------------

// DynConfig is the top-level dynamic configuration sent to Traefik.
type DynConfig struct {
	HTTP *HTTPConfig `json:"http,omitempty"`

	// What services' labels define: `routers`, `services` and `middlewares`
	// by name, in their JSON form. Marshaled with HTTP's.
	labelled map[string]map[string]interface{}
	// The same for TCP, which only labels configure. Nil if there is none.
	tcp map[string]map[string]interface{}
	// What is wrong with the services' labels, to be logged.
	problems []string
}

// MarshalJSON implements json.Marshaler so *DynConfig satisfies the channel
// type (chan<- json.Marshaler) required by Traefik's Provide method.
// Note: the usual "type Alias" trick causes infinite recursion under yaegi,
// so we build a plain map instead.
func (d *DynConfig) MarshalJSON() ([]byte, error) {
	m := make(map[string]interface{}, 1)
	if d.HTTP != nil {
		m["http"] = d.mergedHTTP()
	}
	if len(d.tcp) > 0 {
		m["tcp"] = d.tcp
	}
	return json.Marshal(m)
}

// mergedHTTP is HTTP and what labels define, as one JSON object. It has every
// kind, even if there are none: Traefik ignores a configuration without any,
// and would keep routing the last service to go.
func (d *DynConfig) mergedHTTP() map[string]map[string]interface{} {
	http := map[string]map[string]interface{}{
		"routers":     make(map[string]interface{}),
		"services":    make(map[string]interface{}),
		"middlewares": make(map[string]interface{}),
	}
	for kind, objects := range d.labelled {
		for name, obj := range objects {
			http[kind][name] = obj
		}
	}
	for name, router := range d.HTTP.Routers {
		http["routers"][name] = router
	}
	for name, service := range d.HTTP.Services {
		http["services"][name] = service
	}
	return http
}

// HTTPConfig contains the dynamic HTTP routers and services.
type HTTPConfig struct {
	Routers  map[string]*Router  `json:"routers,omitempty"`
	Services map[string]*Service `json:"services,omitempty"`
}

// Domain represents a TLS domain entry with a main name and optional SANs.
type Domain struct {
	Main string   `json:"main,omitempty"`
	SANs []string `json:"sans,omitempty"`
}

// RouterTLS holds TLS configuration for a router.
type RouterTLS struct {
	CertResolver string   `json:"certResolver,omitempty"`
	Domains      []Domain `json:"domains,omitempty"`
}

// Router is a Traefik HTTP router.
type Router struct {
	Rule        string     `json:"rule"`
	Service     string     `json:"service"`
	EntryPoints []string   `json:"entryPoints,omitempty"`
	TLS         *RouterTLS `json:"tls,omitempty"`
}

// Service is a Traefik HTTP service with a load balancer.
type Service struct {
	LoadBalancer *LoadBalancer `json:"loadBalancer,omitempty"`
}

// LoadBalancer holds the list of backend servers.
type LoadBalancer struct {
	Servers []Server `json:"servers,omitempty"`
}

// Server is a single backend target.
type Server struct {
	URL string `json:"url"`
}

// ---------------------------------------------------------------------------
// Provider
// ---------------------------------------------------------------------------

// instance is the compiled runtime form of an InstanceConfig.
type instance struct {
	provider      string // The plugin's name in Traefik, such as plugin-stouter.
	name          string
	endpoint      string
	ruleTpl       *template.Template
	entryPoints   []string
	certResolver  string
	allowedLabels [][]string // Split at the dots; none are allowed if empty.
	hidden        bool       // Unless a service's traefik.enable says otherwise.
	stale         bool       // It didn't answer the last time.
}

// Provider implements the Traefik provider plugin interface.
type Provider struct {
	name         string
	pollInterval time.Duration
	instances    []instance
	httpClient   *http.Client

	mu     sync.Mutex
	cancel context.CancelFunc
}

// New creates a new Provider from the supplied config.
func New(_ context.Context, config *Config, name string) (*Provider, error) {
	d, err := time.ParseDuration(config.PollInterval)
	if err != nil {
		return nil, fmt.Errorf("invalid pollInterval %q: %w", config.PollInterval, err)
	}

	if d <= 0 {
		return nil, fmt.Errorf("invalid pollInterval %q: must be more than 0", config.PollInterval)
	}

	if len(config.Instances) == 0 {
		return nil, fmt.Errorf("at least one instance is required under `instances`")
	}

	seen := make(map[string]bool, len(config.Instances))
	instances := make([]instance, len(config.Instances))
	for i, ic := range config.Instances {
		if ic.Name == "" {
			return nil, fmt.Errorf("instance at index %d: name is required", i)
		}
		if seen[ic.Name] {
			return nil, fmt.Errorf("duplicate instance name %q", ic.Name)
		}
		seen[ic.Name] = true

		if ic.Endpoint == "" {
			return nil, fmt.Errorf("instance %q: endpoint is required", ic.Name)
		}

		ruleStr := ic.RuleTemplate
		if ruleStr == "" {
			ruleStr = "Host(`{{ .Name }}.stouter.local`)"
		}
		tpl, err := template.New("rule-" + ic.Name).Parse(ruleStr)
		if err != nil {
			return nil, fmt.Errorf("instance %q: invalid ruleTemplate %q: %w", ic.Name, ruleStr, err)
		}

		eps := ic.DefaultEntryPoints
		if len(eps) == 0 {
			eps = []string{"web"}
		}

		certResolver := ic.CertResolver
		if certResolver == "" {
			certResolver = "acme"
		}

		allowedLabels, err := parseAllowedLabels(ic.AllowedLabels)
		if err != nil {
			return nil, fmt.Errorf("instance %q: %w", ic.Name, err)
		}

		instances[i] = instance{
			provider:      name,
			name:          ic.Name,
			endpoint:      ic.Endpoint,
			ruleTpl:       tpl,
			entryPoints:   eps,
			certResolver:  certResolver,
			allowedLabels: allowedLabels,
			hidden:        ic.ExposedByDefault != nil && !*ic.ExposedByDefault,
		}
	}

	return &Provider{
		name:         name,
		pollInterval: d,
		instances:    instances,
		httpClient: &http.Client{
			Timeout: d - d/10, // 90% of poll interval
		},
	}, nil
}

// Init performs any one-time setup. Required by the Traefik provider interface.
func (p *Provider) Init() error {
	return nil
}

// Provide starts the polling loop and pushes dynamic configuration updates onto
// cfgChan whenever the merged set of stouter services changes.
func (p *Provider) Provide(cfgChan chan<- json.Marshaler) error {
	ctx, cancel := context.WithCancel(context.Background())

	p.mu.Lock()
	p.cancel = cancel
	p.mu.Unlock()

	go p.poll(ctx, cfgChan)
	return nil
}

// Stop signals the polling goroutine to exit.
func (p *Provider) Stop() error {
	p.mu.Lock()
	cancel := p.cancel
	p.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	return nil
}

func (p *Provider) poll(ctx context.Context, cfgChan chan<- json.Marshaler) {
	ticker := time.NewTicker(p.pollInterval)
	defer ticker.Stop()

	// Per-instance last-known-good service list. A transient fetch failure for
	// one instance preserves its previous routes rather than removing them.
	cache := make(map[string][]StouterService, len(p.instances))

	var lastHash string
	// The problems found last time, so each is logged once, not every poll.
	logged := make(map[string]bool)

	for {
		failed := p.refreshAll(cache)
		instances := append([]instance(nil), p.instances...)
		for i := range instances {
			instances[i].stale = failed[instances[i].name]
		}

		cfg := buildDynamicConfig(instances, cache)
		current := make(map[string]bool, len(cfg.problems))
		for _, problem := range cfg.problems {
			if !logged[problem] && !current[problem] {
				log.Printf("[stouter] %s", problem)
			}
			current[problem] = true
		}
		logged = current

		hash := hashConfig(cfg)
		if hash != lastHash {
			var msg json.Marshaler = cfg
			select {
			case cfgChan <- msg:
				lastHash = hash
			case <-ctx.Done():
				return
			}
		}

		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// refreshAll fetches every instance in parallel and updates cache in place.
// Failed fetches leave the previous cache entry untouched. It returns the
// names of the instances they were for.
func (p *Provider) refreshAll(cache map[string][]StouterService) map[string]bool {
	type result struct {
		name     string
		services []StouterService
		err      error
	}

	results := make(chan result, len(p.instances))
	var wg sync.WaitGroup
	for _, inst := range p.instances {
		wg.Add(1)
		go func(inst instance) {
			defer wg.Done()
			svcs, err := fetchServices(p.httpClient, inst.endpoint)
			results <- result{name: inst.name, services: svcs, err: err}
		}(inst)
	}
	wg.Wait()
	close(results)

	failed := make(map[string]bool)
	for r := range results {
		if r.err != nil {
			failed[r.name] = true
			log.Printf("[stouter] instance %q: failed to fetch services: %v", r.name, r.err)
			continue
		}
		cache[r.name] = r.services
	}
	return failed
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// fetchServices performs a GET to the stouter /services endpoint and returns
// the parsed service list.
func fetchServices(client *http.Client, endpoint string) ([]StouterService, error) {
	resp, err := client.Get(endpoint + "/services")
	if err != nil {
		return nil, fmt.Errorf("HTTP GET: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read body: %w", err)
	}

	var services []StouterService
	if err := json.Unmarshal(body, &services); err != nil {
		return nil, fmt.Errorf("unmarshal: %w", err)
	}

	return services, nil
}

// buildDynamicConfig produces a Traefik dynamic configuration containing the
// union of routers/services across all instances. Keys are namespaced by
// instance name as `stouter-{instance}-{service}` to avoid collisions when
// two instances expose a service with the same name. What services' labels
// name keeps the name they give it.
func buildDynamicConfig(instances []instance, cache map[string][]StouterService) *DynConfig {
	var built []*builtService
	var problems []string

	for _, inst := range instances {
		// In a fixed order, as the API's isn't, for merging labels' objects.
		services := append([]StouterService(nil), cache[inst.name]...)
		sort.Slice(services, func(i, j int) bool { return services[i].Name < services[j].Name })

		for _, svc := range services {
			origin := fmt.Sprintf("instance %q: service %q", inst.name, svc.Name)
			cfg, ignored, err := buildService(inst, svc)
			if err != nil {
				problems = append(problems, fmt.Sprintf("%s: not routed: %v", origin, err))
				continue
			}
			for _, name := range ignored {
				problems = append(problems, fmt.Sprintf("%s: label %s isn't supported: ignored", origin, name))
			}
			if cfg != nil {
				built = append(built, &builtService{
					stale: inst.stale, provider: inst.provider, instance: inst.name, origin: origin, key: defaultKey(inst, svc), cfg: cfg,
				})
			}
		}
	}
	problems = append(problems, dropConflicting(built)...)

	routers := make(map[string]*Router)
	services := make(map[string]*Service)
	tcpServices := mergeObjects(built, "TCP service")
	for _, s := range built {
		if s.dropped {
			continue
		}
		if s.cfg.defaultRouter != nil {
			routers[s.key] = s.cfg.defaultRouter
		}
		if s.cfg.defaultService != nil {
			services[s.key] = s.cfg.defaultService
		}
		if s.cfg.defaultTCPService != nil {
			tcpServices[s.key] = s.cfg.defaultTCPService
		}
	}

	cfg := &DynConfig{
		HTTP: &HTTPConfig{Routers: routers, Services: services},
		labelled: map[string]map[string]interface{}{
			"routers":     mergeRouters(built, "router"),
			"services":    mergeObjects(built, "service"),
			"middlewares": mergeObjects(built, "middleware"),
		},
		problems: problems,
	}
	tcp := map[string]map[string]interface{}{
		"routers":     mergeRouters(built, "TCP router"),
		"services":    tcpServices,
		"middlewares": mergeObjects(built, "TCP middleware"),
	}
	if len(tcp["routers"]) > 0 || len(tcp["services"]) > 0 || len(tcp["middlewares"]) > 0 {
		cfg.tcp = tcp
	}
	return cfg
}

// buildService builds the configuration of one service, nil if it isn't to be
// routed, and returns the names of its labels that are ignored.
func buildService(inst instance, svc StouterService) (*labelledConfig, []string, error) {
	// Before looking whether it is enabled, as that may be what is misspelt.
	labels, ignored, err := routingLabels(svc.Meta)
	if err != nil {
		return nil, nil, err
	}
	enabled, err := serviceEnabled(inst, svc)
	if err != nil || !enabled {
		return nil, nil, err
	}
	if len(labels) > 0 {
		cfg, err := buildLabelled(inst, svc, labels)
		return cfg, ignored, err
	}
	router, err := defaultRouter(inst, svc)
	if err != nil {
		return nil, nil, err
	}
	service, err := defaultService(svc)
	if err != nil {
		return nil, nil, err
	}
	return &labelledConfig{defaultRouter: router, defaultService: service}, ignored, nil
}

// defaultKey names the router and the service of one that no labels name.
func defaultKey(inst instance, svc StouterService) string {
	return "stouter-" + inst.name + "-" + svc.Name
}

// defaultRule matches the service's domains or, if it has none, what the
// instance's template says.
func defaultRule(inst instance, svc StouterService) (string, error) {
	// A quote in one would end the rule's string, and make the rest a rule.
	names := svc.Domains
	if len(names) == 0 {
		names = []string{svc.Name}
	}
	for _, name := range names {
		if strings.ContainsAny(name, "`\"\\") {
			return "", fmt.Errorf("%q can't be in a rule", name)
		}
	}
	if len(svc.Domains) > 0 {
		parts := make([]string, len(svc.Domains))
		for i, d := range svc.Domains {
			parts[i] = fmt.Sprintf("Host(`%s`)", d)
		}
		return strings.Join(parts, " || "), nil
	}
	var ruleBuf bytes.Buffer
	if err := inst.ruleTpl.Execute(&ruleBuf, svc); err != nil {
		return "", fmt.Errorf("rule template error: %w", err)
	}
	return ruleBuf.String(), nil
}

// defaultTLS has the instance's cert resolver, and the service's domains if
// they are what the router matches.
func defaultTLS(inst instance, svc StouterService, matchesDomains bool) *RouterTLS {
	tls := &RouterTLS{CertResolver: inst.certResolver}
	if matchesDomains && len(svc.Domains) > 0 {
		d := Domain{Main: svc.Domains[0]}
		if len(svc.Domains) > 1 {
			d.SANs = append([]string(nil), svc.Domains[1:]...)
		}
		tls.Domains = []Domain{d}
	}
	return tls
}

func defaultRouter(inst instance, svc StouterService) (*Router, error) {
	rule, err := defaultRule(inst, svc)
	if err != nil {
		return nil, err
	}
	return &Router{
		Rule:        rule,
		Service:     defaultKey(inst, svc),
		EntryPoints: inst.entryPoints,
		TLS:         defaultTLS(inst, svc, true),
	}, nil
}

func defaultService(svc StouterService) (*Service, error) {
	url, err := serverURL(svc, "")
	if err != nil {
		return nil, err
	}
	return &Service{LoadBalancer: &LoadBalancer{Servers: []Server{{URL: url}}}}, nil
}

// serverURL is where stouter proxies svc. Its scheme is the one given, or
// else its meta's, or else http. It must be one Traefik knows: anything else
// could make the URL that of another server.
func serverURL(svc StouterService, scheme string) (string, error) {
	if scheme == "" {
		for _, key := range sortedKeys(svc.Meta) {
			if strings.EqualFold(key, metaSchemeKey) {
				scheme = svc.Meta[key]
			}
		}
	}
	if scheme == "" {
		scheme = "http"
	}
	switch strings.ToLower(scheme) {
	case "http", "https", "h2c":
		return fmt.Sprintf("%s://%s", strings.ToLower(scheme), svc.Address), nil
	}
	return "", fmt.Errorf("the scheme %q isn't http, https or h2c", scheme)
}

// hashConfig returns a deterministic form of the config (JSON sorts maps by
// key), used for change detection so we only push updates when something
// actually changed.
func hashConfig(cfg *DynConfig) string {
	if cfg == nil {
		return "{}"
	}
	data, err := cfg.MarshalJSON()
	if err != nil {
		return fmt.Sprintf("error: %v", err)
	}
	return string(data)
}
