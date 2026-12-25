package traefik_plugin_stouter

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// This file turns one service's labels into routers, services and
// middlewares, by the rules Traefik's Docker provider follows for a
// container's, and merges those of all services.

// defaultAllowedLabels is what an instance's services may set by default.
var defaultAllowedLabels = []string{
	"http.routers", "http.services", "http.middlewares",
	"tcp.routers", "tcp.services", "tcp.middlewares",
}

// parseAllowedLabels splits and checks an instance's allowedLabels.
func parseAllowedLabels(patterns []string) ([][]string, error) {
	if len(patterns) == 0 {
		patterns = defaultAllowedLabels
	}
	var parsed [][]string
	for _, p := range patterns {
		lower := strings.ToLower(strings.TrimSpace(p))
		if lower == "none" {
			if len(patterns) > 1 {
				return nil, fmt.Errorf("`none` in allowedLabels must be alone")
			}
			return nil, nil
		}
		parts := strings.Split(strings.TrimPrefix(lower, labelRoot+"."), ".")
		if labelProtocols[parts[0]] == "" {
			return nil, fmt.Errorf("invalid allowedLabels entry %q: must start with `http.` or `tcp.`, or be `none`", p)
		}
		for _, part := range parts {
			if part == "" {
				return nil, fmt.Errorf("invalid allowedLabels entry %q: has an empty element", p)
			}
		}
		parsed = append(parsed, parts)
	}
	return parsed, nil
}

// labelAllowed tells whether label is one of the allowed ones, or under one.
func labelAllowed(allowed [][]string, label string) bool {
	parts := strings.Split(strings.ToLower(label), ".")[1:]
	for i, part := range parts {
		// domains[0] is under domains.
		if open := strings.Index(part, "["); open > 0 {
			parts[i] = part[:open]
		}
	}
	for _, pattern := range allowed {
		if len(pattern) > len(parts) {
			continue
		}
		match := true
		for i, p := range pattern {
			if p != "*" && p != parts[i] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

// enableKey is the label that says whether to route a service at all.
const enableKey = labelRoot + ".enable"

// serviceEnabled tells whether to route svc: what its enable label says, or
// else the instance's exposedByDefault.
func serviceEnabled(inst instance, svc StouterService) (bool, error) {
	enabled := !inst.hidden
	for _, key := range sortedKeys(svc.Meta) {
		if !strings.EqualFold(key, enableKey) {
			continue
		}
		v, err := strconv.ParseBool(svc.Meta[key])
		if err != nil {
			return false, fmt.Errorf("label %s: %q isn't true or false", key, svc.Meta[key])
		}
		enabled = v
	}
	return enabled, nil
}

// routingLabels returns the service's HTTP and TCP labels, and the names of
// those under `traefik.` that the plugin doesn't know. One that must have been
// meant for it (traefik.https.routers..., traefik.enabled) is an error, as for
// Traefik's Docker provider.
func routingLabels(meta map[string]string) (map[string]string, []string, error) {
	labels := make(map[string]string)
	var unknown []string
	for _, key := range sortedKeys(meta) {
		lower := strings.ToLower(strings.TrimSpace(key))
		if isRoutingLabel(key) {
			labels[key] = meta[key]
			continue
		}
		if key == metaSchemeKey || strings.EqualFold(key, enableKey) || !strings.HasPrefix(lower, labelRoot+".") {
			continue
		}
		for _, known := range []string{enableKey, labelRoot + ".http", labelRoot + ".tcp"} {
			if strings.HasPrefix(lower, known) {
				return nil, nil, fmt.Errorf("label %q: no such label: is it misspelt?", key)
			}
		}
		unknown = append(unknown, key)
	}
	return labels, unknown, nil
}

// protocolConfig is what a service's labels define for HTTP or for TCP.
type protocolConfig struct {
	routers, services, middlewares map[string]interface{}
}

func newProtocolConfig(conf map[string]interface{}, protocol string) protocolConfig {
	obj := subObject(conf, protocol)
	return protocolConfig{
		routers:     subObject(obj, "routers"),
		services:    subObject(obj, "services"),
		middlewares: subObject(obj, "middlewares"),
	}
}

// labelledConfig is what a service's labels define, completed. A service or
// a router they leave out is given its default: for HTTP, those a service
// without labels has.
type labelledConfig struct {
	http, tcp         protocolConfig
	defaultRouter     *Router
	defaultService    *Service
	defaultTCPService map[string]interface{}
}

// buildLabelled builds the configuration of a service that has HTTP or TCP
// labels.
//
// Any error is for the whole service, which is then not routed at all: to
// route it without what the bad label was for could expose it, say without
// its authentication.
func buildLabelled(inst instance, svc StouterService, labels map[string]string) (*labelledConfig, error) {
	for _, key := range sortedKeys(labels) {
		if !labelAllowed(inst.allowedLabels, key) {
			return nil, fmt.Errorf("label %s: not in this instance's allowedLabels", key)
		}
	}
	// As in names from labels (see decodeField): this one is part of the
	// defaults' names.
	if strings.Contains(svc.Name, "@") {
		return nil, fmt.Errorf("a service with labels can't have an @ in its name")
	}
	conf, err := decodeLabels(labels)
	if err != nil {
		return nil, err
	}

	cfg := &labelledConfig{
		http: newProtocolConfig(conf, "http"),
		tcp:  newProtocolConfig(conf, "tcp"),
	}
	isTCP := len(cfg.tcp.routers) > 0 || len(cfg.tcp.services) > 0
	if isTCP {
		if err := completeTCP(cfg, inst, svc); err != nil {
			return nil, err
		}
	}
	// One routed as TCP is routed as HTTP too only if labels say so.
	if !isTCP || len(cfg.http.routers) > 0 || len(cfg.http.services) > 0 || len(cfg.http.middlewares) > 0 {
		if err := completeHTTP(cfg, inst, svc); err != nil {
			return nil, err
		}
	}
	return cfg, nil
}

func completeHTTP(cfg *labelledConfig, inst instance, svc StouterService) error {
	serviceName := defaultKey(inst, svc)
	if len(cfg.http.services) == 0 {
		service, err := defaultService(svc)
		if err != nil {
			return err
		}
		cfg.defaultService = service
	}
	for _, name := range sortedObjectKeys(cfg.http.services) {
		serviceName = name
		service, _ := cfg.http.services[name].(map[string]interface{})
		if err := setHTTPServer(service, svc); err != nil {
			return fmt.Errorf("service %q in labels: %v", name, err)
		}
	}

	if len(cfg.http.routers) == 0 {
		// With several services, which to route to is anyone's guess: they
		// are for other services' routers.
		if len(cfg.http.services) <= 1 {
			router, err := defaultRouter(inst, svc)
			if err != nil {
				return err
			}
			router.Service = serviceName
			cfg.defaultRouter = router
		}
		return nil
	}

	for _, name := range sortedObjectKeys(cfg.http.routers) {
		router, _ := cfg.http.routers[name].(map[string]interface{})
		usesDefaultRule := false
		if rule, _ := router["rule"].(string); rule == "" {
			rule, err := defaultRule(inst, svc)
			if err != nil {
				return err
			}
			router["rule"] = rule
			usesDefaultRule = true
		}
		if err := linkService(name, router, cfg.http.services, serviceName); err != nil {
			return err
		}
		if _, ok := router["entryPoints"]; !ok {
			router["entryPoints"] = inst.entryPoints
		}
		if tls, ok := router["tls"]; !ok {
			router["tls"] = defaultTLS(inst, svc, usesDefaultRule)
		} else if tls == nil {
			delete(router, "tls") // tls=false
		}
	}
	return nil
}

func completeTCP(cfg *labelledConfig, inst instance, svc StouterService) error {
	serviceName := defaultKey(inst, svc)
	if len(cfg.tcp.services) == 0 {
		cfg.defaultTCPService = map[string]interface{}{
			"loadBalancer": map[string]interface{}{
				"servers": []interface{}{map[string]interface{}{"address": svc.Address}},
			},
		}
	}
	for _, name := range sortedObjectKeys(cfg.tcp.services) {
		serviceName = name
		service, _ := cfg.tcp.services[name].(map[string]interface{})
		server, err := firstServer(service)
		if err != nil {
			return fmt.Errorf("TCP service %q in labels: %v", name, err)
		}
		server["address"] = svc.Address
	}

	for _, name := range sortedObjectKeys(cfg.tcp.routers) {
		router, _ := cfg.tcp.routers[name].(map[string]interface{})
		if rule, _ := router["rule"].(string); rule == "" {
			return fmt.Errorf("TCP router %q in labels: needs a `rule`, such as HostSNI(`*`)", name)
		}
		// No default for this one: on an entrypoint that serves HTTP, a rule
		// for any connection would take over all of it.
		if entryPoints, _ := router["entryPoints"].([]string); len(entryPoints) == 0 {
			return fmt.Errorf("TCP router %q in labels: needs `entrypoints`", name)
		}
		if err := linkService(name, router, cfg.tcp.services, serviceName); err != nil {
			return err
		}
		if tls, ok := router["tls"]; ok && tls == nil {
			delete(router, "tls") // tls=false
		}
	}
	return nil
}

// linkService points a router that names no service at the only one there is.
func linkService(name string, router, services map[string]interface{}, only string) error {
	if service, _ := router["service"].(string); service != "" {
		return nil
	}
	if len(services) > 1 {
		return fmt.Errorf("router %q in labels: needs a `service`, as the labels define several", name)
	}
	router["service"] = only
	return nil
}

// firstServer returns the server of a service from labels, which can have but
// one, adding it if need be.
func firstServer(service map[string]interface{}) (map[string]interface{}, error) {
	lb, _ := service["loadBalancer"].(map[string]interface{})
	if lb == nil {
		return nil, fmt.Errorf("needs a loadbalancer")
	}
	servers, _ := lb["servers"].([]interface{})
	if len(servers) == 0 {
		servers = []interface{}{make(map[string]interface{})}
		lb["servers"] = servers
	}
	server, _ := servers[0].(map[string]interface{})
	for _, name := range []string{"url", "port"} {
		if _, ok := server[name]; ok {
			return nil, fmt.Errorf("can't set the server's %s, which stouter assigns", name)
		}
	}
	return server, nil
}

// setHTTPServer points a service from labels at the tunneled one.
func setHTTPServer(service map[string]interface{}, svc StouterService) error {
	server, err := firstServer(service)
	if err != nil {
		return err
	}
	scheme, _ := server["scheme"].(string)
	delete(server, "scheme")
	url, err := serverURL(svc, scheme)
	if err != nil {
		return err
	}
	server["url"] = url
	return nil
}

// ---------------------------------------------------------------------------
// Merging
// ---------------------------------------------------------------------------

// labelledObjects collects the routers, services or middlewares that labels
// define, by name. Names are as the labels give them, so any service can use
// another's middleware, and two can clash.
type labelledObjects struct {
	kind    string // `router`, `TCP router`, ...
	objects map[string]interface{}
	origins map[string]string // Name -> the service whose labels define it.
	clashed map[string]bool
}

func newLabelledObjects(kind string) *labelledObjects {
	return &labelledObjects{
		kind:    kind,
		objects: make(map[string]interface{}),
		origins: make(map[string]string),
		clashed: make(map[string]bool),
	}
}

// add adds the objects of one service, and returns any problems. One defined
// twice the same is kept, and services alike but for their servers become one
// with the servers of both; one defined in two ways is dropped, as neither can
// be told to be right.
func (l *labelledObjects) add(origin string, objects map[string]interface{}) []string {
	var problems []string
	for _, name := range sortedObjectKeys(objects) {
		obj := objects[name]
		if l.clashed[name] {
			problems = append(problems, fmt.Sprintf("%s: %s %q is defined differently elsewhere: ignored", origin, l.kind, name))
			continue
		}
		existing, ok := l.objects[name]
		if !ok {
			l.objects[name] = obj
			l.origins[name] = origin
			continue
		}
		if sameJSON(existing, obj) || (strings.HasSuffix(l.kind, "service") && mergeServers(existing, obj)) {
			continue
		}
		problems = append(problems, fmt.Sprintf("%s: %s %q is defined differently by %s: ignoring both", origin, l.kind, name, l.origins[name]))
		l.clashed[name] = true
		delete(l.objects, name)
	}
	return problems
}

// dropTaken drops what has the name of another service's default, which labels
// can't replace, and returns the problems.
func (l *labelledObjects) dropTaken(isDefault func(name string) bool) []string {
	var problems []string
	for _, name := range sortedObjectKeys(l.objects) {
		if isDefault(name) {
			problems = append(problems, fmt.Sprintf("%s: %s %q is another service's: ignored", l.origins[name], l.kind, name))
			delete(l.objects, name)
		}
	}
	return problems
}

// instanceRouters are the routers that the labels of one instance's services
// define.
type instanceRouters struct {
	instance string
	routers  *labelledObjects
}

// addRouters adds the routers of all instances. A service seen by several
// instances has the same labels in each, but what they leave out (the
// service, the rule...) is each instance's own. Such routers are all kept, as
// NAME-INSTANCE: nothing refers to a router by its name.
func (l *labelledObjects) addRouters(instances []instanceRouters) []string {
	first := make(map[string]interface{})
	differ := make(map[string]bool)
	for _, inst := range instances {
		for name, router := range inst.routers.objects {
			if other, ok := first[name]; !ok {
				first[name] = router
			} else if !sameJSON(other, router) {
				differ[name] = true
			}
		}
	}

	var problems []string
	for _, inst := range instances {
		for _, name := range sortedObjectKeys(inst.routers.objects) {
			unique := name
			if differ[name] {
				unique = name + "-" + inst.instance
			}
			router := map[string]interface{}{unique: inst.routers.objects[name]}
			problems = append(problems, l.add(inst.routers.origins[name], router)...)
		}
	}
	return problems
}

// labelledProtocol collects what labels define for HTTP or for TCP.
type labelledProtocol struct {
	routers, services, middlewares *labelledObjects
}

func newLabelledProtocol(kindPrefix string) *labelledProtocol {
	return &labelledProtocol{
		routers:     newLabelledObjects(kindPrefix + "router"),
		services:    newLabelledObjects(kindPrefix + "service"),
		middlewares: newLabelledObjects(kindPrefix + "middleware"),
	}
}

// add adds what one service's labels define, but for the routers (see
// addRouters).
func (l *labelledProtocol) add(origin string, cfg protocolConfig) []string {
	problems := l.services.add(origin, cfg.services)
	return append(problems, l.middlewares.add(origin, cfg.middlewares)...)
}

// objects returns all of them by kind.
func (l *labelledProtocol) objects() map[string]map[string]interface{} {
	return map[string]map[string]interface{}{
		"routers":     l.routers.objects,
		"services":    l.services.objects,
		"middlewares": l.middlewares.objects,
	}
}

// mergeServers adds b's servers to a, if they are otherwise the same.
func mergeServers(a, b interface{}) bool {
	serviceA, _ := a.(map[string]interface{})
	serviceB, _ := b.(map[string]interface{})
	lbA, _ := serviceA["loadBalancer"].(map[string]interface{})
	lbB, _ := serviceB["loadBalancer"].(map[string]interface{})
	if lbA == nil || lbB == nil {
		return false
	}
	serversA, _ := lbA["servers"].([]interface{})
	serversB, _ := lbB["servers"].([]interface{})

	delete(lbA, "servers")
	delete(lbB, "servers")
	same := sameJSON(a, b)
	lbB["servers"] = serversB
	if !same {
		lbA["servers"] = serversA
		return false
	}

	merged := append([]interface{}(nil), serversA...)
	for _, server := range serversB {
		known := false
		for _, s := range serversA {
			known = known || sameJSON(s, server)
		}
		if !known {
			merged = append(merged, server)
		}
	}
	lbA["servers"] = merged
	return true
}

func sameJSON(a, b interface{}) bool {
	ja, errA := json.Marshal(a)
	jb, errB := json.Marshal(b)
	return errA == nil && errB == nil && string(ja) == string(jb)
}

func subObject(obj map[string]interface{}, key string) map[string]interface{} {
	sub, _ := obj[key].(map[string]interface{})
	return sub
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func sortedObjectKeys(m map[string]interface{}) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
