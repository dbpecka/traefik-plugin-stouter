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

// ignoredLabels are the parts of `traefik.` that Traefik's Docker provider
// knows and the plugin doesn't.
var ignoredLabels = map[string]bool{"udp": true, "docker": true, "swarm": true}

// routingLabels returns the service's HTTP and TCP labels, and the names of
// those that the plugin leaves to Traefik's other providers. Any other label
// (traefik.https.routers..., traefik.enabled) is an error, as it must have
// been meant for the plugin.
func routingLabels(meta map[string]string) (map[string]string, []string, error) {
	labels := make(map[string]string)
	var ignored []string
	for _, key := range sortedKeys(meta) {
		if isRoutingLabel(key) {
			labels[key] = meta[key]
			continue
		}
		lower := strings.ToLower(strings.TrimSpace(key))
		if strings.EqualFold(key, metaSchemeKey) || strings.EqualFold(key, enableKey) || !strings.HasPrefix(lower, labelRoot+".") {
			continue
		}
		if !ignoredLabels[strings.Split(lower, ".")[1]] {
			return nil, nil, fmt.Errorf("label %q: no such label: is it misspelt?", key)
		}
		ignored = append(ignored, key)
	}
	return labels, ignored, nil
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
	for _, middlewares := range []map[string]interface{}{cfg.http.middlewares, cfg.tcp.middlewares} {
		if err := checkMiddlewares(middlewares); err != nil {
			return nil, err
		}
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

// checkMiddlewares checks that each is one thing: Traefik refuses one that is
// several, or none (compress=false).
func checkMiddlewares(middlewares map[string]interface{}) error {
	for _, name := range sortedObjectKeys(middlewares) {
		types := 0
		middleware := asObject(middlewares[name])
		for _, conf := range middleware {
			if conf != nil {
				types++
			}
		}
		if plugins := asObject(middleware["plugin"]); len(plugins) > 1 {
			types = len(plugins)
		}
		if types != 1 {
			return fmt.Errorf("middleware %q in labels: must have one type, not %d", name, types)
		}
		tap := asObject(middleware["tap"])
		for _, of := range []struct {
			name string
			conf map[string]interface{}
		}{
			{"errors", asObject(middleware["errors"])}, {"tap.request", asObject(tap["request"])}, {"tap.response", asObject(tap["response"])},
		} {
			if of.conf != nil && asString(of.conf["service"]) == "" {
				return fmt.Errorf("middleware %q in labels: needs a service, in %s.service", name, of.name)
			}
		}
	}
	return nil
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
		service := asObject(cfg.http.services[name])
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
		router := asObject(cfg.http.routers[name])
		usesDefaultRule := false
		if rule := asString(router["rule"]); rule == "" {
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
		service := asObject(cfg.tcp.services[name])
		server, err := firstServer(service)
		if err != nil {
			return fmt.Errorf("TCP service %q in labels: %v", name, err)
		}
		server["address"] = svc.Address
	}

	for _, name := range sortedObjectKeys(cfg.tcp.routers) {
		router := asObject(cfg.tcp.routers[name])
		if rule := asString(router["rule"]); rule == "" {
			return fmt.Errorf("TCP router %q in labels: needs a `rule`, such as HostSNI(`*`)", name)
		}
		// No default for this one: on an entrypoint that serves HTTP, a rule
		// for any connection would take over all of it.
		if entryPoints := asStrings(router["entryPoints"]); len(entryPoints) == 0 {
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
	if service := asString(router["service"]); service != "" {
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
	lb := asObject(service["loadBalancer"])
	if lb == nil {
		return nil, fmt.Errorf("needs a loadbalancer")
	}
	servers := asList(lb["servers"])
	if len(servers) == 0 {
		servers = []interface{}{make(map[string]interface{})}
		lb["servers"] = servers
	}
	server := asObject(servers[0])
	// Stouter's address has only the service, and next to it on Traefik's
	// machine are others.
	if check := asObject(lb["healthCheck"]); check != nil {
		if _, ok := check["port"]; ok {
			return nil, fmt.Errorf("can't set the health check's port: only the service's own can be reached")
		}
	}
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
	scheme := asString(server["scheme"])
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

// Names are as the labels give them, so any service can use another's
// middleware, and two can clash. A service is routed only if all that its
// labels define is its own, and all that they use is there. Without that,
// Traefik would drop just the router concerned, and what it protected (say
// /admin, with authentication) could be reached by another that matches.

// builtService is a service to be routed, and what is to be routed for it.
type builtService struct {
	provider string // The plugin's name in Traefik.
	instance string
	origin   string // For messages.
	key      string // The name of its default router and service.
	cfg      *labelledConfig
	stale    bool // Its instance didn't answer: this is what it said last.
	dropped  bool
}

// object is a router, service or middleware that labels define or use.
type object struct {
	kind string // `router`, `TCP router`, ...
	name string
}

// labelledKind is all those of one kind that a service's labels define.
type labelledKind struct {
	kind    string
	objects map[string]interface{}
}

func (s *builtService) labelled() []labelledKind {
	return []labelledKind{
		{"router", s.cfg.http.routers},
		{"service", s.cfg.http.services},
		{"middleware", s.cfg.http.middlewares},
		{"TCP router", s.cfg.tcp.routers},
		{"TCP service", s.cfg.tcp.services},
		{"TCP middleware", s.cfg.tcp.middlewares},
	}
}

// defaults returns what the service has by default, not by labels.
func (s *builtService) defaults() []object {
	var objects []object
	if s.cfg.defaultRouter != nil {
		objects = append(objects, object{"router", s.key})
	}
	if s.cfg.defaultService != nil {
		objects = append(objects, object{"service", s.key})
	}
	if s.cfg.defaultTCPService != nil {
		objects = append(objects, object{"TCP service", s.key})
	}
	return objects
}

// Things that labels can use but not define: they are other providers'.
const (
	kindTLSOptions = "TLS options"
	kindTransport  = "servers transport"
)

// uses returns what the service's labels refer to, but for other providers'.
func (s *builtService) uses() []object {
	var used []object
	for _, of := range s.labelled() {
		for _, name := range sortedObjectKeys(of.objects) {
			for _, ref := range s.references(of.kind, asObject(of.objects[name])) {
				if !strings.Contains(ref.name, "@") {
					used = append(used, ref)
				}
			}
		}
	}
	return used
}

// references returns what one router, service or middleware refers to. Other
// providers' have an @ in their name; the plugin's own don't.
func (s *builtService) references(kind string, obj map[string]interface{}) []object {
	var refs []object
	add := func(kind string, value interface{}) {
		names := asStrings(value)
		if name := asString(value); name != "" {
			names = []string{name}
		}
		for _, name := range names {
			if s.provider != "" {
				name = strings.TrimSuffix(name, "@"+s.provider)
			}
			if kind == kindTLSOptions && name == "default" {
				continue // Traefik's.
			}
			if name != "" {
				refs = append(refs, object{kind, name})
			}
		}
	}
	switch kind {
	case "router", "TCP router":
		protocol := strings.TrimSuffix(kind, "router")
		add(protocol+"middleware", obj["middlewares"])
		add(protocol+"service", obj["service"])
		add(kindTLSOptions, subObject(obj, "tls")["options"])
	case "service", "TCP service":
		add("middleware", obj["middlewares"]) // TCP ones have none.
		add(kindTransport, subObject(obj, "loadBalancer")["serversTransport"])
	case "middleware":
		add("middleware", subObject(obj, "chain")["middlewares"])
		add("service", subObject(obj, "errors")["service"])
		add("service", subObject(subObject(obj, "tap"), "request")["service"])
		add("service", subObject(subObject(obj, "tap"), "response")["service"])
	}
	return refs
}

// dropConflicting marks the services that can't be routed beside the others
// as dropped, and returns why.
func dropConflicting(services []*builtService) []string {
	var problems []string
	drop := func(s *builtService, format string, args ...interface{}) {
		s.dropped = true
		problems = append(problems, fmt.Sprintf("%s: not routed: %s", s.origin, fmt.Sprintf(format, args...)))
	}

	// Labels can't replace what another service has by default.
	defaults := make(map[object]*builtService)
	for _, s := range services {
		for _, o := range s.defaults() {
			owner := defaults[o]
			if owner == nil {
				defaults[o] = s
				continue
			}
			// Service b-c of instance a, and c of a-b.
			for _, pair := range [][]*builtService{{owner, s}, {s, owner}} {
				if !pair[0].dropped {
					drop(pair[0], "%s is named %s too", pair[1].origin, s.key)
				}
			}
		}
	}
	for _, s := range services {
		for _, of := range s.labelled() {
			for _, name := range sortedObjectKeys(of.objects) {
				if owner := defaults[object{of.kind, name}]; owner != nil && owner != s && !s.dropped {
					drop(s, "%s %q in its labels is another service's", of.kind, name)
				}
			}
		}
	}

	// One defined in two ways: neither can be told to be right. Not so for
	// routers of two instances (see mergeRouters).
	type definition struct {
		json string
		by   *builtService
	}
	scoped := func(s *builtService, kind, name string) object {
		if strings.HasSuffix(kind, "router") {
			return object{kind + " of " + s.instance, name}
		}
		return object{kind, name}
	}
	first := make(map[object]definition)
	other := make(map[object]definition) // The first that isn't like it.
	const differs = "%s %q in its labels is defined differently by %s"
	eachDefinition := func(stale bool, do func(s *builtService, kind, name string, o object, json string)) {
		for _, s := range services {
			if s.stale != stale {
				continue
			}
			for _, of := range s.labelled() {
				for _, name := range sortedObjectKeys(of.objects) {
					if !s.dropped {
						do(s, of.kind, name, scoped(s, of.kind, name), definitionJSON(of.objects[name]))
					}
				}
			}
		}
	}
	// What an instance that doesn't answer said last mustn't get in the way of
	// what the others say now.
	for _, stale := range []bool{false, true} {
		if stale {
			eachDefinition(stale, func(s *builtService, kind, name string, o object, json string) {
				if known, ok := first[o]; ok && (known.json != json || other[o].by != nil) {
					drop(s, differs+", and its instance doesn't answer", kind, name, known.by.origin)
				}
			})
		}
		eachDefinition(stale, func(s *builtService, kind, name string, o object, json string) {
			if known, ok := first[o]; !ok {
				first[o] = definition{json, s}
			} else if _, ok := other[o]; !ok && known.json != json {
				other[o] = definition{json, s}
			}
		})
		eachDefinition(stale, func(s *builtService, kind, name string, o object, json string) {
			if clash, ok := other[o]; ok {
				if first[o].json != json {
					clash = first[o]
				}
				drop(s, differs, kind, name, clash.by.origin)
			}
		})
	}

	checkReferences(services, drop)

	// What uses something that isn't there goes, then what used that...
	defined := make(map[object]int)
	users := make(map[object][]*builtService)
	definitions := func(s *builtService) []object {
		objects := s.defaults()
		for _, of := range s.labelled() {
			for _, name := range sortedObjectKeys(of.objects) {
				objects = append(objects, object{of.kind, name})
			}
		}
		return objects
	}
	for _, s := range services {
		if !s.dropped {
			for _, o := range definitions(s) {
				defined[o]++
			}
		}
	}
	dropUser := func(s *builtService, o object) {
		if o.kind == kindTLSOptions || o.kind == kindTransport {
			drop(s, "its labels use the %s %q, which labels can't define: say whose it is, as in %s@file", o.kind, o.name, o.name)
		} else {
			drop(s, "its labels use the %s %q, which no service that is routed defines", o.kind, o.name)
		}
	}
	var queue []*builtService
	for _, s := range services {
		if s.dropped {
			continue
		}
		for _, o := range s.uses() {
			users[o] = append(users[o], s)
			if defined[o] == 0 && !s.dropped {
				dropUser(s, o)
				queue = append(queue, s)
			}
		}
	}
	for len(queue) > 0 {
		gone := queue[0]
		queue = queue[1:]
		for _, o := range definitions(gone) {
			defined[o]--
			if defined[o] > 0 {
				continue
			}
			for _, s := range users[o] {
				if !s.dropped {
					dropUser(s, o)
					queue = append(queue, s)
				}
			}
		}
	}
	return problems
}

// maxReferences is how much a router can use: its middlewares, those of the
// chains among them, and so on. Each is built as often as it is referred to,
// and chains of two chains of two... would keep Traefik busy forever.
const maxReferences = 100

// checkReferences drops the services that define what refers to itself in the
// end, such as a chain of middlewares in itself, which Traefik refuses, or
// what refers to too much.
func checkReferences(services []*builtService, drop func(*builtService, string, ...interface{})) {
	open := make(map[object]int)       // How many of what it refers to may be circular.
	users := make(map[object][]object) // What refers to it, as often as it does.
	size := make(map[object]int)       // How much it refers to, directly or not.
	for _, s := range services {
		if s.dropped {
			continue
		}
		for _, of := range s.labelled() {
			for _, name := range sortedObjectKeys(of.objects) {
				o := object{of.kind, name}
				if _, ok := open[o]; ok {
					continue // The same, of another service.
				}
				refs := s.references(of.kind, asObject(of.objects[name]))
				open[o] = len(refs)
				for _, ref := range refs {
					users[ref] = append(users[ref], o)
				}
			}
		}
	}

	// Those that labels don't define, or that refer to nothing open, aren't.
	var closed []object
	for ref := range users {
		if _, ok := open[ref]; !ok {
			closed = append(closed, ref)
		}
	}
	for o, refs := range open {
		if refs == 0 {
			closed = append(closed, o)
		}
	}
	for len(closed) > 0 {
		o := closed[0]
		closed = closed[1:]
		for _, user := range users[o] {
			if size[user] <= maxReferences { // Or it could overflow.
				size[user] += 1 + size[o]
			}
			open[user]--
			if open[user] == 0 {
				closed = append(closed, user)
			}
		}
	}

	for _, s := range services {
		if s.dropped {
			continue
		}
		// Routers last: they but refer to what is wrong.
		kinds := s.labelled()
		for i := len(kinds) - 1; i >= 0; i-- {
			of := kinds[i]
			for _, name := range sortedObjectKeys(of.objects) {
				o := object{of.kind, name}
				if s.dropped {
					break
				}
				if open[o] > 0 {
					drop(s, "%s %q in its labels refers to itself, or to one that does", of.kind, name)
				} else if size[o] > maxReferences {
					drop(s, "%s %q in its labels refers to more than %d middlewares and services, with what those refer to", of.kind, name, maxReferences)
				}
			}
		}
	}
}

// definitionJSON is a comparable form of what labels define. Of a service it
// leaves out the servers: those that differ only in them are merged.
func definitionJSON(obj interface{}) string {
	m := asObject(obj)
	if lb := subObject(m, "loadBalancer"); lb["servers"] != nil {
		servers := lb["servers"]
		delete(lb, "servers")
		defer func() { lb["servers"] = servers }()
	}
	return toJSON(obj)
}

// mergeObjects merges what the services' labels define of one kind, by name.
// Those of one name are alike (see dropConflicting), but for the servers.
func mergeObjects(services []*builtService, kind string) map[string]interface{} {
	merged := make(map[string]interface{})
	for _, s := range services {
		for _, of := range s.labelled() {
			if s.dropped || of.kind != kind {
				continue
			}
			for name, obj := range of.objects {
				if existing, ok := merged[name]; ok {
					addServers(existing, obj)
				} else {
					merged[name] = obj
				}
			}
		}
	}
	return merged
}

// mergeRouters is mergeObjects for routers. A service seen by several
// instances has the same labels in each, but what they leave out (the
// service, the rule...) is each instance's own. Such routers are all kept, as
// NAME-INSTANCE: nothing refers to a router by its name.
func mergeRouters(services []*builtService, kind string) map[string]interface{} {
	first := make(map[string]string)
	differ := make(map[string]bool)
	taken := make(map[string]bool)
	for _, s := range services {
		if s.dropped {
			continue
		}
		for _, o := range s.defaults() {
			taken[o.name] = true
		}
		for _, of := range s.labelled() {
			if of.kind != kind {
				continue
			}
			for name, router := range of.objects {
				taken[name] = true
				if known, ok := first[name]; !ok {
					first[name] = toJSON(router)
				} else if known != toJSON(router) {
					differ[name] = true
				}
			}
		}
	}

	merged := make(map[string]interface{})
	renamed := make(map[object]string)
	for _, s := range services {
		for _, of := range s.labelled() {
			if s.dropped || of.kind != kind {
				continue
			}
			for _, name := range sortedObjectKeys(of.objects) {
				unique := name
				if differ[name] {
					// Two services of an instance may share a router.
					id := object{s.instance, name}
					if renamed[id] == "" {
						unique = name + "-" + s.instance
						for taken[unique] {
							unique += "-" + s.instance
						}
						taken[unique] = true
						renamed[id] = unique
					}
					unique = renamed[id]
				}
				merged[unique] = of.objects[name]
			}
		}
	}
	return merged
}

// addServers adds b's servers to a, a service that is otherwise the same.
func addServers(a, b interface{}) {
	serviceA := asObject(a)
	serviceB := asObject(b)
	lbA, lbB := subObject(serviceA, "loadBalancer"), subObject(serviceB, "loadBalancer")
	if lbA == nil || lbB == nil {
		return
	}
	serversA := asList(lbA["servers"])
	serversB := asList(lbB["servers"])
	merged := append([]interface{}(nil), serversA...)
	for _, server := range serversB {
		known := false
		for _, s := range serversA {
			known = known || toJSON(s) == toJSON(server)
		}
		if !known {
			merged = append(merged, server)
		}
	}
	lbA["servers"] = merged
}

func toJSON(v interface{}) string {
	data, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprintf("error: %v", err)
	}
	return string(data)
}

func subObject(obj map[string]interface{}, key string) map[string]interface{} {
	return asObject(obj[key])
}

// These return v if it is of their type, or else nothing. Use them rather
// than `x, _ := v.(T)`: in a loop, Yaegi (v0.16) leaves in x what it had the
// last time around if v isn't a T.

func asObject(v interface{}) map[string]interface{} {
	if m, ok := v.(map[string]interface{}); ok {
		return m
	}
	return nil
}

func asList(v interface{}) []interface{} {
	if l, ok := v.([]interface{}); ok {
		return l
	}
	return nil
}

func asStrings(v interface{}) []string {
	if l, ok := v.([]string); ok {
		return l
	}
	return nil
}

func asString(v interface{}) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func asInt(v interface{}) int64 {
	if i, ok := v.(int64); ok {
		return i
	}
	return 0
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
