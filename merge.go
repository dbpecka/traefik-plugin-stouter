package traefik_plugin_stouter

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// This file turns one service's labels into routers, services and
// middlewares, by the rules Traefik's Docker provider follows for a
// container's, and merges those of all services.

// defaultAllowedLabels is what an instance's services may set by default.
var defaultAllowedLabels = []string{"http.routers", "http.services", "http.middlewares"}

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
		if parts[0] != "http" {
			return nil, fmt.Errorf("invalid allowedLabels entry %q: must start with `http.`, or be `none`", p)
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

// httpLabels returns the service's HTTP labels, and the names of those under
// `traefik.` that the plugin doesn't know.
func httpLabels(meta map[string]string) (map[string]string, []string) {
	labels := make(map[string]string)
	var unknown []string
	for key, value := range meta {
		if isHTTPLabel(key) {
			labels[key] = value
		} else if key != metaSchemeKey && strings.HasPrefix(strings.ToLower(key), labelRoot+".") {
			unknown = append(unknown, key)
		}
	}
	sort.Strings(unknown)
	return labels, unknown
}

// labelledConfig is what a service's labels define. A service or a router
// they leave out is given its default, the one a service without labels has.
type labelledConfig struct {
	routers, services, middlewares map[string]interface{}
	defaultRouter                  *Router
	defaultService                 *Service
}

// buildLabelled builds the configuration of a service that has HTTP labels.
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
	http, err := decodeHTTPLabels(labels)
	if err != nil {
		return nil, err
	}
	if at := internalReference(http, "http"); at != "" {
		return nil, fmt.Errorf("%s refers to Traefik's own `@internal` services, which labels may not", at)
	}

	key := defaultKey(inst, svc)
	cfg := &labelledConfig{
		routers:     subObject(http, "routers"),
		services:    subObject(http, "services"),
		middlewares: subObject(http, "middlewares"),
	}

	serviceName := key
	if len(cfg.services) == 0 {
		cfg.defaultService = defaultService(svc)
	}
	for name, v := range cfg.services {
		serviceName = name
		service, _ := v.(map[string]interface{})
		if err := setServer(service, svc); err != nil {
			return nil, fmt.Errorf("service %q in labels: %v", name, err)
		}
	}

	if len(cfg.routers) == 0 {
		// With several services, which to route to is anyone's guess: they
		// are for other services' routers.
		if len(cfg.services) <= 1 {
			router, err := defaultRouter(inst, svc)
			if err != nil {
				return nil, err
			}
			router.Service = serviceName
			cfg.defaultRouter = router
		}
		return cfg, nil
	}

	for _, name := range sortedObjectKeys(cfg.routers) {
		router, _ := cfg.routers[name].(map[string]interface{})
		usesDefaultRule := false
		if rule, _ := router["rule"].(string); rule == "" {
			rule, err := defaultRule(inst, svc)
			if err != nil {
				return nil, err
			}
			router["rule"] = rule
			usesDefaultRule = true
		}
		if service, _ := router["service"].(string); service == "" {
			if len(cfg.services) > 1 {
				return nil, fmt.Errorf("router %q in labels: needs a `service`, as the labels define several", name)
			}
			router["service"] = serviceName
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
	return cfg, nil
}

// setServer points a service from labels at the tunneled one.
func setServer(service map[string]interface{}, svc StouterService) error {
	lb, _ := service["loadBalancer"].(map[string]interface{})
	if lb == nil {
		return fmt.Errorf("needs a loadbalancer")
	}
	servers, _ := lb["servers"].([]interface{})
	if len(servers) == 0 {
		servers = []interface{}{make(map[string]interface{})}
		lb["servers"] = servers
	}
	server, _ := servers[0].(map[string]interface{})
	for _, name := range []string{"url", "port"} {
		if _, ok := server[name]; ok {
			return fmt.Errorf("can't set the server's %s, which stouter assigns", name)
		}
	}
	scheme, _ := server["scheme"].(string)
	delete(server, "scheme")
	server["url"] = serverURL(svc, scheme)
	return nil
}

// internalReference returns where v refers to one of Traefik's own services
// or middlewares (api@internal), if it does. Rules and the like may hold the
// text; only what names another object counts.
func internalReference(v interface{}, path string) string {
	obj, ok := v.(map[string]interface{})
	if !ok {
		return ""
	}
	for _, key := range sortedObjectKeys(obj) {
		at := path + "." + key
		switch key {
		case "plugin":
			continue
		case "service", "serversTransport":
			if s, ok := obj[key].(string); ok && isInternal(s) {
				return at
			}
		case "middlewares":
			if list, ok := obj[key].([]string); ok {
				for _, s := range list {
					if isInternal(s) {
						return at
					}
				}
			}
		}
		if found := internalReference(obj[key], at); found != "" {
			return found
		}
	}
	return ""
}

func isInternal(name string) bool {
	return strings.Contains(strings.ToLower(name), "@internal")
}

// ---------------------------------------------------------------------------
// Merging
// ---------------------------------------------------------------------------

// labelledObjects collects the routers, services or middlewares that labels
// define, by name. Names are as the labels give them, so any service can use
// another's middleware, and two can clash.
type labelledObjects struct {
	kind    string // `router`, ...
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
		if sameJSON(existing, obj) || (l.kind == "service" && mergeServers(existing, obj)) {
			continue
		}
		problems = append(problems, fmt.Sprintf("%s: %s %q is defined differently by %s: ignoring both", origin, l.kind, name, l.origins[name]))
		l.clashed[name] = true
		delete(l.objects, name)
	}
	return problems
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
