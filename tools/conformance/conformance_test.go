// Package conformance checks the plugin against Traefik itself: run by
// Traefik's plugin loader, on each interpreter it has, the plugin must make of
// labels what Traefik's own decoder makes of them.
package conformance

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	ptypes "github.com/traefik/paerser/types"
	"github.com/traefik/traefik/v3/pkg/config/dynamic"
	"github.com/traefik/traefik/v3/pkg/config/label"
	"github.com/traefik/traefik/v3/pkg/plugins"
	"github.com/traefik/traefik/v3/pkg/safe"
	"gopkg.in/yaml.v3"
)

const (
	module  = "github.com/dbpecka/traefik-plugin-stouter"
	address = "127.0.0.1:4000"
)

type service struct {
	Name    string            `json:"name"`
	Port    int               `json:"port"`
	Address string            `json:"address"`
	Domains []string          `json:"domains"`
	Meta    map[string]string `json:"meta"`
}

// runPlugin has Traefik load the plugin and returns the configuration Traefik
// gets from it for services. More options are added to the plugin instance's.
func runPlugin(t *testing.T, runtime string, services []service, more map[string]any) *dynamic.Configuration {
	t.Helper()

	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(services)
	}))
	t.Cleanup(api.Close)

	// Traefik looks for local plugins in its working directory.
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	link := filepath.Join(dir, "plugins-local", "src", module)
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(root, link); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)

	local := map[string]plugins.LocalDescriptor{"stouter": {ModuleName: module}}
	if err := plugins.SetupLocalPlugins(local); err != nil {
		t.Fatal(err)
	}
	builder, err := plugins.NewBuilder(nil, nil, local, runtime)
	if err != nil {
		t.Fatal(err)
	}
	instance := map[string]any{
		"name": "home", "endpoint": api.URL, "ruleTemplate": "Host(`{{ .Name }}.test`)",
		"defaultEntryPoints": []any{"websecure"}, "certResolver": "le",
	}
	maps.Copy(instance, more)
	provider, err := builder.BuildProvider("stouter", map[string]any{
		"pollInterval": "20s", "instances": []any{instance},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := provider.Init(); err != nil {
		t.Fatal(err)
	}

	pool := safe.NewPool(context.Background())
	t.Cleanup(pool.Stop)
	messages := make(chan dynamic.Message, 1)
	if err := provider.Provide(messages, pool); err != nil {
		t.Fatal(err)
	}
	select {
	case msg := <-messages:
		return msg.Configuration
	case <-time.After(30 * time.Second):
		t.Fatal("the plugin sent no configuration")
		return nil
	}
}

// labelCase is a set of labels, of a service of its own. NAME in them stands
// for a name no other case uses.
type labelCase map[string]string

// settings returns a label for every setting of struct type t that labels can
// reach, and for each struct that can be turned on or off, both.
func settings(t *testing.T, st reflect.Type, prefix string) []labelCase {
	t.Helper()
	var cases []labelCase
	one := func(name, value string) { cases = append(cases, labelCase{name: value}) }

	for i := range st.NumField() {
		f := st.Field(i)
		if !f.IsExported() || f.Tag.Get("label") == "-" {
			continue
		}
		ft := deref(f.Type)
		if f.Anonymous {
			cases = append(cases, settings(t, ft, prefix)...)
			continue
		}
		path := prefix + "." + strings.ToLower(f.Name)
		if strings.HasSuffix(path, ".healthcheck.port") {
			continue // The plugin refuses it.
		}
		if name := f.Tag.Get("label-slice-as-struct"); name != "" {
			cases = append(cases, settings(t, deref(ft.Elem()), prefix+"."+name)...)
			continue
		}
		if f.Tag.Get("label") == "allowEmpty" && ft.Kind() == reflect.Struct {
			one(path, "true")
			one(path, "")
			one(path, "false")
		}

		switch {
		case ft == reflect.TypeFor[ptypes.Duration]():
			one(path, "90s")
			one(path, "7") // Seconds.
		case ft.Kind() == reflect.Struct:
			cases = append(cases, settings(t, ft, path)...)
		case slices.Contains([]string{"Service", "ServersTransport", "Options"}, f.Name) && ft.Kind() == reflect.String:
			one(path, "a@file") // The plugin refuses those that aren't there.
			one(path, "")
		case f.Name == "Middlewares" && ft.Kind() == reflect.Slice:
			one(path, "a@file, b@file,c@file")
			one(path, "")
		case strings.HasSuffix(path, ".server.scheme"):
			one(path, "h2c") // The plugin refuses those Traefik doesn't know.
			one(path, "")
		case ft.Kind() == reflect.String:
			one(path, "text, with a comma")
			one(path, "")
		case ft.Kind() == reflect.Bool:
			one(path, "true")
			one(path, "false")
		case ft.Kind() == reflect.Int, ft.Kind() == reflect.Int64:
			one(path, "42")
			one(path, "0")
		case ft.Kind() == reflect.Slice && ft.Elem().Kind() == reflect.String:
			one(path, "a, b,c")
			one(path, "")
		case ft.Kind() == reflect.Slice:
			elem := settings(t, deref(ft.Elem()), path+"[0]")
			cases = append(cases, elem...)
			cases = append(cases, both(elem, settings(t, deref(ft.Elem()), path+"[1]")))
		case ft.Kind() == reflect.Map && ft.Elem().Kind() == reflect.String:
			cases = append(cases, labelCase{path + ".X-One": "1", path + ".dotted.name": "2"})
		case ft.Kind() == reflect.Map && ft.Elem().Kind() == reflect.Int:
			cases = append(cases, labelCase{path + ".404": "200", path + ".500-503": "500"})
		case ft.Kind() == reflect.Map && ft.Elem().Kind() == reflect.Map:
			cases = append(cases, labelCase{
				path + ".one.text": "x", path + ".one.deep.er": "true", path + ".one.list[0].a": "1",
				path + ".one.list[1].a": "2", path + ".one.names[0]": "n",
			})
		default:
			t.Fatalf("%s: no sample for %s", path, ft)
		}
	}
	return cases
}

// both is every label of a and b in one case.
func both(a, b []labelCase) labelCase {
	all := labelCase{}
	for _, cases := range [][]labelCase{a, b} {
		for _, c := range cases {
			for name, value := range c {
				if _, ok := all[name]; !ok { // The first sample is the fullest.
					all[name] = value
				}
			}
		}
	}
	return all
}

func deref(t reflect.Type) reflect.Type {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	return t
}

func TestLabelsDecodeAsInTraefik(t *testing.T) {
	routers := settings(t, reflect.TypeFor[dynamic.Router](), "traefik.http.routers.NAME")
	services := settings(t, reflect.TypeFor[dynamic.Service](), "traefik.http.services.NAME")
	middlewares := settings(t, reflect.TypeFor[dynamic.Middleware](), "traefik.http.middlewares.NAME")

	for _, c := range services {
		// A service needs one, for the plugin as for Docker's provider.
		if !strings.Contains(fmt.Sprint(c), ".loadbalancer.") {
			c["traefik.http.services.NAME.loadbalancer.passhostheader"] = "true"
		}
	}

	tcpRouters := settings(t, reflect.TypeFor[dynamic.TCPRouter](), "traefik.tcp.routers.NAME")
	tcpServices := settings(t, reflect.TypeFor[dynamic.TCPService](), "traefik.tcp.services.NAME")
	tcpMiddlewares := settings(t, reflect.TypeFor[dynamic.TCPMiddleware](), "traefik.tcp.middlewares.NAME")
	for _, c := range tcpRouters {
		// These have no default.
		for _, name := range []string{"rule", "entrypoints"} {
			if key := "traefik.tcp.routers.NAME." + name; c[key] == "" {
				c[key] = "x"
			}
		}
	}

	// A middleware can have but one type, and must.
	byType := map[string][]labelCase{}
	for _, c := range append(middlewares, tcpMiddlewares...) {
		// These must refer to a service.
		for _, of := range []string{".errors", ".tap.request", ".tap.response"} {
			key := "traefik.http.middlewares.NAME" + of + ".service"
			if strings.Contains(fmt.Sprint(c), of+".") && c[key] == "" {
				c[key] = "a@file"
			}
		}
		var kind string
		off := false
		for name, value := range c {
			parts := strings.Split(name, ".")
			kind = strings.Join(parts[:5], ".")
			off = len(parts) == 5 && value == "false"
		}
		if !off {
			byType[kind] = append(byType[kind], c)
		}
	}

	var cases []labelCase
	kinds := [][]labelCase{routers, services, tcpRouters, tcpServices}
	for _, name := range slices.Sorted(maps.Keys(byType)) {
		kinds = append(kinds, byType[name])
	}
	for _, kind := range kinds {
		cases = append(cases, kind...)
		cases = append(cases, both(kind, nil))
	}
	limits, tcpLimits := byType["traefik.http.middlewares.NAME.ratelimit"], byType["traefik.tcp.middlewares.NAME.ipallowlist"]
	if len(byType) != 30 || len(limits) == 0 || len(tcpLimits) == 0 {
		t.Fatalf("types of middlewares: %v", slices.Sorted(maps.Keys(byType)))
	}
	cases = append(cases, both(append(routers, services...), limits),
		both(append(tcpRouters, tcpServices...), tcpLimits),
		both(append(append(tcpRouters, tcpServices...), tcpLimits...), append(append(routers, services...), limits...)),
		labelCase{ // As people write them.
			"traefik.HTTP.Routers.NAME.Rule":                                      "Host(`a.test`) && PathPrefix(`/v1`)",
			"traefik.http.routers.NAME.middlewares":                               "NAME,auth@file",
			"traefik.http.middlewares.NAME.RateLimit.average":                     "50",
			"traefik.http.middlewares.NAME.ratelimit.sourcecriterion.requesthost": "true",
			"traefik.http.services.NAME.loadBalancer.sticky.cookie.name":          "c",
		})

	var tested []labelCase
	var stouter []service
	for _, c := range cases {
		name := fmt.Sprintf("c%d", len(tested))
		labels := labelCase{}
		for key, value := range c {
			lower := strings.ToLower(key)
			if strings.HasSuffix(lower, ".server.url") || strings.HasSuffix(lower, ".server.port") {
				continue // Stouter's to say: the plugin refuses them.
			}
			labels[strings.ReplaceAll(key, "NAME", name)] = strings.ReplaceAll(value, "NAME", name)
		}
		if len(labels) == 0 {
			continue
		}
		tested = append(tested, labels)
		stouter = append(stouter, service{Name: name, Port: 4000, Address: address, Meta: labels})
	}
	t.Logf("%d sets of labels", len(tested))

	for _, runtime := range []string{plugins.YaegiV1, plugins.YaegiV2} {
		t.Run(runtime, func(t *testing.T) {
			got := runPlugin(t, runtime, stouter, nil)
			for i, labels := range tested {
				name := fmt.Sprintf("c%d", i)
				conf, err := label.DecodeConfiguration(labels)
				if err != nil {
					t.Fatalf("%v: Traefik: %v", labels, err)
				}
				http, tcp := asProvided(conf.HTTP, name, labels), tcpAsProvided(conf.TCP, name)
				compare(t, labels, "router", http.Routers[name], got.HTTP.Routers[name])
				compare(t, labels, "service", http.Services[name], got.HTTP.Services[name])
				compare(t, labels, "middleware", http.Middlewares[name], got.HTTP.Middlewares[name])
				compare(t, labels, "TCP router", tcp.Routers[name], got.TCP.Routers[name])
				compare(t, labels, "TCP service", tcp.Services[name], got.TCP.Services[name])
				compare(t, labels, "TCP middleware", tcp.Middlewares[name], got.TCP.Middlewares[name])

				// The defaults, `stouter-home-NAME`, are there when needed.
				isTCP := len(tcp.Routers)+len(tcp.Services) > 0
				isHTTP := !isTCP || len(http.Routers)+len(http.Services)+len(http.Middlewares) > 0
				_, router := got.HTTP.Routers["stouter-home-"+name]
				_, service := got.HTTP.Services["stouter-home-"+name]
				_, tcpService := got.TCP.Services["stouter-home-"+name]
				if router != (isHTTP && len(http.Routers) == 0) || service != (isHTTP && len(http.Services) == 0) ||
					tcpService != (isTCP && len(tcp.Services) == 0) {
					t.Errorf("labels %v: default router %v, service %v, TCP service %v", labels, router, service, tcpService)
				}
			}
		})
	}
}

// asProvided fills in what labels leave out as the plugin should.
func asProvided(http *dynamic.HTTPConfiguration, name string, labels labelCase) *dynamic.HTTPConfiguration {
	for _, s := range http.Services {
		if len(s.LoadBalancer.Servers) == 0 {
			s.LoadBalancer.Servers = []dynamic.Server{{}}
		}
		server := &s.LoadBalancer.Servers[0]
		if server.Scheme == "" {
			server.Scheme = "http"
		}
		server.URL, server.Scheme = server.Scheme+"://"+address, ""
	}
	for _, r := range http.Routers {
		if r.Rule == "" {
			r.Rule = "Host(`" + name + ".test`)"
		}
		if r.Service == "" {
			r.Service = "stouter-home-" + name
			if len(http.Services) > 0 {
				r.Service = name
			}
		}
		if r.EntryPoints == nil {
			r.EntryPoints = []string{"websecure"}
		}
		if _, off := labels["traefik.http.routers."+name+".tls"]; r.TLS == nil && !off {
			r.TLS = &dynamic.RouterTLSConfig{CertResolver: "le"}
		}
	}
	return http
}

func tcpAsProvided(tcp *dynamic.TCPConfiguration, name string) *dynamic.TCPConfiguration {
	for _, s := range tcp.Services {
		if len(s.LoadBalancer.Servers) == 0 {
			s.LoadBalancer.Servers = []dynamic.TCPServer{{}}
		}
		s.LoadBalancer.Servers[0].Address = address
	}
	for _, r := range tcp.Routers {
		if r.Service == "" {
			r.Service = "stouter-home-" + name
			if len(tcp.Services) > 0 {
				r.Service = name
			}
		}
	}
	return tcp
}

func compare(t *testing.T, labels labelCase, kind string, want, got any) {
	t.Helper()
	if !reflect.DeepEqual(want, got) {
		w, _ := json.Marshal(want)
		g, _ := json.Marshal(got)
		t.Errorf("labels %v:\n %s, by Traefik: %s\n %s, by the plugin: %s", labels, kind, w, kind, g)
	}
}

// Services without labels keep the names, and all else, they had before the
// plugin knew labels.
func TestWithoutLabels(t *testing.T) {
	for _, runtime := range []string{plugins.YaegiV1, plugins.YaegiV2} {
		t.Run(runtime, func(t *testing.T) {
			got := runPlugin(t, runtime, []service{
				{Name: "plain", Address: address},
				{Name: "grpc", Address: address, Domains: []string{"g.test", "h.test"}, Meta: map[string]string{"traefik.scheme": "h2c", "owner": "me"}},
			}, nil)
			b, err := json.Marshal(got.HTTP)
			if err != nil {
				t.Fatal(err)
			}
			want := `{"routers":{` +
				`"stouter-home-grpc":{"entryPoints":["websecure"],"service":"stouter-home-grpc","rule":"Host(` + "`g.test`) || Host(`h.test`" + `)","tls":{"certResolver":"le","domains":[{"main":"g.test","sans":["h.test"]}]}},` +
				`"stouter-home-plain":{"entryPoints":["websecure"],"service":"stouter-home-plain","rule":"Host(` + "`plain.test`" + `)","tls":{"certResolver":"le"}}},` +
				`"services":{` +
				`"stouter-home-grpc":{"loadBalancer":{"servers":[{"url":"h2c://` + address + `"}],"passHostHeader":null}},` +
				`"stouter-home-plain":{"loadBalancer":{"servers":[{"url":"http://` + address + `"}],"passHostHeader":null}}}}`
			if got.TCP != nil {
				t.Errorf("TCP: %v", got.TCP)
			}
			if string(b) != want {
				t.Errorf("got  %s\nwant %s", b, want)
			}
		})
	}
}

// Options must survive Traefik's decoding of its static configuration, where
// a flag or an environment variable gives a string.
func TestExposedByDefault(t *testing.T) {
	services := []service{
		{Name: "plain", Address: address},
		{Name: "on", Address: address, Meta: map[string]string{"traefik.enable": "true"}},
		{Name: "off", Address: address, Meta: map[string]string{"traefik.enable": "false"}},
	}
	for _, runtime := range []string{plugins.YaegiV1, plugins.YaegiV2} {
		for value, want := range map[any]string{nil: "on,plain", true: "on,plain", false: "on", "false": "on"} {
			t.Run(fmt.Sprintf("%s %T %v", runtime, value, value), func(t *testing.T) {
				options := map[string]any{}
				if value != nil {
					options["exposedByDefault"] = value
				}
				got := runPlugin(t, runtime, services, options)
				var names []string
				for name := range got.HTTP.Routers {
					names = append(names, strings.TrimPrefix(name, "stouter-home-"))
				}
				slices.Sort(names)
				if strings.Join(names, ",") != want {
					t.Errorf("routed: %v, want %s", names, want)
				}
			})
		}
	}
}

// Traefik ignores a configuration whose maps are all nil, and would keep the
// routes there were.
func TestNothingRouted(t *testing.T) {
	for _, runtime := range []string{plugins.YaegiV1, plugins.YaegiV2} {
		t.Run(runtime, func(t *testing.T) {
			got := runPlugin(t, runtime, []service{{Name: "off", Address: address, Meta: map[string]string{"traefik.enable": "false"}}}, nil)
			if got.HTTP == nil || got.HTTP.Routers == nil || len(got.HTTP.Routers) != 0 {
				t.Errorf("Traefik would ignore %+v", got.HTTP)
			}
		})
	}
}

// The plugin must know its own name in Traefik to tell its middlewares from
// other providers'.
func TestReferenceToItself(t *testing.T) {
	for _, runtime := range []string{plugins.YaegiV1, plugins.YaegiV2} {
		t.Run(runtime, func(t *testing.T) {
			got := runPlugin(t, runtime, []service{
				{Name: "a", Address: address, Meta: map[string]string{"traefik.http.routers.a.middlewares": "gone@plugin-stouter"}},
				{Name: "b", Address: address, Meta: map[string]string{"traefik.http.routers.b.middlewares": "gone@file"}},
			}, nil)
			if len(got.HTTP.Routers) != 1 || got.HTTP.Routers["b"] == nil {
				t.Errorf("routers: %v", got.HTTP.Routers)
			}
		})
	}
}

// The plugin catalog shows the manifest's test data as how to configure the
// plugin. Traefik ignores options that are misplaced.
func TestManifestTestData(t *testing.T) {
	data, err := os.ReadFile("../../.traefik.yml")
	if err != nil {
		t.Fatal(err)
	}
	var manifest plugins.Manifest
	if err := yaml.Unmarshal(data, &manifest); err != nil {
		t.Fatal(err)
	}
	instances, _ := manifest.TestData["instances"].([]any)
	if manifest.Import != module || len(manifest.TestData) != 2 || manifest.TestData["pollInterval"] == nil || len(instances) != 1 {
		t.Fatalf("%+v", manifest)
	}
	options, _ := instances[0].(map[string]any)
	delete(options, "endpoint")
	got := runPlugin(t, plugins.YaegiV1, []service{{Name: "a", Address: address}}, options)
	router := got.HTTP.Routers["stouter-home-a"]
	if router == nil || router.Rule != "Host(`a.stouter.local`)" || !slices.Equal(router.EntryPoints, []string{"web"}) || router.TLS.CertResolver != "acme" {
		t.Errorf("%+v", router)
	}
}
