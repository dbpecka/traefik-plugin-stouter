package conformance

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/traefik/yaegi/interp"
	"github.com/traefik/yaegi/stdlib"
	"github.com/traefik/yaegi/v2/host"
)

// inside is added to a copy of the plugin, to call what it doesn't export.
const inside = `package traefik_plugin_stouter

import (
	"encoding/json"
	"strings"
	"text/template"
)

// Build returns the configuration and the problems for the services of two
// instances, in JSON.
func Build(in string) string {
	services := make(map[string][]StouterService)
	if err := json.Unmarshal([]byte(in), &services); err != nil {
		return err.Error()
	}
	_, stale := services["stale"]
	allowed, _ := parseAllowedLabels(nil)
	var instances []instance
	for _, name := range []string{"a", "a-b"} {
		instances = append(instances, instance{
			provider: "plugin-stouter", name: name, entryPoints: []string{"web"}, certResolver: "le",
			ruleTpl: template.Must(template.New("").Parse("Host({{ .Name }})")), allowedLabels: allowed,
			stale: stale && name == "a-b",
		})
	}
	cfg := buildDynamicConfig(instances, services)
	return hashConfig(cfg) + strings.Join(cfg.problems, "|")
}
`

// native calls it for each line of its input.
const native = `package main

import (
	"bufio"
	"fmt"
	"os"

	plugin "` + module + `"
)

func main() {
	in := bufio.NewReader(os.Stdin)
	for {
		line, err := in.ReadString('\n')
		if err != nil {
			return
		}
		fmt.Println(plugin.Build(line))
	}
}
`

// randomServices are services with labels that often are incomplete, clash,
// or use each other's.
func randomServices(r *rand.Rand) string {
	pick := func(of ...string) string { return of[r.Intn(len(of))] }
	name := func() string { return pick("x", "y", "z") }
	names := func() string {
		return pick(name(), name()+","+name(), name()+"@file", name()+",", name()+"@plugin-stouter")
	}
	label := func() (string, string) {
		router, service := "traefik.http.routers."+name(), "traefik.http.services."+name()
		middleware := "traefik.http.middlewares." + name()
		tcpRouter, tcpService := "traefik.tcp.routers."+name(), "traefik.tcp.services."+name()
		// Mostly routers: several of one service are what goes wrong.
		http := [][2]string{
			{router + ".rule", pick("Host(1)", "Host(1)", "Host(2)", "")}, {router + ".entrypoints", pick("web", "e,f", "")},
			{router + ".service", name()}, {router + ".middlewares", names()}, {router + ".priority", pick("1", "1", "2", "x")},
			{router + ".tls", pick("true", "false", "no")}, {router + ".tls.options", pick("default", "o@file", "o")},
			{router + ".tls.domains[0].main", "d"}, {router + ".tls.domains[1].sans", "e,f"},
		}
		tcp := [][2]string{
			{tcpRouter + ".rule", "HostSNI(1)"}, {tcpRouter + ".rule", "HostSNI(1)"},
			{tcpRouter + ".entrypoints", pick("t", "t", "u", "")}, {tcpRouter + ".entrypoints", "t"},
			{tcpRouter + ".service", name()}, {tcpRouter + ".middlewares", names()},
			{tcpRouter + ".tls", pick("true", "false")}, {tcpRouter + ".tls.passthrough", "true"},
		}
		other := [][2]string{
			{service + ".loadbalancer.server.scheme", pick("https", "h2c", "ftp")}, {service + ".loadbalancer.server.port", "1"},
			{service + ".loadbalancer.passhostheader", pick("true", "false")}, {service + ".loadbalancer.healthcheck.path", "/"},
			{service + ".loadbalancer.sticky", pick("true", "false")}, {service + ".loadbalancer.sticky.cookie.name", "c"},
			{service + ".loadbalancer.healthcheck.port", "1"}, {service + ".loadbalancer.serverstransport", pick("t@file", "t")},
			{middleware + ".addprefix.prefix", pick("/1", "/2")}, {middleware + ".chain.middlewares", names()},
			{middleware + ".ratelimit.average", pick("1", "9999999999")}, {middleware + ".compress", pick("true", "false")},
			{middleware + ".headers.customrequestheaders.X.Y", "1"}, {middleware + ".errors.service", name()}, {middleware + ".tap.request.service", name()}, {service + ".middlewares", names()},
			{middleware + ".plugin.p.list[0].a", "1"}, {middleware + ".plugin." + name() + ".b", "2"},
			{tcpService + ".loadbalancer.server.tls", "true"}, {tcpService + ".loadbalancer.proxyprotocol.version", pick("1", "2")},
			{"traefik.tcp.middlewares." + name() + ".inflightconn.amount", pick("1", "2")},
			{"traefik.enable", pick("true", "false", "maybe")}, {"traefik.enabled", "true"}, {"traefik.scheme", pick("h2c", "ftp")},
			{"traefik.udp.routers.x.service", "x"}, {"owner", "me"},
		}
		from := [][][2]string{http, http, tcp, other}[r.Intn(4)]
		l := from[r.Intn(len(from))]
		return l[0], l[1]
	}

	instances := map[string][]service{}
	for _, instance := range []string{"a", "a-b"} {
		for i := range r.Intn(4) {
			s := service{Name: pick("s", "t", "b-s") + strings.Repeat("i", i), Address: fmt.Sprintf("%s:%d", instance, i), Meta: map[string]string{}}
			if r.Intn(3) == 0 {
				s.Domains = []string{"d1", "d2"}[:1+r.Intn(2)]
			}
			for range r.Intn(7) {
				key, value := label()
				s.Meta[key] = value
			}
			instances[instance] = append(instances[instance], s)
		}
	}
	if r.Intn(3) == 0 {
		instances["stale"] = nil
	}
	data, err := json.Marshal(instances)
	if err != nil {
		panic(err)
	}
	return string(data)
}

// Traefik interprets the plugin, and interpreters have bugs: in Yaegi v0.16, a
// failed type assertion in a loop leaves the last one's value. So what the
// plugin does compiled, as in its own tests, must be what it does in them.
func TestInterpretedAsCompiled(t *testing.T) {
	sources, err := filepath.Glob("../../*.go")
	if err != nil {
		t.Fatal(err)
	}
	gopath := t.TempDir()
	dir := filepath.Join(gopath, "src", module)
	write := func(name string, data []byte) {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, source := range append(sources, "../../go.mod") {
		if strings.HasSuffix(source, "_test.go") {
			continue
		}
		data, err := os.ReadFile(source)
		if err != nil {
			t.Fatal(err)
		}
		write(filepath.Base(source), data)
	}
	write("inside.go", []byte(inside))
	write("native/main.go", []byte(native))

	r := rand.New(rand.NewSource(1))
	var in []string
	for range 6000 {
		in = append(in, randomServices(r))
	}
	cmd := exec.Command("go", "run", "./native")
	cmd.Dir = dir
	cmd.Stdin = strings.NewReader(strings.Join(in, "\n") + "\n")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("%v: %s", err, stderr.String())
	}
	want := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
	if len(want) != len(in) {
		t.Fatalf("%d results for %d", len(want), len(in))
	}
	routed := 0
	for _, w := range want {
		if strings.Contains(w, `"rule"`) {
			routed++
		}
	}
	t.Logf("%d sets of services, %d with some routed", len(in), routed)

	compare := func(t *testing.T, build func(string) string) {
		failed := 0
		for i := range in {
			if got := build(in[i]); got != want[i] {
				if failed++; failed <= 3 {
					t.Errorf("%s\n   compiled: %s\ninterpreted: %s", in[i], want[i], got)
				}
			}
		}
		if failed > 0 {
			t.Errorf("%d of %d differ", failed, len(in))
		}
	}

	t.Run("v1", func(t *testing.T) {
		t.Parallel()
		i := interp.New(interp.Options{GoPath: gopath})
		if err := i.Use(stdlib.Symbols); err != nil {
			t.Fatal(err)
		}
		if _, err := i.Eval(`import p "` + module + `"`); err != nil {
			t.Fatal(err)
		}
		v, err := i.Eval("p.Build")
		if err != nil {
			t.Fatal(err)
		}
		compare(t, v.Interface().(func(string) string))
	})
	t.Run("v2", func(t *testing.T) {
		t.Parallel()
		opts := host.Options()
		opts.Root, opts.Dir, opts.GoPath = filepath.Join(gopath, "src"), dir, gopath
		p, err := host.LoadContext(context.Background(), opts, module)
		if err != nil {
			t.Fatal(err)
		}
		compare(t, func(in string) string {
			res, err := p.Call(context.Background(), "Build", in)
			if err != nil {
				return err.Error()
			}
			got, err := res[0].Interface()
			if err != nil {
				return err.Error()
			}
			return got.(string)
		})
	})
}
