# traefik-plugin-stouter

A Traefik provider plugin that polls one or more [stouter](https://github.com/dbpecka/stouter) subscribe REST APIs and dynamically creates HTTP routers and services for each tunneled service.

## Installation

Add the plugin to your Traefik static configuration:

```yaml
experimental:
  plugins:
    stouter:
      moduleName: github.com/dbpecka/traefik-plugin-stouter
      version: v0.2.0
```

## Configuration

The plugin polls one or more stouter endpoints listed under `instances`. Each instance has its own endpoint, rule template, entrypoints, and cert resolver, and contributes routers and services into a single merged dynamic configuration.

```yaml
providers:
  plugin:
    stouter:
      pollInterval: 5s
      instances:
        - name: home
          endpoint: http://127.0.0.1:5381
          ruleTemplate: "Host(`{{ .Name }}.stouter.local`)"
          defaultEntryPoints:
            - web
          certResolver: acme
```

Multiple instances:

```yaml
providers:
  plugin:
    stouter:
      pollInterval: 5s
      instances:
        - name: prod
          endpoint: http://10.0.0.1:5381
          ruleTemplate: "Host(`{{ .Name }}.prod.example.com`)"
          defaultEntryPoints: [websecure]
          certResolver: acme
        - name: dev
          endpoint: http://10.0.0.2:5381
          ruleTemplate: "Host(`{{ .Name }}.dev.example.com`)"
          defaultEntryPoints: [websecure]
          certResolver: acme-staging
```

Traefik ignores options it doesn't know without a word: check their names, and that those below are under `instances`, above all `allowedLabels` and `exposedByDefault`.

### Top-level options

| Option | Default | Description |
|---|---|---|
| `pollInterval` | `5s` | How often to poll each stouter API. Any Go duration string (e.g. `10s`, `1m`). |
| `instances` | (one default instance) | List of stouter endpoints to poll. At least one required. |

### Per-instance options

| Option | Default | Description |
|---|---|---|
| `name` | — | Required. Stable identifier used to namespace generated router/service keys. Must be unique across instances. |
| `endpoint` | — | Required. Base URL of the stouter API. |
| `ruleTemplate` | `` Host(`{{ .Name }}.stouter.local`) `` | Go template for the Traefik router rule. Receives a service with `Name`, `Port`, and `Address` fields. |
| `defaultEntryPoints` | `["web"]` | Traefik entrypoints to attach to each generated router. |
| `certResolver` | `acme` | Cert resolver name attached to each generated router's TLS config. |
| `allowedLabels` | routers, services and middlewares, of `http` and `tcp` | Which [labels](#labels) services may set. Empty means the default: for none, use `[none]`. |
| `exposedByDefault` | `true` | Whether to route services that don't have the label `traefik.enable=true`. |

### Rule template

The `ruleTemplate` is a Go `text/template` that receives each stouter service as its context. Available fields:

- `.Name` — service name (e.g. `grafana`)
- `.Port` — service port (e.g. `3000`)
- `.Address` — service address including port (e.g. `127.0.0.1:3000`)

Examples:

```yaml
# Subdomain routing
ruleTemplate: "Host(`{{ .Name }}.example.com`)"

# Path prefix routing
ruleTemplate: "PathPrefix(`/{{ .Name }}`)"

# Combined
ruleTemplate: "Host(`tunnel.example.com`) && PathPrefix(`/{{ .Name }}`)"
```

If a stouter service declares its own `domains`, those take precedence over the rule template: the router rule becomes `Host(\`d1\`) || Host(\`d2\`) || …` and `tls.domains` is populated from that list.

## Labels

> Needs a version after `v0.2.0`, which ignores all labels without a word.

A stouter service can carry Traefik's HTTP and TCP labels in its `meta`, written as for Traefik's [Docker provider](https://doc.traefik.io/traefik/reference/routing-configuration/other-providers/docker/):

```bash
stouter service add ... --name api \
  --meta 'traefik.http.routers.api.rule=Host(`api.example.com`) && PathPrefix(`/v1`)' \
  --meta traefik.http.routers.api.middlewares=limit,auth@file \
  --meta traefik.http.middlewares.limit.ratelimit.average=50
```

Stouter can also read them from a file (`--meta @api.labels`), one a line, which saves quoting the backquotes.

Every HTTP and TCP setting that Traefik v3.8.3 takes from labels is known. An older Traefik doesn't have them all: it drops a router whose middleware is of a type it doesn't know, and **ignores other settings without a word**. In particular, before v3.7 it ignores `traefik.http.services.NAME.middlewares`, such as authentication: give them to the routers instead. UDP isn't supported, as stouter doesn't tunnel it.

`traefik.enable=false` keeps a service off Traefik altogether. With `exposedByDefault: false`, only those with `traefik.enable=true` are on it.

What the HTTP labels leave out is filled in:

- **No router**: the service gets its usual one, `stouter-{instance}-{service}`. If the labels define several services, it gets none.
- **No service**: likewise, `stouter-{instance}-{service}`.
- **A router's `rule`**: the service's `domains`, or else the `ruleTemplate`.
- **A router's `service`**: the one the labels define. If they define several, it must be given.
- **A router's `entrypoints`**: `defaultEntryPoints`.
- **A router's `tls`**: the instance's `certResolver`. Any `tls` label replaces that, so give `tls.certresolver` too if you set, say, `tls.options`. `tls=false` makes a plain HTTP router, such as for a redirect.
- **The server's address**: always stouter's, so `loadbalancer.server.port` and `.url` are refused, and `loadbalancer.healthcheck.port`. `loadbalancer.server.scheme` works (`http`, `https` or `h2c`), and `traefik.scheme` is short for it.

A middleware applies only to the routers that name it. To add one to a service and keep its usual rule, name a router and leave out the rule:

```bash
--meta traefik.http.routers.api.middlewares=auth@file
```

### TCP

```bash
stouter service add ... --name db --port 5432 \
  --meta 'traefik.tcp.routers.db.rule=HostSNI(`*`)' \
  --meta traefik.tcp.routers.db.entrypoints=postgres
```

A service with a TCP router or service gets no HTTP router, unless it has `traefik.http.*` labels too. For TCP, less is filled in:

- **A router's `service`**: as for HTTP.
- **The server's address**: always stouter's, so `loadbalancer.server.port` and `loadbalancer.healthcheck.port` are refused.
- **A router's `rule` and `entrypoints`** must be given. On an entrypoint that serves HTTP, ``HostSNI(`*`)`` would take over all its connections, so there is no default.
- **A router's `tls`**: off unless labels set it. The instance's `certResolver` isn't used: give `tls.certresolver`, or `tls.passthrough=true`.

### Names

Routers, services and middlewares have the names the labels give them, shared by all services and instances. A service can so use a middleware that another defines. From other providers, they are `NAME@plugin-stouter`, if the plugin is named `stouter`.

If two services define the same name differently, neither is routed. If they define it the same, it is used once. Services that differ only in their server (its address, scheme or weight) are merged into one, balanced between the servers. Names can't have an `@`.

The exception is a router that two *instances* define differently, as when both see the same service and each fills in its own defaults: both are kept, as `NAME-{instance}`.

### Mistakes

**A service with a label that is misspelt, invalid or not allowed is not routed at all** until it is fixed. To route it without that label could expose it, for example without its authentication. The reason is in Traefik's log.

That goes for all `traefik.*` labels the plugin doesn't know, such as `traefik.https.routers...` or `traefik.enabled`, but for `traefik.udp.*`, `traefik.docker.*` and `traefik.swarm.*`: they are logged and ignored.

It also goes for a service whose labels use a middleware or service (without an `@`) that no routed service defines, say because the one that did is gone, or one that refers to itself in the end, such as a chain in itself. Labels can't define TLS options or a `serverstransport`, so those need an `@`, as in `NAME@file`. Traefik's Docker provider loses only the router concerned, but then another of the service's routers may match the same requests, without the middleware.

Other services aren't affected, unless they use what the service defined.

**What only Traefik can tell is not covered**: a mistake in a rule or in a setting's value (`PathPrefx(...)`, an invalid IP range), a setting a middleware can't do without, or an `@file` middleware or an entrypoint that doesn't exist. Traefik then drops just that router, and logs why. So don't let a service have a protected router for `/admin` beside an open one for the rest, unless the backend protects `/admin` too: requests for it would reach the open one.

Labels that turn something on or off (`tls=true`, `compress=true`) take only `true` or `false`, where Traefik's Docker provider takes anything but `true` for `false`.

### Security

Whoever can change stouter's configuration can route any hostname on this Traefik, by a service's `domains`. With labels they can also take over any entrypoint, have Traefik send requests to other servers (as `forwardauth` does), and use much of its memory. `allowedLabels` limits what labels can do. Each entry allows a label and all under it, and `*` stands for any one name:

```yaml
allowedLabels:
  - http.routers.*.middlewares   # Only choose middlewares defined elsewhere.
```

`allowedLabels: [none]` allows none. Labels can never refer to Traefik's own `@internal` services, such as `api@internal`.

Numbers known to crash Traefik are refused: `ratelimit.average` is limited to 1000000000, `ratelimit.redis`'s connections to 1000, and `forwardauth`'s body sizes to 64 MiB (or `-1`, any size). A router can use 100 middlewares, with those in chains, and health checks need an interval of 100ms or more.

Don't put secrets, such as `basicauth.users`, in labels: stouter shares `meta` with all its nodes. Define such middlewares in Traefik's file provider and refer to them as `NAME@file`.

If a service runs on several nodes, give each instance the same labels, as stouter passes on only one instance's. `stouter check` warns if they differ.

## How it works

1. The plugin polls `GET {endpoint}/services` on every instance in parallel, on the configured interval.
2. Each service in the response gets a Traefik HTTP router and load-balancer service, keyed as `stouter-{instance}-{service}`, or those its [labels](#labels) define.
3. If a single instance's fetch fails on a tick, its previously known routes are preserved — only the failing instance is affected. If the labels of the others change meanwhile, theirs win over what it said last.
4. The merged configuration is only pushed to Traefik when the union of services actually changes.

## Development

```bash
go test ./...                              # The plugin.
(cd tools && go test ./...)                # The plugin in Traefik, against Traefik's label decoder.
```

Traefik's own label decoder doesn't run in Yaegi, the interpreter that runs plugins, so the plugin has its own, working from a table of settings in `schema_gen.go`. To follow a new Traefik version, change it in `tools/go.mod` (with the `replace` lines, copied from Traefik's `go.mod`) and run `go generate ./...`.
