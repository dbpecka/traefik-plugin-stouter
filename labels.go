package traefik_plugin_stouter

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
)

//go:generate go run -C tools ./schemagen -out ../schema_gen.go

// This file decodes Docker-style labels (traefik.http.routers.NAME.rule=...),
// which services carry in their meta, into Traefik configuration. It follows
// Traefik's own decoder, github.com/traefik/paerser/parser, whose use of
// reflection Yaegi doesn't support, but works from a table generated from
// Traefik's types (see schema_gen.go). tools/conformance checks one against
// the other.

const labelRoot = "traefik"

// labelProtocols are the parts of Traefik's configuration that labels can
// set, and the schemaType of each. Not UDP, which stouter doesn't tunnel.
var labelProtocols = map[string]string{
	"http": "dynamic.HTTPConfiguration",
	"tcp":  "dynamic.TCPConfiguration",
}

// schemaType is a Traefik configuration struct.
type schemaType struct {
	Fields []schemaField `json:"fields"`
	// Defaults are the settings Traefik gives one that labels create.
	Defaults map[string]interface{} `json:"defaults"`
}

// schemaField is one setting of a schemaType.
type schemaField struct {
	JSON string `json:"json"`
	// Name is what labels call it, if not JSON.
	Name string `json:"name"`
	Kind string `json:"kind"`
	// Type is the schemaType of a struct, or of a map's or list's structs.
	Type string `json:"type"`
	// AllowEmpty is set on structs that a label can turn on by themselves
	// (compress=true) or off (tls=false).
	AllowEmpty bool `json:"allowEmpty"`
}

var labelSchema = loadLabelSchema()

func loadLabelSchema() map[string]schemaType {
	schema := make(map[string]schemaType)
	if err := json.Unmarshal([]byte(labelSchemaJSON), &schema); err != nil {
		panic(fmt.Sprintf("schema_gen.go: %v", err))
	}
	return schema
}

// labelNode is one element of the label names, such as `routers`.
type labelNode struct {
	parent   *labelNode
	name     string
	value    string
	children []*labelNode
}

// label is the label's name up to here, for errors.
func (n *labelNode) label() string {
	if n.parent == nil {
		return n.name
	}
	if strings.HasPrefix(n.name, "[") {
		return n.parent.label() + n.name
	}
	return n.parent.label() + "." + n.name
}

// Limits on a service's labels, far above what any needs, as whoever writes
// them shouldn't be able to keep Traefik busy or fill its memory.
const (
	maxLabels      = 1000
	maxLabelLength = 1000 // Of its name.
)

// minCheckInterval keeps health checks from taking all of Traefik's time.
const minCheckInterval = 100 * time.Millisecond

// labelLimits are the settings Traefik allocates memory by, without a limit
// of its own: too high a number (or for poolSize, a negative one) crashes it,
// or stops it from applying any configuration.
var labelLimits = map[string][2]int64{
	"dynamic.RateLimit.average":               {0, 1000000000}, // More overflows, and divides by zero.
	"dynamic.Redis.poolSize":                  {0, 1000},
	"dynamic.Redis.minIdleConns":              {0, 1000},
	"dynamic.Redis.maxActiveConns":            {0, 1000},
	"dynamic.ForwardAuth.maxBodySize":         {-1, 64 << 20}, // -1 is any size.
	"dynamic.ForwardAuth.maxResponseBodySize": {-1, 64 << 20},
}

// isRoutingLabel tells whether a meta key is an HTTP or TCP label.
func isRoutingLabel(key string) bool {
	parts := strings.Split(strings.ToLower(key), ".")
	return len(parts) > 1 && parts[0] == labelRoot && labelProtocols[parts[1]] != ""
}

// decodeLabels decodes labels, all of them HTTP or TCP ones, into Traefik's
// configuration, as the object its JSON form is. In it, a struct that a label
// turned off (tls=false) is nil.
func decodeLabels(labels map[string]string) (map[string]interface{}, error) {
	if len(labels) > maxLabels {
		return nil, fmt.Errorf("has more than %d labels", maxLabels)
	}
	root := &labelNode{name: labelRoot}
	for _, key := range sortedKeys(labels) {
		if len(key) > maxLabelLength {
			return nil, fmt.Errorf("label %s...: is longer than %d characters", key[:60], maxLabelLength)
		}
		parts, err := splitLabel(key)
		if err != nil {
			return nil, err
		}
		node := root
		for i := 1; i < len(parts); i++ {
			node = node.child(parts[i])
		}
		node.value = labels[key]
	}

	conf := make(map[string]interface{})
	for _, node := range root.children {
		if len(node.children) == 0 {
			return nil, needsChildren(node)
		}
		protocol := strings.ToLower(node.name)
		obj := make(map[string]interface{})
		if err := decodeStruct(node, labelProtocols[protocol], obj); err != nil {
			return nil, err
		}
		conf[protocol] = obj
	}
	return conf, nil
}

// splitLabel splits a label's name at its dots, and list indexes from what
// they index: domains[0] is `domains`, `[0]`.
func splitLabel(key string) ([]string, error) {
	var parts []string
	for _, part := range strings.Split(key, ".") {
		if part == "" {
			return nil, fmt.Errorf("label %s: has an empty element", key)
		}
		open := strings.Index(part, "[")
		if open == 0 {
			return nil, fmt.Errorf("label %s: %s indexes nothing", key, part)
		}
		if open > 0 && strings.HasSuffix(part, "]") {
			parts = append(parts, part[:open], part[open:])
		} else {
			parts = append(parts, part)
		}
	}
	return parts, nil
}

// child returns the child of that name, in any case, adding it if need be.
func (n *labelNode) child(name string) *labelNode {
	for _, c := range n.children {
		if strings.EqualFold(c.name, name) {
			return c
		}
	}
	c := &labelNode{parent: n, name: name}
	n.children = append(n.children, c)
	return c
}

// decodeStruct sets what node's children say in obj, a struct of that type.
func decodeStruct(node *labelNode, typeName string, obj map[string]interface{}) error {
	st := labelSchema[typeName]
	for _, child := range node.children {
		found := false
		for _, field := range st.Fields {
			name := field.Name
			if name == "" {
				name = field.JSON
			}
			if strings.EqualFold(name, child.name) {
				if err := decodeField(child, field, obj); err != nil {
					return err
				}
				if limit, ok := labelLimits[typeName+"."+field.JSON]; ok {
					if v := asInt(obj[field.JSON]); v < limit[0] || v > limit[1] {
						return fmt.Errorf("label %s: must be from %d to %d", child.label(), limit[0], limit[1])
					}
				}
				if strings.HasSuffix(typeName, "HealthCheck") && strings.HasSuffix(strings.ToLower(field.JSON), "interval") {
					// None (0) is Traefik's to say.
					if d, err := time.ParseDuration(asString(obj[field.JSON])); err == nil && d > 0 && d < minCheckInterval {
						return fmt.Errorf("label %s: must be at least %v", child.label(), minCheckInterval)
					}
				}
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("label %s: Traefik has no such setting, or doesn't let labels set it", child.label())
		}
	}
	return nil
}

// decodeField sets one field of obj from its node.
func decodeField(node *labelNode, field schemaField, obj map[string]interface{}) error {
	switch field.Kind {
	case "struct":
		if field.AllowEmpty && node.value != "" {
			// Traefik takes all but `true` for off. Here `tls=yes` would then
			// turn off the TLS that a router has by default.
			on, err := strconv.ParseBool(node.value)
			if err != nil {
				return fmt.Errorf("label %s: %q isn't true or false", node.label(), node.value)
			}
			if !on {
				if _, ok := obj[field.JSON]; !ok {
					obj[field.JSON] = nil
				}
				return nil
			}
		}
		if len(node.children) == 0 && !field.AllowEmpty {
			return needsChildren(node)
		}
		// One the parent has by default is added to, not replaced.
		sub := asObject(obj[field.JSON])
		if sub == nil {
			sub = newStruct(field.Type)
			obj[field.JSON] = sub
		}
		return decodeStruct(node, field.Type, sub)

	case "structMap":
		if len(node.children) == 0 {
			return needsChildren(node)
		}
		m := make(map[string]interface{}, len(node.children))
		for _, child := range node.children {
			if len(child.children) == 0 {
				return needsChildren(child)
			}
			// Traefik reads what follows an @ as the provider, and looks up
			// what a router x@internal refers to among its own services.
			if strings.Contains(child.name, "@") {
				return fmt.Errorf("label %s: a name can't have an @", child.label())
			}
			sub := newStruct(field.Type)
			if err := decodeStruct(child, field.Type, sub); err != nil {
				return err
			}
			m[child.name] = sub
		}
		obj[field.JSON] = m
		return nil

	case "structList":
		if len(node.children) == 0 {
			return needsChildren(node)
		}
		list := make([]interface{}, 0, len(node.children))
		for _, child := range node.children {
			if !strings.HasPrefix(child.name, "[") {
				return fmt.Errorf("label %s: %s is a list: write %s[0].%s", child.label(), node.name, node.name, child.name)
			}
			if len(child.children) == 0 {
				return needsChildren(child)
			}
			sub := newStruct(field.Type)
			if err := decodeStruct(child, field.Type, sub); err != nil {
				return err
			}
			list = append(list, sub)
		}
		obj[field.JSON] = list
		return nil

	case "structListOfOne":
		if len(node.children) == 0 {
			return needsChildren(node)
		}
		sub := newStruct(field.Type)
		if err := decodeStruct(node, field.Type, sub); err != nil {
			return err
		}
		obj[field.JSON] = []interface{}{sub}
		return nil

	case "stringMap":
		if len(node.children) == 0 {
			return needsChildren(node)
		}
		m := make(map[string]interface{})
		for _, child := range node.children {
			joinStrings(child, child.name, m)
		}
		obj[field.JSON] = m
		return nil

	case "intMap":
		if len(node.children) == 0 {
			return needsChildren(node)
		}
		m := make(map[string]interface{}, len(node.children))
		for _, child := range node.children {
			v, err := decodeScalar(child, "int")
			if err != nil {
				return err
			}
			m[child.name] = v
		}
		obj[field.JSON] = m
		return nil

	case "pluginMap":
		if len(node.children) == 0 {
			return needsChildren(node)
		}
		m := make(map[string]interface{}, len(node.children))
		for _, child := range node.children {
			conf := make(map[string]interface{}, len(child.children))
			for _, c := range child.children {
				conf[c.name] = rawValue(c)
			}
			m[child.name] = conf
		}
		obj[field.JSON] = m
		return nil

	case "stringList":
		if len(node.children) > 0 {
			return fmt.Errorf("label %s: %s is a comma-separated list", node.children[0].label(), node.name)
		}
		if node.value == "" {
			return nil
		}
		values := strings.Split(node.value, ",")
		for i := range values {
			values[i] = strings.TrimSpace(values[i])
			// Traefik would take a blank one for the name of one that isn't
			// there, and drop the router.
			if values[i] == "" && (field.JSON == "middlewares" || field.JSON == "entryPoints") {
				return fmt.Errorf("label %s: %q has a blank name", node.label(), node.value)
			}
			if err := checkReference(node, field, values[i]); err != nil {
				return err
			}
		}
		obj[field.JSON] = values
		return nil
	}

	v, err := decodeScalar(node, field.Kind)
	if err != nil {
		return err
	}
	if err := checkReference(node, field, node.value); err != nil {
		return err
	}
	obj[field.JSON] = v
	return nil
}

// checkReference refuses a field that names one of Traefik's own services or
// the like (api@internal).
func checkReference(node *labelNode, field schemaField, value string) error {
	switch field.JSON {
	case "service", "middlewares", "serversTransport", "options":
		if at := strings.Index(value, "@"); at == 0 || at >= 0 && (at == len(value)-1 || strings.Count(value, "@") > 1) {
			return fmt.Errorf("label %s: %q isn't NAME or NAME@PROVIDER", node.label(), value)
		}
		if strings.Contains(strings.ToLower(value), "@internal") {
			return fmt.Errorf("label %s: %s is Traefik's own, which labels can't refer to", node.label(), value)
		}
	}
	return nil
}

func decodeScalar(node *labelNode, kind string) (interface{}, error) {
	if len(node.children) > 0 {
		return nil, fmt.Errorf("label %s: %s has no settings of its own", node.children[0].label(), node.name)
	}
	switch kind {
	case "string":
		return node.value, nil
	case "bool":
		v, err := strconv.ParseBool(node.value)
		if err != nil {
			return nil, fmt.Errorf("label %s: %q isn't true or false", node.label(), node.value)
		}
		return v, nil
	case "int", "int64":
		// Traefik refuses the whole configuration for one number too big for
		// its int, which on some platforms has 32 bits.
		bits := 0 // Those of int.
		if kind == "int64" {
			bits = 64
		}
		v, err := strconv.ParseInt(node.value, 10, bits)
		if err != nil {
			return nil, fmt.Errorf("label %s: %q isn't a whole number, or is too big", node.label(), node.value)
		}
		return v, nil
	case "duration":
		// A bare number is in seconds.
		if v, err := strconv.ParseInt(node.value, 10, 64); err == nil {
			return (time.Duration(v) * time.Second).String(), nil
		}
		v, err := time.ParseDuration(node.value)
		if err != nil {
			return nil, fmt.Errorf("label %s: %q isn't a duration, such as 10s", node.label(), node.value)
		}
		return v.String(), nil
	}
	return nil, fmt.Errorf("label %s: unknown kind %q in the schema", node.label(), kind)
}

func needsChildren(node *labelNode) error {
	return fmt.Errorf("label %s: needs settings under it", node.label())
}

// joinStrings adds the values under node to m, keyed by their names from
// there: a header or metadata name may have dots.
func joinStrings(node *labelNode, name string, m map[string]interface{}) {
	if len(node.children) == 0 {
		m[name] = node.value
		return
	}
	for _, child := range node.children {
		joinStrings(child, name+"."+child.name, m)
	}
}

// rawValue is a plugin's setting. What it should be, only the plugin knows:
// all values are strings, as from Traefik's own label providers.
func rawValue(node *labelNode) interface{} {
	if len(node.children) == 0 {
		return node.value
	}
	if strings.HasPrefix(node.children[0].name, "[") {
		list := make([]interface{}, 0, len(node.children))
		for _, child := range node.children {
			list = append(list, rawValue(child))
		}
		return list
	}
	m := make(map[string]interface{}, len(node.children))
	for _, child := range node.children {
		m[child.name] = rawValue(child)
	}
	return m
}

// newStruct is a struct of that type as labels create it: with its defaults.
func newStruct(typeName string) map[string]interface{} {
	return copyObject(labelSchema[typeName].Defaults)
}

func copyObject(obj map[string]interface{}) map[string]interface{} {
	out := make(map[string]interface{}, len(obj))
	for k, v := range obj {
		if sub := asObject(v); sub != nil {
			out[k] = copyObject(sub)
		} else {
			out[k] = v // Defaults hold no lists that are changed in place.
		}
	}
	return out
}
