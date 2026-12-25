// Command schemagen writes the plugin's label schema (schema_gen.go) from
// Traefik's own configuration types.
//
// The plugin can't use Traefik's label parser: it relies on reflection that
// the Yaegi interpreter, which runs plugins, doesn't support. Instead the
// plugin decodes labels with this table of every HTTP and TCP setting labels
// can reach: its name, its type, and the defaults Traefik gives it.
//
// Run it with `go generate ./...` in the plugin's root. To follow a new
// Traefik release, first change Traefik's version in tools/go.mod.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"maps"
	"os"
	"reflect"
	"runtime/debug"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	ptypes "github.com/traefik/paerser/types"
	"github.com/traefik/traefik/v3/pkg/config/dynamic"
)

// These mirror the plugin's schemaType and schemaField.
type schemaType struct {
	Fields   []schemaField   `json:"fields"`
	Defaults json.RawMessage `json:"defaults,omitempty"`
}

type schemaField struct {
	JSON       string `json:"json"`
	Name       string `json:"name,omitempty"` // In labels, when not JSON.
	Kind       string `json:"kind"`
	Type       string `json:"type,omitempty"`
	AllowEmpty bool   `json:"allowEmpty,omitempty"`
}

var (
	durationType    = reflect.TypeFor[ptypes.Duration]()
	unmarshalerType = reflect.TypeFor[json.Unmarshaler]()
)

type generator struct {
	types map[string]schemaType
}

func main() {
	out := flag.String("out", "schema_gen.go", "file to write")
	flag.Parse()

	g := generator{types: map[string]schemaType{}}
	for _, t := range []reflect.Type{
		reflect.TypeFor[dynamic.HTTPConfiguration](),
		reflect.TypeFor[dynamic.TCPConfiguration](),
	} {
		if err := g.add(t); err != nil {
			log.Fatal(err)
		}
	}
	src, err := g.source()
	if err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(*out, src, 0o644); err != nil {
		log.Fatal(err)
	}
}

// add records struct type t and every type its label-settable fields reach.
func (g generator) add(t reflect.Type) error {
	if _, done := g.types[t.String()]; done {
		return nil
	}
	g.types[t.String()] = schemaType{} // Stops recursive types.

	fields, err := g.fields(t)
	if err != nil {
		return err
	}
	st := schemaType{Fields: fields}

	if d, ok := reflect.New(t).Interface().(interface{ SetDefaults() }); ok {
		d.SetDefaults()
		raw, err := json.Marshal(d)
		if err != nil {
			return fmt.Errorf("%s: defaults: %w", t, err)
		}
		if string(raw) != "{}" {
			st.Defaults = raw
		}
	}
	g.types[t.String()] = st
	return nil
}

// fields lists the settings of struct type t, those of structs embedded in it
// included.
func (g generator) fields(t reflect.Type) ([]schemaField, error) {
	fields := []schemaField{}
	for i := range t.NumField() {
		f := t.Field(i)
		if !f.IsExported() || f.Tag.Get("label") == "-" {
			continue
		}
		if name, _, _ := strings.Cut(f.Tag.Get("json"), ","); f.Anonymous && name == "" && f.Type.Kind() == reflect.Struct {
			embedded, err := g.fields(f.Type)
			if err != nil {
				return nil, err
			}
			fields = append(fields, embedded...)
			continue
		}
		field, err := g.field(f)
		if err != nil {
			return nil, fmt.Errorf("%s.%s: %w", t, f.Name, err)
		}
		fields = append(fields, field)
	}
	return fields, nil
}

func (g generator) field(f reflect.StructField) (schemaField, error) {
	// Labels go by the Go name, in any case: nearly always the JSON one.
	field := schemaField{Name: f.Name, AllowEmpty: f.Tag.Get("label") == "allowEmpty"}

	jsonName, _, _ := strings.Cut(f.Tag.Get("json"), ",")
	switch jsonName {
	case "":
		return field, fmt.Errorf("no json name")
	case "-":
		// Set by labels but not sent to Traefik as it is: a server's scheme
		// and port, which providers turn into its URL. The plugin does too.
		r, n := utf8.DecodeRuneInString(f.Name)
		field.JSON = string(unicode.ToLower(r)) + f.Name[n:]
	default:
		field.JSON = jsonName
	}

	if strings.EqualFold(field.Name, field.JSON) {
		field.Name = ""
	}

	t := deref(f.Type)
	if t != durationType && reflect.PointerTo(t).Implements(unmarshalerType) {
		return field, fmt.Errorf("%s has its own JSON form", t)
	}

	switch t.Kind() {
	case reflect.Struct:
		field.Kind, field.Type = "struct", t.String()
		return field, g.add(t)

	case reflect.Map:
		elem := deref(t.Elem())
		switch {
		case elem.Kind() == reflect.String:
			field.Kind = "stringMap"
		case elem.Kind() == reflect.Int:
			field.Kind = "intMap"
		case elem.Kind() == reflect.Map && elem.Elem().Kind() == reflect.Interface:
			field.Kind = "pluginMap"
		case elem.Kind() == reflect.Struct:
			field.Kind, field.Type = "structMap", elem.String()
			return field, g.add(elem)
		default:
			return field, fmt.Errorf("unsupported type %s", t)
		}
		return field, nil

	case reflect.Slice:
		elem := deref(t.Elem())
		if elem.Kind() == reflect.Struct {
			field.Kind, field.Type = "structList", elem.String()
			if one := f.Tag.Get("label-slice-as-struct"); one != "" {
				// A list labels can give only one element of, under this name.
				field.Kind, field.Name = "structListOfOne", one
			}
			return field, g.add(elem)
		}
		if elem.Kind() != reflect.String {
			return field, fmt.Errorf("unsupported type %s", t)
		}
		field.Kind = "stringList"
		return field, nil
	}

	kind, err := scalar(t)
	field.Kind = kind
	return field, err
}

func scalar(t reflect.Type) (string, error) {
	if t == durationType {
		return "duration", nil
	}
	switch t.Kind() {
	case reflect.String:
		return "string", nil
	case reflect.Bool:
		return "bool", nil
	case reflect.Int, reflect.Int64:
		// time.Duration is an int64 too, but is read differently.
		if t.PkgPath() != "" {
			break
		}
		return t.Kind().String(), nil
	}
	return "", fmt.Errorf("unsupported type %s", t)
}

func deref(t reflect.Type) reflect.Type {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	return t
}

func (g generator) source() ([]byte, error) {
	// One setting a line, so that what a new Traefik version changes is plain.
	var table bytes.Buffer
	table.WriteString("{")
	for i, name := range slices.Sorted(maps.Keys(g.types)) {
		st := g.types[name]
		if i > 0 {
			table.WriteString(",")
		}
		fmt.Fprintf(&table, "\n  %q: {", name)
		if st.Defaults != nil {
			fmt.Fprintf(&table, "\n    \"defaults\": %s,", st.Defaults)
		}
		table.WriteString("\n    \"fields\": [")
		for j, field := range st.Fields {
			line, err := json.Marshal(field)
			if err != nil {
				return nil, err
			}
			if j > 0 {
				table.WriteString(",")
			}
			fmt.Fprintf(&table, "\n      %s", line)
		}
		table.WriteString("\n    ]\n  }")
	}
	table.WriteString("\n}")
	if !json.Valid(table.Bytes()) {
		return nil, fmt.Errorf("the schema isn't valid JSON")
	}
	if bytes.ContainsRune(table.Bytes(), '`') {
		return nil, fmt.Errorf("the schema holds a backquote")
	}

	var src bytes.Buffer
	fmt.Fprintf(&src, "// Code generated by tools/schemagen from Traefik %s; DO NOT EDIT.\n\n", traefikVersion())
	src.WriteString("package traefik_plugin_stouter\n\n")
	src.WriteString("// labelSchemaJSON describes every HTTP and TCP setting labels can reach: a\n")
	src.WriteString("// JSON object of schemaTypes, keyed by Traefik's name for the type.\n")
	fmt.Fprintf(&src, "const labelSchemaJSON = `%s`\n", table.Bytes())
	return src.Bytes(), nil
}

func traefikVersion() string {
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, dep := range info.Deps {
			if dep.Path == "github.com/traefik/traefik/v3" {
				return dep.Version
			}
		}
	}
	return "(unknown version)"
}
