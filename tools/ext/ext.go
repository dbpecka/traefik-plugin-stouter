// Package ext stands in for Traefik's extension-point module, which Traefik
// itself only resolves through a local replace. It mirrors
// pkg/config/dynamic/ext in the Traefik repository.
package ext

// HTTP is a dynamic.HTTP extension.
type HTTP struct{}

// Router is a dynamic.Router extension.
type Router struct{}
