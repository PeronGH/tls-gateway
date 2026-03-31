# tls-gateway

`tls-gateway` is a small Go daemon that:

- accepts TLS connections
- selects a certificate and backend route from SNI
- forwards decrypted TCP to a backend
- optionally writes a PROXY protocol v2 header first

It is config-driven. Runtime changes happen by replacing the config file and
sending `SIGHUP`.

## Usage

```sh
go run ./cmd/tls-gateway --config ./config.yaml
```

## Configuration

The config file is YAML with one or more listeners. Each listener can have exact
SNI routes, wildcard routes, and an optional default route.

See the tests for concrete examples.
