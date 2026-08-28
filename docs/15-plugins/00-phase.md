# Phase 15: WASM Plugin System

## Goal

Custom request handling without recompiling Ariadne: the equivalent of the reference server's
"DNS Apps", but sandboxed WASM (WebAssembly) instead of .NET DLL files.

## Exit criteria

- A plugin written in Rust, compiled to WASM, answers APP record requests.
- Split horizon plugin: different answers for LAN vs WAN clients.
- Plugin crash cannot take down the server; CPU/memory limits enforced.
- Plugins install/update/configure via API.

## Features

1. `01-plugin-runtime.md` - wasmtime embedding, WASI limits, fuel/epoch interruption,
   per-plugin resource caps, capability model (what a plugin may see).
2. `02-plugin-interface.md` - the guest ABI: request in, response out, host functions
   (config access, logging, upstream queries); versioned interface via WIT/component
   model.
3. `03-app-records.md` - the proprietary APP record type routing requests to plugins.
4. `04-builtin-plugins.md` - ship as plugins to prove the interface: split horizon,
   geolocation responses, DNS64 (RFC 6147), advanced blocking (regex lists per client
   subnet), advanced forwarding (bulk conditional forwarding).

## Key design notes

- Plugins run on the hot path; the interface must allow answering entirely inside the
  sandbox without async host calls in the common case.
- Plugin execution order and failure policy (fail-open vs fail-closed) is per-plugin
  config.
