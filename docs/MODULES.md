# How a module is built and plugged in

[Русская версия](MODULES.ru.md)

This document is for developers of cii modules. General rules are in [NETWORK_POLICY.md](NETWORK_POLICY.md), the structure is in [ARCHITECTURE.md](ARCHITECTURE.md).

## Mandatory rules

1. **Network access only through `internal/netx`.**
   - HTTP: `n.HTTPClient(module)`.
   - TCP/UDP: `n.Dial(ctx, module, network, addr)`.
   - DNS through the system resolver: `n.LookupHost(ctx, module, name)`.
   - Direct `net.Dial`, `http.Get`, `net.DefaultResolver` and the like are forbidden in modules; the exception is the generators in `tools/`, which are not part of the binary.
2. **Every address is declared in advance** by the module's `Rules(...) []netx.Rule` function: an exact host or `*.suffix`, with a clear `Purpose`. Anything undeclared is blocked and appears in the ledger as `BLOCKED`.
3. **With a proxy (flag or environment), raw connections and DNS are forbidden** (`netx.ErrProxyRaw`): the module reports this as a result instead of failing. `n.Dial` to a host name resolves it with the system resolver inside `net.Dialer`; this is a permitted side query for a declared host and is not recorded separately in the ledger.
4. **A module prints nothing.** It returns data (`[]probe.Result` or its own structure with JSON tags); `internal/report` does the output.
5. **No remote dependencies.** A module does not download or run code or binaries, does not send results anywhere and does not use other people's keys. External programs (iperf3, fio, speedtest) are used only if already installed and only behind a flag, with an install hint when missing.
6. **Check tiers** follow [NETWORK_POLICY.md](NETWORK_POLICY.md): A by default, B only with `--extended` (client identifiers only in `internal/clientids`), C is not implemented.
7. **Load.** One or two requests per check per run, limited concurrency, no retry storms; timeouts come from `n.Options().Timeout`.
8. **Code without explanatory comments**, prose in `docs/`. Tests do not touch the network: `httptest`, local listeners, recorded responses.
9. **Dependencies.** Do not add new modules to `go.mod` without agreement; the standard library and `golang.org/x/net`, `golang.org/x/sys`, `golang.org/x/term` are enough.

## Checks on the `probe` engine

`probe.Check` describes the requests (`Requests`), the tier (`Tier`), an optional user key (`KeyOK`, `Authorize`) and an evaluation function `Eval([]*probe.Response) []probe.Result`. Statuses: `ok` (country), `yes`, `no`, `partial`, `ipblock`, `unknown`, `error`. The `Detail` field carries additional information.

A regional service catalogue is filled from `internal/services/region_<code>.go`:

```go
func init() {
	register("JP",
		probe.Check{Service: "ABEMA", Requests: probe.Get("https://…"), Eval: abema},
	)
}
```

The group is set automatically from the catalogue code; the countries of each catalogue are defined in `internal/services/regional.go`.
