# Metrics endpoint

dae can serve Prometheus metrics from inside the dae process. The endpoint is
**disabled by default**. It has its own listen address and is separate from the
native API (`api {}`). `pprof_port` is a different setting and does not change the
metrics endpoint.

This page covers the endpoint settings, the metric names and their meaning, and the
cases where a series is missing or starts again from 0.

## Configuration

The keys go in the `global` block. The snippet is a fragment: the other `global`
keys are left out.

```dae
global {
    # ...
    endpoint_listen_address: '127.0.0.1:5556'
    endpoint_username: 'metrics'
    endpoint_password_file: '/path/to/endpoint-password'
    endpoint_tls_certificate: '/path/to/endpoint.crt'
    endpoint_tls_key: '/path/to/endpoint.key'
    endpoint_prometheus_path: /metrics
}
```

| Field | Default | Description |
|---|---|---|
| `endpoint_listen_address` | empty (off) | `host:port` to listen on. Empty keeps the endpoint off. The host must be an IP address, `localhost` or empty (all addresses). |
| `endpoint_username` | empty | Basic auth user name. Set it together with `endpoint_password_file`. It must not contain `:`. |
| `endpoint_password_file` | empty | File that holds the Basic auth password. Set it together with `endpoint_username`. |
| `endpoint_tls_certificate` | empty | PEM certificate file. Set it together with `endpoint_tls_key`. |
| `endpoint_tls_key` | empty | PEM private key file. Set it together with `endpoint_tls_certificate`. |
| `endpoint_prometheus_path` | `/metrics` | URL path of the endpoint. A missing leading `/` is added. Other paths return 404. |

## Start and errors

- A wrong endpoint setting does not stop dae. The endpoint stays off, and dae writes
  `Failed to start the metrics endpoint` with the error to the log. `dae validate`
  does not report these errors.
- An unknown key makes the full configuration invalid, and dae does not start. The key
  `endpoint_password` does not exist. Use `endpoint_password_file`.
- Changing an `endpoint_*` value needs a restart. A reload is refused with
  `endpoint settings changed; restart dae to apply them` when an `endpoint_*` value
  differs and the endpoint is on before or after the change.
- A change of the password file or a renewed certificate file needs a restart too. dae
  reads these files when the endpoint starts.
- A host name other than `localhost` in `endpoint_listen_address` is refused. Use an
  IP address, `localhost` or an empty host.

## Authentication and TLS

- Basic auth is on when `endpoint_username` is set. Both `endpoint_username` and
  `endpoint_password_file` must be set. If only one is set, the endpoint does not start.
- The password file contains only the password. dae removes white space and line breaks
  at the start and at the end. An empty file is an error.
- Set `endpoint_password_file` to an absolute path, not to the password. The log and the
  native API can show this value.
- Do not put the password file in the `api.ui` directory: the native API serves the files
  of that directory without a token. Do not use the extension `.dae`: a configuration can
  include such a file, and an error message can then show its text.
- The username must not contain `:`.
- TLS is on when `endpoint_tls_certificate` is set. Both TLS settings must be set, or
  the endpoint does not start. The minimum TLS version is 1.2.
- dae checks the file permissions before it opens the port:
  - The certificate must not be writable by group or others.
  - The key and the password file must not be accessible by group or others. Use `0600`
    for them.
  - All these files must be regular files.
- If the listen address is not a loopback address and authentication or TLS is
  missing, dae logs a warning. Listen on loopback, or use authentication and TLS.
- The TLS settings are the two `endpoint_tls_*` lines of the example above. dae does
  not create the certificate or the key.

## Native API and the endpoint settings

- The native API returns the text of the configuration files
  (`GET /api/v1/config/sources/{id}`). It hides only `api.secret`. For this reason, the configuration holds only the
  path of the password file. Do not write the password in a configuration file, also not
  in a comment.
- A `PUT` (`PUT /api/v1/config/sources/{id}`) that changes an `endpoint_*` value is refused
  with 403 (`permission_denied`) when the endpoint is on before or after the change. Edit
  the file by hand and restart dae.

## Metrics table

The endpoint exports the `dae_*` series below. It also exports the standard Go
(`go_*`) and process (`process_*`) collectors.

Labels:

- `group`: the outbound group name. The built-in `block` outbound has no
  `dae_connections_total` and no `dae_outbound_errors_total` series.
- `dialer`: the node name. If two nodes of a group have the same name, the second one
  is named `<name> #2`.
- `network`: `tcp4`, `tcp6`, `udp4`, `udp6`, `udp4(DNS)` or `udp6(DNS)`.
- `upstream`: `asis`, or `scheme://host:port`. The path is never part of the label.
- `interface` and `direction` on `dae_ebpf_hooks_attached`: the interface name, or the
  hook name when the hook has no interface; and the direction of the hook.
- `event` on `dae_cgroup_memory_events_total`: `high`, `oom` or `oom_kill`.
- `direction` on `dae_direct_*`: `up` or `down`.

Histograms also expose `_bucket` series (with the `le` label, from 0.001 to 5 seconds
and `+Inf`), `_sum` and `_count`.

### Connections

| Name | Type | Labels | Meaning |
|---|---|---|---|
| `dae_tcp_connections_active` | gauge | | The number of currently active TCP connections being proxied. |
| `dae_udp_endpoints_active` | gauge | | The number of currently active UDP endpoint associations. |
| `dae_udp_task_queues_active` | gauge | | The number of currently active UDP task queues. |
| `dae_connections_total` | counter | `group` | TCP and UDP flows established on the outbound since process start. |
| `dae_outbound_errors_total` | counter | `group` | Failed dial attempts on the outbound since process start. |

### Node health

| Name | Type | Labels | Meaning |
|---|---|---|---|
| `dae_dialer_alive` | gauge | `group`, `dialer`, `network` | Whether the dialer is alive (1 = alive, 0 = dead). |
| `dae_dialer_latency_last_seconds` | gauge | `group`, `dialer`, `network` | Latency of the most recent successful health check in seconds. Not emitted when the last health check failed, or before the first one. |
| `dae_dialer_latency_avg10_seconds` | gauge | `group`, `dialer`, `network` | The average latency of the last 10 successful health checks in seconds. |
| `dae_dialer_latency_moving_avg_seconds` | gauge | `group`, `dialer`, `network` | The exponentially weighted moving average latency in seconds. |
| `dae_health_check_total` | counter | `group`, `dialer`, `network` | Total number of dialer connectivity health checks that produced a verdict (success or failure). |
| `dae_health_check_failure_total` | counter | `group`, `dialer`, `network` | Total number of failed dialer connectivity health checks. |
| `dae_group_alive_dialers_total` | gauge | `group`, `network` | The number of currently alive dialers in the group. It is a gauge, despite the `_total` suffix. |

### DNS

| Name | Type | Labels | Meaning |
|---|---|---|---|
| `dae_dns_cache_entries` | gauge | | Current number of entries in the DNS response cache. |
| `dae_dns_concurrency_in_use` | gauge | | The number of client DNS queries currently being handled by dae. |
| `dae_dns_forwarder_cache_entries` | gauge | | Current number of cached DNS forwarder connections. |
| `dae_dns_forwarder_in_flight` | gauge | `upstream` | The number of DNS queries currently being forwarded to the upstream. |
| `dae_dns_query_total` | counter | | Total number of DNS queries handled by dae. |
| `dae_dns_cache_hit_total` | counter | | Total number of DNS queries answered from the response cache, including stale (lazy) hits also counted in `dae_dns_cache_lazy_hit_total`. |
| `dae_dns_cache_lazy_hit_total` | counter | | Total number of stale DNS cache responses served. |
| `dae_dns_upstream_query_total` | counter | `upstream` | Total number of DNS upstream forwarding attempts. |
| `dae_dns_upstream_err_total` | counter | `upstream` | Total number of failed DNS upstream forwarding attempts. |
| `dae_dns_rejected_total` | counter | | Total number of DNS queries rejected by a DNS request rule. |
| `dae_dns_refused_total` | counter | | Total number of refused DNS responses due to overload protection. |
| `dae_dns_response_latency_seconds` | histogram | | End-to-end DNS handling latency in seconds. |
| `dae_dns_upstream_latency_seconds` | histogram | `upstream` | DNS upstream forwarding latency in seconds. |

### Memory

| Name | Type | Labels | Meaning |
|---|---|---|---|
| `dae_cgroup_memory_bytes` | gauge | | Current memory of dae's cgroup; can contain other processes of the same cgroup. |
| `dae_cgroup_memory_limit_bytes` | gauge | | Memory limit of dae's cgroup, which can contain other processes; absent when unlimited. |
| `dae_cgroup_memory_events_total` | counter | `event` | `memory.events` of dae's cgroup; can contain other processes of the same cgroup. |
| `dae_ebpf_memory_bytes` | gauge | | Kernel memory charged to the eBPF maps and programs of dae. |

### Datapath

| Name | Type | Labels | Meaning |
|---|---|---|---|
| `dae_ebpf_conn_state_entries` | gauge | | Entries in the eBPF connection-state map. |
| `dae_ebpf_conn_state_capacity` | gauge | | Capacity of the eBPF connection-state map. |
| `dae_ebpf_hooks_attached` | gauge | `interface`, `direction` | TC programs that dae records as attached; does not prove that a filter is still in the kernel. |

### Direct traffic

| Name | Type | Labels | Meaning |
|---|---|---|---|
| `dae_direct_bytes_total` | counter | `direction` | Link-layer bytes of kernel-direct traffic; do not add to the user-space payload bytes of `dae_runtime_*`. |
| `dae_direct_packets_total` | counter | `direction` | Kernel packet structures (skb) of kernel-direct traffic; can be fewer than the packets on the wire. |

### Runtime counters

| Name | Type | Labels | Meaning |
|---|---|---|---|
| `dae_runtime_upload_bytes_total` | counter | | Total uploaded bytes observed by runtime traffic statistics. |
| `dae_runtime_download_bytes_total` | counter | | Total downloaded bytes observed by runtime traffic statistics. |
| `dae_runtime_upload_rate_bytes_per_second` | gauge | | Current upload throughput observed by runtime traffic statistics. |
| `dae_runtime_download_rate_bytes_per_second` | gauge | | Current download throughput observed by runtime traffic statistics. |

## When a metric is absent

- The `dae_direct_*` series appear only when `api.enabled: true` and
  `api.direct_stats: true` are set, and the observer is attached.
- A value that dae cannot read is left out. It is never exported as 0.
- The `upstream` series appear when the first exchange with that upstream starts.
- `dae_dialer_latency_avg10_seconds` and `dae_dialer_latency_moving_avg_seconds` are not
  left out. They are 0 when there was no successful health check, for example for `udp4`,
  `udp6` and the `direct` group.
- The `dae_cgroup_*` series need cgroup v2: the process must be in a cgroup v2
  directory on a `cgroup2` mount.
- When dae cannot read the direct counters, it leaves out the direct metrics and logs
  the error at each scrape. The scrape still succeeds.

## When a counter starts from 0

- A restart of dae resets all counters of dae itself. `dae_cgroup_memory_events_total` belongs to the
  cgroup: it starts from 0 only when the cgroup is created again. A restart of a systemd
  service or a container usually does that.
- The DNS counters (`dae_dns_*`) start from 0 when a reload does one of these things:
  - It changes the `dns` section. A change of only `optimistic_cache`,
    `optimistic_cache_ttl` or `max_cache_size` keeps the counters.
  - It builds a new eBPF datapath. This happens when `tproxy_port`,
    `so_mark_from_dae` or `bpf_conn_state_map_size` changes, or when an interface is
    added to `lan_interface` or `wan_interface`. Removing an interface or changing the
    order can also do this.
- A reload that only updates a subscription keeps the DNS counters.
- The health check counters (`dae_health_check_*`) start from 0 for a new group name,
  and for a node name that is new in its group. Exception: groups without their own
  health check settings share the counters of a node. If the node is already in another
  such group, the new series starts at the current counters of that node.
- When a node is in more than one group, a change to the health check settings of one of
  these groups can reset the counters of that node, or continue them from the counters
  of another group.
- `dae suspend` runs dae without the `dns` and `group` sections. After the next
  `dae reload`, the DNS counters and the health check counters start from 0.

## How to read the DNS counters

- `dae_dns_rejected_total` counts only a `reject` in the `request` section. A `reject`
  in the `response` section returns an empty answer and is not counted here.
- DNS queries sent through the native API never count in `dae_dns_query_total`. They
  count in the `upstream` metrics when they reach an upstream. Background refreshes of stale cache entries also count only
  in the `upstream` metrics.
- A query that finds no usable node does not count as an upstream error, and is not
  counted as an upstream query either.
- A reply that does not echo the question counts as an upstream error.
- `dae_dns_cache_hit_total` includes the stale (lazy) hits. A single hit can be
  classified wrongly when a refresh finishes at the same moment.
- Different paths on the same DoH host count as one upstream.

## Privacy

- The labels contain node names (`dialer`), group names (`group`), and the host and
  port of DNS upstreams (`upstream`). Interface names appear in `interface`.
- Some DNS services put a personal ID in the host name. Hide these values before you
  publish a screenshot.
- The `upstream` label has no path and no user information, so links with credentials
  and DoH paths are not exported.

## Prometheus example

This example assumes TLS and authentication are on. The `metrics_path` must match
`endpoint_prometheus_path`.

```yaml
scrape_configs:
  - job_name: dae
    scheme: https
    metrics_path: /metrics
    basic_auth:
      username: metrics
      password_file: /path/to/endpoint-password
    # If Prometheus does not trust the certificate, add tls_config.ca_file.
    static_configs:
      - targets: ['127.0.0.1:5556']
```
