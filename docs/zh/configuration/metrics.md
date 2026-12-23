# 指标端点

dae 可以在 dae 进程内提供 Prometheus 指标。该端点**默认关闭**。它有自己的监听地址，
与原生 API（`api {}`）分开。`pprof_port` 是另一个设置，不会改变指标端点。

本页讲端点的配置、指标名称及其含义，以及指标缺失或从 0 重新计数的情况。

## 配置

这些键写在 `global` 块中。下面的代码块只是片段，省略了 `global` 中的其他键。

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

| 字段 | 默认值 | 说明 |
|---|---|---|
| `endpoint_listen_address` | 空（关闭） | 监听的 `host:port`。留空则端点保持关闭。host 必须是 IP 地址、`localhost` 或留空（全部地址）。 |
| `endpoint_username` | 空 | Basic auth 用户名。需与 `endpoint_password_file` 同时设置。不能包含 `:`。 |
| `endpoint_password_file` | 空 | 存放 Basic auth 密码的文件。需与 `endpoint_username` 同时设置。 |
| `endpoint_tls_certificate` | 空 | PEM 格式的证书文件。需与 `endpoint_tls_key` 同时设置。 |
| `endpoint_tls_key` | 空 | PEM 格式的私钥文件。需与 `endpoint_tls_certificate` 同时设置。 |
| `endpoint_prometheus_path` | `/metrics` | 端点的 URL 路径。缺少前导 `/` 时会自动补上。其他路径返回 404。 |

## 启动与错误

- 错误的端点设置不会让 dae 停止。端点保持关闭，dae 会把 `Failed to start the metrics endpoint`
  和错误写入日志。`dae validate` 不会报告这些错误。
- 未知的键会使整个配置无效，dae 不会启动。`endpoint_password` 这个键不存在，请使用 `endpoint_password_file`。
- 修改 `endpoint_*` 的值需要重启。当某个 `endpoint_*` 值发生变化，且变化前或变化后端点处于开启状态时，
  reload 会被拒绝，并提示 `endpoint settings changed; restart dae to apply them`。
- 修改密码文件的内容或证书文件续期后，同样需要重启。dae 在端点启动时读取这些文件。
- `endpoint_listen_address` 中除 `localhost` 外的域名会被拒绝。请使用 IP 地址、`localhost` 或留空的 host。

## 认证与 TLS

- 设置 `endpoint_username` 时开启 Basic auth。必须同时设置 `endpoint_username` 和
  `endpoint_password_file`；只设置其中一个时，端点不会启动。
- 密码文件中只写密码。dae 会去掉开头和结尾的空白与换行。文件为空时报错。
- `endpoint_password_file` 要填绝对路径，不要填密码本身。日志和原生 API 都可能显示这个值。
- 不要把密码文件放在 `api.ui` 目录中：原生 API 提供该目录中的文件时不需要 token。文件名也不要以 `.dae` 结尾：
  配置可以包含（include）这类文件，错误信息可能因此显示其中的内容。
- 用户名不能包含 `:`。
- 设置 `endpoint_tls_certificate` 时开启 TLS。两个 TLS 设置必须同时存在，否则端点不会启动。
  最低 TLS 版本为 1.2。
- dae 在打开端口之前检查文件权限：
  - 证书不能对 group 或 others 可写。
  - 私钥和密码文件不能对 group 或 others 可访问。请使用 `0600`。
  - 这些文件都必须是普通文件。
- 如果监听地址不是 loopback，且缺少认证或 TLS，dae 会记录一条警告。请监听 loopback，或同时使用认证和 TLS。
- TLS 设置就是上面示例中的两行 `endpoint_tls_*`。dae 不会生成证书或私钥。

## 原生 API 与端点设置

- 原生 API 会返回配置文件的原文（`GET /api/v1/config/sources/{id}`），只隐藏 `api.secret`。因此配置中只写密码文件的路径。
  不要把密码写进配置文件，注释中也不要写。
- 变化前或变化后端点处于开启状态时，修改 `endpoint_*` 值的 `PUT`（`PUT /api/v1/config/sources/{id}`）会被拒绝，
  返回 403（`permission_denied`）。请手工编辑文件并重启 dae。

## 指标表

端点导出下表中的 `dae_*` 指标。它还会导出标准的 Go（`go_*`）和 process（`process_*`）采集器。

标签说明：

- `group`：出站组名。内置的 `block` 出站不输出 `dae_connections_total` 和 `dae_outbound_errors_total`。
- `dialer`：节点名。同一组中如果两个节点同名，第二个会被命名为 `<name> #2`。
- `network`：`tcp4`、`tcp6`、`udp4`、`udp6`、`udp4(DNS)` 或 `udp6(DNS)`。
- `upstream`：`asis`，或 `scheme://host:port`。标签中从不包含路径。
- `dae_ebpf_hooks_attached` 上的 `interface` 和 `direction`：接口名（没有接口的 hook 用 hook 名），以及 hook 的方向。
- `dae_cgroup_memory_events_total` 上的 `event`：`high`、`oom` 或 `oom_kill`。
- `dae_direct_*` 上的 `direction`：`up` 或 `down`。

直方图还会暴露 `_bucket` 系列（带 `le` 标签，从 0.001 到 5 秒，以及 `+Inf`）、`_sum` 和 `_count`。

### 连接

| 名称 | 类型 | 标签 | 含义 |
|---|---|---|---|
| `dae_tcp_connections_active` | gauge | | 当前正在代理的 TCP 连接数。 |
| `dae_udp_endpoints_active` | gauge | | 当前活跃的 UDP endpoint 关联数。 |
| `dae_udp_task_queues_active` | gauge | | 当前活跃的 UDP 任务队列数。 |
| `dae_connections_total` | counter | `group` | 自进程启动以来，在该出站上建立的 TCP 和 UDP 流数。 |
| `dae_outbound_errors_total` | counter | `group` | 自进程启动以来，该出站上失败的拨号次数。 |

### 节点健康

| 名称 | 类型 | 标签 | 含义 |
|---|---|---|---|
| `dae_dialer_alive` | gauge | `group`、`dialer`、`network` | 节点是否可用（1 = 可用，0 = 不可用）。 |
| `dae_dialer_latency_last_seconds` | gauge | `group`、`dialer`、`network` | 最近一次成功健康检查的延迟，单位秒。最近一次检查失败时，或首次检查之前，不输出。 |
| `dae_dialer_latency_avg10_seconds` | gauge | `group`、`dialer`、`network` | 最近 10 次成功健康检查的平均延迟，单位秒。 |
| `dae_dialer_latency_moving_avg_seconds` | gauge | `group`、`dialer`、`network` | 指数加权移动平均延迟，单位秒。 |
| `dae_health_check_total` | counter | `group`、`dialer`、`network` | 得出结果（成功或失败）的节点健康检查总数。 |
| `dae_health_check_failure_total` | counter | `group`、`dialer`、`network` | 失败的节点健康检查总数。 |
| `dae_group_alive_dialers_total` | gauge | `group`、`network` | 组内当前可用的节点数。名称以 `_total` 结尾，但它是 gauge。 |

### DNS

| 名称 | 类型 | 标签 | 含义 |
|---|---|---|---|
| `dae_dns_cache_entries` | gauge | | 当前 DNS 响应缓存的条目数。 |
| `dae_dns_concurrency_in_use` | gauge | | dae 当前正在处理的客户端 DNS 查询数。 |
| `dae_dns_forwarder_cache_entries` | gauge | | 当前缓存的 DNS forwarder 连接数。 |
| `dae_dns_forwarder_in_flight` | gauge | `upstream` | 当前正在转发到上游的 DNS 查询数。 |
| `dae_dns_query_total` | counter | | dae 处理的 DNS 查询总数。 |
| `dae_dns_cache_hit_total` | counter | | 由响应缓存应答的 DNS 查询总数，包括同时计入 `dae_dns_cache_lazy_hit_total` 的过期（lazy）命中。 |
| `dae_dns_cache_lazy_hit_total` | counter | | 用过期缓存条目应答的 DNS 查询总数。 |
| `dae_dns_upstream_query_total` | counter | `upstream` | DNS 上游转发尝试的总数。 |
| `dae_dns_upstream_err_total` | counter | `upstream` | 失败的 DNS 上游转发尝试总数。 |
| `dae_dns_rejected_total` | counter | | 被 DNS 请求规则拒绝的 DNS 查询总数。 |
| `dae_dns_refused_total` | counter | | 因过载保护而返回拒绝（REFUSED）的 DNS 响应总数。 |
| `dae_dns_response_latency_seconds` | histogram | | DNS 端到端处理延迟，单位秒。 |
| `dae_dns_upstream_latency_seconds` | histogram | `upstream` | DNS 上游转发延迟，单位秒。 |

### 内存

| 名称 | 类型 | 标签 | 含义 |
|---|---|---|---|
| `dae_cgroup_memory_bytes` | gauge | | dae 所在 cgroup 的当前内存；可能包含同一 cgroup 中的其他进程。 |
| `dae_cgroup_memory_limit_bytes` | gauge | | dae 所在 cgroup 的内存上限，可能包含其他进程；无上限时不输出。 |
| `dae_cgroup_memory_events_total` | counter | `event` | dae 所在 cgroup 的 `memory.events`；可能包含同一 cgroup 中的其他进程。 |
| `dae_ebpf_memory_bytes` | gauge | | 记入 dae eBPF map 和程序的内核内存。 |

### 数据面

| 名称 | 类型 | 标签 | 含义 |
|---|---|---|---|
| `dae_ebpf_conn_state_entries` | gauge | | eBPF 连接状态 map 中的条目数。 |
| `dae_ebpf_conn_state_capacity` | gauge | | eBPF 连接状态 map 的容量。 |
| `dae_ebpf_hooks_attached` | gauge | `interface`、`direction` | dae 记录为已挂载的 TC 程序；不能证明过滤器仍在内核中。 |

### 直连流量

| 名称 | 类型 | 标签 | 含义 |
|---|---|---|---|
| `dae_direct_bytes_total` | counter | `direction` | 内核直连流量的链路层字节数；不要与 `dae_runtime_*` 的用户态负载字节相加。 |
| `dae_direct_packets_total` | counter | `direction` | 内核直连流量的内核包结构（skb）数；可能少于链路上实际传输的包数。 |

### 运行时计数

| 名称 | 类型 | 标签 | 含义 |
|---|---|---|---|
| `dae_runtime_upload_bytes_total` | counter | | 运行时流量统计观察到的累计上传字节数。 |
| `dae_runtime_download_bytes_total` | counter | | 运行时流量统计观察到的累计下载字节数。 |
| `dae_runtime_upload_rate_bytes_per_second` | gauge | | 运行时流量统计观察到的当前上传速率。 |
| `dae_runtime_download_rate_bytes_per_second` | gauge | | 运行时流量统计观察到的当前下载速率。 |

## 指标缺失的情况

- 只有同时设置 `api.enabled: true` 和 `api.direct_stats: true`，且观测钩子已挂载时，才会出现 `dae_direct_*` 系列。
- dae 读不到的值会被省略，从不输出为 0。
- `upstream` 系列在与该上游开始第一次交换时出现。
- `dae_dialer_latency_avg10_seconds` 和 `dae_dialer_latency_moving_avg_seconds` 不会省略。没有成功的健康检查时，
  它们为 0，例如 `udp4`、`udp6` 和 `direct` 组。
- `dae_cgroup_*` 系列需要 cgroup v2：进程必须位于 `cgroup2` 挂载点下的 cgroup v2 目录中。
- dae 读不到直连计数器时，会省略直连指标，并在每次抓取时记录错误。抓取本身仍然成功。

## 计数器从 0 开始的情况

- 重启 dae 会重置 dae 自己的所有计数器。`dae_cgroup_memory_events_total` 属于 cgroup：只有 cgroup 重建时才从 0 开始。
  重启 systemd 服务或容器通常会重建 cgroup。
- reload 做了以下任一件事时，DNS 计数器（`dae_dns_*`）从 0 开始：
  - 修改了 `dns` 段。只修改 `optimistic_cache`、`optimistic_cache_ttl` 或 `max_cache_size` 时，计数器会保留。
  - 重建了 eBPF 数据面。修改 `tproxy_port`、`so_mark_from_dae` 或 `bpf_conn_state_map_size`，
    或者在 `lan_interface` 或 `wan_interface` 中增加接口，都会重建数据面。
    删除接口或调整接口顺序也可能重建数据面。
- 只更新订阅的 reload 会保留 DNS 计数器。
- 组名是新的，或者节点名在该组内是新的，对应的健康检查计数器（`dae_health_check_*`）从 0 开始。
  例外：没有单独设置健康检查的组共用同一节点的计数。如果该节点已经在另一个这样的组中，新系列从该节点的当前计数开始。
- 一个节点属于多个组时，修改其中一个组的健康检查设置，可能使该节点的计数器从 0 开始，或者接着另一个组的计数继续增加。
- `dae suspend` 会让 dae 在没有 `dns` 段和 `group` 段的情况下运行。用 `dae reload` 恢复后，DNS 计数器和健康检查计数器从 0 开始。

## 如何读 DNS 计数器

- `dae_dns_rejected_total` 只统计 `request` 段中的 `reject`。`response` 段中的 `reject` 返回空应答，不计入此项。
- 通过原生 API 发起的 DNS 查询不计入 `dae_dns_query_total`，只有到达上游时才计入 `upstream` 指标。对过期缓存条目的后台刷新也只计入
  `upstream` 指标。
- 找不到可用节点的查询既不计为上游错误，也不计为上游查询。
- 未回显问题段的应答计为上游错误。
- `dae_dns_cache_hit_total` 包括过期（lazy）命中。如果刷新恰好在同一时刻完成，单次命中可能被错误分类。
- 同一 DoH host 上的不同路径计为同一个上游。

## 隐私

- 标签中包含节点名（`dialer`）、组名（`group`），以及 DNS 上游的 host 和端口（`upstream`）。接口名出现在 `interface` 中。
- 有些 DNS 服务会把个人 ID 放进 host 名。发布截图前，请先隐藏这些值。
- `upstream` 标签不含路径，也不含用户信息，因此带凭证的链接和 DoH 路径不会被导出。

## Prometheus 示例

本示例假定 TLS 和认证已开启。`metrics_path` 必须与 `endpoint_prometheus_path` 一致。

```yaml
scrape_configs:
  - job_name: dae
    scheme: https
    metrics_path: /metrics
    basic_auth:
      username: metrics
      password_file: /path/to/endpoint-password
    # 如果 Prometheus 不信任该证书，请添加 tls_config.ca_file。
    static_configs:
      - targets: ['127.0.0.1:5556']
```
