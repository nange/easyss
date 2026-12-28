# Easyss

Easyss 是一款兼容 SOCKS5/HTTP 代理的安全上网工具，目标是让访问国外技术网站更流畅、更稳定。**当前 master 分支对应全新的 v3，内核完全重构；如需 v2 文档请[点击](https://github.com/nange/easyss/tree/v2)。**

## 特性

- 简单易用，支持 IPv4/IPv6 双栈网络
- 基于真实 HTTP/2（TLS）传输，可选 HTTP/3；配合流量整形、真实网页 fallback 与连接调度提升隐蔽性和稳定性
- 支持 Linux、macOS、Windows 和 Android
- 支持 SOCKS5（TCP/UDP，thanks [go-socks5](https://github.com/things-go/go-socks5)）与 HTTP 代理
- 支持系统代理与 TUN 全局代理（thanks [tun2socks](https://github.com/xjasonlyu/tun2socks)），支持 `ping`（ICMP Echo）
- 提供系统托盘管理（thanks [systray](https://github.com/gogpu/systray)）、多服务器切换、自定义直连/代理规则和服务端链式代理

## 下载

在 [Release 页面](https://github.com/nange/easyss/releases)下载对应平台的二进制文件。

macOS 版未经 Apple 公证，首次运行若被 Gatekeeper 拦截，请在 `Easyss.app` 所在目录执行：

```bash
xattr -cr ./Easyss.app
```

之后即可正常打开。配置文件需与程序同目录，建议将 app 放在可写目录而不是 `/Applications`；源码编译请参考 `Makefile`。

## 用法

### 客户端

创建 `config.json` 并与 `easyss` 二进制放在同一目录。支持两种配置模式，加载时自动识别：

- **简化模式**：扁平 JSON，兼容 v2，适合大多数用户
- **完整模式**：嵌套 JSON，支持多服务器等高级功能，需 `"version": 3` 且 `servers` 非空

#### 简化模式（推荐）

最简配置：

```json
{
  "server": "your-domain.com",
  "server_port": 443,
  "password": "",
  "local_port": 4080,
  "log_file_path": "easyss.log"
}
```

**常用参数：**

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `server` | 必填 | 服务器地址（域名或 IP，不含端口） |
| `server_port` | 443 | 服务器端口；未配置或为 0 时使用 443 |
| `password` | 必填 | 与服务端一致的共享密钥 |
| `local_port` | 0 | 本地 SOCKS5 端口；为 0 时不启动本地代理，通常需填 4080。未显式配置 `http_port` 且 `local_port > 0` 时自动设为 `local_port + 1000` |
| `method` | `aes-256-gcm` | 加密方式，可选 `aes-256-gcm`、`chacha20-poly1305` |
| `proxy_rule` | `auto` | 可选 `auto`、`reverse_auto`、`proxy`、`direct`、`auto_block` |
| `timeout` | 30 | 基础超时秒数，范围 15–60；各项空闲、拨号与 DNS 超时由它派生 |
| `bind_all` | false | 监听所有本地接口；开启时请同时设置代理鉴权 |
| `auth_username` / `auth_password` | 空 | 本地代理鉴权，需成对配置；只对非回环来源生效 |
| `outbound_proto` | `auto` | `auto`（h2 优先；启动时做一次质量判定，之后仅在 h2 低于 256KiB/s 或传输失败时探测 h3）、`h2`、`h3`（只用 QUIC，不回退）；`native` 等同 `auto`，`quic` 等同 `h3` |
| `h3_congestion` | `auto` | h3 拥塞控制，可选 `auto`、`bbr`、`brutal` |
| `h3_max_tx_mbps` / `h3_max_rx_mbps` | 30 / 50 | 每条 h3 QUIC 连接的发送/接收目标（Mbps）；未设置或为 0 时取默认值，有效范围 1–10000 |
| `log_level` | `info` | `debug`、`info`、`warn`、`error` |
| `log_file_path` | 空 | 日志文件路径；空则输出到标准输出 |

其余字段见 `./easyss -show-config-example-simple`，完整模式字段见 `./easyss -show-config-example`；命令行参数可用 `./easyss --help` 查看。

> **口令**：示例中故意留空。`password` 是客户端与服务端共享的密钥，至少 8 字符（服务端会拒绝更短的口令，8–15 字符仅告警），建议 16 字符以上，可用 `openssl rand -hex 24` 生成。两端必须完全一致，修改时需同时更新。

`bind_all` 开启后，未启用鉴权会打印安全警告（托盘版还会通知），此时局域网内任何设备都能经本机访问内网服务。

#### 完整模式

最简配置：

```json
{
  "version": 3,
  "servers": [
    {
      "host": "your-domain.com",
      "port": 443,
      "password": ""
    }
  ],
  "local": {
    "socks_port": 4080,
    "http_port": 5080
  },
  "log": {
    "level": "info",
    "file_path": "easyss.log"
  },
  "timeout": 30
}
```

`"version": 3` 且 `servers` 非空是完整模式的识别条件。

**`servers[]` 参数：**

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `host` | 必填 | 服务器域名或 IP 字面量，不含端口 |
| `name` | 空 | 托盘菜单展示名，留空显示 `host:port`；不参与实际连接 |
| `port` | 443 | 服务器端口 |
| `password` | 必填 | 与服务端一致的共享密钥 |
| `method` | `aes-256-gcm` | 加密方式，需在服务端 `allowed_methods` 内 |
| `sn` | 空 | TLS SNI 覆盖，空则使用 `host`；服务端使用 IP 证书时必须留空 |
| `ca_path` | 空 | 自定义 CA 证书路径 |
| `default` | false | 是否默认使用；都不设置时取第一项 |

旧键 `servers[].address` 仍可作为 `host` 读取；新旧键同时出现会报错，`host` 不得包含端口。

**`local` 参数：**

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `local.socks_port` | 0 | 本地 SOCKS5 端口；为 0 时不启动本地代理 |
| `local.http_port` | `socks_port + 1000`（`socks_port > 0` 时） | 本地 HTTP 代理端口；显式配置优先，`socks_port` 为 0 时不能单独设置非零端口 |
| `local.bind_all` | false | 监听所有本地接口；开启时请同时设置 `auth_username` / `auth_password` |
| `local.disable_sys_proxy` | false | 是否不设置系统代理（headless 版默认会设置） |
| `local.enable_tun2socks` | false | 启用 TUN 全局透明代理 |
| `local.enable_forward_dns` | false | 路由器透明代理的 DNS 转发，见下文 |
| `local.enable_quic` | false | 允许被代理的 QUIC（UDP 443）；关闭后这类流量会被丢弃并回退 TCP。与隧道 h3 无关 |
| `local.tun_mtu` | 1500 | TUN 设备与 tun2socks 的 MTU，范围 1280–9000 |

**`routing` 与其他参数：**

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `routing.proxy_rule` | `auto` | 代理规则，可选值同简化模式的 `proxy_rule` |
| `routing.ipv6_rule` | `auto` | `auto`、`enable`、`disable`；其他值按 `disable` 处理 |
| `routing.direct_file` / `proxy_file` | 空 | 自定义直连/代理规则文件，见下文 |
| `auth_username` / `auth_password` | 空 | 本地代理鉴权，成对配置；只对非回环来源生效 |
| `timeout` | 30 | 基础超时秒数，范围 15–60 |
| `log.level` | `info` | 日志级别 |
| `log.file_path` | 空 | 日志文件路径 |
| `pprof_enabled` | false | 是否开启 `127.0.0.1:6060` 的 pprof 服务 |

**传输与 h3 设置：**

- 客户端 `transport.protocol` 默认 `auto`：h2 优先；进程启动后做一次 h2/h3 质量判定，升级到 h3 后不再做周期复核（仅 h3 不可用时探测回退）；判定保持 h2 时只周期测 h2，h2 低于 256KiB/s 或探针失败时才追加 h3 探测，h3 达到现有质量判据则进入试用并升级。可选 `h2`，或 `h3`（只走 QUIC，失败不回退）。服务端 `transport.h3_enabled` 未配置时默认开启，显式 `false` 可关闭；请放行或映射 `server.port` 的 TCP 和 UDP。
- 服务端默认开启 h3 但初始化失败时只记录警告并降级为仅 TCP；显式设置为 `true` 时则会启动失败。
- `transport.h3_congestion` 默认 `auto`，可选 `bbr`、`brutal`。`transport.h3_max_tx_mbps` / `transport.h3_max_rx_mbps` 是每条 QUIC 连接的发送/接收目标（客户端默认 30/50 Mbps，服务端默认 50/50 Mbps），不是总带宽上限。
- h2 连接池/窗口、其他 h3 与 `shaper` 参数见 `./easyss -show-config-example`，默认值适用于绝大多数网络，按需调整即可。

保存配置后运行 `./easyss`，托盘会出现 Easyss 图标：

![托盘图标](docs/images/tray.png)

- **开启 TUN（系统全局流量）需要管理员权限**：Windows 会弹出 UAC，授权后以管理员身份重启并开启；macOS/Linux 会就地请求提权。
- **网络尚未就绪**：服务端域名解析失败只会变成启动警告，本地代理端口照常监听并在后台重试；若配置了 TUN，本次启动会跳过它，网络恢复后在托盘菜单重新开启即可。
- **无托盘运行**：`easyss-headless` 会在本地代理启动成功后设置系统代理；桌面版加 `--disable-tray` 时则会在启动核心前设置。两者都在退出时撤销；不需要时设 `disable_sys_proxy: true`（完整模式为 `local.disable_sys_proxy`）。Linux 以 root/systemd 运行时 `gsettings`/`dbus` 可能不可用，可改用 TUN 或手动配置代理。异常退出可能残留系统代理，GNOME 下可执行 `gsettings set org.gnome.system.proxy mode 'none'` 恢复。

**自定义直连/代理规则：**

用 `direct_file` / `proxy_file`（完整模式位于 `routing`）指定文本文件，每行一条：

```text
# direct.txt：IP、CIDR、域名、glob、regexp
39.156.66.10
206.0.68.0/23
baidu.com
*cn-*
regexp:^.*\.mycdn\.com$

# proxy.txt：同样格式
10.0.0.0/8
google.com
*google*
```

- 每行按 `regexp:` → 含 `*` 的 glob → CIDR → IP → 域名识别；域名包含子域名，匹配不区分大小写。
- 空行和以 `#` 开头的整行会跳过；不支持行尾注释（`#` 可能是规则的一部分）。
- 路由优先级：自定义直连 > 自定义代理 > auto/Geo 规则。
- 客户端遇到无法编译的规则会告警并跳过；服务端非法 `next_proxy_file` 会导致启动失败。
- 相对路径先按当前工作目录查找，找不到时回退到可执行文件所在目录（macOS 为 `.app` 旁）。

### 手机客户端

手机客户端 [EasyssTun.apk](https://github.com/nange/easyss/releases) 可直接下载，源码见 [nange/EasyssTun](https://github.com/nange/EasyssTun)。可将常用国内大流量 App 勾选为跳过以减少耗电；不设置也会自动判断直连或代理。

### 服务器端

创建 `config.json` 并与 `easyss-server` 放在同一目录。最简配置：

```json
{
  "version": 3,
  "server": {
    "host": "your-domain.com",
    "port": 443,
    "password": ""
  },
  "log": {
    "level": "info",
    "file_path": "easyss.log"
  },
  "timeout": 30
}
```

`server.host` 填自己的域名（需已解析到本机）或公网 IPv4 字面量；使用自定义证书时也可留空或使用私有地址。使用自动证书（ACME）时，私有/保留地址和 IPv6 字面量会报错。`password` 示例故意留空，至少 8 字符，建议 16 字符以上。

其余字段及默认值见 `./easyss-server -show-config-example`。

**常用参数：**

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `server.host` | 条件必填 | 域名或公网 IPv4，也是 ACME 证书标识符；使用自定义证书时可留空或使用私有地址 |
| `server.port` | 443 | 监听端口 |
| `server.bind` | 空 | 可选监听地址（主机名或 IP，不含端口） |
| `server.password` | 必填 | 与客户端一致的共享密钥 |
| `server.allowed_methods` | `aes-256-gcm`, `chacha20-poly1305` | 允许的加密方式 |
| `server.disable_failure_penalty` | false | 关闭解密失败按源 IP 降速；CDN 等共用公网回源地址的部署应开启 |
| `server.cert_path` / `server.key_path` | 空 | 自定义证书和私钥，必须成对配置 |
| `server.email` | 空（自动） | ACME 证书邮箱；未配置时优先复用已有 ACME 邮箱，找不到时随机生成 |
| `fallback.target` | 空 | 回落页面目标，见下 |
| `timeout` | 30 | 基础超时秒数，范围 15–60 |
| `transport.h3_enabled` | true | 是否在同端口开启 h3；可显式设为 `false` |
| `pprof_enabled` | false | 是否开启 `127.0.0.1:6060` 的 pprof 服务 |

- **自定义证书**：私有网络或无公网域名/IP 时，可配置 `server.cert_path` + `server.key_path`；证书 SAN 必须包含客户端连接的地址，客户端在 `servers[].ca_path` 填 CA 证书。`build/certs` 有 cfssl 示例。
- **兼容性**：旧键 `server.domain` 等价于 `server.host`，旧键 `server.listen` 会拆为 `server.port` 与可选的 `server.bind`；新旧键同时出现会报错。
- **回落页面 `fallback`**：`fallback.target` 为空时使用内置主题页面；可设为 URL（反向代理）、目录（按 URL path 返回 HTML）或单文件（所有路径返回同一页面）。URL 模式可用 `preserve_host` 透传原 Host，用 `cdn_domains` 列出需要代理中转的资源域名。优先级：反向代理 > 目录 > 单文件 > 内置主题。

执行：

```sh
./easyss-server                                   # 前台运行
nohup ./easyss-server > easyss-server.log 2>&1 &  # 后台运行
```

**注意：未使用自定义证书时，443 端口必须对公网可达，用于 ACME 的证书签发与续期。服务端监听 443 或启用 ICMP 支持时需要管理员/root 权限。**

#### 不用域名：公网 IP 自动申请证书

有公网 IPv4 且公网 443 可达时，把 `server.host` 填成该 IP 即可自动申请和续期 IP 证书；客户端填同一 IP（完整模式 `servers[].host`，简化模式 `server`），`sn` 留空。

- 只支持公网 IPv4；私有、保留、CGNAT 地址和 IPv6 字面量会报错。
- 仅支持 `tls-alpn-01` 验证：首次签发及每次续期都需要公网 443 可达；`server.port` 非 443 时需把公网 443 转发到该端口。
- IP 证书短生命周期且自动续期，请保留 `certmagic/` 证书目录，避免频繁重签。

#### Docker 部署

准备 `config.json`，将其挂载到容器内并通过 `-c` 指定；建议同时挂载证书目录，避免重建容器时丢失 ACME 证书：

```sh
docker run -d --name easyss --network host \
  -v /path/to/config.json:/opt/easyss/config.json:ro \
  -v easyss-certmagic:/opt/easyss/certmagic \
  nange/docker-easyss:latest -c /opt/easyss/config.json
```

服务端默认同时监听 TCP 和 UDP（h3）。`--network host` 无需额外映射；桥接网络下必须同时映射 `server.port` 的 TCP 和 UDP，例如 `-p 443:443/tcp -p 443:443/udp`。

## 高级用法

### 服务器部署在反向代理（或 CDN）之后

Easyss v3 兼容反向代理和 CDN 部署：把 Nginx、Cloudflare 等反向代理的流量转发到 `easyss-server`，客户端填写反向代理的地址和端口即可。

服务端默认开启的 h3 需要客户端到服务端的端到端 UDP，只转发 TCP 的反向代理/CDN 无法承载 h3；客户端 `auto` 模式仍可走 h2。若回源地址被多个用户共用（如 CDN 公网回源），请设置 `server.disable_failure_penalty: true`，避免未知用户的解密失败触发整个回源地址的降速。

### 配置 Cloudflare 优选 IP

可将 Cloudflare CDN 作为反向代理并把流量转发给 Easyss，配合优选 IP 通常能改善访问速度。简化模式把 `server` 配为优选 IP、`sn` 配为 Cloudflare 后台的域名；完整模式对应 `servers[].host` 与 `servers[].sn`。此时 `sn` 必须是域名，不能留空。

### 作为透明代理部署在路由器或软路由上

将 Easyss 部署在路由器/软路由上，可让整个局域网透明代理。设置 `enable_tun2socks: true` 和 `enable_forward_dns: true`；完整模式位于 `local.*`。本地 SOCKS5 端口必须有值：简化模式为 `local_port`，完整模式为 `local.socks_port`，缺失时启动会失败。

`enable_forward_dns` 会在本机所有网卡的 UDP 53 上接住 LAN 查询并送回 TUN，由代理侧按域名分流；自身不做屏蔽或缓存。运行时必须保持 TUN 生效：TUN 未就绪时，转发器对所有查询返回 REFUSED，避免 DNS 泄漏。

还需：

1. 把 LAN 设备的 DHCP DNS 指向这台路由器的 LAN IP（如 `192.168.1.1`）；网关也要指向它，否则流量不会经过这台主机。
2. 只在 LAN 侧放行 UDP 53，不要在公网开放，否则会变成开放解析器。
3. 若 53 端口被 `dnsmasq` 或 `systemd-resolved` 占用，先停用它们的 DNS 监听。
4. 需要 IPv4/IPv6 转发时，在系统配置中开启 `net.ipv4.ip_forward` / `net.ipv6.conf.all.forwarding`。

转发器只监听 UDP 53；LAN 客户端改用 TCP 53 重试的查询不会得到应答，可让 dnsmasq 承接 TCP 后再转发。

### 服务端链式代理

服务端可以把请求再转发给下一级 SOCKS5 代理：

```json
{
  "next_proxy": {
    "url": "socks5://your-ip:your-port",
    "next_proxy_file": "next_proxy.txt",
    "enable_udp": false,
    "all_host": false
  }
}
```

- `next_proxy.url`：下一级代理地址，格式 `socks5://ip:port`。
- `next_proxy.next_proxy_file`：走链式代理的 IP/CIDR/域名列表，格式与客户端的 `direct_file` / `proxy_file` 一致；但无法编译的规则会让服务端启动失败。
- `next_proxy.enable_udp`：是否转发 UDP（需下一级代理支持 UDP ASSOCIATE）。
- `next_proxy.all_host`：是否让所有请求走链式代理；未指定 `next_proxy_file` 时只由它决定。

## LICENSE

MIT License
