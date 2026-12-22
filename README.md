# YACO

Egalitarian container orchestration platform.

[![OpenAPI spec](https://img.shields.io/badge/OpenAPI-node%20API-6BA539?logo=openapiinitiative&logoColor=white)](https://yaco-org.github.io/yaco/api/)
[![Coverage](https://img.shields.io/badge/coverage-report-blue)](https://yaco-org.github.io/yaco/coverage/)

## Privileges

The agent manages two WireGuard interfaces (`yaco-mesh` and `yaco-boot`), so it needs superuser permissions.

Alternatively, on a node, run it as a normal user with an ambient capability:

```ini
[Service]
User=yaco
AmbientCapabilities=CAP_NET_ADMIN
CapabilityBoundingSet=CAP_NET_ADMIN
```

## WireGuard implementation

By default the agent uses WireGuard in the kernel,
and falls back to a userspace implementation (BoringTun) if the kernel has none.
Set `node.wireguard` to `"kernel"` or `"userspace"` to choose one.
Both speak the same protocol, so the nodes of a cluster can use different ones.

Userspace WireGuard is slower. It also needs:

- `/dev/net/tun`, readable and writable for the user of the agent,
- a kernel with IPv6, even if the nodes only use IPv4.

## Starting a cluster

Every node of a cluster has the same join token.
You can make one with `openssl rand -base64 32`.
It must have at least 16 characters.

Every node has a config file, by default `/etc/yaco/yaco.toml` (change it with `--config` or `YACO_CONFIG`).
`yaco.example.toml` shows every value with its default.
Only `node.id` and `node.public_ip` are required.
The token is not in the config file and should be supplied with `YACO_TOKEN`.

The `[tuning]` table holds timing and retry values of one node. Nodes can have different values.
The `[cluster]` table must be the same on every node.
A joining node sends a fingerprint of it, and a seed with another `[cluster]` table refuses the join.

The first node has no seeds:

```toml
[node]
id = "n1"
public_ip = "203.0.113.1"
```

Every other node has the public IP and bootstrap port of any existing node:

```toml
[node]
id = "n2"
public_ip = "203.0.113.2"
seeds = ["203.0.113.1:7282"]
```

```sh
YACO_TOKEN=<token> yaco-agent --config /etc/yaco/yaco.toml
```

Open these UDP ports on every node (the defaults are shown):

| Port | Config key       | Use                                              |
| ---- | ---------------- | ------------------------------------------------ |
| 7281 | `node.mesh_port` | Mesh WireGuard interface                         |
| 7282 | `node.boot_port` | Bootstrap WireGuard interface, for joining nodes |

Gossip (UDP 7280) and the node API (TCP 7284)
run inside the mesh, on the mesh IP only.
Do not open them on the public interface.

## Tests

```sh
cargo test
```

The mesh test runs three agents in separate network namespaces.
It uses a user namespace, so it also needs no root.
It needs `unshare`, `ip`, `ping` and the WireGuard kernel module,
so it is ignored by default:

```sh
cargo test -p yaco-agent --test netns_mesh -- --ignored
```

Set `YACO_WIREGUARD=userspace` to run it with userspace WireGuard, without the kernel module.

To run one node by hand without root,
start a shell in a new user and network namespace:

```sh
unshare --user --map-root-user --net sh
```

## Demo lab

`yaco-lab` runs a cluster in local Docker containers,
to see how it copes with broken links and lost nodes. It needs Docker with BuildKit.

```sh
cargo lab up 3                    # build the agent in Docker and start n1, n2 and n3
cargo lab status                  # what every node sees
cargo lab cut n1 n2               # cut one link
cargo lab loss n1 n3 30 --one-way # lose 30% of the packets from n1 to n3
cargo lab partition n1,n2 / n3    # split the cluster
cargo lab heal                    # repair all links
cargo lab kill n2                 # a power cut. `stop` leaves gracefully, `pause` freezes
cargo lab start n2
cargo lab add                     # one more node joins
cargo lab down
```

`cargo lab ui` serves a web page with the same functions:
click a link to cut it or a node to stop it, and watch what the other nodes notice.

The nodes have no control plane, so they can disagree. `status` asks each of them:

```
NODE  STATE     MESH IP       n1     n2     n3
n1    running   10.42.107.91  .      live!  live
n2    running   10.42.17.102  live!  .      live
n3    running   10.42.15.26   live   live   .

A row is what one node sees. "!": it cannot reach that node directly.
Broken links:
  n1 <-> n2: cut
```

Here gossip between n1 and n2 goes through n3, so they are live for each other,
but the mesh does not relay other traffic.

- Links break outside the mesh, between the public addresses, and stay broken when a node restarts.
- Every node has all others as seeds, so a restarted node joins again.
  After all nodes were down, start the first one with `cargo lab start n1 --new-cluster`.
- `cargo lab up --agent target/debug/yaco-agent` uses an agent built on the host, which is faster.
  The C library of the host must not be newer than the one in the image.
- `status --json` and `wait` are for scripts.

The test of the lab needs Docker, so it is ignored by default:

```sh
cargo test -p yaco-lab --test docker -- --ignored
```

## Node API

Every node serves the node API on its mesh IP (TCP 7284).
`GET /v1/nodes` lists the nodes of the cluster, and `GET /v1/events` streams their changes as server-sent events.
For example, on a node:

```sh
curl http://<mesh IP>:7284/v1/nodes
curl -N http://<mesh IP>:7284/v1/events
```

The container operations answer 501 Not Implemented for now.

The handlers are in `crates/yaco-agent/src/api`, and the paths and types are in the `yaco-api` crate,
which clients can use too.
