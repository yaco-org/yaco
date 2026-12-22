//! The operations on the lab.

use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::Context;

use crate::docker;
use crate::state::{MAX_NODES, NodeId, SUBNET, State, Store};
use crate::status::{LABEL, Status, containers, in_parallel};

const NETWORK: &str = "yaco-lab";
/// The image with the agent, and the image without it for `--agent`.
const NODE_IMAGE: &str = "yaco-lab-node";
const TOOLS_IMAGE: &str = "yaco-lab-tools";

/// How long a node may take to join. The agent gives up by itself after five rounds.
const JOIN_TIMEOUT: Duration = Duration::from_secs(90);

pub struct Options {
    pub nodes: u8,
    pub wireguard: String,
    /// A prebuilt agent. None builds the agent of this workspace in Docker.
    pub agent: Option<PathBuf>,
}

/// How to take a node down.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outage {
    /// SIGTERM: the node leaves the cluster gracefully.
    Stop,
    /// SIGKILL: the node disappears, as in a power cut.
    Kill,
    /// The node freezes, and continues where it was after a start.
    Pause,
}

pub struct Lab {
    store: Store,
}

impl Lab {
    pub fn open() -> anyhow::Result<Lab> {
        Ok(Lab {
            store: Store::open()?,
        })
    }

    /// Builds the image and starts a new lab. `progress` gets a line for every step.
    pub fn up(&self, options: Options, progress: &dyn Fn(&str)) -> anyhow::Result<()> {
        anyhow::ensure!(
            !self.store.exists() && containers()?.is_empty(),
            "there is a lab already. Remove it with `down`"
        );
        anyhow::ensure!(
            (1..=MAX_NODES).contains(&options.nodes),
            "a lab has 1 to {MAX_NODES} nodes"
        );
        let agent = match options.agent {
            Some(path) => Some(
                path.canonicalize()
                    .with_context(|| format!("cannot find the agent {}", path.display()))?,
            ),
            None => None,
        };

        progress("building the node image");
        build_image(agent.is_some())?;

        self.store.save(&State {
            token: format!("lab-{:032x}", rand::random::<u128>()),
            wireguard: options.wireguard,
            agent,
            nodes: Vec::new(),
            faults: Vec::new(),
        })?;
        docker::run(&[
            "network", "create", "--label", LABEL, "--subnet", SUBNET, NETWORK,
        ])?;
        for _ in 0..options.nodes {
            self.add(progress)?;
        }
        Ok(())
    }

    /// Adds a node that joins through the nodes that exist, and waits until it joined.
    ///
    /// One node at a time: all joining nodes share one bootstrap key,
    /// so nodes that join at the same moment disturb each other.
    pub fn add(&self, progress: &dyn Fn(&str)) -> anyhow::Result<NodeId> {
        let (state, node) = self.store.change(State::add_node)?;
        progress(&format!("starting {node}"));
        self.write_configs(&state)?;

        let mount = format!("{}:/lab:ro", self.store.node_dir(node).display());
        let token = format!("YACO_TOKEN={}", state.token);
        let label = format!("{LABEL}={node}");
        let (name, id, ip) = (
            node.container(),
            node.to_string(),
            node.public_ip().to_string(),
        );
        let mut args = vec![
            "run",
            "--detach",
            "--name",
            &name,
            "--hostname",
            &id,
            "--label",
            &label,
            "--network",
            NETWORK,
            "--ip",
            &ip,
            "--cap-add",
            "NET_ADMIN",
            "--env",
            &token,
            "--volume",
            &mount,
        ];
        // For userspace WireGuard.
        if Path::new("/dev/net/tun").exists() {
            args.extend(["--device", "/dev/net/tun"]);
        }
        let agent_mount = state
            .agent
            .as_ref()
            .map(|path| format!("{}:/usr/local/bin/yaco-agent:ro", path.display()));
        match &agent_mount {
            Some(mount) => args.extend(["--volume", mount, TOOLS_IMAGE]),
            None => args.push(NODE_IMAGE),
        }
        docker::run(&args)?;
        self.wait_until_joined(&state, node)?;
        Ok(node)
    }

    /// Writes the agent configs of all nodes. The agents read them on their next start.
    ///
    /// Every node has all others as seeds, so that any node can restart and join again.
    /// Only the first node has none on its first start, so it starts the cluster.
    fn write_configs(&self, state: &State) -> anyhow::Result<()> {
        state.nodes.iter().try_for_each(|&node| {
            let seeds = others(state, node);
            self.store.write_agent_config(state, node, &seeds)
        })
    }

    /// Removes the containers, the network and the files. The images stay as a build cache.
    pub fn down(&self) -> anyhow::Result<()> {
        let filter = format!("label={LABEL}");
        let ids = docker::run(&["ps", "--all", "--quiet", "--filter", &filter])?;
        let ids: Vec<&str> = ids.lines().collect();
        if !ids.is_empty() {
            docker::run(&[&["rm", "--force"], &ids[..]].concat())?;
        }
        let networks = docker::run(&["network", "ls", "--quiet", "--filter", &filter])?;
        for network in networks.lines() {
            docker::run(&["network", "rm", network])?;
        }
        self.store.remove()
    }

    pub fn status(&self) -> anyhow::Result<Status> {
        let mut status = Status::collect(&self.store.load()?)?;
        // The links can have changed while the nodes answered.
        status.faults = self.store.load()?.faults;
        Ok(status)
    }

    /// Waits until all running nodes see and reach each other (`Status::is_settled`).
    pub fn wait(&self, timeout: Duration) -> anyhow::Result<()> {
        let deadline = Instant::now() + timeout;
        loop {
            let status = self.status()?;
            if status.is_settled() {
                return Ok(());
            }
            anyhow::ensure!(
                Instant::now() < deadline,
                "the nodes do not agree after {timeout:?}:\n{}",
                status.render()
            );
            thread::sleep(Duration::from_millis(500));
        }
    }

    pub fn take_down(&self, nodes: &[NodeId], outage: Outage) -> anyhow::Result<()> {
        self.store.load()?.check_nodes(nodes)?;
        let command = match outage {
            Outage::Stop => "stop",
            Outage::Kill => "kill",
            Outage::Pause => "pause",
        };
        all(in_parallel(nodes, |node| {
            docker::run(&[command, &node.container()])
        }))
    }

    /// Starts stopped nodes, and continues paused nodes.
    /// With `new_cluster`, the only node in `nodes` starts a new cluster and joins no other.
    pub fn start(&self, nodes: &[NodeId], new_cluster: bool) -> anyhow::Result<()> {
        let state = self.store.load()?;
        state.check_nodes(nodes)?;
        anyhow::ensure!(
            !new_cluster || nodes.len() == 1,
            "only one node can start a new cluster, the others join it"
        );
        let containers = containers()?;
        for &node in nodes {
            match containers.get(&node.to_string()).map(String::as_str) {
                Some("running") => {
                    anyhow::ensure!(!new_cluster, "{node} is running. Stop it first");
                }
                Some("paused") => {
                    anyhow::ensure!(!new_cluster, "{node} is paused. Stop it first");
                    docker::run(&["unpause", &node.container()])?;
                    // The links can have changed while the node could not load the rules.
                    load_firewall(&state, node)?;
                }
                _ => {
                    let seeds = if new_cluster {
                        Vec::new()
                    } else {
                        others(&state, node)
                    };
                    self.store.write_agent_config(&state, node, &seeds)?;
                    docker::run(&["start", &node.container()])?;
                    self.wait_until_joined(&state, node)?;
                }
            }
        }
        Ok(())
    }

    /// Changes the broken links, and loads the new rules on all running nodes.
    pub fn change_links(
        &self,
        change: impl FnOnce(&mut State) -> anyhow::Result<()>,
    ) -> anyhow::Result<()> {
        let (state, ()) = self.store.change(change)?;
        let containers = containers()?;
        let running: Vec<NodeId> = state
            .nodes
            .iter()
            .copied()
            .filter(|node| {
                containers
                    .get(&node.to_string())
                    .is_some_and(|s| s == "running")
            })
            .collect();
        all(in_parallel(&running, |&node| load_firewall(&state, node)))
    }

    pub fn logs(&self, node: NodeId, follow: bool) -> anyhow::Result<()> {
        self.store.load()?.check_nodes(&[node])?;
        let name = node.container();
        let mut args = vec!["logs", &name];
        if follow {
            args.push("--follow");
        }
        docker::run_on_terminal(&args)
    }

    /// Waits until the node API answers: the agent starts it after the join.
    fn wait_until_joined(&self, state: &State, node: NodeId) -> anyhow::Result<()> {
        let only = State {
            nodes: vec![node],
            ..state.clone()
        };
        let deadline = Instant::now() + JOIN_TIMEOUT;
        loop {
            let status = Status::collect(&only)?;
            if status.nodes[0].sees.is_some() {
                return Ok(());
            }
            if !status.nodes[0].is_running() || Instant::now() > deadline {
                anyhow::bail!(
                    "{node} did not join. Look at `logs {node}`.\n\
                     If no other node runs, `start --new-cluster {node}` starts a new cluster"
                );
            }
            thread::sleep(Duration::from_millis(300));
        }
    }
}

/// The seeds of `node`: all other nodes.
fn others(state: &State, node: NodeId) -> Vec<NodeId> {
    let others = state.nodes.iter().copied();
    others.filter(|other| *other != node).collect()
}

fn load_firewall(state: &State, node: NodeId) -> anyhow::Result<()> {
    let args = ["exec", "--interactive", &node.container(), "nft", "-f", "-"];
    docker::run_with_input(&args, &state.firewall(node))
        .with_context(|| format!("cannot change the links of {node}"))?;
    Ok(())
}

/// The first error of `results`, after all of them finished.
fn all<T>(results: Vec<anyhow::Result<T>>) -> anyhow::Result<()> {
    results.into_iter().try_for_each(|result| result.map(drop))
}

/// Builds the image of the nodes from the workspace that this program was built in.
fn build_image(tools_only: bool) -> anyhow::Result<()> {
    let workspace = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
    let dockerfile = concat!(env!("CARGO_MANIFEST_DIR"), "/docker/Dockerfile");
    let (target, tag) = if tools_only {
        ("tools", TOOLS_IMAGE)
    } else {
        ("node", NODE_IMAGE)
    };
    docker::run_on_terminal(&[
        "build", "--file", dockerfile, "--target", target, "--tag", tag, workspace,
    ])
}
