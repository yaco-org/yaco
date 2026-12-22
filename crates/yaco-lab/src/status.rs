//! What every node sees and reaches.
//!
//! There is no control plane to ask, so this asks every node, and the answers can differ.

use std::collections::BTreeMap;
use std::fmt::Write;
use std::net::Ipv4Addr;
use std::thread;

use serde::Serialize;
use yaco_api::{Liveness, Node};

use crate::docker;
use crate::state::{Fault, NodeId, State};

/// Label of all containers and of the network of the lab. The value is the node ID.
pub const LABEL: &str = "yaco-lab";

/// The port of the node API. A protocol constant of the agent.
const API_PORT: u16 = 7284;

#[derive(Clone, Debug, Serialize)]
pub struct Status {
    pub nodes: Vec<NodeStatus>,
    pub faults: Vec<Fault>,
}

#[derive(Clone, Debug, Serialize)]
pub struct NodeStatus {
    pub id: NodeId,
    /// The container state from Docker, for example "running", "paused" or "exited".
    pub container: String,
    pub public_ip: Ipv4Addr,
    /// None if the agent has no mesh address yet, or does not run.
    pub mesh_ip: Option<Ipv4Addr>,
    /// What this node says about the nodes that it knows, itself included.
    /// None if its API does not answer.
    pub sees: Option<BTreeMap<NodeId, Liveness>>,
    /// The other nodes that answer a ping of this node directly over the mesh.
    /// A link that is cut in one direction fails for both nodes.
    pub reaches: Vec<NodeId>,
}

impl NodeStatus {
    pub fn is_running(&self) -> bool {
        self.container == "running"
    }
}

impl Status {
    /// Asks all nodes. Takes one or two seconds if some do not reach each other.
    pub fn collect(state: &State) -> anyhow::Result<Status> {
        let containers = containers()?;
        let mut nodes: Vec<NodeStatus> = in_parallel(&state.nodes, |&id| {
            let container = containers.get(&id.to_string()).cloned();
            let container = container.unwrap_or_else(|| "missing".to_string());
            let answer = (container == "running").then(|| ask_node(id)).flatten();
            let (mesh_ip, sees) = answer.unwrap_or_default();
            NodeStatus {
                id,
                container,
                public_ip: id.public_ip(),
                mesh_ip,
                sees,
                reaches: Vec::new(),
            }
        });

        let addresses: Vec<(NodeId, Ipv4Addr)> = nodes
            .iter()
            .filter_map(|node| Some((node.id, node.mesh_ip?)))
            .collect();
        let reached = in_parallel(&nodes, |node| match node.mesh_ip {
            Some(_) => ping(node.id, &addresses),
            None => Vec::new(),
        });
        for (node, reaches) in nodes.iter_mut().zip(reached) {
            node.reaches = reaches;
        }
        Ok(Status {
            nodes,
            faults: state.faults.clone(),
        })
    }

    /// Returns true if every running node sees exactly the running nodes as live,
    /// and reaches all of them.
    pub fn is_settled(&self) -> bool {
        let running: Vec<NodeId> = self
            .nodes
            .iter()
            .filter(|node| node.is_running())
            .map(|node| node.id)
            .collect();
        self.nodes
            .iter()
            .filter(|node| node.is_running())
            .all(|node| {
                let live = node.sees.iter().flatten();
                let live = live.filter(|(_, liveness)| **liveness == Liveness::Live);
                let reaches_all = running
                    .iter()
                    .all(|id| *id == node.id || node.reaches.contains(id));
                live.map(|(id, _)| *id).eq(running.iter().copied()) && reaches_all
            })
    }

    /// The status as a table for the terminal.
    pub fn render(&self) -> String {
        let mut text = String::new();
        write!(text, "{:<6}{:<10}{:<14}", "NODE", "STATE", "MESH IP").unwrap();
        for node in &self.nodes {
            write!(text, "{:<7}", node.id).unwrap();
        }
        for node in &self.nodes {
            let mesh_ip = node.mesh_ip.map_or("-".to_string(), |ip| ip.to_string());
            write!(
                text,
                "\n{:<6}{:<10}{:<14}",
                node.id, node.container, mesh_ip
            )
            .unwrap();
            for other in &self.nodes {
                write!(text, "{:<7}", cell(node, other)).unwrap();
            }
        }
        text += "\n\nA row is what one node sees. \"!\": it cannot reach that node directly.\n";
        if self.faults.is_empty() {
            text += "No broken links.\n";
        } else {
            text += "Broken links:\n";
            for line in describe_faults(&self.faults) {
                text += &format!("  {line}\n");
            }
        }
        text.lines()
            .map(|line| format!("{}\n", line.trim_end()))
            .collect()
    }
}

/// What `node` sees of `other`.
fn cell(node: &NodeStatus, other: &NodeStatus) -> String {
    let Some(sees) = &node.sees else {
        return "-".to_string();
    };
    if node.id == other.id {
        return ".".to_string();
    }
    let liveness = match sees.get(&other.id) {
        Some(Liveness::Live) => "live",
        Some(Liveness::Dead) => "dead",
        Some(Liveness::Leaving) => "left",
        None => "?",
    };
    // Nobody reaches a node that does not run, so that is not worth a mark.
    let mark = other.is_running() && !node.reaches.contains(&other.id);
    format!("{liveness}{}", if mark { "!" } else { "" })
}

/// One line for each broken link. Equal faults in both directions are one line.
fn describe_faults(faults: &[Fault]) -> Vec<String> {
    let has = |from, to, loss| faults.contains(&Fault { from, to, loss });
    faults
        .iter()
        .filter(|f| f.from < f.to || !has(f.to, f.from, f.loss))
        .map(|f| {
            let arrow = if has(f.to, f.from, f.loss) {
                "<->"
            } else {
                "->"
            };
            let effect = match f.loss {
                100 => "cut".to_string(),
                loss => format!("{loss}% loss"),
            };
            format!("{} {arrow} {}: {effect}", f.from, f.to)
        })
        .collect()
}

/// The state of every container of the lab, by node ID.
pub fn containers() -> anyhow::Result<BTreeMap<String, String>> {
    let format = format!("{{{{.Label \"{LABEL}\"}}}} {{{{.State}}}}");
    let filter = format!("label={LABEL}");
    let list = docker::run(&["ps", "--all", "--filter", &filter, "--format", &format])?;
    Ok(list
        .lines()
        .filter_map(|line| line.split_once(' '))
        .map(|(node, state)| (node.to_string(), state.to_string()))
        .collect())
}

type Answer = (Option<Ipv4Addr>, Option<BTreeMap<NodeId, Liveness>>);

/// Asks the node API. It listens on the mesh address only, so the request runs in the container.
fn ask_node(node: NodeId) -> Option<Answer> {
    let script = format!(
        "ip=$(ip -4 -o addr show dev yaco-mesh | awk '{{print $4}}' | cut -d/ -f1); \
         echo \"$ip\"; [ -z \"$ip\" ] || curl -s --max-time 2 \"http://$ip:{API_PORT}/v1/nodes\" || true"
    );
    let answer = docker::run(&["exec", &node.container(), "sh", "-c", &script]).ok()?;
    Some(parse_answer(&answer))
}

/// Parses the mesh IP on the first line and the JSON of the API after it.
fn parse_answer(answer: &str) -> Answer {
    let (ip, json) = answer.split_once('\n').unwrap_or((answer, ""));
    let sees = serde_json::from_str::<Vec<Node>>(json).ok().map(|nodes| {
        nodes
            .iter()
            .filter_map(|node| Some((node.id.parse().ok()?, node.liveness)))
            .collect()
    });
    (ip.trim().parse().ok(), sees)
}

/// Returns the nodes of `addresses` that answer a ping from `node`, except itself.
fn ping(node: NodeId, addresses: &[(NodeId, Ipv4Addr)]) -> Vec<NodeId> {
    // Three packets, so that a link that loses some packets still counts as working.
    let mut script = String::new();
    for (other, ip) in addresses.iter().filter(|(other, _)| *other != node) {
        script += &format!("(ping -c 3 -i 0.2 -W 1 {ip} >/dev/null 2>&1 && echo {other}) & ");
    }
    script += "wait";
    let answer = docker::run(&["exec", &node.container(), "sh", "-c", &script]);
    let mut reached: Vec<NodeId> = answer
        .unwrap_or_default()
        .lines()
        .filter_map(|line| line.parse().ok())
        .collect();
    reached.sort();
    reached
}

/// Runs `work` for all items at the same time. Returns the results in the order of the items.
pub fn in_parallel<T: Sync, R: Send>(items: &[T], work: impl Fn(&T) -> R + Sync) -> Vec<R> {
    thread::scope(|scope| {
        let work = &work;
        let threads: Vec<_> = items
            .iter()
            .map(|item| scope.spawn(move || work(item)))
            .collect();
        threads
            .into_iter()
            .map(|thread| thread.join().expect("a worker thread panicked"))
            .collect()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(number: u8) -> NodeId {
        format!("n{number}").parse().unwrap()
    }

    fn node(id: u8, container: &str, sees: &[(u8, Liveness)], reaches: &[u8]) -> NodeStatus {
        NodeStatus {
            id: n(id),
            container: container.to_string(),
            public_ip: n(id).public_ip(),
            mesh_ip: (container == "running").then_some(Ipv4Addr::new(10, 42, 0, id)),
            sees: (container == "running").then(|| sees.iter().map(|&(i, l)| (n(i), l)).collect()),
            reaches: reaches.iter().map(|&i| n(i)).collect(),
        }
    }

    use Liveness::{Dead, Leaving, Live};

    #[test]
    fn api_port_is_the_port_of_the_agent() {
        assert_eq!(API_PORT, yaco_agent::api::API_PORT);
    }

    #[test]
    fn stopped_nodes_do_not_block_settling() {
        let mut status = Status {
            nodes: vec![
                node(1, "running", &[(1, Live), (2, Live), (3, Leaving)], &[2]),
                node(2, "running", &[(1, Live), (2, Live), (3, Dead)], &[1]),
                node(3, "exited", &[], &[]),
            ],
            faults: Vec::new(),
        };
        assert!(status.is_settled());
        status.nodes[0].reaches.clear();
        assert!(!status.is_settled());
    }

    #[test]
    fn stale_or_missing_views_are_not_settled() {
        for sees in [
            vec![(1, Live), (2, Dead)],
            vec![(1, Live)],
            vec![(1, Live), (2, Live), (3, Live)],
        ] {
            let status = Status {
                nodes: vec![
                    node(1, "running", &sees, &[2]),
                    node(2, "running", &[(1, Live), (2, Live)], &[1]),
                    node(3, "exited", &[], &[]),
                ],
                faults: Vec::new(),
            };
            assert!(!status.is_settled(), "settled: {sees:?}");
        }
    }

    #[test]
    fn table_shows_views_and_broken_links() {
        let cut = |from, to, loss| Fault {
            from: n(from),
            to: n(to),
            loss,
        };
        let status = Status {
            nodes: vec![
                node(1, "running", &[(1, Live), (2, Live), (3, Leaving)], &[]),
                node(2, "running", &[(2, Live)], &[1]),
                node(3, "exited", &[], &[]),
            ],
            faults: vec![cut(1, 2, 100), cut(2, 1, 100), cut(3, 1, 20)],
        };
        assert_eq!(
            status.render(),
            "\
NODE  STATE     MESH IP       n1     n2     n3
n1    running   10.42.0.1     .      live!  left
n2    running   10.42.0.2     ?      .      ?
n3    exited    -             -      -      -

A row is what one node sees. \"!\": it cannot reach that node directly.
Broken links:
  n1 <-> n2: cut
  n3 -> n1: 20% loss
"
        );
    }

    #[test]
    fn answer_without_api_still_has_the_address() {
        assert_eq!(
            parse_answer("10.42.0.1\n"),
            (Some(Ipv4Addr::new(10, 42, 0, 1)), None)
        );
        assert_eq!(parse_answer("\n"), (None, None));
    }
}
