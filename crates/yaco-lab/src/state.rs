//! The state of the lab: which nodes exist and which links are broken.
//!
//! It is one JSON file, so that separate commands (and later a web UI) work on the same lab.
//! Every node also has a directory with its agent config and its firewall rules,
//! which its container mounts read-only at `/lab`.
//! A container loses its firewall rules when it stops, and loads them again from the file.

use std::fmt;
use std::fs::{self, File};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use anyhow::Context;
use serde::{Deserialize, Serialize};

/// The network of the containers, in place of the public internet.
pub const SUBNET: &str = "10.99.0.0/24";
/// Node n1 has the address 10.99.0.11. The lower addresses are for Docker.
const FIRST_HOST: u8 = 10;
pub const MAX_NODES: u8 = 50;

/// The default `node.boot_port` of the agent.
const BOOT_PORT: u16 = 7282;

/// A node of the lab: n1, n2 and so on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct NodeId(u8);

impl NodeId {
    /// The address of the node outside the mesh.
    pub fn public_ip(self) -> Ipv4Addr {
        Ipv4Addr::new(10, 99, 0, FIRST_HOST + self.0)
    }

    pub fn container(self) -> String {
        format!("yaco-lab-{self}")
    }
}

impl fmt::Display for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        // `pad` and not `write!`, so that tables can set a width.
        f.pad(&format!("n{}", self.0))
    }
}

impl FromStr for NodeId {
    type Err = anyhow::Error;

    fn from_str(text: &str) -> anyhow::Result<Self> {
        text.strip_prefix('n')
            .and_then(|number| number.parse().ok())
            .filter(|number| (1..=MAX_NODES).contains(number))
            .map(NodeId)
            .with_context(|| format!("\"{text}\" is not a node. Nodes are n1 to n{MAX_NODES}"))
    }
}

impl TryFrom<String> for NodeId {
    type Error = anyhow::Error;

    fn try_from(text: String) -> anyhow::Result<Self> {
        text.parse()
    }
}

impl From<NodeId> for String {
    fn from(node: NodeId) -> String {
        node.to_string()
    }
}

/// A broken direction of a link.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fault {
    pub from: NodeId,
    pub to: NodeId,
    /// How many percent of the packets are lost, 1 to 100. 100 is a cut.
    pub loss: u8,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct State {
    /// The join token.
    pub token: String,
    /// The value of `node.wireguard` of all nodes.
    pub wireguard: String,
    /// A prebuilt agent of the host to use, and not the one in the image.
    pub agent: Option<PathBuf>,
    pub nodes: Vec<NodeId>,
    pub faults: Vec<Fault>,
}

impl State {
    /// Adds the node with the next free number.
    pub fn add_node(&mut self) -> anyhow::Result<NodeId> {
        let number = self.nodes.last().map_or(1, |last| last.0 + 1);
        anyhow::ensure!(number <= MAX_NODES, "a lab has at most {MAX_NODES} nodes");
        self.nodes.push(NodeId(number));
        Ok(NodeId(number))
    }

    pub fn check_nodes(&self, nodes: &[NodeId]) -> anyhow::Result<()> {
        for node in nodes {
            anyhow::ensure!(self.nodes.contains(node), "the lab has no node {node}");
        }
        Ok(())
    }

    /// Sets the loss from one node to another. 0 repairs the direction.
    pub fn set_loss(&mut self, from: NodeId, to: NodeId, loss: u8) -> anyhow::Result<()> {
        self.check_nodes(&[from, to])?;
        anyhow::ensure!(from != to, "{from} has no link to itself");
        anyhow::ensure!(loss <= 100, "the loss is more than 100%");
        self.faults.retain(|f| (f.from, f.to) != (from, to));
        if loss > 0 {
            self.faults.push(Fault { from, to, loss });
            self.faults.sort_by_key(|f| (f.from, f.to));
        }
        Ok(())
    }

    /// Cuts all links between nodes of different groups.
    /// Links to nodes in no group stay as they are.
    pub fn partition(&mut self, groups: &[Vec<NodeId>]) -> anyhow::Result<()> {
        anyhow::ensure!(groups.len() >= 2, "a partition has two or more groups");
        let mut seen = Vec::new();
        for &node in groups.iter().flatten() {
            anyhow::ensure!(!seen.contains(&node), "{node} is in the partition twice");
            seen.push(node);
        }
        for (i, group) in groups.iter().enumerate() {
            let others = groups.iter().enumerate().filter(|(j, _)| *j != i);
            for &to in others.flat_map(|(_, other)| other) {
                for &from in group {
                    self.set_loss(from, to, 100)?;
                }
            }
        }
        Ok(())
    }

    /// The agent config of `node`, with `seeds` as its seeds.
    pub fn agent_config(&self, node: NodeId, seeds: &[NodeId]) -> String {
        let seeds: Vec<String> = seeds
            .iter()
            .map(|seed| format!("\"{}:{BOOT_PORT}\"", seed.public_ip()))
            .collect();
        format!(
            "[node]\nid = \"{node}\"\npublic_ip = \"{}\"\nseeds = [{}]\nwireguard = \"{}\"\n",
            node.public_ip(),
            seeds.join(", "),
            self.wireguard,
        )
    }

    /// The nftables rules of `node`.
    /// Every node drops what it must not receive, so a rule is one direction of a link.
    /// The rules match the addresses outside the mesh, so they break WireGuard as a real outage does.
    pub fn firewall(&self, node: NodeId) -> String {
        // The first two lines remove the old table, if there is one. nft applies the file at once.
        let mut rules = String::from(
            "table ip yaco_lab {}\ndelete table ip yaco_lab\ntable ip yaco_lab {\n  \
             chain input {\n    type filter hook input priority raw; policy accept;\n",
        );
        for fault in self.faults.iter().filter(|fault| fault.to == node) {
            let chance = match fault.loss {
                100 => String::new(),
                loss => format!("numgen random mod 100 < {loss} "),
            };
            rules += &format!("    ip saddr {} {chance}drop\n", fault.from.public_ip());
        }
        rules + "  }\n}\n"
    }
}

/// Parses the groups of a partition, for example "n1,n2 / n3".
pub fn parse_groups(text: &str) -> anyhow::Result<Vec<Vec<NodeId>>> {
    text.split('/')
        .map(|group| {
            let nodes: Vec<NodeId> = group
                .split([',', ' '])
                .filter(|node| !node.is_empty())
                .map(str::parse)
                .collect::<anyhow::Result<_>>()?;
            anyhow::ensure!(!nodes.is_empty(), "a group of the partition is empty");
            Ok(nodes)
        })
        .collect()
}

/// The directory with the state file and the files of the nodes.
pub struct Store {
    dir: PathBuf,
}

impl Store {
    /// `YACO_LAB_DIR`, or `yaco-lab` in the state directory of the user.
    pub fn open() -> anyhow::Result<Store> {
        let var = |name| std::env::var_os(name).filter(|value| !value.is_empty());
        let dir = var("YACO_LAB_DIR")
            .map(PathBuf::from)
            .or_else(|| var("XDG_STATE_HOME").map(|dir| PathBuf::from(dir).join("yaco-lab")))
            .or_else(|| var("HOME").map(|dir| PathBuf::from(dir).join(".local/state/yaco-lab")))
            .context("set YACO_LAB_DIR to a directory for the state of the lab")?;
        Store::at(&dir)
    }

    pub fn at(dir: &Path) -> anyhow::Result<Store> {
        fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
        Ok(Store {
            // Docker needs absolute paths for mounts.
            dir: dir.canonicalize()?,
        })
    }

    pub fn node_dir(&self, node: NodeId) -> PathBuf {
        self.dir.join(node.to_string())
    }

    fn state_file(&self) -> PathBuf {
        self.dir.join("state.json")
    }

    pub fn exists(&self) -> bool {
        self.state_file().exists()
    }

    pub fn load(&self) -> anyhow::Result<State> {
        anyhow::ensure!(self.exists(), "there is no lab. Start one with `up`");
        let path = self.state_file();
        serde_json::from_slice(&fs::read(&path)?)
            .with_context(|| format!("cannot read {}", path.display()))
    }

    pub fn save(&self, state: &State) -> anyhow::Result<()> {
        replace(&self.state_file(), &serde_json::to_string_pretty(state)?)
    }

    /// Changes the state, and writes the firewall rules of all nodes.
    /// Other commands wait until the change is saved.
    pub fn change<T>(
        &self,
        change: impl FnOnce(&mut State) -> anyhow::Result<T>,
    ) -> anyhow::Result<(State, T)> {
        let lock = File::create(self.dir.join("lock"))?;
        lock.lock()?;
        let mut state = self.load()?;
        let result = change(&mut state)?;
        for &node in &state.nodes {
            fs::create_dir_all(self.node_dir(node))?;
            replace(
                &self.node_dir(node).join("faults.nft"),
                &state.firewall(node),
            )?;
        }
        self.save(&state)?;
        Ok((state, result))
    }

    pub fn write_agent_config(
        &self,
        state: &State,
        node: NodeId,
        seeds: &[NodeId],
    ) -> anyhow::Result<()> {
        replace(
            &self.node_dir(node).join("yaco.toml"),
            &state.agent_config(node, seeds),
        )
    }

    /// Removes the files of the lab. Only those: the user can choose the directory.
    pub fn remove(&self) -> anyhow::Result<()> {
        if !self.exists() {
            return Ok(());
        }
        for node in self.load()?.nodes {
            let dir = self.node_dir(node);
            for file in ["yaco.toml", "faults.nft"] {
                remove_if_exists(fs::remove_file(dir.join(file)))?;
            }
            remove_if_exists(fs::remove_dir(dir))?;
        }
        remove_if_exists(fs::remove_file(self.dir.join("lock")))?;
        remove_if_exists(fs::remove_file(self.state_file()))
    }
}

fn remove_if_exists(result: std::io::Result<()>) -> anyhow::Result<()> {
    match result {
        Err(err) if err.kind() != std::io::ErrorKind::NotFound => Err(err.into()),
        _ => Ok(()),
    }
}

/// Replaces a file at once, so that a reader never sees half of it.
fn replace(path: &Path, text: &str) -> anyhow::Result<()> {
    let new = path.with_extension("new");
    fs::write(&new, text)
        .and_then(|()| fs::rename(&new, path))
        .with_context(|| format!("cannot write {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lab(count: u8) -> State {
        State {
            token: "lab-test-token-0123456789".to_string(),
            wireguard: "auto".to_string(),
            agent: None,
            nodes: (1..=count).map(NodeId).collect(),
            faults: Vec::new(),
        }
    }

    fn n(number: u8) -> NodeId {
        NodeId(number)
    }

    #[test]
    fn node_ids_are_checked() {
        assert_eq!("n7".parse::<NodeId>().unwrap(), n(7));
        for bad in ["", "n", "7", "n0", "n51", "x1", "n1 "] {
            assert!(bad.parse::<NodeId>().is_err(), "accepted: {bad:?}");
        }
    }

    #[test]
    fn agent_accepts_the_config() {
        let text = lab(3).agent_config(n(3), &[n(1), n(2)]);
        let config = yaco_agent::config::Config::parse(&text).unwrap();
        assert_eq!(config.node.id, "n3");
        assert_eq!(config.node.public_ip, n(3).public_ip());
        assert_eq!(config.node.boot_port, BOOT_PORT);
        assert_eq!(
            config.node.seeds,
            [
                "10.99.0.11:7282".parse().unwrap(),
                "10.99.0.12:7282".parse().unwrap()
            ]
        );
    }

    #[test]
    fn a_fault_is_a_rule_of_the_receiver() {
        let mut lab = lab(3);
        lab.set_loss(n(1), n(2), 100).unwrap();
        lab.set_loss(n(3), n(2), 30).unwrap();
        let rules = lab.firewall(n(2));
        assert!(rules.contains("    ip saddr 10.99.0.11 drop\n"));
        assert!(rules.contains("    ip saddr 10.99.0.13 numgen random mod 100 < 30 drop\n"));
        assert!(!lab.firewall(n(1)).contains("saddr"));

        lab.set_loss(n(1), n(2), 0).unwrap();
        assert!(!lab.firewall(n(2)).contains("10.99.0.11"));
    }

    #[test]
    fn partition_cuts_only_between_groups() {
        let mut lab = lab(4);
        lab.partition(&parse_groups("n1,n2 / n3").unwrap()).unwrap();
        let cut: Vec<_> = lab.faults.iter().map(|f| (f.from.0, f.to.0)).collect();
        assert_eq!(cut, [(1, 3), (2, 3), (3, 1), (3, 2)]);
    }

    #[test]
    fn bad_partitions_are_errors() {
        for bad in ["n1,n2", "n1 / n1", "n1 / n9", "n1 /", "n1 / two"] {
            let result = parse_groups(bad).and_then(|groups| lab(3).partition(&groups));
            assert!(result.is_err(), "accepted: {bad}");
        }
    }

    #[test]
    fn bad_faults_are_errors() {
        assert!(lab(3).set_loss(n(1), n(1), 100).is_err());
        assert!(lab(3).set_loss(n(1), n(4), 100).is_err());
        assert!(lab(3).set_loss(n(1), n(2), 101).is_err());
    }

    #[test]
    fn state_survives_a_round_trip() {
        let mut lab = lab(2);
        lab.set_loss(n(1), n(2), 50).unwrap();
        let json = serde_json::to_string(&lab).unwrap();
        assert_eq!(serde_json::from_str::<State>(&json).unwrap(), lab);
    }
}
