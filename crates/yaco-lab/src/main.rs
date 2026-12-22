use std::path::PathBuf;
use std::time::Duration;

use clap::{Args, Parser, Subcommand, ValueEnum};
use yaco_lab::lab::{Lab, Options, Outage};
use yaco_lab::state::{NodeId, parse_groups};

/// A YACO cluster in local Docker containers, to try out failures.
#[derive(Parser)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Start a new lab
    Up {
        #[arg(default_value_t = 3)]
        nodes: u8,
        /// WireGuard implementation of the nodes
        #[arg(long, value_enum, default_value = "auto")]
        wireguard: Wireguard,
        /// Use this agent binary, and do not build one in Docker.
        /// It must run on the C library of the image
        #[arg(long)]
        agent: Option<PathBuf>,
    },
    /// Remove the lab
    Down,
    /// Show what every node sees
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Wait until all running nodes see and reach each other
    Wait {
        /// Seconds until this gives up
        #[arg(long, default_value_t = 60)]
        timeout: u64,
    },
    /// Add a node that joins the cluster
    Add,
    /// Stop nodes gracefully: they leave the cluster
    Stop(Nodes),
    /// Kill nodes: they disappear, as in a power cut
    Kill(Nodes),
    /// Freeze nodes until `start`
    Pause(Nodes),
    /// Start stopped nodes again, or continue paused nodes
    Start {
        #[command(flatten)]
        nodes: Nodes,
        /// Start a new cluster and do not join. For the first node after all nodes were down
        #[arg(long)]
        new_cluster: bool,
    },
    /// Cut the link between two nodes
    Cut(Link),
    /// Lose a part of the packets between two nodes
    Loss {
        #[command(flatten)]
        link: Link,
        /// How many percent of the packets are lost. 0 repairs the link
        #[arg(value_parser = clap::value_parser!(u8).range(0..=100))]
        percent: u8,
    },
    /// Cut all links between groups of nodes, for example: partition n1,n2 / n3
    ///
    /// Nodes in no group keep their links.
    Partition {
        #[arg(required = true)]
        groups: Vec<String>,
    },
    /// Repair the link between two nodes, or all links
    Heal {
        #[arg(requires = "b")]
        a: Option<NodeId>,
        b: Option<NodeId>,
    },
    /// Serve a web UI for the lab on localhost
    Ui {
        #[arg(long, default_value_t = 7290)]
        port: u16,
    },
    /// Show the log of a node
    Logs {
        node: NodeId,
        #[arg(long, short)]
        follow: bool,
    },
}

#[derive(Args)]
struct Nodes {
    #[arg(required = true)]
    nodes: Vec<NodeId>,
}

#[derive(Args)]
struct Link {
    a: NodeId,
    b: NodeId,
    /// Only the packets from the first node to the second
    #[arg(long)]
    one_way: bool,
}

#[derive(Clone, Copy, ValueEnum)]
enum Wireguard {
    Auto,
    Kernel,
    Userspace,
}

fn main() -> anyhow::Result<()> {
    let lab = Lab::open()?;
    let progress = |line: &str| eprintln!("{line}");
    match Cli::parse().command {
        Command::Up {
            nodes,
            wireguard,
            agent,
        } => {
            let wireguard = match wireguard {
                Wireguard::Auto => "auto",
                Wireguard::Kernel => "kernel",
                Wireguard::Userspace => "userspace",
            };
            let options = Options {
                nodes,
                wireguard: wireguard.to_string(),
                agent,
            };
            lab.up(options, &progress)?;
            lab.wait(Duration::from_secs(60))?;
            print!("{}", lab.status()?.render());
        }
        Command::Down => lab.down()?,
        Command::Status { json: false } => print!("{}", lab.status()?.render()),
        Command::Status { json: true } => {
            println!("{}", serde_json::to_string_pretty(&lab.status()?)?)
        }
        Command::Wait { timeout } => lab.wait(Duration::from_secs(timeout))?,
        Command::Add => println!("{} joined", lab.add(&progress)?),
        Command::Stop(Nodes { nodes }) => lab.take_down(&nodes, Outage::Stop)?,
        Command::Kill(Nodes { nodes }) => lab.take_down(&nodes, Outage::Kill)?,
        Command::Pause(Nodes { nodes }) => lab.take_down(&nodes, Outage::Pause)?,
        Command::Start {
            nodes: Nodes { nodes },
            new_cluster,
        } => lab.start(&nodes, new_cluster)?,
        Command::Cut(link) => set_loss(&lab, link, 100)?,
        Command::Loss { link, percent } => set_loss(&lab, link, percent)?,
        Command::Partition { groups } => {
            let groups = parse_groups(&groups.join(" "))?;
            lab.change_links(|state| state.partition(&groups))?;
        }
        Command::Heal {
            a: Some(a),
            b: Some(b),
        } => set_loss(
            &lab,
            Link {
                a,
                b,
                one_way: false,
            },
            0,
        )?,
        Command::Heal { .. } => lab.change_links(|state| {
            state.faults.clear();
            Ok(())
        })?,
        Command::Ui { port } => yaco_lab::ui::serve(lab, port)?,
        Command::Logs { node, follow } => lab.logs(node, follow)?,
    }
    Ok(())
}

fn set_loss(lab: &Lab, link: Link, loss: u8) -> anyhow::Result<()> {
    lab.change_links(|state| {
        state.set_loss(link.a, link.b, loss)?;
        if !link.one_way {
            state.set_loss(link.b, link.a, loss)?;
        }
        Ok(())
    })
}
