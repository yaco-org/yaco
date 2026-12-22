use std::io::IsTerminal;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;

use anyhow::Context;
use clap::Parser;
use defguard_wireguard_rs::key::Key;
use tokio::net::TcpListener;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::{broadcast, mpsc, watch};
use tracing_subscriber::EnvFilter;
use yaco_agent::api::{self, ApiState};
use yaco_agent::config::Config;
use yaco_agent::facts::Facts;
use yaco_agent::gossip;
use yaco_agent::join::{self, Bootstrap, JoinServer};
use yaco_agent::keys::ClusterKeys;
use yaco_agent::mesh::{self, Mesh, MeshPeer};
use yaco_agent::view::{self, ClusterView};

#[derive(Parser)]
#[command(version, about = "YACO node agent")]
struct Args {
    /// Path of the config file. See `yaco.example.toml`.
    #[arg(long, env = "YACO_CONFIG", default_value = "/etc/yaco/yaco.toml")]
    config: PathBuf,

    /// The cluster secret. Every node of the cluster has the same token.
    /// Prefer the environment variable: command line arguments are visible to other users.
    #[arg(long, env = "YACO_TOKEN", hide_env_values = true)]
    token: String,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        // No color codes in files and in the journal.
        .with_ansi(std::io::stdout().is_terminal())
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let args = Args::parse();
    let config = Config::load(&args.config)?;
    let keys = ClusterKeys::derive(&args.token)?;

    // A new key on every start. Storing it on disk is a later step.
    let private_key = Key::generate();
    let public_key = private_key.public_key();
    let mut boot = Bootstrap::create(&config)?;
    // Pending peers to `mesh::sync_peers`, and all peers of this node back to the join server.
    let (new_peers_tx, new_peers_rx) = mpsc::unbounded_channel();
    let (peers_tx, peers_rx) = watch::channel(Vec::new());
    // The cluster view (`view::run`) to its readers: the latest view, and every change.
    let (view_tx, view_rx) = watch::channel(ClusterView::empty(&config.node.id));
    let (changes_tx, _) = broadcast::channel(view::CHANGE_BUFFER);

    let (own_facts, members, gossip_seeds) = if config.node.seeds.is_empty() {
        tracing::info!("no seeds, starting a new cluster");
        (
            MeshPeer::own(&config, &public_key, 0),
            Vec::new(),
            Vec::new(),
        )
    } else {
        let (own_facts, response) = join::join(&mut boot, &keys, &config, &public_key).await?;
        // The gossip seed is the mesh address of the seed.
        (own_facts, response.members, vec![response.gossip_seed])
    };

    let mut mesh = Mesh::create(&config, &private_key, &keys.mesh_psk, own_facts.mesh_ip)?;

    // Send all discovered peers from joining a cluster to be configured by `mesh::sync_peers`
    for peer in members {
        new_peers_tx.send(peer)?;
    }

    let gossip_addr = SocketAddr::new(IpAddr::V4(own_facts.mesh_ip), gossip::GOSSIP_PORT);
    let chitchat_config = gossip::config(
        &config.node.id,
        gossip_addr,
        &gossip_seeds,
        &config.tuning,
        &config.cluster,
    );
    let own = Facts {
        mesh: Some(own_facts.to_facts()),
    };
    let handle = gossip::start(chitchat_config, own.to_key_values()).await?;

    let api_addr = SocketAddr::new(IpAddr::V4(own_facts.mesh_ip), api::API_PORT);
    let api_listener = TcpListener::bind(api_addr)
        .await
        .with_context(|| format!("cannot bind the node API to {api_addr}"))?;

    // From now on, this node is a seed for other nodes.
    boot.set_server(&keys)?;
    let join_server = JoinServer::new(
        config.clone(),
        own_facts.clone(),
        gossip_addr,
        new_peers_tx,
        peers_rx,
    );

    tracing::info!(
        node_id = %config.node.id,
        public_ip = %config.node.public_ip,
        gossip = %gossip_addr,
        api = %api_addr,
        mesh_ip = %own_facts.mesh_ip,
        wg_endpoint = %own_facts.endpoint,
        boot_port = config.node.boot_port,
        config_fingerprint = %config.cluster.fingerprint(),
        "agent started"
    );

    // systemd and `docker stop` stop a service with SIGTERM, Ctrl-C sends SIGINT.
    let mut sigterm = signal(SignalKind::terminate()).context("cannot listen for SIGTERM")?;
    let mut sigint = signal(SignalKind::interrupt()).context("cannot listen for SIGINT")?;

    let result = tokio::select! {
        _ = async {
            tokio::join!(
                view::run(&handle, view_tx, changes_tx.clone(), config.tuning.peer_resync_interval),
                view::log_membership(view_rx.clone()),
                mesh::sync_peers(view_rx.clone(), &mut mesh, new_peers_rx, peers_tx, config.tuning.peer_resync_interval),
            )
        } => {
            tracing::error!("chitchat stopped");
            handle.shutdown().await
        }
        result = join::serve(join_server) => {
            tracing::error!("join endpoint stopped: {result:?}");
            handle.shutdown().await
        }
        result = api::serve(api_listener, ApiState { view: view_rx.clone(), changes: changes_tx.clone() }) => {
            tracing::error!("node API stopped: {result:?}");
            handle.shutdown().await
        }
        _ = async {
            tokio::select! {
                _ = sigterm.recv() => {}
                _ = sigint.recv() => {}
            }
        } => {
            tracing::info!("leaving the cluster");
            gossip::leave(handle, &config.tuning).await
        }
    };

    mesh.remove();
    result
}
