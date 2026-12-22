//! Runs a whole lab: needs Docker, and removes its lab at the end.
//! It refuses to run while there is another lab.
//!
//!     cargo test -p yaco-lab --test docker -- --ignored
//!
//! Set `YACO_LAB_AGENT` to a prebuilt agent to skip the build in Docker.

use std::process::Command;
use std::time::{Duration, Instant};

use serde_json::Value;

struct Lab {
    dir: std::path::PathBuf,
}

impl Lab {
    fn command(&self, args: &str) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_yaco-lab"));
        command.args(args.split(' ')).env("YACO_LAB_DIR", &self.dir);
        command
    }

    fn run(&self, args: &str) {
        println!("yaco-lab {args}");
        let status = self.command(args).status().unwrap();
        assert!(status.success(), "yaco-lab {args} failed");
    }

    /// The status row of node `node`, for example `n1`.
    fn node(&self, node: &str) -> Value {
        let output = self.command("status --json").output().unwrap();
        let status: Value = serde_json::from_slice(&output.stdout).unwrap();
        let nodes = status["nodes"].as_array().unwrap();
        nodes.iter().find(|n| n["id"] == node).unwrap().clone()
    }

    /// Waits until `node` sees `other` as `liveness`.
    fn wait_until_seen(&self, node: &str, other: &str, liveness: &str) {
        let deadline = Instant::now() + Duration::from_secs(60);
        while self.node(node)["sees"][other] != liveness {
            assert!(
                Instant::now() < deadline,
                "{node} does not see {other} as {liveness}: {}",
                self.node(node)
            );
        }
    }

    fn reaches(&self, node: &str, other: &str) -> bool {
        let node = self.node(node);
        node["reaches"].as_array().unwrap().contains(&other.into())
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        if std::thread::panicking() {
            for node in ["n1", "n2", "n3"] {
                println!("--- log of {node}");
                let _ = self.command(&format!("logs {node}")).status();
            }
        }
        let _ = self.command("down").status();
        let _ = std::fs::remove_dir(&self.dir);
    }
}

#[test]
#[ignore = "needs Docker; run with --ignored"]
fn cluster_copes_with_outages() {
    let containers = yaco_lab::status::containers().unwrap();
    assert!(containers.is_empty(), "remove the running lab first");
    let lab = Lab {
        dir: std::env::temp_dir().join(format!("yaco-lab-test-{}", std::process::id())),
    };
    match std::env::var("YACO_LAB_AGENT") {
        Ok(agent) => lab.run(&format!("up 3 --agent {agent}")),
        Err(_) => lab.run("up 3"),
    }

    // Gossip takes the way over n3, but n1 and n2 do not reach each other.
    lab.run("cut n1 n2");
    assert!(!lab.reaches("n1", "n2") && !lab.reaches("n2", "n1"));
    assert!(lab.reaches("n1", "n3"));
    lab.run("heal n1 n2");
    lab.run("wait");

    // A partition, and a node that is stopped and started inside its part.
    lab.run("partition n1,n2 / n3");
    lab.wait_until_seen("n1", "n3", "dead");
    lab.wait_until_seen("n3", "n1", "dead");
    lab.run("kill n1");
    lab.run("start n1");
    assert!(!lab.reaches("n1", "n3"), "a restart repaired the link");
    lab.run("heal");
    lab.run("wait");

    // The first node comes back into the same cluster. A graceful stop is seen as one.
    lab.run("stop n1");
    lab.wait_until_seen("n2", "n1", "leaving");
    lab.run("start n1");
    lab.run("wait");

    // A frozen node continues with the links that changed in the meantime.
    lab.run("pause n2");
    lab.wait_until_seen("n1", "n2", "dead");
    lab.run("cut n2 n3 --one-way");
    lab.run("start n2");
    assert!(!lab.reaches("n2", "n3"));
    lab.run("heal");
    lab.run("wait");

    // After all nodes were down, one of them must start a new cluster.
    lab.run("kill n1 n2 n3");
    lab.run("start n2 --new-cluster");
    lab.run("start n1 n3");
    lab.run("add");
    lab.run("wait");
    assert_eq!(lab.node("n4")["sees"]["n2"], "live");
}
