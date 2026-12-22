//! Userspace WireGuard with BoringTun.
//!
//! The agent uses BoringTun directly and not through `WGApi<Userspace>`,
//! which makes BoringTun handle SIGINT and SIGTERM itself.
//! Then BoringTun can take the signal from the agent and stop the tunnel,
//! and the node cannot leave the cluster gracefully.
//! With an own control socket (`uapi_fd`) BoringTun leaves the signals alone.

use std::io::{self, BufRead, BufReader, Write};
use std::net::UdpSocket;
use std::os::fd::{AsRawFd, IntoRawFd};
use std::os::unix::net::UnixStream;
use std::thread;
use std::time::{Duration, Instant};

use anyhow::Context;
use defguard_boringtun::device::{DeviceConfig, DeviceHandle};
use defguard_wireguard_rs::host::Host;
use defguard_wireguard_rs::key::Key;
use defguard_wireguard_rs::peer::Peer;
use defguard_wireguard_rs::{InterfaceConfiguration, Userspace, WGApi, WireguardInterfaceApi};

/// How long to wait until the kernel removes a closed interface.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(2);
/// How long BoringTun may take to answer a command.
const COMMAND_TIMEOUT: Duration = Duration::from_secs(3);

/// A TUN interface with BoringTun behind it. Dropping it closes the interface.
pub struct Tunnel {
    name: String,
    /// The other end of the control socket of BoringTun.
    control: UnixStream,
    configured: bool,
    _device: DeviceHandle,
}

impl Tunnel {
    pub fn create(name: &str) -> anyhow::Result<Tunnel> {
        let (control, device_end) = UnixStream::pair()?;
        control.set_read_timeout(Some(COMMAND_TIMEOUT))?;
        let config = DeviceConfig {
            // BoringTun owns this end from now on.
            uapi_fd: device_end.into_raw_fd(),
            ..DeviceConfig::default()
        };
        let device = DeviceHandle::new(name, config)
            .with_context(|| format!("cannot create userspace WireGuard interface {name}"))?;
        Ok(Tunnel {
            name: name.to_string(),
            control,
            configured: false,
            _device: device,
        })
    }

    pub fn is_configured(&self) -> bool {
        self.configured
    }

    /// Sets the key, the addresses and the peers. Call it only once:
    /// it adds the addresses, and does not remove old ones.
    pub fn configure(&mut self, config: &InterfaceConfiguration) -> anyhow::Result<()> {
        self.configured = true;
        if let Some(mtu) = config.mtu {
            set_mtu(&self.name, mtu).context("cannot set the MTU")?;
        }
        // This call only uses netlink, so it works without a `WGApi` device.
        let addresses = WGApi::<Userspace>::new(self.name.as_str())?;
        for address in &config.addresses {
            addresses.assign_address(address)?;
        }
        let host: Host = config.try_into()?;
        self.set(&host.as_uapi())?;
        set_up(&self.name).context("cannot bring the interface up")
    }

    pub fn configure_peer(&mut self, peer: &Peer) -> anyhow::Result<()> {
        // BoringTun panics on a change of an existing peer, so remove it first.
        // Removing an unknown peer does nothing.
        self.remove_peer(&peer.public_key)?;
        self.set(&peer.as_uapi_update())
    }

    pub fn remove_peer(&mut self, public_key: &Key) -> anyhow::Result<()> {
        self.set(&Peer::new(public_key.clone()).as_uapi_remove())
    }

    /// Sends a `set` command. The format is the WireGuard cross-platform userspace protocol:
    /// https://www.wireguard.com/xplatform/
    fn set(&mut self, body: &str) -> anyhow::Result<()> {
        self.control
            .write_all(format!("set=1\n{body}\n").as_bytes())?;
        let errno = read_errno(BufReader::new(&self.control))
            .context("no answer from userspace WireGuard")?;
        anyhow::ensure!(errno == 0, "userspace WireGuard failed with errno {errno}");
        Ok(())
    }
}

/// Reads the answer to a `set` command: a line `errno=<number>` and an empty line.
fn read_errno(reader: impl BufRead) -> io::Result<i32> {
    let mut errno = None;
    for line in reader.lines() {
        let line = line?;
        if line.is_empty() {
            break;
        }
        if let Some(value) = line.strip_prefix("errno=") {
            errno = value.parse().ok();
        }
    }
    errno.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "no errno in the answer"))
}

/// An interface request for `name`, for `ioctl`.
fn interface_request(name: &str) -> io::Result<libc::ifreq> {
    // SAFETY: `ifreq` is a plain C struct, and all zeros is a valid value of it.
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    // The last byte stays zero.
    if name.len() >= request.ifr_name.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "interface name too long",
        ));
    }
    for (to, from) in request.ifr_name.iter_mut().zip(name.bytes()) {
        *to = from as libc::c_char;
    }
    Ok(request)
}

fn interface_ioctl(command: libc::Ioctl, request: &mut libc::ifreq) -> io::Result<()> {
    // Interface requests work on any socket.
    let socket = UdpSocket::bind("127.0.0.1:0")?;
    // SAFETY: the socket is open, and `request` is a valid `ifreq` during the call.
    // All commands used here take an `ifreq`.
    match unsafe { libc::ioctl(socket.as_raw_fd(), command, request as *mut libc::ifreq) } {
        -1 => Err(io::Error::last_os_error()),
        _ => Ok(()),
    }
}

fn set_mtu(name: &str, mtu: u32) -> io::Result<()> {
    let mut request = interface_request(name)?;
    request.ifr_ifru.ifru_mtu = mtu
        .try_into()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "MTU too large"))?;
    interface_ioctl(libc::SIOCSIFMTU, &mut request)
}

fn set_up(name: &str) -> io::Result<()> {
    let mut request = interface_request(name)?;
    interface_ioctl(libc::SIOCGIFFLAGS, &mut request)?;
    // SAFETY: SIOCGIFFLAGS filled `ifru_flags`.
    unsafe { request.ifr_ifru.ifru_flags |= libc::IFF_UP as libc::c_short };
    interface_ioctl(libc::SIOCSIFFLAGS, &mut request)
}

/// Waits until the interface `name` does not exist.
///
/// BoringTun closes an interface in its own threads, a moment after the drop.
/// A new interface with the same name before that would attach to the old one.
pub fn wait_until_closed(name: &str) -> anyhow::Result<()> {
    let deadline = Instant::now() + CLOSE_TIMEOUT;
    while interface_exists(&std::fs::read_to_string("/proc/self/net/dev")?, name) {
        anyhow::ensure!(
            Instant::now() < deadline,
            "interface {name} still exists after {CLOSE_TIMEOUT:?}"
        );
        thread::sleep(Duration::from_millis(5));
    }
    Ok(())
}

/// Returns true if the text of `/proc/net/dev` lists the interface `name`.
fn interface_exists(proc_net_dev: &str, name: &str) -> bool {
    proc_net_dev
        .lines()
        .filter_map(|line| line.rsplit_once(':'))
        .any(|(interface, _)| interface.trim() == name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interface_is_found_by_its_whole_name() {
        let text = "Inter-|   Receive  |  Transmit\n \
             face |bytes    packets|bytes    packets\n    \
             lo:     100       1      100       1\n\
             yaco-boot:       0       0        0       0\n";
        assert!(interface_exists(text, "lo"));
        assert!(interface_exists(text, "yaco-boot"));
        assert!(!interface_exists(text, "yaco"));
        assert!(!interface_exists(text, "yaco-mesh"));
    }

    #[test]
    fn errno_is_read_from_the_answer() {
        assert_eq!(read_errno("errno=0\n\n".as_bytes()).unwrap(), 0);
        assert_eq!(read_errno("errno=22\n\n".as_bytes()).unwrap(), 22);
        assert!(read_errno("\n".as_bytes()).is_err());
        assert!(read_errno("".as_bytes()).is_err());
    }

    #[test]
    fn too_long_interface_name_is_an_error() {
        assert!(interface_request("fifteen-letters").is_ok());
        assert!(interface_request("sixteen-letters-").is_err());
    }
}
