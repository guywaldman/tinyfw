use anyhow::Result;
use tun_rs::{DeviceBuilder, SyncDevice};

pub fn setup_tun() -> Result<SyncDevice> {
    // Creates + configures the TUN interface (needs CAP_NET_ADMIN / root). The IP is assigned in userspace.
    let dev = DeviceBuilder::new().name("tinyfw0").mtu(1500).build_sync()?;

    Ok(dev)
}
