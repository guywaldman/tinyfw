use std::time::Duration;
use testcontainers::{GenericImage, ImageExt, core::WaitFor, runners::AsyncRunner};

/// Create the tinyfw container with given rules
async fn create_tinyfw_container(rules_json: &str) -> testcontainers::ContainerAsync<GenericImage> {
    let startup_script = format!(
        r#"set -eux
mkdir -p /dev/net
[ -c /dev/net/tun ] || mknod /dev/net/tun c 10 200
chmod 666 /dev/net/tun
echo '{}' > /etc/tinyfw_config.json
exec tinyfw --config /etc/tinyfw_config.json"#,
        rules_json.replace('\'', "'\\''") // escape single quotes for shell
    );

    GenericImage::new("tinyfw-tinyfw", "latest")
        .with_wait_for(WaitFor::seconds(2))
        .with_privileged(true)
        .with_cmd(vec!["/bin/bash", "-c", &startup_script])
        .with_startup_timeout(Duration::from_secs(30))
        .start()
        .await
        .expect("Failed to start tinyfw container")
}

/// Create an HTTP server container that shares network with tinyfw
async fn create_server_container(network_container_id: &str) -> testcontainers::ContainerAsync<GenericImage> {
    // Server binds to 0.0.0.0 - in shared network namespace, accessible via tinyfw's TUN IP
    let startup_script = r#"
        set -eux
        mkdir -p /srv/3000 /srv/3001
        echo 'Hello from port 3000!' > /srv/3000/index.html
        echo 'Hello from port 3001!' > /srv/3001/index.html
        cd /srv/3000 && python -m http.server 3000 &
        cd /srv/3001 && python -m http.server 3001 &
        sleep infinity
    "#;

    // Note: with_wait_for is called on GenericImage BEFORE ImageExt methods
    GenericImage::new("python", "3.12-slim")
        .with_wait_for(WaitFor::seconds(2))
        .with_network(format!("container:{}", network_container_id))
        .with_cmd(vec!["/bin/bash", "-c", startup_script])
        .with_startup_timeout(Duration::from_secs(30))
        .start()
        .await
        .expect("Failed to start server container")
}

/// Create test client container that shares network with tinyfw
async fn create_client_container(network_container_id: &str) -> testcontainers::ContainerAsync<GenericImage> {
    create_client_container_with_ip(network_container_id, "10.0.0.2").await
}

/// Create test client container with a specific IP that shares network with tinyfw
async fn create_client_container_with_ip(network_container_id: &str, ip: &str) -> testcontainers::ContainerAsync<GenericImage> {
    let startup_script = format!(
        r#"
        set -eux
        apt-get update && apt-get install -y --no-install-recommends iproute2 curl ca-certificates
        
        # Wait for TUN interface
        for i in $(seq 1 30); do
            if ip link show tinyfw0 2>/dev/null; then
                break
            fi
            sleep 1
        done
        
        # Configure routing with specified IP
        ip addr add {}/24 dev tinyfw0 || true
        ip link set tinyfw0 up || true
        ip route add 10.0.0.1/32 dev tinyfw0 || true
        
        sleep infinity
    "#,
        ip
    );

    // Note: with_wait_for is called on GenericImage BEFORE ImageExt methods
    GenericImage::new("debian", "bookworm-slim")
        .with_wait_for(WaitFor::seconds(5))
        .with_privileged(true)
        .with_network(format!("container:{}", network_container_id))
        .with_cmd(vec!["/bin/bash", "-c", &startup_script])
        .with_startup_timeout(Duration::from_secs(60))
        .start()
        .await
        .expect("Failed to start client container")
}

async fn wait_for_client_ready(client: &testcontainers::ContainerAsync<GenericImage>) {
    for _ in 0..30 {
        let result = client.exec(testcontainers::core::ExecCommand::new(["which", "curl"])).await;
        if let Ok(mut exec) = result {
            let output = exec.stdout_to_vec().await.unwrap_or_default();
            if !output.is_empty() {
                return;
            }
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// Run curl from client container and check result
async fn test_port_access(client: &testcontainers::ContainerAsync<GenericImage>, port: u16) -> bool {
    test_port_access_from_ip(client, port, None).await
}

/// Run curl from client container using a specific source IP and check result
async fn test_port_access_from_ip(client: &testcontainers::ContainerAsync<GenericImage>, port: u16, source_ip: Option<&str>) -> bool {
    let mut cmd = vec!["curl".to_string(), "-s".to_string(), "--max-time".to_string(), "3".to_string()];

    if let Some(ip) = source_ip {
        // Bind to a specific source IP
        cmd.push("--interface".to_string());
        cmd.push(ip.to_string());
    }

    cmd.push(format!("http://10.0.0.1:{}/", port));

    let result = client
        .exec(testcontainers::core::ExecCommand::new(
            cmd.iter().map(|s| s.as_str()).collect::<Vec<_>>(),
        ))
        .await;

    match result {
        Ok(mut exec) => {
            let output = exec.stdout_to_vec().await.unwrap_or_default();
            let stdout = String::from_utf8_lossy(&output);
            stdout.contains(&format!("Hello from port {}!", port))
        }
        Err(_) => false,
    }
}

#[tokio::test]
async fn test_allow_3000_deny_3001() {
    // Config: allow 3000, deny 3001
    let rules_json = r#"{
        "rules": [
            {
                "protocol": "tcp",
                "dest_port": 3000,
                "action": "allow",
                "forward_to": "127.0.0.1"
            },
            {
                "protocol": "tcp",
                "dest_port": 3001,
                "action": "deny",
                "forward_to": "127.0.0.1"
            }
        ]
    }"#;

    let tinyfw = create_tinyfw_container(rules_json).await;
    let tinyfw_id = tinyfw.id();

    let _server = create_server_container(tinyfw_id).await;
    let client = create_client_container(tinyfw_id).await;

    wait_for_client_ready(&client).await;

    // Test port 3000 - should be allowed
    let port_3000_ok = test_port_access(&client, 3000).await;
    assert!(port_3000_ok, "Port 3000 should be ALLOWED");

    // Test port 3001 - should be denied
    let port_3001_ok = test_port_access(&client, 3001).await;
    assert!(!port_3001_ok, "Port 3001 should be DENIED");
}

#[tokio::test]
async fn test_deny_3000_allow_3001() {
    // Config: deny 3000, allow 3001 (opposite of default)
    let rules_json = r#"{
        "rules": [
            {
                "protocol": "tcp",
                "dest_port": 3000,
                "action": "deny",
                "forward_to": "127.0.0.1"
            },
            {
                "protocol": "tcp",
                "dest_port": 3001,
                "action": "allow",
                "forward_to": "127.0.0.1"
            }
        ]
    }"#;

    let tinyfw = create_tinyfw_container(rules_json).await;
    let tinyfw_id = tinyfw.id();

    let _server = create_server_container(tinyfw_id).await;
    let client = create_client_container(tinyfw_id).await;

    wait_for_client_ready(&client).await;

    // Test port 3000 - should be denied
    let port_3000_ok = test_port_access(&client, 3000).await;
    assert!(!port_3000_ok, "Port 3000 should be DENIED");

    // Test port 3001 - should be allowed
    let port_3001_ok = test_port_access(&client, 3001).await;
    assert!(port_3001_ok, "Port 3001 should be ALLOWED");
}

#[tokio::test]
async fn test_deny_all() {
    // Config: deny both ports
    let rules_json = r#"{
        "rules": [
            {
                "protocol": "tcp",
                "dest_port": 3000,
                "action": "deny",
                "forward_to": "127.0.0.1"
            },
            {
                "protocol": "tcp",
                "dest_port": 3001,
                "action": "deny",
                "forward_to": "127.0.0.1"
            }
        ]
    }"#;

    let tinyfw = create_tinyfw_container(rules_json).await;
    let tinyfw_id = tinyfw.id();

    let _server = create_server_container(tinyfw_id).await;
    let client = create_client_container(tinyfw_id).await;

    wait_for_client_ready(&client).await;

    // Both ports should be denied
    let port_3000_ok = test_port_access(&client, 3000).await;
    assert!(!port_3000_ok, "Port 3000 should be DENIED");

    let port_3001_ok = test_port_access(&client, 3001).await;
    assert!(!port_3001_ok, "Port 3001 should be DENIED");
}

#[tokio::test]
async fn test_src_ip_filtering() {
    // Config: explicitly deny from 10.0.0.5/32, allow all others
    // Tests both allow and deny based on source IP in a single test
    let rules_json = r#"{
        "rules": [
            {
                "src_cidr": "10.0.0.5/32",
                "protocol": "tcp",
                "dest_port": 3000,
                "action": "deny",
                "forward_to": "127.0.0.1"
            },
            {
                "protocol": "tcp",
                "dest_port": 3000,
                "action": "allow",
                "forward_to": "127.0.0.1"
            }
        ]
    }"#;

    let tinyfw = create_tinyfw_container(rules_json).await;
    let tinyfw_id = tinyfw.id();

    let _server = create_server_container(tinyfw_id).await;

    // Create a client with 10.0.0.2 (default IP, allowed)
    let client = create_client_container_with_ip(tinyfw_id, "10.0.0.2").await;
    wait_for_client_ready(&client).await;

    // Test that default source IP (10.0.0.2) is allowed FIRST
    // (before adding any secondary IPs that might interfere)
    let allowed_ok = test_port_access(&client, 3000).await;
    assert!(allowed_ok, "Client 10.0.0.2 should be ALLOWED to access port 3000");

    // Now add second IP (10.0.0.5) to the same interface
    let _ = client
        .exec(testcontainers::core::ExecCommand::new([
            "ip",
            "addr",
            "add",
            "10.0.0.5/24",
            "dev",
            "tinyfw0",
        ]))
        .await;

    // Wait for IP to be configured
    tokio::time::sleep(Duration::from_secs(1)).await;

    // Test that 10.0.0.5 is denied (matches the src_cidr deny rule)
    let denied_ok = test_port_access_from_ip(&client, 3000, Some("10.0.0.5")).await;
    assert!(!denied_ok, "Client 10.0.0.5 should be DENIED from port 3000");
}

#[tokio::test]
async fn test_forward_to_port() {
    // Config: accept traffic on port 8080 and forward it to port 3000
    // Also allow port 3000 for sanity check
    // This tests the forward_to_port rule config that remaps destination ports
    let rules_json = r#"{
        "rules": [
            {
                "protocol": "tcp",
                "dest_port": 8080,
                "action": "allow",
                "forward_to": "127.0.0.1",
                "forward_to_port": 3000
            }
        ]
    }"#;

    let tinyfw = create_tinyfw_container(rules_json).await;
    let tinyfw_id = tinyfw.id();

    let _server = create_server_container(tinyfw_id).await;
    let client = create_client_container(tinyfw_id).await;

    wait_for_client_ready(&client).await;

    // Extra wait to ensure server is up
    tokio::time::sleep(Duration::from_secs(2)).await;

    // Test port 8080 - should be forwarded to 3000 on the backend and succeed
    let result = client
        .exec(testcontainers::core::ExecCommand::new([
            "curl",
            "-s",
            "--max-time",
            "5",
            "http://10.0.0.1:8080/",
        ]))
        .await;

    let success = match result {
        Ok(mut exec) => {
            let output = exec.stdout_to_vec().await.unwrap_or_default();
            let stdout = String::from_utf8_lossy(&output);
            // Should get response from port 3000 even though we connected to 8080
            stdout.contains("Hello from port 3000!")
        }
        Err(_) => false,
    };
    assert!(success, "Port 8080 should be forwarded to port 3000 and return 3000's response");

    // Negative test - access to 3001 should fail
    let port_3001_ok = test_port_access(&client, 3001).await;
    assert!(!port_3001_ok, "Port 3001 should be DENIED");
}
