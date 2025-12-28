devenv:
	cargo install cross --git https://github.com/cross-rs/cross

build:
	cross build --target aarch64-unknown-linux-gnu
	docker build -t tinyfw:latest -f Dockerfile .

temp:
	cross build --target aarch64-unknown-linux-gnu

	# Kill the existing tinyfw process if running
	docker exec tinyfw sh -c 'pkill -9 tinyfw || true'
	sleep 1

	# Copy new binary
	docker cp ./target/aarch64-unknown-linux-gnu/debug/tinyfw tinyfw:/usr/local/bin/tinyfw

	# Start tinyfw in background, logging to file
	docker exec -d tinyfw sh -c '/usr/local/bin/tinyfw > /var/log/tinyfw.log 2>&1'

	# Wait for TUN to be created and setup routing
	sleep 1
	docker exec tinyfw sh -c 'ip route add 10.0.0.1/32 dev tinyfw0 2>/dev/null || true'

	# Test port 3000 (should be ALLOWED)
	@echo "Testing port 3000 (should ALLOW):"
	docker exec lan curl -s --max-time 2 http://10.0.0.1:3000/ || echo "(connection failed)"

	# Test port 3001 (should be DENIED)
	@echo "Testing port 3001 (should DENY):"
	docker exec lan curl -s --max-time 2 http://10.0.0.1:3001/ || echo "(connection blocked)"

	# Show tinyfw logs
	@echo "--- tinyfw logs ---"
	docker exec tinyfw cat /var/log/tinyfw.log || true