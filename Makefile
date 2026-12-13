.PHONY: pr-prep test-integration
pr-prep:
	python3 -m unittest discover -s scripts -p 'test_*.py'
	cargo fmt --all -- --check
	cargo clippy --all-targets --all-features -- -D warnings
	cargo test --all-features
	cargo test --doc --all-features
	cargo build --examples --all-features
	cargo doc --no-deps --all-features
	cargo check --no-default-features --features aws_lc_rs
	cargo clippy --all-targets --no-default-features --features ring -- -D warnings
	cargo test --no-default-features --features ring

test-integration:
	python3 scripts/test-integration.py
