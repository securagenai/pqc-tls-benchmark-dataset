FROM rust:latest@sha256:8a4e90c7946b74626488b1446f712c0fe0ed1a596cbd3d871684bc9c5433ae07
WORKDIR /src
COPY . /src
RUN date -u +%FT%TZ > /pin-date.txt && rustc --version > /rust-version.txt && cargo --version > /cargo-version.txt
RUN cargo fetch --locked
RUN --network=none cargo build --release --locked
ENTRYPOINT ["/src/target/release/pqaudit"]
