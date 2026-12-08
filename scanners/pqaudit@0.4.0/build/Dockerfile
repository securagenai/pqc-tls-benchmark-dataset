FROM rust:latest@sha256:8a4e90c7946b74626488b1446f712c0fe0ed1a596cbd3d871684bc9c5433ae07
WORKDIR /src
COPY pqaudit-0.4.0/ /src/
COPY vendor/ /vendor/
RUN --network=none cargo --config 'source.crates-io.replace-with="vendored-sources"' --config 'source.vendored-sources.directory="/vendor"' build --release --locked --offline
ENTRYPOINT ["/src/target/release/pqaudit"]
