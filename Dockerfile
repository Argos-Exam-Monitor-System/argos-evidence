# syntax=docker/dockerfile:1
# Imagem do Serviço de Evidências. O Compose de produção do argos-infra constrói esta imagem
# no servidor, a partir da tag do deploy (INF-I4, INF-I8, SPEC-012 do argos-infra).
# Pressupõe o crate da T22 com o binário argos-evidence e o Cargo.lock versionado.
# Se o repositório tiver rust-toolchain.toml, o cargo usa a versão definida nele.

FROM rust:1-trixie AS build
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked --bin argos-evidence \
    && cp target/release/argos-evidence /usr/local/bin/argos-evidence

FROM debian:trixie-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates libssl3t64 \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --no-create-home --shell /usr/sbin/nologin argos \
    && install -d -o argos -g argos -m 700 /var/lib/argos-evidence
COPY --from=build /usr/local/bin/argos-evidence /usr/local/bin/argos-evidence
ENV ARGOS_EVIDENCE_STATE_DIR=/var/lib/argos-evidence
USER argos
# Em produção o serviço responde em /evidence na porta 8082 (contrato de evidências, INF-I2).
EXPOSE 8082
ENTRYPOINT ["/usr/local/bin/argos-evidence"]
