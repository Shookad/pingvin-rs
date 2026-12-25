FROM rust:alpine AS builder
RUN apk add --no-cache musl-dev pkgconfig
WORKDIR /app
COPY Cargo.toml ./
COPY src ./src
RUN cargo build --release

FROM alpine:3.21
RUN apk add --no-cache ca-certificates tzdata
COPY --from=builder /app/target/release/pingvin-rs /usr/local/bin/pingvin-rs
EXPOSE 3000
ENV PORT=3000
ENV DATA_DIR=/data
ENV IMAGES_DIR=/images
ENTRYPOINT ["/usr/local/bin/pingvin-rs"]
