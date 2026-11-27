# Build context: project/ (the shared auth module is a sibling of this service).
FROM golang:1.27.0-alpine AS builder
WORKDIR /src/gateway
COPY common/ /src/common/
COPY gateway/go.mod gateway/go.sum ./
RUN go mod download
COPY gateway/ ./
RUN CGO_ENABLED=0 go build -trimpath -o /out/service .

FROM alpine:3.22
RUN apk add --no-cache ca-certificates
WORKDIR /app
COPY --from=builder /out/service /app/service
COPY gateway/config.yml /app/config.yml
USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["/app/service"]
