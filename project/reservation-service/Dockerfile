# Build context: project/.
FROM golang:1.27.0-alpine AS builder
WORKDIR /src/reservation-service
COPY common/ /src/common/
COPY reservation-service/go.mod reservation-service/go.sum ./
RUN go mod download
COPY reservation-service/ ./
RUN CGO_ENABLED=0 go build -trimpath -o /out/service .

FROM alpine:3.22
RUN apk add --no-cache ca-certificates
WORKDIR /app
COPY --from=builder /out/service /app/service
COPY reservation-service/config.yml /app/config.yml
USER 10001:10001
EXPOSE 8070
ENTRYPOINT ["/app/service"]
