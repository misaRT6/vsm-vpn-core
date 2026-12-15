FROM golang:1.24-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/rutwis-edge ./cmd/rutwis-edge

FROM alpine:3.21
RUN apk add --no-cache ca-certificates tzdata
COPY --from=builder /out/rutwis-edge /usr/local/bin/rutwis-edge
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh
VOLUME ["/etc/rutwis-edge"]
EXPOSE 8443
ENTRYPOINT ["/entrypoint.sh"]
