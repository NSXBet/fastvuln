FROM golang:1.25-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/fastvuln ./cmd/fastvuln \
 && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/osv-proxy ./examples/osv-proxy

FROM alpine:3.20
RUN apk add --no-cache ca-certificates
COPY --from=build /out/fastvuln /usr/local/bin/fastvuln
COPY --from=build /out/osv-proxy /usr/local/bin/osv-proxy
WORKDIR /app
ENTRYPOINT []
