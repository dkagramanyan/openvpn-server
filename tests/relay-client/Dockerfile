# Test client and servers for tests/relay-stack.py and tests/relay-speed/ (not shipped).
# Build context: this directory (the repository's .dockerignore leaves tests/ out).
FROM golang:1.27.5-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY *.go ./
RUN CGO_ENABLED=0 go build -tags http2legacy -trimpath -o /relay-client .

FROM alpine:3.25.1
COPY --from=build /relay-client /usr/local/bin/relay-client
ENTRYPOINT ["relay-client"]
