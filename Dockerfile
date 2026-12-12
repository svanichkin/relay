# The relay's image for Flux, built by GitHub (.github/workflows/image.yml)
# into ghcr.io/svanichkin/say-relay. No secrets in it: they are files Flux
# keeps in /data, put there by hand (seed, relay.kv); the environment holds
# only APNS_TOPIC.
FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY *.go ./
# BUILD: the commit (the workflow's), shown on /status.
ARG BUILD=dev
RUN CGO_ENABLED=0 go build -tags nobignum -trimpath -ldflags "-s -w -X main.build=${BUILD}" -o /relay .

FROM alpine:3.22
RUN apk add --no-cache ca-certificates
COPY --from=build /relay /relay
VOLUME /data
EXPOSE 8080
ENTRYPOINT ["/relay"]
