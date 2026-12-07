FROM golang:alpine AS builder

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY main.go gcp_provider.go ./
RUN CGO_ENABLED=0 GOOS=linux go build -o /ir-bot .

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /ir-bot /ir-bot
USER nonroot:nonroot
EXPOSE 8000
ENTRYPOINT ["/ir-bot"]
