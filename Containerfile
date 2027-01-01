FROM golang:1.27 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -o /portdome ./cmd/portdome

FROM scratch
COPY --from=build /portdome /portdome
USER 65532:65532
ENTRYPOINT ["/portdome"]
