FROM golang:1.27 AS build
WORKDIR /src
COPY go.mod go.sum ./
COPY client/ client/
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /out/molt-server ./cmd/molt-server \
 && mkdir -p /out/data

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/molt-server /molt-server
COPY --from=build --chown=nonroot:nonroot /out/data /data
USER nonroot:nonroot
EXPOSE 8080 8081 8082
ENTRYPOINT ["/molt-server"]
