ARG GOLANG_BASE
ARG DEBIAN_BASE
FROM ${GOLANG_BASE} AS build
WORKDIR /src
COPY go.mod main.go ./
RUN go vet ./... && CGO_ENABLED=0 go build -trimpath -o /goclient .
FROM ${DEBIAN_BASE}
COPY --from=build /goclient /goclient
ENTRYPOINT ["/goclient"]
