FROM golang:latest AS tools
ENV CGO_ENABLED=0
RUN go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest \
 && go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest

FROM node:22-bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/*
COPY --from=tools /go/bin/httpx /usr/local/bin/httpx
COPY --from=tools /go/bin/nuclei /usr/local/bin/nuclei
WORKDIR /app
COPY package.json ./
COPY *.mjs ./
RUN useradd -m runner
USER runner
CMD ["node", "runner.mjs"]