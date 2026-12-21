FROM mcr.microsoft.com/dotnet/aspnet:10.0.16@sha256:48d998547a4ababd526e52f9d11420393ca8671648025978813ec7f46feae8b4 AS runtime
FROM technitium/dns-server:15.6.2@sha256:eb48ac5c135f4ab936b536f74f853d53e15ab39ef37fdbc9598a089b90d9f245
LABEL org.opencontainers.image.source="https://github.com/rdehne1607/DnsServer" \
      org.opencontainers.image.version="15.6.2-homelab.1"
COPY --from=runtime /usr/share/dotnet/ /usr/share/dotnet/
WORKDIR /opt/technitium/dns
COPY . ./
EXPOSE 8789
