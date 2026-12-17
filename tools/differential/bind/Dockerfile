# BIND for the differential test against this server. See tools/differential/README.md.
#
# Debian's own package rather than the image of ISC. The base image comes from the public mirror
# of Amazon rather than Docker Hub, which limits the pulls of an address, and a shared runner
# shares its address. The package comes from the archive of Debian. The version is the one of the
# release, 9.20 for Debian 13, which `run.sh` prints.
ARG BASE=public.ecr.aws/docker/library/debian:trixie
FROM ${BASE}
RUN apt-get update \
    && apt-get install -y --no-install-recommends bind9 \
    && rm -rf /var/lib/apt/lists/*
EXPOSE 53/udp 53/tcp
ENTRYPOINT ["/usr/sbin/named", "-g", "-u", "bind", "-c", "/etc/bind/named.conf"]
