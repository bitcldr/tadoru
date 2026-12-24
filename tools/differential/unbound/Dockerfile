# Unbound for the differential test of validation, and the tools of ldns and of BIND that sign its
# scratch zones. See tools/differential/README.md.
#
# The base image comes from the public mirror of Amazon by its digest, and the packages come from the
# snapshot archive of Debian at one fixed time. So each build gives the same Unbound, 1.26.3. To take
# a newer one, change the digest and SNAPSHOT together, then read what the run says.
#
# A snapshot is served over plain HTTP too, and its Release file is past its date by design. apt
# checks the signature of that file with the keys of the base image either way.
FROM public.ecr.aws/docker/library/debian:trixie@sha256:db311a288aef4e4e0a3c2c1de9a948150774c7a16ac449fc117c899faff8902c
ARG SNAPSHOT=20261222T000000Z
RUN rm -rf /etc/apt/sources.list /etc/apt/sources.list.d/* \
    && for suite in "debian trixie" "debian-security trixie-security"; do \
        set -- $suite; \
        echo "deb [signed-by=/usr/share/keyrings/debian-archive-keyring.gpg check-valid-until=no] http://snapshot.debian.org/archive/$1/$SNAPSHOT $2 main"; \
    done > /etc/apt/sources.list \
    && apt-get -o Acquire::Retries=5 update \
    && apt-get -o Acquire::Retries=5 install -y --no-install-recommends unbound ldnsutils bind9-utils \
    && rm -rf /var/lib/apt/lists/*
EXPOSE 53/udp 53/tcp
ENTRYPOINT ["/usr/sbin/unbound", "-d", "-c", "/etc/unbound/run.conf"]
