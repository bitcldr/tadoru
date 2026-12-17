# The tools of the TSIG record, on the BIND of bind/Dockerfile. See tools/differential/README.md.
#
# dig and nsupdate come from the same release of Debian as named, so the server and the tools are
# one version of BIND, which the fixtures name. faketime moves the clock of dig for BADTIME.
# dnspython writes a key name as a pointer, which no tool of BIND does. All of it lives in this
# image alone, never on the machine that runs the record.
ARG IMAGE=tadoru-differential-bind
FROM ${IMAGE}
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        bind9-dnsutils faketime python3 python3-dnspython \
    && rm -rf /var/lib/apt/lists/*
COPY record.py /record/record.py
ENTRYPOINT ["python3", "-I", "/record/record.py"]
