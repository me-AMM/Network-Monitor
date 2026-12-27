# Two images. "services" has the small programs the lab devices run, "scanner" has nmap 7.993 (the version we use on Windows).
FROM debian:trixie-slim AS services
RUN apt-get update && apt-get install -y --no-install-recommends \
      inetutils-inetd inetutils-telnetd vsftpd rsync snmpd tftpd-hpa openssh-server socat iptables redis-server \
    && rm -rf /var/lib/apt/lists/*
COPY device.sh /device.sh

FROM debian:trixie-slim AS scanner
ADD --checksum=sha256:997cb830c84a429aaa1d41708a1ebb9b1cc36e75d21801c9d359fe930a8c1f93 https://nmap.org/dist/nmap-7.993-1.x86_64.rpm /tmp/nmap.rpm
RUN apt-get update && apt-get install -y --no-install-recommends rpm2cpio cpio \
    && cd / && rpm2cpio /tmp/nmap.rpm | cpio -idm --quiet && rm /tmp/nmap.rpm && rm -rf /var/lib/apt/lists/* \
    && nmap --version
CMD ["sleep", "infinity"]
