#!/bin/sh
# What each lab device runs. Used by compose.yaml:  device.sh telnet 23 ftp 21
set -e
while [ $# -gt 0 ]; do
  case "$1" in
    telnet) echo "0.0.0.0:$2 stream tcp nowait root /usr/sbin/telnetd telnetd" > /etc/inetd-lab.conf
            inetutils-inetd /etc/inetd-lab.conf; shift 2 ;;
    ftp)    mkdir -p /var/run/vsftpd/empty
            printf 'listen=YES\nlisten_ipv6=NO\nbackground=YES\nanonymous_enable=NO\nlocal_enable=YES\nlisten_port=%s\n' "$2" > /etc/vsftpd-lab.conf
            vsftpd /etc/vsftpd-lab.conf; shift 2 ;;
    redis)  redis-server --port "$2" --bind 0.0.0.0 --protected-mode no --save "" --daemonize yes > /dev/null; shift 2 ;;
    rsync)  mkdir -p /srv/backup; printf '[backup]\npath=/srv/backup\nread only=yes\n' > /etc/rsyncd-lab.conf
            rsync --daemon --config=/etc/rsyncd-lab.conf --port="$2"; shift 2 ;;
    snmp)   printf 'agentaddress udp:%s\nrocommunity public\n' "$2" > /etc/snmpd-lab.conf
            snmpd -I -smux -C -c /etc/snmpd-lab.conf; shift 2 ;;
    tftp)   mkdir -p /srv/tftp; in.tftpd --listen --address "0.0.0.0:$2" --secure /srv/tftp; shift 2 ;;
    ssh)    mkdir -p /run/sshd; ssh-keygen -A > /dev/null; /usr/sbin/sshd -p "$2"; shift 2 ;;
    silent) socat "TCP-LISTEN:$2,fork,reuseaddr" "EXEC:sleep 60" & shift 2 ;;
    closed) shift ;;
    drop)   iptables -P INPUT DROP; shift ;;
    *)      echo "unknown: $1"; exit 1 ;;
  esac
done
exec sleep infinity
