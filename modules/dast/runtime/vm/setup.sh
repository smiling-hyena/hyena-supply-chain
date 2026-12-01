#!/bin/sh
set -eu

if [ "$(id -u)" -ne 0 ] || [ "$#" -ne 1 ]; then
  echo "usage: sudo sh setup.sh <management-cidr>" >&2
  exit 2
fi

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
install -m 0755 "$script_dir/egress-lockdown.sh" /usr/local/sbin/hyena-dast-egress-lockdown
printf 'MANAGEMENT_CIDR=%s\n' "$1" > /etc/hyena-dast-egress.conf
chmod 0600 /etc/hyena-dast-egress.conf

cat > /etc/systemd/system/hyena-dast-egress.service <<'UNIT'
[Unit]
Description=Fail-closed egress policy for the Hyena disposable DAST VM
After=docker.service network-online.target
Requires=docker.service

[Service]
Type=oneshot
EnvironmentFile=/etc/hyena-dast-egress.conf
ExecStart=/usr/local/sbin/hyena-dast-egress-lockdown start
ExecStop=/usr/local/sbin/hyena-dast-egress-lockdown stop
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
UNIT

systemctl daemon-reload
systemctl enable hyena-dast-egress.service
systemctl restart hyena-dast-egress.service
