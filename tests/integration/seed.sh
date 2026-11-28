#!/bin/sh
# Siembra los 6 problemas de quickstart.md §3 dentro del contenedor (requiere root).
set -e
mkdir -p /tmp/.x /var/www/html /home/app /etc/ssh /usr/local/bin
cp /sa/listener /tmp/.x/kworkerd && chmod 755 /tmp/.x/kworkerd
cp /sa/listener /usr/local/bin/helper && chmod 4755 /usr/local/bin/helper
printf 'X5O!P%%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' > /var/www/html/eicar.com
printf 'Port 22\nPermitRootLogin yes\n' > /etc/ssh/sshd_config
printf 'AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLQ\nAWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n' > /home/app/.env
/tmp/.x/kworkerd >/dev/null 2>&1 &
sleep 1
