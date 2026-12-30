#!/bin/bash
# sets up the SSH server and user that the functional tests log in to on the Windows runners, in Cygwin's bash
set -e

# waits up to 10 seconds for something to listen on a localhost port
wait_for_port() {
    for _ in $(seq 1 20); do
        if (exec 3<>"/dev/tcp/localhost/$1") 2>/dev/null; then
            return 0
        fi
        sleep 0.5
    done
    echo "nothing is listening on port $1" >&2
    return 1
}

PHPSECLIB_SSH_USERNAME='phpseclib'
PHPSECLIB_SSH_PASSWORD='EePoov8po1aethu2kied1ne0'
PHPSECLIB_SSH_HOME="/home/$PHPSECLIB_SSH_USERNAME"

# the runner image runs Windows' own OpenSSH server on port 22
pwsh -NoProfile -Command 'Get-Service sshd -ErrorAction SilentlyContinue | Stop-Service'
pwsh -NoProfile -Command "\$ErrorActionPreference = 'Stop'
    New-LocalUser -Name '$PHPSECLIB_SSH_USERNAME' -Password (ConvertTo-SecureString '$PHPSECLIB_SSH_PASSWORD' -AsPlainText -Force) -PasswordNeverExpires | Out-Null
    Add-LocalGroupMember -Group 'Users' -Member '$PHPSECLIB_SSH_USERNAME'"
# Windows copies the default profile at a new user's first login. the runner images keep the Rust and .NET toolchains in
# it, and copying those takes 15 seconds or so
rm -rf /cygdrive/c/Users/Default/.{cargo,dotnet,rustup}

ssh-host-config --yes
# see setup-ssh-ubuntu.sh for these two
echo 'KexAlgorithms +diffie-hellman-group-exchange-sha256,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,diffie-hellman-group14-sha256' >> /etc/sshd_config
if /usr/sbin/sshd -T 2>/dev/null | grep -qi '^persourcepenalties '; then
    echo 'PerSourcePenalties no' >> /etc/sshd_config
fi
/usr/sbin/sshd -t
/usr/sbin/sshd -T | grep -i '^kexalgorithms .*diffie-hellman-group-exchange-sha256'

mkdir -p "$PHPSECLIB_SSH_HOME"
chown "$PHPSECLIB_SSH_USERNAME" "$PHPSECLIB_SSH_HOME"
chmod 755 "$PHPSECLIB_SSH_HOME"
cygrunsrv -S cygsshd
wait_for_port 22

# a new Windows user's first login is slower than later ones, so get it out of the way here. it also checks that
# password logins work
printf '#!/bin/sh\necho %s\n' "$PHPSECLIB_SSH_PASSWORD" > /tmp/askpass
chmod +x /tmp/askpass
SSH_ASKPASS=/tmp/askpass SSH_ASKPASS_REQUIRE=force ssh -o StrictHostKeyChecking=no -o PreferredAuthentications=password "$PHPSECLIB_SSH_USERNAME@localhost" true

GITHUB_ENV="$(cygpath -u "$GITHUB_ENV")"
echo "PHPSECLIB_SSH_HOSTNAME=localhost" >> "$GITHUB_ENV"
echo "PHPSECLIB_SSH_USERNAME=$PHPSECLIB_SSH_USERNAME" >> "$GITHUB_ENV"
echo "PHPSECLIB_SSH_PASSWORD=$PHPSECLIB_SSH_PASSWORD" >> "$GITHUB_ENV"
echo "PHPSECLIB_SSH_HOME=$PHPSECLIB_SSH_HOME" >> "$GITHUB_ENV"
