#!/bin/bash
# sets up the SSH server and user that the functional tests log in to on the macOS runners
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
PHPSECLIB_SSH_HOME="/Users/$PHPSECLIB_SSH_USERNAME"

sudo sysadminctl -addUser "$PHPSECLIB_SSH_USERNAME" -password "$PHPSECLIB_SSH_PASSWORD" -home "$PHPSECLIB_SSH_HOME" -shell /bin/bash
sudo createhomedir -c -u "$PHPSECLIB_SSH_USERNAME"
# the runner image has Remote Login turned on, for members of this group only
sudo dseditgroup -o edit -a "$PHPSECLIB_SSH_USERNAME" -t user com.apple.access_ssh
mkdir -p "$HOME/.ssh"
ssh-keygen -t rsa -b 1024 -f "$HOME/.ssh/id_rsa" -q -N ""
eval "$(ssh-agent -s)"
ssh-add "$HOME/.ssh/id_rsa"
sudo mkdir -p "$PHPSECLIB_SSH_HOME/.ssh/"
sudo cp "$HOME/.ssh/id_rsa.pub" "$PHPSECLIB_SSH_HOME/.ssh/authorized_keys"

# unlike Ubuntu's, macOS's sshd also offers keyboard-interactive logins, where a wrong password
# gets no answer for a minute
printf '%s\n' 'PasswordAuthentication yes' 'KbdInteractiveAuthentication no' | sudo tee /etc/ssh/sshd_config.d/00-phpseclib.conf
# see setup-ssh-ubuntu.sh
echo 'KexAlgorithms +diffie-hellman-group-exchange-sha256,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,diffie-hellman-group14-sha256' | sudo tee -a /etc/ssh/sshd_config.d/00-phpseclib.conf
sudo sshd -t
sudo sshd -T | grep -i '^kexalgorithms .*diffie-hellman-group-exchange-sha256'
# launchd starts an sshd for each connection, so the config above needs no restart, and no sshd lives
# long enough to penalize sources (see PerSourcePenalties in setup-ssh-ubuntu.sh). newer versions of
# sshd -T don't print the options in lowercase
sudo sshd -T -C "user=$PHPSECLIB_SSH_USERNAME,host=localhost,addr=127.0.0.1" | grep -ix 'passwordauthentication yes'

# the port 23 server takes keyboard-interactive logins only and does key re-exchanges after every 1KB.
# the port 24 one wants publickey and keyboard-interactive
sudo tee /etc/ssh/sshd_config_kbdint > /dev/null <<'EOF'
Port 23
PidFile /var/run/sshd_kbdint.pid
PasswordAuthentication no
PubkeyAuthentication no
KbdInteractiveAuthentication yes
UsePAM yes
AuthenticationMethods keyboard-interactive
Subsystem sftp /usr/libexec/sftp-server
RekeyLimit 1K none
EOF
sudo tee /etc/ssh/sshd_config_2fa > /dev/null <<'EOF'
Port 24
PidFile /var/run/sshd_2fa.pid
PasswordAuthentication no
PubkeyAuthentication yes
KbdInteractiveAuthentication yes
UsePAM yes
AuthenticationMethods publickey,keyboard-interactive
Subsystem sftp /usr/libexec/sftp-server
EOF
# unlike port 22's, these two sshds keep running, so they can penalize sources
if sudo sshd -T 2>/dev/null | grep -qi '^persourcepenalties '; then
    echo 'PerSourcePenalties no' | sudo tee -a /etc/ssh/sshd_config_kbdint /etc/ssh/sshd_config_2fa > /dev/null
fi
sudo /usr/sbin/sshd -f /etc/ssh/sshd_config_kbdint
sudo /usr/sbin/sshd -f /etc/ssh/sshd_config_2fa
# sshd forks before it starts listening
wait_for_port 23
wait_for_port 24

# ssh-keyscan sometimes times out on the runners, so read the host key from its file instead
host_key=$(sudo ssh-keygen -y -f /etc/ssh/ssh_host_rsa_key)
echo "localhost $host_key" | sudo tee "$PHPSECLIB_SSH_HOME/.ssh/known_hosts" > /dev/null
sudo chown -R "$PHPSECLIB_SSH_USERNAME:staff" "$PHPSECLIB_SSH_HOME/.ssh/"

echo "PHPSECLIB_SSH_HOSTNAME=localhost" >> "$GITHUB_ENV"
echo "PHPSECLIB_SSH_USERNAME=$PHPSECLIB_SSH_USERNAME" >> "$GITHUB_ENV"
echo "PHPSECLIB_SSH_PASSWORD=$PHPSECLIB_SSH_PASSWORD" >> "$GITHUB_ENV"
echo "PHPSECLIB_SSH_HOME=$PHPSECLIB_SSH_HOME" >> "$GITHUB_ENV"
echo "PHPSECLIB_SSH_KBDINT_PORT=23" >> "$GITHUB_ENV"
echo "PHPSECLIB_SSH_2FA_PORT=24" >> "$GITHUB_ENV"
echo "SSH_AUTH_SOCK=$SSH_AUTH_SOCK" >> "$GITHUB_ENV"
