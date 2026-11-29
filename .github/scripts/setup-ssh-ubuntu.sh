#!/bin/bash
# sets up the SSH server and user that the functional tests log in to on the Ubuntu runners
set -e

PHPSECLIB_SSH_USERNAME='phpseclib'
PHPSECLIB_SSH_PASSWORD='EePoov8po1aethu2kied1ne0'

# Create user
sudo useradd --create-home --base-dir /home "$PHPSECLIB_SSH_USERNAME"
echo "$PHPSECLIB_SSH_USERNAME:$PHPSECLIB_SSH_PASSWORD" | sudo chpasswd

# Generate keypair, set up agent and authorized_keys
ssh-keygen -t rsa -b 2048 -f "$HOME/.ssh/id_rsa" -q -N ""
eval `ssh-agent -s`
ssh-add "$HOME/.ssh/id_rsa"
sudo mkdir -p "/home/$PHPSECLIB_SSH_USERNAME/.ssh/"
sudo cp "$HOME/.ssh/id_rsa.pub" "/home/$PHPSECLIB_SSH_USERNAME/.ssh/authorized_keys"
sudo ssh-keyscan -t rsa localhost > "/tmp/known_hosts"
sudo cp "/tmp/known_hosts" "/home/$PHPSECLIB_SSH_USERNAME/.ssh/known_hosts"
sudo chown "$PHPSECLIB_SSH_USERNAME:$PHPSECLIB_SSH_USERNAME" "/home/$PHPSECLIB_SSH_USERNAME/.ssh/" -R

# on some runners (the AWS-hosted ones) sshd refuses passwords, which fails every password
# login test. turn them on in a file that sorts first in sshd_config.d, since sshd keeps the
# first value it reads
echo 'PasswordAuthentication yes' | sudo tee /etc/ssh/sshd_config.d/00-phpseclib.conf

# OpenSSH 9.8+ penalizes sources that make lots of connections without
# authenticating (eg. testCryptoAlgorithms with algorithms the server
# doesn't support) and then refuses all connections from that source,
# localhost included. turn that off. older sshd versions don't know the
# option (and would refuse to start with it) so only set it if supported
PENALTIES_SUPPORTED=0
if sudo sshd -T 2>/dev/null | grep -qi '^persourcepenalties '; then
    PENALTIES_SUPPORTED=1
    echo 'PerSourcePenalties no' | sudo tee -a /etc/ssh/sshd_config.d/00-phpseclib.conf
fi
sudo sshd -t
sudo systemctl restart ssh
# check that password logins took
sudo sshd -T -C "user=$PHPSECLIB_SSH_USERNAME,host=localhost,addr=127.0.0.1" | grep -x 'passwordauthentication yes'

# ---------- Port 23: keyboard-interactive only ----------
# the port 23 server also does key re-exchanges after every 1KB
sudo tee /etc/ssh/sshd_config_kbdint > /dev/null <<'EOF'
Port 23
PidFile /run/sshd_kbdint.pid
PasswordAuthentication no
PubkeyAuthentication no
KbdInteractiveAuthentication yes
ChallengeResponseAuthentication yes
UsePAM yes
AuthenticationMethods keyboard-interactive
Subsystem sftp /usr/lib/openssh/sftp-server
RekeyLimit 1K none
EOF

# ---------- Port 24: 2FA (publickey + keyboard-interactive) ----------
sudo tee /etc/ssh/sshd_config_2fa > /dev/null <<'EOF'
Port 24
PidFile /run/sshd_2fa.pid
PasswordAuthentication no
PubkeyAuthentication yes
KbdInteractiveAuthentication yes
ChallengeResponseAuthentication yes
UsePAM yes
AuthenticationMethods publickey,keyboard-interactive
Subsystem sftp /usr/lib/openssh/sftp-server
EOF

# these configs don't include sshd_config.d so they need the penalty override too
if [ "$PENALTIES_SUPPORTED" = 1 ]; then
    echo 'PerSourcePenalties no' | sudo tee -a /etc/ssh/sshd_config_kbdint /etc/ssh/sshd_config_2fa > /dev/null
fi

sudo /usr/sbin/sshd -f /etc/ssh/sshd_config_kbdint
sudo /usr/sbin/sshd -f /etc/ssh/sshd_config_2fa

# Verify all three are listening
sleep 1
sudo ss -tlnp | grep -E ':(22|23|24)\b'

# Export env vars
echo "PHPSECLIB_SSH_HOSTNAME=localhost" >> $GITHUB_ENV
echo "PHPSECLIB_SSH_USERNAME=$PHPSECLIB_SSH_USERNAME" >> $GITHUB_ENV
echo "PHPSECLIB_SSH_PASSWORD=$PHPSECLIB_SSH_PASSWORD" >> $GITHUB_ENV
echo "PHPSECLIB_SSH_HOME=/home/phpseclib" >> $GITHUB_ENV
echo "PHPSECLIB_SSH_KBDINT_PORT=23" >> $GITHUB_ENV
echo "PHPSECLIB_SSH_2FA_PORT=24" >> $GITHUB_ENV
echo "SSH_AUTH_SOCK=$SSH_AUTH_SOCK" >> $GITHUB_ENV
