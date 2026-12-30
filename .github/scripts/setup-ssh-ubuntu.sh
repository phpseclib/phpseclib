#!/bin/bash
# sets up the SSH server and user that the functional tests log in to on the Ubuntu runners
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

# Create user
# the runner images keep the Rust and .NET toolchains in /etc/skel, and copying them into the new
# home directory takes 15 s to 2 minutes. give the user only the top-level files, like .bashrc
skel=$(mktemp -d)
find /etc/skel -maxdepth 1 -type f -exec cp {} "$skel" \;
sudo useradd --create-home --base-dir /home --skel "$skel" "$PHPSECLIB_SSH_USERNAME"
echo "$PHPSECLIB_SSH_USERNAME:$PHPSECLIB_SSH_PASSWORD" | sudo chpasswd
# sshd opens the PAM session before it answers a session's first channel open. on the runners, that
# runs landscape-sysinfo for the message of the day (2.4 s cold, and again every minute) and restarts
# the user's systemd manager if their last logout was over 10 s ago. together they can outlast the
# tests' 10 s timeout, so drop pam_motd and keep the manager running
sudo sed -i '/pam_motd/d' /etc/pam.d/sshd
sudo loginctl enable-linger "$PHPSECLIB_SSH_USERNAME"
sudo systemctl start "user@$(id -u "$PHPSECLIB_SSH_USERNAME").service"
# pam_unix waits up to 3 seconds before it refuses a wrong password
sudo sed -i 's/pam_unix\.so/& nodelay/' /etc/pam.d/common-auth

# Generate keypair, set up agent and authorized_keys
ssh-keygen -t rsa -b 2048 -f "$HOME/.ssh/id_rsa" -q -N ""
eval `ssh-agent -s`
ssh-add "$HOME/.ssh/id_rsa"
sudo mkdir -p "/home/$PHPSECLIB_SSH_USERNAME/.ssh/"
sudo cp "$HOME/.ssh/id_rsa.pub" "/home/$PHPSECLIB_SSH_USERNAME/.ssh/authorized_keys"
# ssh-keyscan sometimes times out on the runners, so read the host key from its file instead
host_key=$(sudo ssh-keygen -y -f /etc/ssh/ssh_host_rsa_key)
echo "localhost $host_key" | sudo tee "/home/$PHPSECLIB_SSH_USERNAME/.ssh/known_hosts" > /dev/null
sudo chown "$PHPSECLIB_SSH_USERNAME:$PHPSECLIB_SSH_USERNAME" "/home/$PHPSECLIB_SSH_USERNAME/.ssh/" -R

# on some runners (the AWS-hosted ones) sshd refuses passwords, which fails every password
# login test. turn them on in a file that sorts first in sshd_config.d, since sshd keeps the
# first value it reads
echo 'PasswordAuthentication yes' | sudo tee /etc/ssh/sshd_config.d/00-phpseclib.conf
# OpenSSH doesn't offer some of the algorithms phpseclib supports by default (OpenSSH 10.0+ doesn't offer
# any Diffie-Hellman key exchange). offer them, so testCryptoAlgorithms tests them instead of skipping them.
# listing a HostKey replaces the default ones, so those are listed too
echo 'KexAlgorithms +diffie-hellman-group-exchange-sha256,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,diffie-hellman-group14-sha256,diffie-hellman-group-exchange-sha1,diffie-hellman-group14-sha1,diffie-hellman-group1-sha1' | sudo tee -a /etc/ssh/sshd_config.d/00-phpseclib.conf
sudo ssh-keygen -q -t ecdsa -b 384 -N '' -f /etc/ssh/ssh_host_ecdsa384_key
sudo ssh-keygen -q -t ecdsa -b 521 -N '' -f /etc/ssh/ssh_host_ecdsa521_key
sudo tee -a /etc/ssh/sshd_config.d/00-phpseclib.conf <<'EOF'
Ciphers +aes128-cbc,aes192-cbc,aes256-cbc,3des-cbc
MACs +hmac-sha1-96,hmac-md5,hmac-md5-96
HostKeyAlgorithms +ssh-rsa
HostKey /etc/ssh/ssh_host_rsa_key
HostKey /etc/ssh/ssh_host_ecdsa_key
HostKey /etc/ssh/ssh_host_ed25519_key
HostKey /etc/ssh/ssh_host_ecdsa384_key
HostKey /etc/ssh/ssh_host_ecdsa521_key
EOF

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
# check that password logins took. newer versions of sshd -T don't print the options in lowercase
sudo sshd -T -C "user=$PHPSECLIB_SSH_USERNAME,host=localhost,addr=127.0.0.1" | grep -ix 'passwordauthentication yes'
sudo sshd -T | grep -i '^kexalgorithms .*diffie-hellman-group-exchange-sha256'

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

# sshd forks before it starts listening
wait_for_port 22
wait_for_port 23
wait_for_port 24

# Export env vars
echo "PHPSECLIB_SSH_HOSTNAME=localhost" >> $GITHUB_ENV
echo "PHPSECLIB_SSH_USERNAME=$PHPSECLIB_SSH_USERNAME" >> $GITHUB_ENV
echo "PHPSECLIB_SSH_PASSWORD=$PHPSECLIB_SSH_PASSWORD" >> $GITHUB_ENV
echo "PHPSECLIB_SSH_HOME=/home/phpseclib" >> $GITHUB_ENV
echo "PHPSECLIB_SSH_KBDINT_PORT=23" >> $GITHUB_ENV
echo "PHPSECLIB_SSH_2FA_PORT=24" >> $GITHUB_ENV
echo "SSH_AUTH_SOCK=$SSH_AUTH_SOCK" >> $GITHUB_ENV
