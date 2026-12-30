#!/bin/bash
# sets up the SSH server and user that the functional tests log in to on the Ubuntu runners
set -e

PHPSECLIB_SSH_USERNAME='phpseclib'
PHPSECLIB_SSH_PASSWORD='EePoov8po1aethu2kied1ne0'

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
ssh-keygen -t rsa -b 1024 -f "$HOME/.ssh/id_rsa" -q -N ""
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
# first value it reads, and check that it took
echo 'PasswordAuthentication yes' | sudo tee /etc/ssh/sshd_config.d/00-phpseclib.conf
# OpenSSH 10.0+ doesn't offer Diffie-Hellman key exchanges by default, and they're the only ones
# phpseclib 1.0 supports
echo 'KexAlgorithms +diffie-hellman-group-exchange-sha256' | sudo tee -a /etc/ssh/sshd_config.d/00-phpseclib.conf
# OpenSSH 9.8+ penalizes sources that make lots of connections without authenticating (eg. the
# server compatibility check in PhpseclibFunctionalTestCase) and then refuses all connections from
# that source, localhost included. older sshd versions don't know the option
if sudo sshd -T 2>/dev/null | grep -qi '^persourcepenalties '; then
    echo 'PerSourcePenalties no' | sudo tee -a /etc/ssh/sshd_config.d/00-phpseclib.conf
fi
sudo sshd -t
sudo systemctl restart ssh
# newer versions of sshd -T don't print the options in lowercase
sudo sshd -T -C "user=$PHPSECLIB_SSH_USERNAME,host=localhost,addr=127.0.0.1" | grep -ix 'passwordauthentication yes'
sudo sshd -T | grep -i '^kexalgorithms .*diffie-hellman-group-exchange-sha256'

echo "PHPSECLIB_SSH_HOSTNAME=localhost" >> $GITHUB_ENV
echo "PHPSECLIB_SSH_USERNAME=$PHPSECLIB_SSH_USERNAME" >> $GITHUB_ENV
echo "PHPSECLIB_SSH_PASSWORD=$PHPSECLIB_SSH_PASSWORD" >> $GITHUB_ENV
echo "PHPSECLIB_SSH_HOME=/home/phpseclib" >> $GITHUB_ENV
echo "SSH_AUTH_SOCK=$SSH_AUTH_SOCK" >> $GITHUB_ENV
