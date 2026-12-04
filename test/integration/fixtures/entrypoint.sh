#!/bin/sh
# Fresh host keys per container so source/target fingerprints differ.
for f in /etc/ssh/ssh_host_*; do [ -e "$f" ] && unlink "$f"; done
ssh-keygen -A >/dev/null
mkdir -p /run/sshd
# cgroup v2 nesting (same trick as docker:dind) so a nested dockerd can start; no-op when not privileged.
if [ -w /sys/fs/cgroup/cgroup.subtree_control ]; then
  mkdir -p /sys/fs/cgroup/init
  xargs -rn1 < /sys/fs/cgroup/cgroup.procs > /sys/fs/cgroup/init/cgroup.procs 2>/dev/null || :
  sed -e 's/ / +/g' -e 's/^/+/' < /sys/fs/cgroup/cgroup.controllers > /sys/fs/cgroup/cgroup.subtree_control 2>/dev/null || :
fi
if [ "$START_DOCKERD" = 1 ]; then dockerd > /var/log/dockerd.log 2>&1 & fi
exec /usr/sbin/sshd -D -e
