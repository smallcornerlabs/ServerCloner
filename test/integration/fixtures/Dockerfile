# One image for every scenario: BASE picks the distro, EXTRA_PKGS adds docker.io for the docker case.
ARG BASE=ubuntu:24.04
FROM ${BASE}
ARG EXTRA_PKGS=""
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssh-server rsync nodejs procps iproute2 sudo ca-certificates curl ${EXTRA_PKGS} \
 && apt-get clean
RUN printf 'PermitRootLogin yes\nPasswordAuthentication yes\n' > /etc/ssh/sshd_config.d/10-test.conf \
 && mkdir -p /etc/docker && printf '{"storage-driver":"vfs","iptables":false,"ip6tables":false}\n' > /etc/docker/daemon.json
COPY entrypoint.sh /entrypoint.sh
CMD ["/bin/sh", "/entrypoint.sh"]
