FROM debian:12-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends openssh-server iproute2 procps \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /run/sshd /root/.ssh \
    && sed -i 's/^#\?PermitRootLogin.*/PermitRootLogin yes/' /etc/ssh/sshd_config \
    && printf '#!/bin/sh\n' > /tmp/evil.sh \
    && chmod +x /tmp/evil.sh

CMD ["sh", "-c", "echo \"$PUBKEY\" > /root/.ssh/authorized_keys && chmod 600 /root/.ssh/authorized_keys && exec /usr/sbin/sshd -D -e"]
