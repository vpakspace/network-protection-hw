FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y \
        nmap \
        hydra \
        iputils-ping \
        iproute2 \
        net-tools \
        openssh-client \
        ca-certificates \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /root
COPY users.txt /root/users.txt
COPY pass.txt  /root/pass.txt

CMD ["bash"]
