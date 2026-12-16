# easyss server
# usage:
#
# Prepare config.json on the host before starting the container.
#
# docker run -d --name easyss --network host \
#   -v /path/to/config.json:/opt/easyss/config.json:ro \
#   -v easyss-certmagic:/opt/easyss/certmagic \
#   nange/docker-easyss:latest -c /opt/easyss/config.json
#
FROM ubuntu:latest

LABEL maintainer=LanceLi

WORKDIR /tmp

RUN apt-get update

RUN apt-get install -y zip wget

ARG VERSION

RUN wget "https://github.com/nange/easyss/releases/download/${VERSION}/easyss-server-linux-amd64.zip"

RUN unzip easyss-server-linux-amd64.zip && rm easyss-server-linux-amd64.zip

RUN mkdir -p /opt/easyss

RUN mv ./easyss-server /opt/easyss

RUN chmod +x /opt/easyss/easyss-server

ENTRYPOINT ["/opt/easyss/easyss-server"]
