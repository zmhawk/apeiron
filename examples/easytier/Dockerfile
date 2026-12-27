FROM alpine:3.23

RUN apk add --no-cache ca-certificates iproute2 iptables tzdata tini

ARG TARGETARCH
COPY --chmod=755 easytier-bin-${TARGETARCH}/qtcp-easytier /usr/local/bin/qtcp-easytier
COPY easytier-bin-${TARGETARCH}/licenses/ /usr/share/licenses/qtcp-easytier/
RUN qtcp-easytier --print-easytier-patch-sha256 && qtcp-easytier --print-default-buffers

ENTRYPOINT ["/sbin/tini", "--", "/usr/local/bin/qtcp-easytier"]
CMD ["/etc/easytier/easytier.toml"]
