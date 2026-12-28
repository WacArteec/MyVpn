FROM ghcr.io/xtls/xray-core@sha256:79bff179bca033e4ffd65b44ff194561330e1514ebf55a9da44aadd6a195afb7
COPY --chown=65532:65532 --chmod=0555 vpn /app/vpn
USER 65532:65532
ENTRYPOINT ["/app/vpn"]
CMD ["web"]
