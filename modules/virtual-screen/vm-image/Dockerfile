# Minimal Debian 12 (bookworm) Linux rootfs for DSH BotScreen:
# - TARGET_MODE=vm  (default): macOS MicroVM (Track 1B), includes kernel + initramfs + vsock bridge
# - TARGET_MODE=wsl:           Windows WSL2 private distro (Track W1), kernel-free (~130MB smaller)
FROM debian:bookworm-slim

ARG TARGET_MODE=vm
ENV DEBIAN_FRONTEND=noninteractive

# Install Xvfb + lightweight desktop shell, Chromium browser, CJK/Emoji fonts, Python 3,
# and (for macOS VM mode only) Linux kernel + initramfs-tools.
RUN ARCH="$(dpkg --print-architecture)"; \
    EXTRA_PKGS=""; \
    if [ "$TARGET_MODE" = "vm" ]; then \
      if [ "$ARCH" = "arm64" ]; then \
        EXTRA_PKGS="linux-image-arm64 initramfs-tools kmod udhcpc"; \
      else \
        EXTRA_PKGS="linux-image-amd64 initramfs-tools kmod udhcpc"; \
      fi; \
    fi; \
    apt-get update -qq && apt-get install -y --no-install-recommends \
      $EXTRA_PKGS \
      iproute2 ca-certificates procps tar \
      python3 python3-venv \
      xvfb xauth xdotool xclip openbox libx11-6 libxext6 \
      xterm pcmanfm dbus-x11 feh \
      chromium \
      fonts-noto-cjk fonts-noto-color-emoji \
      libwebp7 libjpeg62-turbo zlib1g && \
    ln -sf /usr/bin/chromium /usr/bin/google-chrome && \
    apt-get clean && rm -rf /var/lib/apt/lists/* /usr/share/doc/* /usr/share/man/*

# Ensure virtiofs & virtio-vsock modules are included in initramfs (macOS VM mode only)
RUN if [ "$TARGET_MODE" = "vm" ]; then \
      printf "virtio_blk\nvirtio_pci\nvirtio_net\nvirtio_balloon\nvirtio_console\nvirtiofs\nvmw_vsock_virtio_transport\next4\n" >> /etc/initramfs-tools/modules && \
      update-initramfs -u -k all; \
    else \
      printf "[boot]\nsystemd=false\n\n[automount]\nenabled=true\noptions=\"metadata\"\n\n[interop]\nenabled=false\nappendWindowsPath=false\n\n[network]\ngenerateResolvConf=true\n" > /etc/wsl.conf; \
    fi

# Pre-install BotScreen Python runtime dependencies inside /opt/venv
RUN python3 -m venv /opt/venv && \
    /opt/venv/bin/pip install --no-cache-dir \
      fastapi uvicorn[standard] python-multipart pydantic pillow python-xlib websockets httpx numpy mss

COPY vsock-bridge.py /usr/local/bin/vsock-bridge.py
COPY guest-init.sh /sbin/dsh-init
COPY wsl-init.sh /usr/local/bin/dsh-wsl-init
RUN chmod +x /usr/local/bin/vsock-bridge.py /sbin/dsh-init /usr/local/bin/dsh-wsl-init && \
    if [ "$TARGET_MODE" = "vm" ]; then ln -sf /sbin/dsh-init /sbin/init; fi
