# syntax=docker/dockerfile:1.7
# Hardened, immutable, air-gap-ready Odoo 18.0 Community Edition image for Polo 360°.
# Zero extra pip packages required; precompiles bytecode so rootfs can be mounted read-only.
# Build from odoo-platform/ context:
#   docker build -f deploy/odoo/Dockerfile -t polo-odoo:18.0 .

FROM odoo:18.0 AS runtime

USER root

# 1. Immutable Odoo configuration layer (rarely invalidated)
COPY --chown=odoo:odoo deploy/odoo.conf /etc/odoo/odoo.conf

# 2. Plug-and-play LGPL-3 Polo 360° addons layer (only invalidates when addons/ changes)
COPY --chown=odoo:odoo addons/ /mnt/extra-addons/

# 3. Pre-compile Python bytecode so container runs cleanly with `read_only: true` rootfs
RUN python3 -m compileall -q /mnt/extra-addons \
    && chown -R odoo:odoo /mnt/extra-addons /var/lib/odoo

USER odoo

EXPOSE 8069 8072

HEALTHCHECK --interval=20s --timeout=5s --start-period=60s --retries=5 \
    CMD ["python3", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8069/web/health', timeout=4)"]

ENTRYPOINT ["/entrypoint.sh"]
CMD ["odoo"]
