ARG NODE_IMAGE
FROM ${NODE_IMAGE}

ARG SOURCE_COMMIT=5ee18a9c2e01f481a444436ad7d6eee6181df87a
ARG VDP_DEADLINE_UTC
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3-venv util-linux \
 && rm -rf /var/lib/apt/lists/*
RUN python3 -m venv /opt/pytest-env \
 && /opt/pytest-env/bin/pip install --no-cache-dir pytest==9.2.0 \
 && npm install --global --ignore-scripts pnpm@12.23.0

WORKDIR /opt/better-auth-profile
COPY fixture/package.json fixture/pnpm-lock.yaml fixture/pnpm-workspace.yaml ./
RUN pnpm install --frozen-lockfile --ignore-scripts
COPY fixture/run_case.mjs ./run_case.mjs
COPY pytest-unprivileged /opt/better-auth-profile/pytest-unprivileged
RUN chmod 0555 /opt/better-auth-profile/pytest-unprivileged
ENV NODE_ENV=production \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    BA_PROFILE_SOURCE_COMMIT=${SOURCE_COMMIT} \
    BA_PROFILE_DEADLINE_UTC=${VDP_DEADLINE_UTC}
RUN node -e 'const fs=require("node:fs");const p=JSON.parse(fs.readFileSync("node_modules/better-auth/package.json"));if(p.version!=="1.7.32"||!Number.isFinite(Date.parse(process.env.BA_PROFILE_DEADLINE_UTC)))throw Error("Invalid product pin or deadline");fs.writeFileSync("provenance.json",JSON.stringify({distribution:"official npm release",version:p.version,source_commit:process.env.BA_PROFILE_SOURCE_COMMIT,node_version:process.version,deadline:process.env.BA_PROFILE_DEADLINE_UTC}));'

WORKDIR /src
COPY tests/test_product_profile.py /src/profile_tests/test_product_profile.py
ENTRYPOINT ["/opt/better-auth-profile/pytest-unprivileged"]
CMD ["-q", "-p", "no:cacheprovider", "/src/profile_tests/test_product_profile.py"]
