# S.P.R.U.C.E Mail Protection Service (Cloud Run). One image, two services: ROLE=worker and ROLE=admin
# (docs/DEPLOY.md).
FROM node:22-slim
ENV NODE_ENV=production
# (0.6.153) At most two memory pools in glibc's allocator: with one per thread (the attachment readers, the AI model's,
# the picture reader's), memory freed by a thread stays with the process, and a busy worker's resident memory stayed near
# its 1 GiB limit while its JavaScript heap used about 135 MB.
ENV MALLOC_ARENA_MAX=2
# (0.6.155) jemalloc instead of glibc's allocator: glibc kept what the attachment readers (worker threads) freed, and a
# worker running for hours held 600 to 700 MB of native memory with its JavaScript heap near 250 MB, up to 96% of its
# limit. jemalloc gives freed memory back to the system after a few seconds. Measured on the same made-up load (readers and
# the AI model): 757 MB with glibc, 593 MB with jemalloc, at the same speed. The build stops if the library isn't there.
# Health → Resources says which allocator each instance runs with.
RUN apt-get update && apt-get install -y --no-install-recommends libjemalloc2 && rm -rf /var/lib/apt/lists/* \
    && lib="$(find /usr/lib -name 'libjemalloc.so.2' | head -n 1)" && [ -n "$lib" ] && ln -s "$lib" /usr/local/lib/libjemalloc.so.2
ENV LD_PRELOAD=/usr/local/lib/libjemalloc.so.2
WORKDIR /app
# .npmrc: the native AI engine (onnxruntime-node) installs without downloading GPU libraries. Only its
# Linux x64 files are kept (its package carries every system's: about 250 MB more).
COPY package.json package-lock.json .npmrc ./
RUN npm ci --omit=dev \
    && find node_modules/onnxruntime-node/bin -mindepth 2 -maxdepth 2 ! -path '*/linux' -exec rm -rf {} + \
    && rm -rf node_modules/onnxruntime-node/bin/*/linux/arm64 \
    && npm cache clean --force
COPY src ./src
COPY public ./public
COPY vendor ./vendor
# The Help tab shows the installed version's own docs (0.5.46).
COPY docs ./docs
COPY README.md ./README.md
# (0.6.272) The changelog, for Help and Ask the docs.
COPY CHANGELOG.md ./CHANGELOG.md
# The AI model (phish-tiny) from TinyPhishLLM, its own public repository, at the commit VENDOR.json pins,
# each file checked against its SHA-256 (tools/fetch-model.js): the build stops if a file differs or can't
# be downloaded. Files already here with the right SHA-256 are kept. Nothing is downloaded at run time.
# (0.6.9) MODEL_REPO: the installation's model repository (deploy/settings.env, or the dashboard's setting for an
# update), where the same pinned files are downloaded from; empty: the repository VENDOR.json names.
ARG MODEL_REPO=
COPY tools/fetch-model.js ./tools/fetch-model.js
RUN MODEL_REPO="$MODEL_REPO" node tools/fetch-model.js && rm -rf tools
USER node
EXPOSE 8080
CMD ["node", "src/server.js"]
