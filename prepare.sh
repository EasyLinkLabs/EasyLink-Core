#!/bin/sh
# Check out only LocalSend's Rust sources, without recursively downloading Flutter.
set -eu
cd "$(dirname "$0")"
rev=c9c3e3fc01fbf96a835838b067a30f51787344bc
url=https://github.com/localsend/localsend.git
if [ ! -d .upstream/.git ]; then
    git init --quiet .upstream
    git -C .upstream remote add origin "$url"
fi
cd .upstream
if [ -n "$(git status --porcelain)" ]; then
    echo '本地 .upstream 目录有改动，已停止。请先备份改动。' >&2
    exit 1
fi
if ! git cat-file -e "$rev^{commit}" 2>/dev/null; then
    git fetch --depth=1 --no-tags --filter=blob:none origin "$rev"
fi
git sparse-checkout set --cone packages/core
git checkout --quiet --detach "$rev"
test -f packages/core/Cargo.toml

# Keep the pinned checkout pristine. Build the transport from a disposable
# copy so re-running this script never stacks patches or alters upstream.
cd ..
mkdir -p .transport
rm -rf .transport/src .transport/assets
cp -R .upstream/packages/core/assets .transport/assets
cp -R .upstream/packages/core/src .transport/src
cp .upstream/packages/core/Cargo.toml .transport/Cargo.toml
git apply --ignore-space-change --directory=.transport streaming.patch
