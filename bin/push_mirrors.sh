#!/bin/bash
set -euo pipefail

# Mirror the published master, even when the caller has a topic branch checked out.
git fetch --no-tags https://github.com/sbomify/sbomify-action.git refs/heads/master
commit=$(git rev-parse --verify 'FETCH_HEAD^{commit}')

# Try both CI providers, but never let a successful push hide an earlier failure.
status=0
for mirror in git@bitbucket.org:sbomify/bitbucket-pipe.git git@gitlab.com:sbomify/gitlab-pipeline.git; do
    if ! git push "$mirror" "$commit:refs/heads/master"; then
        echo "Failed to push $commit to $mirror" >&2
        status=1
    fi
done
exit "$status"
