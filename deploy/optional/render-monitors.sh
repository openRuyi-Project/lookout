#!/usr/bin/env bash
# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

# Generate concrete names: an old @instance.container.d cannot override this schedule.
set -euo pipefail
[[ $# == 3 &&
   $1 =~ ^[0-9a-f]{64}$ && $2 =~ ^/[A-Za-z0-9_./-]+$ ]] || {
    echo "Usage: bash $0 IMAGE_ID ABSOLUTE_TRIAL_ROOT NEW_STAGING_DIR" >&2
    exit 2
}
template="$(dirname "$0")/lookout-ng-monitor@"
mkdir -- "$3"
while read -r scope slot requests seconds; do
    mount='' arg=''
    if [[ $scope == github ]]; then
        file=/config/monitor-github.token
        mount="Volume=$2$file:$file:ro,z"
        arg=" --github-token-file $file --summary"
    fi
    name="$3/lookout-ng-monitor-$scope"
    sed -e "s|^Image=.*|Image=$1|" -e "s|@MONITOR_ROOT@|$2|g" -e "s|%i|$scope|g" \
        -e "s|@AUTH_MOUNT@|$mount|" -e "s|@AUTH_ARG@|$arg|" \
        -e "s|@REQUESTS@|$requests|" -e "s|@SECONDS@|$seconds|" \
        -e "s|@TIMEOUT@|$((seconds + 90))|" "$template.container" > "$name.container"
    sed -e "s|%i|$scope|g" -e "s|@SLOT@|$slot|" "$template.timer" > "$name.timer"
# Scope, UTC minute slot, request cap, HTTP seconds.
done <<'BUDGETS'
eol         00/10   100 30
kev         01/10   100 30
security    02/10   100 90
registry    03/5    100 120
github      04/5    100 30
license     06/10   100 30
ecosystems  07/10   100 90
BUDGETS
