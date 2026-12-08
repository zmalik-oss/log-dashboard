#!/usr/bin/env bash
# Downloads the public Loghub sample logs used by validate.py (https://github.com/logpai/loghub).
set -euo pipefail
cd "$(dirname "$0")/samples"
for s in Android Apache BGL HDFS HPC Hadoop HealthApp Linux Mac OpenSSH OpenStack Proxifier Spark Thunderbird Windows Zookeeper; do
  curl -fsSL -o "${s}_2k.log" "https://raw.githubusercontent.com/logpai/loghub/master/${s}/${s}_2k.log"
done
