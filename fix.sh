#!/bin/sh
# 便捷入口：把参数原样转给 ipafixer.py
# 用法: ./fix.sh -i DmIOS.ipa -o DmIOS-17.ipa
set -e
DIR=$(cd "$(dirname "$0")" && pwd)
exec python3 "$DIR/ipafixer.py" "$@"
