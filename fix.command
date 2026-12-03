#!/bin/bash
# macOS 双击运行：选一个 IPA，修复后自动 ad-hoc 重签，输出到同目录。
set -e
DIR="$(cd "$(dirname "$0")" && pwd)"

FILE=$(osascript <<'APPLESCRIPT'
try
  set f to choose file with prompt "选择要修复的 .ipa" of type {"ipa"}
  return POSIX path of f
on error
  return ""
end try
APPLESCRIPT
)

if [ -z "$FILE" ]; then
  echo "已取消"
  exit 0
fi

OUT="${FILE%.ipa}-fixed.ipa"
echo "输入: $FILE"
echo "输出: $OUT"
echo

python3 "$DIR/ipafixer.py" -i "$FILE" -o "$OUT" --sign codesign

echo
echo "完成。装到设备："
echo "  - 越狱机 + AppSync：直接安装"
echo "  - 否则用 TrollStore / 自己的证书重签"
read -n 1 -s -r -p "按任意键关闭窗口"
