#!/bin/sh
# usage: serve.sh <tree-root> <ripe|apnic> <ta-dir>
T=$1; H=$2; TA=$3
mkdir -p /srv
if [ "$H" = ripe ]; then
  ln -sfn $T/ripe /srv/repository; ln -sfn $TA /srv/ta
else
  ln -sfn $T/apnic /srv/repository; ln -sfn $T/apnic-member /srv/member_repository
fi
exec rsync --daemon --no-detach --config=/r/validation-ref/rsyncd/$H.conf --port=873